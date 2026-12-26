//! Hardened OS process sandbox runner with allowlist-only environment scrubbing,
//! isolated ephemeral `HOME`/`USERPROFILE`, EDR-safe prompt staging, OS-level
//! `Stdio::null()` stdin closure, watchdog tree-kill cleanup, and read-only git
//! worktree integrity verification.
//!
//! First-principles model:
//! - Clear inherited env (`Command::env_clear()`) so workers never see `AWS_*`,
//!   `GITHUB_TOKEN`, `SSH_AUTH_SOCK`, `~/.ssh`, `~/.aws`, or `~/.config`.
//! - Never pass multi-line prompts, CVE IDs, exploit prose, or banned flags in
//!   child `argv` (Windows Defender/EDR hygiene).
//! - Bind child `stdin` to `Stdio::null()` unless streaming one NDJSON frame
//!   (flushed and closed immediately), preventing hung-stdin deadlocks.
//! - Enforce bounded watchdog deadlines with process-group/tree kill and delegate
//!   all temp/worktree cleanup to [`WorktreeGuard`]'s RAII `Drop`.

use std::env;
use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::envelope::{EnvelopePreset, PermissionEnvelope};
use crate::ledger::{RunLedger, RunRecord, VigilRegistration};
use crate::routing::HostKind;
use crate::sandbox_proc::ProcessWatchdog;
use crate::velum::json::JsonValue;
use crate::worktree::WorktreeGuard;

const MAX_CAPTURE_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARGV_ITEM_BYTES: usize = 512;
const MAX_SANDBOX_TIMEOUT_SECS: u64 = 86_400 * 365;

const EDR_BANNED_ARGV: &str = "cve-,reverse shell,shellcode,privilege escalation,\
    exploit payload,mimikatz,invoke-expression,powershell -enc,-----begin,private key";

const ALLOWED_AUTH_ENV_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTIGRAVITY_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "LOCAL_MODEL_API_KEY",
];

/// Execution parameters for [`SandboxedRunner::execute`].
#[derive(Debug, Clone)]
pub struct SandboxRequest {
    pub run_id: String,
    pub session_id: String,
    pub role: String,
    pub project_root: PathBuf,
    pub effective_host: HostKind,
    pub effective_model: String,
    pub envelope: PermissionEnvelope,
    pub prompt_text: String,
    pub stream_json_stdin: bool,
    pub resume_session: Option<String>,
    pub timeout_secs: u64,
    pub notification_timeout_secs: u64,
    pub binary_override: Option<PathBuf>,
    pub auth_env_var: Option<String>,
    pub extra_args: Vec<String>,
    pub skip_git_integrity: bool,
}

/// Captured execution outcome returned by [`SandboxedRunner::execute`].
#[derive(Debug, Clone)]
pub struct SandboxOutcome {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub notification_triggered: bool,
    pub wall_ms: u64,
    pub pid_group: u32,
    pub worktree_clean_verified: bool,
    pub argv_edr_clean: bool,
    pub env_scrubbed: bool,
    pub child_argv: Vec<String>,
    pub staged_prompt_path: PathBuf,
    pub ephemeral_home_path: PathBuf,
    pub settings_path: PathBuf,
    pub temp_worktree_path: Option<PathBuf>,
}

/// Sandbox setup or policy enforcement failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    PolicyRefused(String),
    EdrArgvViolation(String),
    SpawnFailed(String),
    Io(String),
    GitIntegrityFailed(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PolicyRefused(m) => write!(f, "policy_refused: {m}"),
            Self::EdrArgvViolation(m) => write!(f, "edr_argv_violation: {m}"),
            Self::SpawnFailed(m) => write!(f, "spawn_failed: {m}"),
            Self::Io(m) => write!(f, "sandbox I/O error: {m}"),
            Self::GitIntegrityFailed(m) => write!(f, "git integrity check failed: {m}"),
        }
    }
}

impl Error for SandboxError {}

/// Hardened OS process launcher for headless cross-model workers.
#[derive(Debug, Default, Clone, Copy)]
pub struct SandboxedRunner;

impl SandboxedRunner {
    /// Audits child `argv` for EDR-unsafe substrings, multi-line text, oversized
    /// arguments, or banned permission bypass flags.
    pub fn verify_argv_edr_clean(args: &[String]) -> Result<(), SandboxError> {
        PermissionEnvelope::check_argv_banned(args)
            .map_err(|e| SandboxError::PolicyRefused(e.to_string()))?;
        for arg in args {
            if arg.contains(['\n', '\r', '\0']) {
                return Err(SandboxError::EdrArgvViolation(
                    "multi-line or NUL content forbidden in child argv".into(),
                ));
            }
            if arg.len() > MAX_ARGV_ITEM_BYTES {
                return Err(SandboxError::EdrArgvViolation(format!(
                    "argv item length {} exceeds EDR ceiling {MAX_ARGV_ITEM_BYTES}",
                    arg.len()
                )));
            }
            let lower = arg.to_ascii_lowercase();
            if let Some(m) = EDR_BANNED_ARGV.split(',').find(|m| lower.contains(*m)) {
                return Err(SandboxError::EdrArgvViolation(format!(
                    "EDR-unsafe marker '{m}' forbidden in child argv"
                )));
            }
        }
        Ok(())
    }

    /// Builds an allowlist-only child environment after `Command::env_clear()`.
    pub fn build_scrubbed_env(
        ephemeral_home: &Path,
        ephemeral_tmp: &Path,
        auth_env_var: Option<&str>,
    ) -> Result<Vec<(String, String)>, SandboxError> {
        let mut vars = Vec::new();
        let home_s = ephemeral_home.to_string_lossy().into_owned();
        let tmp_s = ephemeral_tmp.to_string_lossy().into_owned();

        #[cfg(windows)]
        {
            for k in ["PATH", "SystemRoot", "SystemDrive", "ProgramData"] {
                if let Some(v) = env::var_os(k) {
                    vars.push((k.into(), v.to_string_lossy().into_owned()));
                }
            }
        }
        #[cfg(not(windows))]
        {
            let path = env::var_os("PATH")
                .map(|v| v.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/usr/bin:/bin".into());
            vars.push(("PATH".into(), path));
        }

        if let Some(key) = auth_env_var.map(str::trim).filter(|s| !s.is_empty()) {
            let up = key.to_ascii_uppercase();
            if key
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '=')
                || !ALLOWED_AUTH_ENV_VARS.contains(&up.as_str())
            {
                return Err(SandboxError::PolicyRefused(format!(
                    "refusing non-allowlisted --auth-env '{key}' inside worker"
                )));
            }
            if let Some(val) = env::var_os(&up).or_else(|| env::var_os(key)) {
                vars.push((up, val.to_string_lossy().into_owned()));
            }
        }

        // Ephemeral sandbox paths and subagent markers are always pushed last so they can
        // never be overwritten by any caller-supplied auth variable.
        let sub = |name: &str| ephemeral_home.join(name).to_string_lossy().into_owned();
        #[cfg(windows)]
        vars.extend([("TEMP".into(), tmp_s.clone()), ("TMP".into(), tmp_s)]);
        #[cfg(not(windows))]
        vars.push(("TMPDIR".into(), tmp_s));
        vars.extend([
            ("HOME".into(), home_s.clone()),
            ("USERPROFILE".into(), home_s),
            ("XDG_CONFIG_HOME".into(), sub("config")),
            ("APPDATA".into(), sub("appdata")),
            ("LOCALAPPDATA".into(), sub("localappdata")),
            ("LEGATUS_SUBAGENT".into(), "1".into()),
        ]);
        Ok(vars)
    }

    /// Executes a sandboxed worker with full isolation, watchdog tree-kill, `Vigil`
    /// registration, pre/post read-only integrity check, and RAII `Drop` cleanup.
    pub fn execute(
        &self,
        req: &SandboxRequest,
        ledger: Option<&RunLedger>,
    ) -> Result<SandboxOutcome, SandboxError> {
        if req.timeout_secs == 0 {
            return Err(SandboxError::PolicyRefused(
                "timeout_secs == 0 (fail-closed: zero budget)".into(),
            ));
        }
        let mut guard = WorktreeGuard::create(&req.run_id).map_err(SandboxError::Io)?;
        guard
            .write_staged_files(
                &req.envelope.to_settings_json().to_json_pretty(),
                &req.prompt_text,
            )
            .map_err(SandboxError::Io)?;

        let child_argv = build_child_argv(req, &guard.staged_prompt_path, &guard.settings_path);
        Self::verify_argv_edr_clean(&child_argv)?;

        let auth_var = req
            .auth_env_var
            .as_deref()
            .unwrap_or_else(|| req.effective_host.auth_env_var());
        let mut env_pairs =
            Self::build_scrubbed_env(&guard.ephemeral_home, &guard.ephemeral_tmp, Some(auth_var))?;
        env_pairs.extend([
            ("LEGATUS_RUN_ID".into(), req.run_id.clone()),
            ("LEGATUS_TIER".into(), req.envelope.tier.to_string()),
            ("LEGATUS_ROLE".into(), req.role.clone()),
        ]);

        let check_integrity = !req.skip_git_integrity;
        let runs_file = ledger.map(|l| l.runs_file_path());
        let before_git = if check_integrity {
            Some((
                WorktreeGuard::git_status_short(&req.project_root)
                    .map_err(SandboxError::GitIntegrityFailed)?,
                WorktreeGuard::capture_sensitive_digests(&req.project_root, runs_file),
            ))
        } else {
            None
        };

        let workdir = if req.effective_host == HostKind::Local
            && req.envelope.preset == EnvelopePreset::ReadWrite
            && !req.skip_git_integrity
        {
            guard
                .attach_detached_worktree(&req.project_root)
                .map_err(SandboxError::Io)?
        } else if req.envelope.preset == EnvelopePreset::WebRo {
            guard.ephemeral_home.clone()
        } else {
            req.project_root.clone()
        };

        let binary = resolve_host_binary(req.effective_host, req.binary_override.as_deref());
        let stdin_frame = req.stream_json_stdin.then(|| {
            let f = JsonValue::object(vec![
                ("type", JsonValue::Str("user".into())),
                ("content", JsonValue::Str(req.prompt_text.clone())),
            ])
            .to_json_string();
            format!("{f}\n").into_bytes()
        });

        let mut outcome = spawn_and_watch(
            &binary,
            &child_argv,
            &workdir,
            &env_pairs,
            stdin_frame,
            ledger,
            req,
        )?;

        outcome.worktree_clean_verified = match before_git {
            Some((ref before_status, (ref before_digests, ref before_runs))) => {
                let after_status = WorktreeGuard::git_status_short(&req.project_root)
                    .map_err(SandboxError::GitIntegrityFailed)?;
                let (after_digests, _) =
                    WorktreeGuard::capture_sensitive_digests(&req.project_root, None);
                let runs_ok = WorktreeGuard::verify_runs_file_untampered(before_runs, runs_file);
                if before_digests != &after_digests || !runs_ok {
                    false
                } else if req.envelope.preset.is_read_only() {
                    before_status == &after_status
                } else {
                    WorktreeGuard::verify_write_set_confined(
                        &req.project_root,
                        before_status,
                        &after_status,
                        &req.envelope.write_set,
                    )
                }
            }
            None => true,
        };
        outcome.staged_prompt_path = guard.staged_prompt_path.clone();
        outcome.ephemeral_home_path = guard.ephemeral_home.clone();
        outcome.settings_path = guard.settings_path.clone();
        outcome.temp_worktree_path = guard.worktree_path();
        drop(guard);
        Ok(outcome)
    }
}

fn spawn_and_watch(
    binary: &Path,
    argv: &[String],
    workdir: &Path,
    env_pairs: &[(String, String)],
    stdin_frame: Option<Vec<u8>>,
    ledger: Option<&RunLedger>,
    req: &SandboxRequest,
) -> Result<SandboxOutcome, SandboxError> {
    let mut cmd = Command::new(binary);
    cmd.args(argv).current_dir(workdir).env_clear();
    for (k, v) in env_pairs {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.stdin(if stdin_frame.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let started = Instant::now();
    let mut child = cmd.spawn().map_err(|e| {
        SandboxError::SpawnFailed(format!("spawn '{}' failed: {e}", binary.display()))
    })?;
    let pid = child.id();
    record_vigil(ledger, req, pid, "running");

    let stdin_writer = stdin_frame.and_then(|b| {
        child
            .stdin
            .take()
            .map(|p| ProcessWatchdog::spawn_writer(p, b))
    });
    let stdout_cap = child
        .stdout
        .take()
        .map(|p| ProcessWatchdog::spawn_reader(p, MAX_CAPTURE_BYTES));
    let stderr_cap = child
        .stderr
        .take()
        .map(|p| ProcessWatchdog::spawn_reader(p, MAX_CAPTURE_BYTES));

    let notify_dur = Duration::from_secs(
        req.notification_timeout_secs
            .clamp(1, MAX_SANDBOX_TIMEOUT_SECS),
    );
    let timeout_dur = Duration::from_secs(req.timeout_secs.clamp(1, MAX_SANDBOX_TIMEOUT_SECS));
    let notify_at = started.checked_add(notify_dur).unwrap_or(started);
    let deadline = started.checked_add(timeout_dur).unwrap_or(started);
    let (mut notification_triggered, mut timed_out) = (false, false);

    let status = loop {
        if !notification_triggered && Instant::now() >= notify_at {
            notification_triggered = true;
        }
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            Ok(None) | Err(_) => {
                timed_out = true;
                ProcessWatchdog::kill_process_tree(pid, Some(&mut child));
                break None;
            }
        }
    };

    let drain_until = if timed_out {
        drop(stdin_writer);
        Instant::now()
            .checked_add(Duration::from_millis(150))
            .unwrap_or_else(Instant::now)
    } else {
        if let Some((rx, handle)) = stdin_writer {
            if ProcessWatchdog::wait_chan(&rx, deadline) {
                let _ = handle.join();
            }
        }
        deadline
    };
    let (stdout, out_eof) = ProcessWatchdog::finish_pipe(stdout_cap, drain_until);
    let (stderr, err_eof) = ProcessWatchdog::finish_pipe(stderr_cap, drain_until);
    if !out_eof || !err_eof {
        timed_out = true;
        ProcessWatchdog::kill_process_tree(pid, None);
    } else {
        #[cfg(unix)]
        ProcessWatchdog::kill_process_tree(pid, None);
    }

    record_vigil(
        ledger,
        req,
        pid,
        if timed_out { "killed" } else { "exited" },
    );
    let exit_code = if timed_out {
        -1
    } else {
        status.and_then(|s| s.code()).unwrap_or(-1)
    };
    Ok(SandboxOutcome {
        exit_code,
        stdout,
        stderr,
        timed_out,
        notification_triggered,
        wall_ms: started.elapsed().as_millis() as u64,
        pid_group: pid,
        worktree_clean_verified: true,
        argv_edr_clean: true,
        env_scrubbed: true,
        child_argv: argv.to_vec(),
        staged_prompt_path: PathBuf::new(),
        ephemeral_home_path: PathBuf::new(),
        settings_path: PathBuf::new(),
        temp_worktree_path: None,
    })
}

fn record_vigil(ledger: Option<&RunLedger>, req: &SandboxRequest, pid: u32, state: &str) {
    if let Some(l) = ledger {
        let _ = l.register_vigil_group(&VigilRegistration {
            run_id: req.run_id.clone(),
            session_id: req.session_id.clone(),
            pid_group: pid,
            role: req.role.clone(),
            host: req.effective_host.as_str().into(),
            state: state.into(),
            timestamp_unix_ms: RunRecord::now_unix_ms(),
        });
    }
}

fn build_child_argv(req: &SandboxRequest, staged_prompt: &Path, settings: &Path) -> Vec<String> {
    let mut args = if req.stream_json_stdin {
        vec!["--input-format".into(), "stream-json".into()]
    } else {
        vec![
            "-p".into(),
            format!("Read {} and execute.", staged_prompt.display()),
        ]
    };
    args.extend([
        "--model".into(),
        req.effective_model.clone(),
        "--settings".into(),
        settings.display().to_string(),
        "--output-format".into(),
        "stream-json".into(),
    ]);
    if let Some(ref sess) = req.resume_session {
        args.extend(["--resume".into(), sess.clone()]);
    }
    args.extend(req.extra_args.iter().cloned());
    args
}

fn resolve_host_binary(host: HostKind, override_bin: Option<&Path>) -> PathBuf {
    if let Some(p) = override_bin {
        return p.to_path_buf();
    }
    let key = match host {
        HostKind::Agy => "LEGATUS_AGY_BIN",
        HostKind::Claude => "LEGATUS_CLAUDE_BIN",
        HostKind::Local => "LEGATUS_LOCAL_BIN",
    };
    env::var_os(key)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(host.default_binary()))
}
