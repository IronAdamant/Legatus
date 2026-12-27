//! CLI-only interactive OS-kernel write-fence wrapper (`legatus wrap`).
//!
//! First principles:
//! - Wraps an interactive primary cloud agent session (such as `agy` or `claude`)
//!   inside the host OS's native kernel write-fence (`crates/legatus-sandbox-sys`)
//!   with inherited TTY (`stdin`/`stdout`/`stderr`) and inherited host env so
//!   cloud authentication, streaming UI, and normal dev tools work seamlessly.
//! - Physically omitted from `legatus-mcp` and hard-refuses sub-agent sessions
//!   (`detect_subagent_env_live`), banned bypass flags, `$HOME`/filesystem roots,
//!   Windows DOS devices/ADS, and direct `.git`/`.sigillum` write grants.
//! - Unconditionally protects `.sigillum`, `.git/hooks`, and `.git/config` even
//!   when `--allow-git-write` is enabled; protects all of `.git` by default.
//! - Creates an ephemeral writable temp dir (`TEMP`/`TMP`/`TMPDIR`) cleaned in
//!   RAII `Drop` after child handles drop and restore Windows Medium-IL SACLs.

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use legatus_sandbox_sys::{
    probe_kernel_support, spawn, validate_spec, IsolationTier, KernelSandboxSpec, SandboxMode,
    SandboxSysError,
};

use crate::cli::CliOutcome;
use crate::dispatcher::{detect_subagent_env_live, refusal_json};
use crate::path_guard::{
    forbidden_internal_dir, has_windows_device_prefix, is_reserved_dos_device_segment,
};
use crate::velum::crypto::id_hex;
use crate::velum::json::JsonValue;
use crate::velum::root::{has_ntfs_ads, is_windows_drive_relative, strip_verbatim_prefix};
use crate::wrap_preset::{ResolvedWrapPresets, WrapPreset};

struct ScratchDirGuard(PathBuf);

impl ScratchDirGuard {
    fn create() -> Result<Self, String> {
        let root = env::temp_dir().join(format!("legatus-wrap-{}", id_hex(6)));
        fs::create_dir_all(root.join("tmp"))
            .map_err(|e| format!("failed creating wrap scratch '{}': {e}", root.display()))?;
        Ok(Self(root))
    }

    fn tmp_dir(&self) -> PathBuf {
        self.0.join("tmp")
    }
}

impl Drop for ScratchDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct WrapConfig {
    rw_paths: Vec<PathBuf>,
    presets: Vec<WrapPreset>,
    cwd: Option<PathBuf>,
    allow_git_write: bool,
    sandbox_mode: SandboxMode,
    dry_run: bool,
    json_mode: bool,
    command: PathBuf,
    command_args: Vec<String>,
}

/// Interactive CLI-only kernel write-fence wrapper (`legatus wrap`).
#[derive(Debug, Default, Clone, Copy)]
pub struct InteractiveWrapper;

impl InteractiveWrapper {
    /// Parses `legatus wrap` arguments and executes (or dry-runs) the wrapped command.
    pub fn run_cli(args: &[String]) -> CliOutcome {
        if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
            return CliOutcome {
                exit_code: 0,
                stdout: wrap_help_text(),
                stderr: String::new(),
            };
        }
        if let Some(var) = detect_subagent_env_live() {
            return policy_err(
                args.iter().any(|a| a == "--json"),
                &format!(
                    "lead_only_refused: 'legatus wrap' is human/CLI-only and refused inside sub-agent session ({var})"
                ),
            );
        }

        let cfg = match parse_wrap_args(args) {
            Ok(c) => c,
            Err((code, msg)) => {
                if code == 1 {
                    return policy_err(args.iter().any(|a| a == "--json"), &msg);
                }
                return CliOutcome {
                    exit_code: 2,
                    stdout: String::new(),
                    stderr: format!("legatus wrap usage error: {msg}\n"),
                };
            }
        };

        let cwd = match resolve_cwd(cfg.cwd.as_deref()) {
            Ok(c) => c,
            Err(m) => return policy_err(cfg.json_mode, &m),
        };

        let resolved_presets = match WrapPreset::resolve_host(&cfg.presets) {
            Ok(p) => p,
            Err(m) => return policy_err(cfg.json_mode, &m),
        };
        let mut combined_rw = cfg.rw_paths.clone();
        combined_rw.extend(resolved_presets.writable_dirs.iter().cloned());

        let validated_rw = match validate_rw_paths(&combined_rw) {
            Ok(paths) => paths,
            Err(m) => return policy_err(cfg.json_mode, &m),
        };

        let scratch = match ScratchDirGuard::create() {
            Ok(s) => s,
            Err(m) => return policy_err(cfg.json_mode, &m),
        };

        let probe = probe_kernel_support();
        let effective_tier = if probe.supported {
            probe.tier
        } else {
            IsolationTier::PolicyOnly
        };

        let mut writable = vec![scratch.0.clone()];
        writable.extend(validated_rw.iter().cloned());
        let denied = collect_denied_paths(&validated_rw, &cwd, cfg.allow_git_write);
        let denied_read = WrapPreset::default_denied_read_paths();
        let env_pairs = build_wrap_env(&scratch.tmp_dir(), effective_tier);

        let spec = KernelSandboxSpec {
            binary: cfg.command.clone(),
            args: cfg.command_args.clone(),
            cwd: cwd.clone(),
            env_pairs,
            writable_paths: writable,
            denied_write_paths: denied,
            denied_read_paths: denied_read,
            ephemeral_writable_paths: vec![scratch.0.clone()],
            profile_dir: scratch.0.clone(),
            stdin_piped: false,
            inherit_stdio: true,
        };

        if let Err(e) = validate_spec(&spec) {
            return policy_err(cfg.json_mode, &e.to_string());
        }

        if cfg.dry_run {
            return render_dry_run(&cfg, &spec, &probe, &resolved_presets);
        }

        match spawn(&spec) {
            Ok(mut child) => {
                let code = match child.wait_blocking() {
                    Ok(c) => c,
                    Err(e) => {
                        drop(child);
                        return policy_err(cfg.json_mode, &format!("wait failed: {e}"));
                    }
                };
                // Explicitly drop `child` first so Windows Medium-IL SACLs restore
                // and macOS `.sb` profiles delete BEFORE `scratch` cleans up.
                drop(child);
                drop(scratch);
                CliOutcome {
                    exit_code: map_exit_code(code),
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
            Err(SandboxSysError::Unsupported(reason)) if cfg.sandbox_mode == SandboxMode::Auto => {
                eprintln!(
                    "legatus wrap warning: kernel sandbox unavailable ({reason}); running unwrapped under --sandbox auto"
                );
                let code = run_unwrapped_inherited(&spec);
                drop(scratch);
                CliOutcome {
                    exit_code: code,
                    stdout: String::new(),
                    stderr: String::new(),
                }
            }
            Err(e) => policy_err(cfg.json_mode, &e.to_string()),
        }
    }
}

fn parse_wrap_args(args: &[String]) -> Result<WrapConfig, (u8, String)> {
    let mut rw_paths = Vec::new();
    let mut presets = Vec::new();
    let mut cwd: Option<PathBuf> = None;
    let mut allow_git_write = false;
    let mut sandbox_mode = SandboxMode::Kernel;
    let mut dry_run = false;
    let mut json_mode = false;
    let mut i = 0;

    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            i += 1;
            break;
        }
        match tok {
            "--rw" | "--allow-write" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| (2, format!("missing directory for {tok}")))?;
                rw_paths.push(PathBuf::from(val));
            }
            "--preset" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| (2, "missing value for --preset".to_string()))?;
                WrapPreset::parse_csv_into(val, &mut presets).map_err(|e| (2, e))?;
            }
            "--cwd" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| (2, "missing directory for --cwd".to_string()))?;
                cwd = Some(PathBuf::from(val));
            }
            "--allow-git-write" => allow_git_write = true,
            "--sandbox" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| (2, "missing mode for --sandbox".to_string()))?;
                let parsed = SandboxMode::parse(val).map_err(|e| (2, e))?;
                if parsed == SandboxMode::Policy {
                    return Err((
                        1,
                        "policy_refused: 'legatus wrap' does not accept '--sandbox policy' (expected kernel or auto)".into(),
                    ));
                }
                sandbox_mode = parsed;
            }
            "--dry-run" => dry_run = true,
            "--json" => json_mode = true,
            other => {
                return Err((
                    2,
                    format!(
                        "unknown flag '{other}' (pass '-- <CMD> [ARGS...]' before the wrapped command)"
                    ),
                ));
            }
        }
        i += 1;
    }

    let Some(cmd) = args.get(i) else {
        return Err((
            2,
            "missing command after '--' (example: legatus wrap --rw <dir> -- agy)".into(),
        ));
    };
    if cmd.trim().is_empty() {
        return Err((2, "wrapped command name must not be empty".into()));
    }
    Ok(WrapConfig {
        rw_paths,
        presets,
        cwd,
        allow_git_write,
        sandbox_mode,
        dry_run,
        json_mode,
        command: PathBuf::from(cmd),
        command_args: args[i + 1..].to_vec(),
    })
}

fn resolve_cwd(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let raw = match explicit {
        Some(p) => p.to_path_buf(),
        None => env::current_dir().map_err(|e| format!("failed resolving cwd: {e}"))?,
    };
    validate_safe_host_path(&raw, "--cwd")?;
    if !raw.is_dir() {
        return Err(format!(
            "--cwd is not an existing directory: '{}'",
            raw.display()
        ));
    }
    Ok(strip_verbatim_prefix(
        &fs::canonicalize(&raw).unwrap_or(raw),
    ))
}

fn validate_rw_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::with_capacity(paths.len());
    for raw in paths {
        validate_safe_host_path(raw, "--rw")?;
        if !raw.exists() {
            return Err(format!("--rw path does not exist: '{}'", raw.display()));
        }
        let canon = strip_verbatim_prefix(
            &fs::canonicalize(raw)
                .map_err(|e| format!("failed canonicalizing --rw '{}': {e}", raw.display()))?,
        );
        validate_no_protected_segments(&canon, "--rw")?;
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    Ok(out)
}

fn validate_safe_host_path(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(format!("{label} path is empty or contains NUL"));
    }
    if has_windows_device_prefix(&raw) || is_windows_drive_relative(&raw) || has_ntfs_ads(path) {
        return Err(format!(
            "{label} path rejected (Windows device/drive-relative/ADS forbidden): '{raw}'"
        ));
    }
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if is_reserved_dos_device_segment(&s) {
                return Err(format!(
                    "{label} path contains reserved DOS device segment '{s}'"
                ));
            }
        }
    }
    validate_no_protected_segments(path, label)
}

fn validate_no_protected_segments(path: &Path, label: &str) -> Result<(), String> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if let Some(dir) = forbidden_internal_dir(&s) {
                return Err(format!(
                    "{label} cannot target protected '{dir}' internals: '{}'",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn collect_denied_paths(rw_paths: &[PathBuf], cwd: &Path, allow_git_write: bool) -> Vec<PathBuf> {
    let mut denied = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !denied.contains(&p) {
            denied.push(p);
        }
    };
    for root in rw_paths
        .iter()
        .map(PathBuf::as_path)
        .chain(core::iter::once(cwd))
    {
        let base = if root.is_dir() {
            root
        } else {
            root.parent().unwrap_or(root)
        };
        push_unique(base.join(".sigillum"));
        let git_dir = base.join(".git");
        if allow_git_write {
            push_unique(git_dir.join("hooks"));
            push_unique(git_dir.join("config"));
        } else {
            push_unique(git_dir);
        }
    }
    denied
}

fn build_wrap_env(tmp_dir: &Path, tier: IsolationTier) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = env::vars()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("TEMP")
                && !k.eq_ignore_ascii_case("TMP")
                && !k.eq_ignore_ascii_case("TMPDIR")
                && !k.eq_ignore_ascii_case("LEGATUS_WRAPPED")
                && !k.eq_ignore_ascii_case("LEGATUS_ISOLATION_TIER")
        })
        .collect();
    let tmp_s = tmp_dir.to_string_lossy().into_owned();
    pairs.push(("TEMP".into(), tmp_s.clone()));
    pairs.push(("TMP".into(), tmp_s.clone()));
    pairs.push(("TMPDIR".into(), tmp_s));
    pairs.push(("LEGATUS_WRAPPED".into(), "1".into()));
    pairs.push(("LEGATUS_ISOLATION_TIER".into(), tier.as_str().into()));
    pairs
}

fn run_unwrapped_inherited(spec: &KernelSandboxSpec) -> u8 {
    let mut cmd = Command::new(&spec.binary);
    cmd.args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear()
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for (k, v) in &spec.env_pairs {
        cmd.env(k, v);
    }
    match cmd.status() {
        Ok(st) => map_exit_code(st.code().unwrap_or(1)),
        Err(e) => {
            eprintln!("legatus wrap spawn failed: {e}");
            1
        }
    }
}

fn render_dry_run(
    cfg: &WrapConfig,
    spec: &KernelSandboxSpec,
    probe: &legatus_sandbox_sys::KernelProbe,
    presets: &ResolvedWrapPresets,
) -> CliOutcome {
    let to_arr = |paths: &[PathBuf]| -> JsonValue {
        JsonValue::Array(
            paths
                .iter()
                .map(|p| JsonValue::Str(p.to_string_lossy().replace('\\', "/")))
                .collect(),
        )
    };
    let preset_names: Vec<JsonValue> = cfg
        .presets
        .iter()
        .map(|p| JsonValue::Str(p.as_str().into()))
        .collect();
    let payload = JsonValue::object(vec![
        ("schema_version", JsonValue::Int(1)),
        ("tool", JsonValue::Str("legatus".into())),
        ("command", JsonValue::Str("wrap".into())),
        ("dry_run", JsonValue::Bool(true)),
        (
            "sandbox_mode",
            JsonValue::Str(cfg.sandbox_mode.as_str().into()),
        ),
        ("kernel_supported", JsonValue::Bool(probe.supported)),
        ("isolation_tier", JsonValue::Str(probe.tier.as_str().into())),
        ("kernel_detail", JsonValue::Str(probe.detail.clone())),
        ("allow_git_write", JsonValue::Bool(cfg.allow_git_write)),
        ("presets", JsonValue::Array(preset_names)),
        ("preset_paths", to_arr(&presets.writable_dirs)),
        ("preset_skipped_missing", to_arr(&presets.skipped_missing)),
        (
            "cwd",
            JsonValue::Str(spec.cwd.to_string_lossy().replace('\\', "/")),
        ),
        (
            "target_binary",
            JsonValue::Str(spec.binary.to_string_lossy().into_owned()),
        ),
        ("writable_paths", to_arr(&spec.writable_paths)),
        ("denied_write_paths", to_arr(&spec.denied_write_paths)),
        ("denied_read_paths", to_arr(&spec.denied_read_paths)),
    ]);
    let stdout = if cfg.json_mode {
        format!("{}\n", payload.to_json_string())
    } else {
        format!(
            "legatus wrap (dry-run): tier={} mode={} allow_git_write={} presets={} writable={} denied={} cmd={}\n",
            probe.tier.as_str(),
            cfg.sandbox_mode.as_str(),
            cfg.allow_git_write,
            cfg.presets.len(),
            spec.writable_paths.len(),
            spec.denied_write_paths.len(),
            spec.binary.display()
        )
    };
    CliOutcome {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn map_exit_code(code: i32) -> u8 {
    if code < 0 {
        1
    } else {
        (code & 0xFF) as u8
    }
}

fn policy_err(json_mode: bool, detail: &str) -> CliOutcome {
    if json_mode {
        CliOutcome {
            exit_code: 1,
            stdout: format!(
                "{}\n",
                refusal_json("policy_refused", detail).to_json_string()
            ),
            stderr: String::new(),
        }
    } else {
        CliOutcome {
            exit_code: 1,
            stdout: String::new(),
            stderr: format!("legatus wrap refused: {detail}\n"),
        }
    }
}

fn wrap_help_text() -> String {
    "legatus wrap - Interactive OS-Kernel Write-Fence Wrapper (CLI-only)\n\n\
USAGE:\n\
  legatus wrap [--rw <dir>...] [--allow-write <dir>...] [--preset <agy|claude|mem-harness>...] [--cwd <dir>] [--allow-git-write] [--sandbox <kernel|auto>] [--dry-run] [--json] -- <CMD> [ARGS...]\n\n\
PRESETS (repeatable or comma-separated; adds only existing narrow subpaths):\n\
  agy          CLI state (~/.gemini/antigravity-cli + OS app-support/cache; keeps ~/.gemini/config read-only)\n\
  claude       CLI state (~/.claude + OS claude-cli-nodejs cache; never grants macOS Keychains)\n\
  mem-harness  External data/cache/state dirs (~/.mem-harness/{projects,schema-cache}, OS cache, vigil, mnema, probatio; keeps harness.json & bin read-only)\n\n\
NOTES:\n\
  - Inherits your interactive terminal TTY and host environment so cloud CLIs (agy, claude) work natively.\n\
  - Enforces OS-native kernel write-fencing (Windows Low-IL + Job Object, macOS Seatbelt + PTY devices, Linux Landlock).\n\
  - Refuses $HOME, filesystem roots, OS system dirs, and direct .git/.sigillum targets.\n\
  - Protects .sigillum and .git/hooks/.git/config unconditionally (and all of .git unless --allow-git-write).\n\
  - Tip (macOS): pass `-- agy --no-server` to keep AGY's language server inside Seatbelt; for Claude use `claude setup-token` or `ANTHROPIC_API_KEY`.\n"
        .to_string()
}
