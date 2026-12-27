//! Trusted OS `git` binary resolution and `GIT_*`-scrubbed bounded execution (`GitExec`).
//!
//! First principles (`C1-RT-4`):
//! - Invoking bare `"git"` from caller `PATH` or inheriting caller `GIT_*` variables
//!   (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0=core.fsmonitor`, `GIT_CONFIG_VALUE_0=...`,
//!   `GIT_DIR`, `GIT_EXEC_PATH`, etc.) allows arbitrary command execution or repository
//!   spoofing before git even touches the worktree.
//! - `GitExec` resolves `git` strictly from fixed trusted OS install directories
//!   (never `.cmd`/`.bat` or arbitrary `PATH` entries), scrubs every `GIT_*` env var
//!   case-insensitively plus `Command::env_clear()`, pins `PATH` to trusted OS dirs,
//!   sets `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, prepends
//!   `-c core.fsmonitor=false -c core.quotepath=false` (plus local-first Windows system
//!   `core.autocrlf` preservation via `velum::git_config::windows_system_autocrlf_arg`),
//!   with a bounded watchdog deadline.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use crate::path_guard::is_reparse_point;
use crate::ready::AdapterProbe;
use crate::sandbox_proc::ProcessWatchdog;
use crate::velum::os_tools::ToolLedgerState;
use crate::velum::root::strip_verbatim_prefix;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Captured bounded output from a trusted `git` subprocess.
#[derive(Debug, Clone)]
pub struct GitOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub truncated: bool,
}

/// Hardened OS `git` locator and scrubbed executor (pure `std`, zero `unsafe`).
pub struct GitExec;

impl GitExec {
    /// Locates the OS `git` binary strictly from fixed trusted system locations
    /// (never consulting caller `PATH` and never accepting `.cmd`/`.bat` shims).
    pub fn system_git() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            for drive in trusted_windows_drives() {
                for rel in [
                    r"Program Files\Git\cmd\git.exe",
                    r"Program Files\Git\mingw64\bin\git.exe",
                    r"Program Files\Git\bin\git.exe",
                    r"Program Files (x86)\Git\cmd\git.exe",
                    r"Program Files (x86)\Git\bin\git.exe",
                ] {
                    let cand = PathBuf::from(format!(r"{drive}\{rel}"));
                    if is_trusted_windows_file(&cand) {
                        return Some(cand);
                    }
                }
            }
            None
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            const CANDIDATES: &[&str] = &[
                "/usr/bin/git",
                "/bin/git",
                "/usr/local/bin/git",
                "/opt/homebrew/bin/git",
                "/run/current-system/sw/bin/git",
            ];
            for cand in CANDIDATES {
                let path = Path::new(cand);
                if let Ok(meta) = fs::metadata(path) {
                    if meta.is_file()
                        && meta.uid() == 0
                        && (meta.mode() & 0o022) == 0
                        && (meta.mode() & 0o111) != 0
                    {
                        return Some(path.to_path_buf());
                    }
                }
            }
            None
        }
        #[cfg(not(any(windows, unix)))]
        {
            None
        }
    }

    /// Executes trusted OS `git` with `-c core.fsmonitor=false -c core.quotepath=false`,
    /// case-insensitively scrubbed `GIT_*` env vars, `GIT_CONFIG_NOSYSTEM=1`,
    /// `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, trusted `PATH`, and a hard wall-clock timeout.
    pub fn run(args: &[&str], timeout: Duration, max_output: usize) -> Result<GitOutput, String> {
        Self::run_inner(None, args, timeout, max_output)
    }

    fn run_inner(
        repo_root: Option<&Path>,
        args: &[&str],
        timeout: Duration,
        max_output: usize,
    ) -> Result<GitOutput, String> {
        let git = Self::system_git().ok_or_else(|| {
            "git is not available at fixed trusted OS installation paths".to_string()
        })?;

        let mut cmd = Command::new(&git);
        scrub_git_env(&mut cmd, &git);
        cmd.args(["-c", "core.fsmonitor=false", "-c", "core.quotepath=false"]);
        #[cfg(windows)]
        if let Some(root) = repo_root {
            if let Some(autocrlf_arg) =
                crate::velum::git_config::windows_system_autocrlf_arg(&git, root)
            {
                cmd.args(["-c", &autocrlf_arg]);
            }
        }
        #[cfg(not(windows))]
        let _ = repo_root;
        cmd.args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", null_device())
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed spawning trusted git '{}': {e}", git.display()))?;
        let pid = child.id();
        let read_cap = max_output.saturating_add(1);
        let stdout_cap = child
            .stdout
            .take()
            .map(|p| ProcessWatchdog::spawn_reader(p, read_cap));
        let stderr_cap = child
            .stderr
            .take()
            .map(|p| ProcessWatchdog::spawn_reader(p, read_cap));

        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(30));
        let mut timed_out = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
                Ok(None) | Err(_) => {
                    timed_out = true;
                    ProcessWatchdog::kill_process_tree(pid, Some(&mut child));
                    break None;
                }
            }
        };

        let drain_until = if timed_out {
            Instant::now()
                .checked_add(Duration::from_millis(100))
                .unwrap_or_else(Instant::now)
        } else {
            deadline
        };
        let (mut stdout, out_eof) = ProcessWatchdog::finish_pipe(stdout_cap, drain_until);
        let (mut stderr, err_eof) = ProcessWatchdog::finish_pipe(stderr_cap, drain_until);
        if !out_eof || !err_eof {
            timed_out = true;
            ProcessWatchdog::kill_process_tree(pid, None);
        }
        let truncated = stdout.len() > max_output || stderr.len() > max_output;
        if stdout.len() > max_output {
            stdout.truncate(max_output);
        }
        if stderr.len() > max_output {
            stderr.truncate(max_output);
        }

        let exit_code = if timed_out {
            -1
        } else {
            status.and_then(|s| s.code()).unwrap_or(-1)
        };
        Ok(GitOutput {
            exit_code,
            stdout,
            stderr,
            timed_out,
            truncated,
        })
    }

    /// Executes a repository-scoped `--no-optional-locks -C <project_root>` git command.
    pub fn run_repo(
        project_root: &Path,
        args: &[&str],
        timeout: Duration,
        max_output: usize,
    ) -> Result<GitOutput, String> {
        let plain = strip_verbatim_prefix(project_root);
        let root_s = plain.to_string_lossy();
        let mut full = Vec::with_capacity(args.len() + 3);
        full.push("--no-optional-locks");
        full.push("-C");
        full.push(&root_s);
        full.extend_from_slice(args);
        Self::run_inner(Some(&plain), &full, timeout, max_output)
    }

    /// Probes trusted OS `git --version` within `deadline` for `ReadyProbe`.
    pub fn probe_version(deadline: Instant) -> AdapterProbe {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return AdapterProbe {
                tool: "git".to_string(),
                status: ToolLedgerState::NotRun,
                evidence: "wait_ms deadline exhausted before probe started".to_string(),
            };
        }
        if Self::system_git().is_none() {
            return AdapterProbe {
                tool: "git".to_string(),
                status: ToolLedgerState::NotInstalled,
                evidence: "trusted system git not found at fixed OS paths".to_string(),
            };
        }
        match Self::run(&["--version"], rem, 4096) {
            Ok(out) if !out.timed_out && out.exit_code == 0 => {
                let line = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let evidence = if line.is_empty() {
                    "git CLI found".to_string()
                } else {
                    line
                };
                AdapterProbe {
                    tool: "git".to_string(),
                    status: ToolLedgerState::Pass,
                    evidence,
                }
            }
            Ok(out) if out.timed_out => AdapterProbe {
                tool: "git".to_string(),
                status: ToolLedgerState::Fail,
                evidence: "git --version timed out".to_string(),
            },
            Ok(out) => AdapterProbe {
                tool: "git".to_string(),
                status: ToolLedgerState::Fail,
                evidence: format!("git --version failed with exit code {}", out.exit_code),
            },
            Err(msg) => AdapterProbe {
                tool: "git".to_string(),
                status: ToolLedgerState::Fail,
                evidence: msg,
            },
        }
    }
}

fn scrub_git_env(cmd: &mut Command, git_bin: &Path) {
    // Explicit case-insensitive scrub of every inherited `GIT_*` variable
    // (`GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_*`, `GIT_CONFIG_VALUE_*`,
    // `GIT_CONFIG_PARAMETERS`, `GIT_DIR`, `GIT_EXEC_PATH`, etc.) plus `env_clear()`.
    for (k, _) in env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    cmd.env_clear();
    cmd.env("PATH", trusted_path(git_bin));
    #[cfg(windows)]
    {
        if let Some((sys_root, drive)) = trusted_windows_system_root() {
            cmd.env("SystemRoot", sys_root);
            cmd.env("SystemDrive", drive);
        }
        let tmp = env::temp_dir();
        cmd.env("TEMP", &tmp);
        cmd.env("TMP", &tmp);
    }
}

fn trusted_path(git_bin: &Path) -> std::ffi::OsString {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = git_bin.parent() {
        dirs.push(parent.to_path_buf());
    }
    #[cfg(windows)]
    {
        if let Some((sys_root, _)) = trusted_windows_system_root() {
            dirs.push(sys_root.join("System32"));
        }
    }
    #[cfg(not(windows))]
    {
        dirs.push(PathBuf::from("/usr/bin"));
        dirs.push(PathBuf::from("/bin"));
    }
    env::join_paths(dirs).unwrap_or_default()
}

const fn null_device() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

#[cfg(windows)]
fn trusted_windows_system_root() -> Option<(PathBuf, String)> {
    for drive in trusted_windows_drives() {
        let root = PathBuf::from(format!(r"{drive}\Windows"));
        let cmd_exe = root.join("System32").join("cmd.exe");
        if is_trusted_windows_file(&cmd_exe) {
            return Some((root, drive));
        }
    }
    None
}

#[cfg(windows)]
fn trusted_windows_drives() -> Vec<String> {
    let mut drives = Vec::new();
    if let Some(sr) = env::var_os("SystemRoot") {
        let s = sr.to_string_lossy();
        let b = s.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
            let d = format!("{}:", (b[0] as char).to_ascii_uppercase());
            let probe = PathBuf::from(format!(r"{d}\Windows\System32\cmd.exe"));
            if is_trusted_windows_file(&probe) {
                drives.push(d);
            }
        }
    }
    if !drives.iter().any(|d| d == "C:") {
        drives.push("C:".to_string());
    }
    drives
}

#[cfg(windows)]
fn is_trusted_windows_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.is_file() {
        return false;
    }
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        let Ok(m) = fs::symlink_metadata(anc) else {
            return false;
        };
        if m.file_type().is_symlink() || is_reparse_point(&m) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;

    #[test]
    fn c2_e2e_1_run_repo_preserves_windows_system_autocrlf_and_respects_local_config() {
        let git = GitExec::system_git().expect("trusted system git");
        let dir = env::temp_dir().join(format!("legatus-c2-autocrlf-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let init = GitExec::run_repo(&dir, &["init", "-q"], Duration::from_secs(5), 4096).unwrap();
        assert_eq!(init.exit_code, 0);

        let def = GitExec::run_repo(
            &dir,
            &["config", "--get", "core.autocrlf"],
            Duration::from_secs(5),
            4096,
        )
        .unwrap();
        #[cfg(windows)]
        if let Some(exp) = crate::velum::git_config::windows_system_autocrlf_arg(&git, &dir)
            .and_then(|s| s.strip_prefix("core.autocrlf=").map(str::to_string))
        {
            assert_eq!(def.exit_code, 0);
            assert_eq!(String::from_utf8_lossy(&def.stdout).trim(), exp);
        }
        #[cfg(not(windows))]
        let _ = (&git, def);

        for local_val in ["false", "input"] {
            let set = GitExec::run_repo(
                &dir,
                &["config", "--local", "core.autocrlf", local_val],
                Duration::from_secs(5),
                4096,
            )
            .unwrap();
            assert_eq!(set.exit_code, 0);
            let got = GitExec::run_repo(
                &dir,
                &["config", "--get", "core.autocrlf"],
                Duration::from_secs(5),
                4096,
            )
            .unwrap();
            assert_eq!(got.exit_code, 0);
            assert_eq!(String::from_utf8_lossy(&got.stdout).trim(), local_val);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
