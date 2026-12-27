//! macOS built-in Seatbelt (`/usr/bin/sandbox-exec`) write-fence launcher (`MacOsSeatbelt`).
//!
//! First principles:
//! - Uses 100% safe Rust (`zero unsafe`!) by spawning Apple's built-in
//!   `/usr/bin/sandbox-exec -f <profile.sb> -- <binary> <args...>`.
//! - Generates a least-privilege SBPL write-fence profile allowing reads and
//!   cloud TLS normally while denying `file-write*` everywhere except explicitly
//!   canonicalized `writable_paths` (and explicitly re-denying `.git`/`.sigillum`
//!   last so Seatbelt's last-match-wins precedence locks them down).
//! - Places the child in its own process group (`process_group(0)`) so `kill_tree`
//!   terminates all descendants via `SIGKILL` to `-pgid`, and deletes `.sb` on `Drop`.

use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::policy::{canonicalize_best_effort, canonicalize_parent_preserve_leaf};
use crate::unix_signal::{exit_status_code, wait_interactive_child};
use crate::{
    render_seatbelt_profile, IsolationTier, KernelProbe, KernelSandboxSpec, SandboxSysError,
};

const SANDBOX_EXEC_BIN: &str = "/usr/bin/sandbox-exec";
static PROFILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Live macOS Seatbelt-sandboxed child handle with RAII profile & pgid cleanup.
pub(crate) struct MacOsKernelChild {
    pid: u32,
    child: Child,
    profile_path: PathBuf,
    inherit_stdio: bool,
    exited: bool,
}

impl MacOsKernelChild {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn take_stdin(&mut self) -> Option<File> {
        self.child
            .stdin
            .take()
            .map(|p| File::from(OwnedFd::from(p)))
    }

    pub fn take_stdout(&mut self) -> Option<File> {
        self.child
            .stdout
            .take()
            .map(|p| File::from(OwnedFd::from(p)))
    }

    pub fn take_stderr(&mut self) -> Option<File> {
        self.child
            .stderr
            .take()
            .map(|p| File::from(OwnedFd::from(p)))
    }

    pub fn try_wait(&mut self) -> Result<Option<i32>, String> {
        match self.child.try_wait().map_err(|e| e.to_string())? {
            Some(st) => {
                self.exited = true;
                Ok(Some(exit_status_code(st)))
            }
            None => Ok(None),
        }
    }

    pub fn wait_blocking(&mut self) -> Result<i32, String> {
        if self.inherit_stdio {
            let code = wait_interactive_child(&mut self.child)?;
            self.exited = true;
            return Ok(code);
        }
        let st = self.child.wait().map_err(|e| e.to_string())?;
        self.exited = true;
        Ok(exit_status_code(st))
    }

    pub fn kill_tree(&mut self) {
        if !self.inherit_stdio {
            kill_unix_pgid(self.pid);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.exited = true;
    }
}

impl Drop for MacOsKernelChild {
    fn drop(&mut self) {
        if !self.exited {
            self.kill_tree();
        } else if !self.inherit_stdio {
            kill_unix_pgid(self.pid);
        }
        let _ = fs::remove_file(&self.profile_path);
    }
}

/// Probes whether `/usr/bin/sandbox-exec` can apply a fresh Seatbelt profile
/// on this macOS host (detecting already-nested Seatbelt sandboxes honestly).
pub(crate) fn probe() -> KernelProbe {
    match probe_seatbelt_apply() {
        Ok(()) => KernelProbe {
            supported: true,
            tier: IsolationTier::KernelMacosSeatbelt,
            detail: "macOS built-in /usr/bin/sandbox-exec (Seatbelt write-fence) ready".into(),
        },
        Err(detail) => KernelProbe {
            supported: false,
            tier: IsolationTier::PolicyOnly,
            detail,
        },
    }
}

fn probe_seatbelt_apply() -> Result<(), String> {
    if !Path::new(SANDBOX_EXEC_BIN).is_file() {
        return Err("/usr/bin/sandbox-exec not found".into());
    }
    let true_bin = if Path::new("/usr/bin/true").is_file() {
        "/usr/bin/true"
    } else {
        "/bin/true"
    };
    let out = Command::new(SANDBOX_EXEC_BIN)
        .env_clear()
        .args(["-p", "(version 1)(allow default)", "--", true_bin])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("/usr/bin/sandbox-exec probe failed: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if stderr.contains("sandbox_apply")
        || stderr
            .to_ascii_lowercase()
            .contains("operation not permitted")
    {
        return Err(
            "nested macOS Seatbelt sandbox already active (sandbox_apply denied); outer sandbox enforces host boundaries"
                .into(),
        );
    }
    Err(format!(
        "/usr/bin/sandbox-exec probe failed (exit {:?}): {stderr}",
        out.status.code()
    ))
}

/// Spawns `spec` under macOS `/usr/bin/sandbox-exec` with a generated SBPL profile.
pub(crate) fn spawn(spec: &KernelSandboxSpec) -> Result<MacOsKernelChild, SandboxSysError> {
    probe_seatbelt_apply().map_err(SandboxSysError::Unsupported)?;
    let mut writable = Vec::with_capacity(spec.writable_paths.len());
    for p in &spec.writable_paths {
        let raw = p.to_string_lossy();
        let dir_intent = raw.ends_with('/') || raw.ends_with('\\');
        let canon = canonicalize_best_effort(p);
        let is_dir = match fs::metadata(&canon) {
            Ok(m) => m.is_dir(),
            Err(_) => dir_intent,
        };
        writable.push((canon, is_dir));
    }
    let mut denied = Vec::with_capacity(spec.denied_write_paths.len());
    for p in &spec.denied_write_paths {
        push_denied_variants(&mut denied, p);
    }
    let mut denied_unlink = Vec::with_capacity(spec.denied_unlink_paths.len());
    for p in &spec.denied_unlink_paths {
        push_denied_variants(&mut denied_unlink, p);
    }
    let mut denied_read = Vec::with_capacity(spec.denied_read_paths.len());
    for p in &spec.denied_read_paths {
        push_denied_variants(&mut denied_read, p);
    }
    let mut ephemeral_socket_dirs = Vec::with_capacity(spec.ephemeral_writable_paths.len());
    for p in &spec.ephemeral_writable_paths {
        let canon = canonicalize_best_effort(p);
        let is_writable_dir = writable.iter().any(|(wp, is_dir)| *is_dir && wp == &canon);
        if is_writable_dir && !ephemeral_socket_dirs.contains(&canon) {
            ephemeral_socket_dirs.push(canon);
        }
    }
    let profile = render_seatbelt_profile(
        &writable,
        &denied,
        &denied_unlink,
        &denied_read,
        &ephemeral_socket_dirs,
        spec.allow_git_write,
    )?;
    let seq = PROFILE_SEQ.fetch_add(1, Ordering::Relaxed);
    let profile_path = spec
        .profile_dir
        .join(format!("legatus-seatbelt-{}-{seq}.sb", std::process::id()));
    fs::write(&profile_path, profile).map_err(|e| {
        SandboxSysError::SpawnFailed(format!(
            "failed writing Seatbelt profile '{}': {e}",
            profile_path.display()
        ))
    })?;

    let mut cmd = Command::new(SANDBOX_EXEC_BIN);
    cmd.arg("-f")
        .arg(&profile_path)
        .arg("--")
        .arg(&spec.binary)
        .args(&spec.args)
        .current_dir(&spec.cwd)
        .env_clear();
    for (k, v) in &spec.env_pairs {
        cmd.env(k, v);
    }
    if spec.inherit_stdio {
        cmd.stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
    } else {
        cmd.process_group(0)
            .stdin(if spec.stdin_piped {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }

    match cmd.spawn() {
        Ok(child) => {
            let pid = child.id();
            Ok(MacOsKernelChild {
                pid,
                child,
                profile_path,
                inherit_stdio: spec.inherit_stdio,
                exited: false,
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&profile_path);
            Err(SandboxSysError::SpawnFailed(format!(
                "sandbox-exec spawn failed: {e}"
            )))
        }
    }
}

fn push_denied_variants(out: &mut Vec<PathBuf>, path: &Path) {
    let link_path = canonicalize_parent_preserve_leaf(path);
    if !out.contains(&link_path) {
        out.push(link_path.clone());
    }
    let full_canon = canonicalize_best_effort(path);
    if full_canon != link_path && !out.contains(&full_canon) {
        out.push(full_canon);
    }
}

fn kill_unix_pgid(pid: u32) {
    let kill_bin = if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else {
        "/usr/bin/kill"
    };
    let _ = Command::new(kill_bin)
        .env_clear()
        .args(["-KILL", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}
