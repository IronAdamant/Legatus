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
                Ok(Some(st.code().unwrap_or(-1)))
            }
            None => Ok(None),
        }
    }

    pub fn wait_blocking(&mut self) -> Result<i32, String> {
        let st = self.child.wait().map_err(|e| e.to_string())?;
        self.exited = true;
        Ok(st.code().unwrap_or(-1))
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

/// Probes whether `/usr/bin/sandbox-exec` is available on this macOS host.
pub(crate) fn probe() -> KernelProbe {
    if Path::new(SANDBOX_EXEC_BIN).is_file() {
        KernelProbe {
            supported: true,
            tier: IsolationTier::KernelMacosSeatbelt,
            detail: "macOS built-in /usr/bin/sandbox-exec (Seatbelt write-fence) ready".into(),
        }
    } else {
        KernelProbe {
            supported: false,
            tier: IsolationTier::PolicyOnly,
            detail: "/usr/bin/sandbox-exec not found".into(),
        }
    }
}

/// Spawns `spec` under macOS `/usr/bin/sandbox-exec` with a generated SBPL profile.
pub(crate) fn spawn(spec: &KernelSandboxSpec) -> Result<MacOsKernelChild, SandboxSysError> {
    if !Path::new(SANDBOX_EXEC_BIN).is_file() {
        return Err(SandboxSysError::Unsupported(
            "/usr/bin/sandbox-exec not found".into(),
        ));
    }
    let mut writable = Vec::with_capacity(spec.writable_paths.len());
    for p in &spec.writable_paths {
        let canon = fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        let is_dir = fs::metadata(&canon).is_ok_and(|m| m.is_dir());
        writable.push((canon, is_dir));
    }
    let mut denied = Vec::with_capacity(spec.denied_write_paths.len());
    for p in &spec.denied_write_paths {
        denied.push(canonicalize_best_effort(p));
    }
    let mut denied_read = Vec::with_capacity(spec.denied_read_paths.len());
    for p in &spec.denied_read_paths {
        let canon = canonicalize_best_effort(p);
        if !denied_read.contains(&canon) {
            denied_read.push(canon);
        }
    }
    let profile = render_seatbelt_profile(&writable, &denied, &denied_read)?;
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

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let mut tail = Vec::new();
    let mut cur = path;
    while let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
        tail.push(name.to_os_string());
        if let Ok(mut base) = fs::canonicalize(parent) {
            for seg in tail.into_iter().rev() {
                base.push(seg);
            }
            return base;
        }
        cur = parent;
    }
    path.to_path_buf()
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
