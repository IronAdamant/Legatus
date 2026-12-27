//! Bounded pipe capture and OS process-tree watchdog termination (`ProcessWatchdog`).
//!
//! First principles:
//! - On Windows, `taskkill.exe /F /T /PID <pid>` MUST inherit the host OS environment
//!   (NEVER `env_clear()`) with `CREATE_NO_WINDOW` and `Stdio::null()` so WMI/COM
//!   subsystem init does not stall under heavy CPU load and zero descendants survive.
//! - On Unix, sends `SIGKILL` to `-<pid>` (process group created via `process_group(0)`).
//! - Pipe readers are always bounded to `max_bytes` and joined only before `until`.

#[cfg(windows)]
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use legatus_sandbox_sys::{IsolationTier, KernelChild, KernelSandboxSpec};

use crate::envelope::EnvelopePreset;
use crate::path_guard::is_reparse_point;
use crate::velum::root::strip_verbatim_prefix;
use crate::worktree::WorktreeGuard;

#[cfg(windows)]
const WINDOWS_TASKKILL_WAIT: Duration = Duration::from_millis(8_000);
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Bounded capture handle for one child pipe (`stdout` or `stderr`).
pub type PipeHandle = (
    Arc<Mutex<Vec<u8>>>,
    mpsc::Receiver<()>,
    thread::JoinHandle<()>,
);

/// OS process-tree terminator and bounded child-pipe helper.
pub struct ProcessWatchdog;

impl ProcessWatchdog {
    /// Spawns a bounded stdin writer thread that flushes and immediately closes the pipe.
    pub fn spawn_writer<W: Write + Send + 'static>(
        mut pipe: W,
        data: Vec<u8>,
    ) -> (mpsc::Receiver<()>, thread::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel();
        let h = thread::spawn(move || {
            let _ = pipe.write_all(&data).and_then(|_| pipe.flush());
            drop(pipe);
            let _ = tx.send(());
        });
        (rx, h)
    }

    /// Spawns a bounded reader draining `reader` into memory up to `max_bytes`.
    pub fn spawn_reader<R: Read + Send + 'static>(mut reader: R, max_bytes: usize) -> PipeHandle {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::clone(&buf);
        let (tx, rx) = mpsc::channel();
        let h = thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            while let Ok(n) = reader.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if let Ok(mut g) = shared.lock() {
                    if g.len() < max_bytes {
                        let take = (max_bytes - g.len()).min(n);
                        g.extend_from_slice(&chunk[..take]);
                    }
                }
            }
            let _ = tx.send(());
        });
        (buf, rx, h)
    }

    /// Waits on a channel signal up to `until`.
    pub fn wait_chan(rx: &mpsc::Receiver<()>, until: Instant) -> bool {
        let wait = until.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            rx.try_recv().is_ok()
        } else {
            rx.recv_timeout(wait).is_ok()
        }
    }

    /// Drains a `PipeHandle` up to `until` without blocking indefinitely past timeout.
    pub fn finish_pipe(cap: Option<PipeHandle>, until: Instant) -> (Vec<u8>, bool) {
        let Some((buf, rx, h)) = cap else {
            return (Vec::new(), true);
        };
        let eof = Self::wait_chan(&rx, until);
        if eof {
            let _ = h.join();
        }
        (buf.lock().map(|g| g.clone()).unwrap_or_default(), eof)
    }

    /// Terminates `pid` and its entire descendant process tree cleanly without `env_clear()`.
    pub fn kill_process_tree(pid: u32, child: Option<&mut Child>) {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let taskkill = env::var_os("SystemRoot")
                .map(|r| PathBuf::from(r).join("System32").join("taskkill.exe"))
                .filter(|p| p.is_file())
                .unwrap_or_else(|| PathBuf::from("taskkill.exe"));
            let pid_s = pid.to_string();
            let mut cmd = Command::new(&taskkill);
            cmd.args(["/F", "/T", "/PID", &pid_s])
                .creation_flags(CREATE_NO_WINDOW);
            let ok = run_kill_helper_bounded(cmd, WINDOWS_TASKKILL_WAIT);
            let still_alive = !ok && child.as_ref().map_or(true, |_| true);
            if still_alive {
                // Only retry if the direct child is still running (avoid redundant pass if already dead).
                let need_retry = match child {
                    Some(ref c) => is_pid_probably_alive(c.id()),
                    None => true,
                };
                if need_retry {
                    let mut retry = Command::new(&taskkill);
                    retry
                        .args(["/F", "/T", "/PID", &pid_s])
                        .creation_flags(CREATE_NO_WINDOW);
                    let _ = run_kill_helper_bounded(retry, Duration::from_millis(2_500));
                }
            }
        }
        #[cfg(unix)]
        {
            let pgid = format!("-{pid}");
            let kill_bin = if std::path::Path::new("/bin/kill").is_file() {
                "/bin/kill"
            } else {
                "/usr/bin/kill"
            };
            let mut cmd = Command::new(kill_bin);
            cmd.env_clear().args(["-KILL", &pgid]);
            let _ = run_kill_helper_bounded(cmd, Duration::from_millis(500));
        }
        if let Some(c) = child {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Validates that no `write_set` entry traverses a symlink/reparse component or
    /// escapes canonical `project_root`, returning canonical `project_root` on success.
    pub fn validate_write_set_paths(
        project_root: &Path,
        write_set: &[String],
    ) -> Result<PathBuf, String> {
        let canon_root = strip_verbatim_prefix(&fs::canonicalize(project_root).map_err(|e| {
            format!(
                "failed canonicalizing project_root '{}': {e}",
                project_root.display()
            )
        })?);
        for rel in write_set {
            let norm = rel.trim().replace('\\', "/");
            let trimmed = norm.trim_end_matches('/');
            let mut cur = project_root.to_path_buf();
            for seg in trimmed.split('/').filter(|s| !s.is_empty() && *s != ".") {
                if seg == ".." {
                    return Err(format!("refusing parent traversal in write_set '{rel}'"));
                }
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                            return Err(format!(
                                "refusing symlink/reparse component '{}' in write_set '{rel}'",
                                cur.display()
                            ));
                        }
                        let canon_cur =
                            strip_verbatim_prefix(&fs::canonicalize(&cur).map_err(|e| {
                                format!("failed canonicalizing '{}': {e}", cur.display())
                            })?);
                        if !is_within_root(&canon_root, &canon_cur) {
                            return Err(format!(
                                "write_set component '{}' escapes project_root '{}'",
                                cur.display(),
                                canon_root.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => {
                        return Err(format!(
                            "failed inspecting write_set component '{}': {e}",
                            cur.display()
                        ));
                    }
                }
            }
        }
        Ok(canon_root)
    }

    /// Populates kernel-writable paths, denied internal paths (`.git`/`.sigillum`/`.legatus`),
    /// ephemeral scratch subdirs (keeping `scratch_root` staging files read-only), and
    /// `VerifyRo` cargo target paths on `spec`, failing closed on symlinked `write_set`
    /// components or empty macOS read-deny lists.
    pub fn apply_sandbox_paths(
        spec: &mut KernelSandboxSpec,
        project_root: &Path,
        preset: EnvelopePreset,
        write_set: &[String],
        guard: &WorktreeGuard,
    ) -> Result<(), String> {
        // Keep `guard.scratch_root` (settings.json, prompt.md, .sb) read-only to the child.
        spec.writable_paths.push(guard.ephemeral_tmp.clone());
        spec.writable_paths.push(guard.ephemeral_home.clone());
        spec.ephemeral_writable_paths
            .push(guard.ephemeral_tmp.clone());
        spec.ephemeral_writable_paths
            .push(guard.ephemeral_home.clone());
        spec.denied_write_paths.push(project_root.join(".git"));
        spec.denied_write_paths.push(project_root.join(".sigillum"));
        spec.denied_write_paths.push(project_root.join(".legatus"));
        spec.denied_read_paths = crate::wrap_preset::WrapPreset::default_denied_read_paths();
        #[cfg(target_os = "macos")]
        if spec.denied_read_paths.is_empty() {
            return Err(
                "cannot resolve user home directory for macOS Seatbelt secret read-denies".into(),
            );
        }
        if preset == EnvelopePreset::ReadWrite && guard.worktree_path().is_none() {
            let canon_root = Self::validate_write_set_paths(project_root, write_set)?;
            for rel in write_set {
                let full = project_root.join(rel);
                if full.exists() {
                    spec.writable_paths.push(full);
                } else if cfg!(target_os = "macos") {
                    let dir_intent = rel.ends_with('/') || rel.ends_with('\\');
                    let mut non_existent = vec![full.clone()];
                    let mut anc = full.parent();
                    while let Some(p) = anc {
                        if p.exists() || p == project_root {
                            break;
                        }
                        non_existent.push(p.to_path_buf());
                        anc = p.parent();
                    }
                    for p in non_existent.into_iter().rev() {
                        if dir_intent && p == full {
                            spec.writable_paths.retain(|x| x != &p);
                            spec.writable_paths.push(p);
                        } else if !spec.writable_paths.contains(&p) {
                            spec.writable_paths.push(p);
                        }
                    }
                } else {
                    let mut anc = full.parent();
                    while let Some(p) = anc {
                        if p.exists() {
                            spec.writable_paths.push(p.to_path_buf());
                            break;
                        }
                        if p == project_root {
                            break;
                        }
                        anc = p.parent();
                    }
                }
            }
            let target_dir = project_root.join("target");
            if let Ok(meta) = fs::symlink_metadata(&target_dir) {
                if !meta.file_type().is_symlink() && !is_reparse_point(&meta) && meta.is_dir() {
                    if let Ok(canon_target) =
                        fs::canonicalize(&target_dir).map(|p| strip_verbatim_prefix(&p))
                    {
                        if is_within_root(&canon_root, &canon_target) {
                            spec.writable_paths.push(target_dir);
                        }
                    }
                }
            }
        }
        if let Some(wt) = guard.worktree_path() {
            spec.writable_paths.push(wt.clone());
            spec.ephemeral_writable_paths.push(wt.clone());
            spec.denied_write_paths.push(wt.join(".git"));
            spec.denied_write_paths.push(wt.join(".sigillum"));
        }
        if preset == EnvelopePreset::VerifyRo {
            let ct = guard.scratch_root.join("cargo-target");
            let _ = fs::create_dir_all(&ct);
            spec.writable_paths.push(ct.clone());
            spec.ephemeral_writable_paths.push(ct.clone());
            if !spec.env_pairs.iter().any(|(k, _)| k == "CARGO_TARGET_DIR") {
                spec.env_pairs
                    .push(("CARGO_TARGET_DIR".into(), ct.to_string_lossy().into_owned()));
            }
        }
        Ok(())
    }

    /// Drives an already-spawned [`KernelChild`] to completion or watchdog timeout,
    /// returning `(exit_code, stdout, stderr, timed_out, notification_triggered, wall_ms, tier)`.
    pub fn watch_kernel_child(
        mut child: KernelChild,
        stdin_frame: Option<Vec<u8>>,
        max_capture: usize,
        timeout_dur: Duration,
        notify_dur: Duration,
    ) -> (i32, Vec<u8>, Vec<u8>, bool, bool, u64, IsolationTier) {
        let tier = child.tier();
        let started = Instant::now();
        let stdin_writer =
            stdin_frame.and_then(|b| child.take_stdin().map(|p| Self::spawn_writer(p, b)));
        let out_cap = child
            .take_stdout()
            .map(|p| Self::spawn_reader(p, max_capture));
        let err_cap = child
            .take_stderr()
            .map(|p| Self::spawn_reader(p, max_capture));

        let notify_at = started.checked_add(notify_dur).unwrap_or(started);
        let deadline = started.checked_add(timeout_dur).unwrap_or(started);
        let (mut notified, mut timed_out) = (false, false);
        let exit_opt = loop {
            if !notified && Instant::now() >= notify_at {
                notified = true;
            }
            match child.try_wait() {
                Ok(Some(code)) => break Some(code),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Ok(None) | Err(_) => {
                    timed_out = true;
                    child.kill_tree();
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
            if let Some((rx, h)) = stdin_writer {
                if Self::wait_chan(&rx, deadline) {
                    let _ = h.join();
                }
            }
            deadline
        };
        let (stdout, out_eof) = Self::finish_pipe(out_cap, drain_until);
        let (stderr, err_eof) = Self::finish_pipe(err_cap, drain_until);
        if !out_eof || !err_eof {
            timed_out = true;
            child.kill_tree();
        }
        drop(child);
        let code = if timed_out {
            -1
        } else {
            exit_opt.unwrap_or(-1)
        };
        (
            code,
            stdout,
            stderr,
            timed_out,
            notified,
            started.elapsed().as_millis() as u64,
            tier,
        )
    }

    /// Drives an already-spawned `std::process::Child` to completion or watchdog timeout.
    pub fn watch_std_child(
        mut child: Child,
        stdin_frame: Option<Vec<u8>>,
        max_capture: usize,
        timeout_dur: Duration,
        notify_dur: Duration,
    ) -> (i32, Vec<u8>, Vec<u8>, bool, bool, u64) {
        let pid = child.id();
        let started = Instant::now();
        let stdin_writer =
            stdin_frame.and_then(|b| child.stdin.take().map(|p| Self::spawn_writer(p, b)));
        let out_cap = child
            .stdout
            .take()
            .map(|p| Self::spawn_reader(p, max_capture));
        let err_cap = child
            .stderr
            .take()
            .map(|p| Self::spawn_reader(p, max_capture));

        let notify_at = started.checked_add(notify_dur).unwrap_or(started);
        let deadline = started.checked_add(timeout_dur).unwrap_or(started);
        let (mut notified, mut timed_out) = (false, false);
        let status = loop {
            if !notified && Instant::now() >= notify_at {
                notified = true;
            }
            match child.try_wait() {
                Ok(Some(st)) => break Some(st),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Ok(None) | Err(_) => {
                    timed_out = true;
                    Self::kill_process_tree(pid, Some(&mut child));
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
            if let Some((rx, h)) = stdin_writer {
                if Self::wait_chan(&rx, deadline) {
                    let _ = h.join();
                }
            }
            deadline
        };
        let (stdout, out_eof) = Self::finish_pipe(out_cap, drain_until);
        let (stderr, err_eof) = Self::finish_pipe(err_cap, drain_until);
        if !out_eof || !err_eof {
            timed_out = true;
            Self::kill_process_tree(pid, None);
        } else {
            #[cfg(unix)]
            Self::kill_process_tree(pid, None);
        }
        let code = if timed_out {
            -1
        } else {
            status.and_then(|s| s.code()).unwrap_or(-1)
        };
        (
            code,
            stdout,
            stderr,
            timed_out,
            notified,
            started.elapsed().as_millis() as u64,
        )
    }
}

#[cfg(windows)]
fn is_pid_probably_alive(pid: u32) -> bool {
    use std::os::windows::process::CommandExt;
    let tasklist = env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("System32").join("tasklist.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("tasklist.exe"));
    Command::new(tasklist)
        .args(["/FI", &format!("PID eq {pid}"), "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
}

fn is_within_root(canon_root: &Path, candidate: &Path) -> bool {
    if cfg!(windows) {
        let r = canon_root.to_string_lossy().to_ascii_lowercase();
        let c = candidate.to_string_lossy().to_ascii_lowercase();
        c == r || c.starts_with(&format!("{r}\\")) || c.starts_with(&format!("{r}/"))
    } else {
        candidate.starts_with(canon_root)
    }
}

/// Returns `true` on Unix when `pid` is definitively not running (`kill -0` -> `ESRCH`).
pub(crate) fn is_unix_pid_dead(pid: u32) -> bool {
    #[cfg(unix)]
    {
        if pid == 0 || pid > i32::MAX as u32 || pid == std::process::id() {
            return false;
        }
        let kill_bin = if Path::new("/bin/kill").is_file() {
            "/bin/kill"
        } else {
            "/usr/bin/kill"
        };
        Command::new(kill_bin)
            .env_clear()
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .is_ok_and(|o| {
                !o.status.success()
                    && String::from_utf8_lossy(&o.stderr)
                        .to_ascii_lowercase()
                        .contains("no such process")
            })
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

fn run_kill_helper_bounded(mut cmd: Command, max_wait: Duration) -> bool {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut helper) = cmd.spawn() else {
        return false;
    };
    let stop_at = Instant::now()
        .checked_add(max_wait)
        .unwrap_or_else(Instant::now);
    loop {
        match helper.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) if Instant::now() < stop_at => thread::sleep(Duration::from_millis(5)),
            Ok(None) | Err(_) => {
                let _ = helper.kill();
                let _ = helper.wait();
                return false;
            }
        }
    }
}
