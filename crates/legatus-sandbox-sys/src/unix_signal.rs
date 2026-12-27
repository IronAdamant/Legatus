//! Isolated Unix interactive signal guards (`SIGTERM` trap + `SIGINT` ignore),
//! graceful `SIGTERM` -> `SIGKILL` child teardown, and signal-exit-code mapping
//! so `macos.rs` and `lib.rs` stay 100% zero-`unsafe`.

use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

type CInt = core::ffi::c_int;
type SigHandler = usize;

const SIGINT: CInt = 2;
const SIGTERM: CInt = 15;
const SIG_IGN: SigHandler = 1;
const SIG_ERR: SigHandler = usize::MAX;
const GRACEFUL_TERM_WAIT: Duration = Duration::from_millis(600);

static SIGNAL_LOCK: Mutex<()> = Mutex::new(());
static SIGTERM_RECEIVED: AtomicBool = AtomicBool::new(false);
static SIGTERM_GUARD_DEPTH: AtomicUsize = AtomicUsize::new(0);
static SIGTERM_PREV_HANDLER: AtomicUsize = AtomicUsize::new(SIG_ERR);
static SIGINT_GUARD_DEPTH: AtomicUsize = AtomicUsize::new(0);
static SIGINT_PREV_HANDLER: AtomicUsize = AtomicUsize::new(SIG_ERR);

extern "C" {
    fn signal(sig: CInt, handler: SigHandler) -> SigHandler;
}

extern "C" fn handle_sigterm(_sig: CInt) {
    SIGTERM_RECEIVED.store(true, Ordering::SeqCst);
}

/// Returns `true` when `SIGTERM` was delivered while [`UnixSigtermGuard`] was active.
pub(crate) fn sigterm_received() -> bool {
    SIGTERM_RECEIVED.load(Ordering::SeqCst)
}

/// Maps a Unix `ExitStatus` to its POSIX exit code (including `128 + signal` when signal-killed).
pub(crate) fn exit_status_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        -1
    }
}

/// Refcounted RAII guard trapping `SIGTERM` into an atomic flag so `Drop` cleanups
/// (scratch dirs, `.sb` profiles) always run. Because it installs a caught handler
/// (not `SIG_IGN`), POSIX `exec` automatically resets `SIGTERM` to `SIG_DFL` in children.
pub(crate) struct UnixSigtermGuard;

impl UnixSigtermGuard {
    pub(crate) fn install() -> Self {
        let _lock = SIGNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let depth = SIGTERM_GUARD_DEPTH.load(Ordering::SeqCst);
        if depth == 0 {
            SIGTERM_RECEIVED.store(false, Ordering::SeqCst);
            let term_fn = handle_sigterm as *const () as usize;
            // SAFETY: Standard POSIX `signal(2)` registration of an async-signal-safe
            // `extern "C"` handler performing one lock-free atomic store.
            let prev = unsafe { signal(SIGTERM, term_fn) };
            SIGTERM_PREV_HANDLER.store(prev, Ordering::SeqCst);
        }
        SIGTERM_GUARD_DEPTH.store(depth + 1, Ordering::SeqCst);
        Self
    }
}

impl Drop for UnixSigtermGuard {
    fn drop(&mut self) {
        let _lock = SIGNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let depth = SIGTERM_GUARD_DEPTH.load(Ordering::SeqCst);
        if depth <= 1 {
            SIGTERM_GUARD_DEPTH.store(0, Ordering::SeqCst);
            let prev = SIGTERM_PREV_HANDLER.swap(SIG_ERR, Ordering::SeqCst);
            if prev != SIG_ERR {
                // SAFETY: Restores the exact prior `SIGTERM` disposition returned by `signal(2)`.
                unsafe {
                    let _ = signal(SIGTERM, prev);
                }
            }
        } else {
            SIGTERM_GUARD_DEPTH.store(depth - 1, Ordering::SeqCst);
        }
    }
}

/// Refcounted RAII guard ignoring `SIGINT` while waiting on an interactive foreground child
/// (installed only AFTER `spawn` so children inherit normal `SIGINT` disposition).
pub(crate) struct UnixSigintIgnoreGuard;

impl UnixSigintIgnoreGuard {
    pub(crate) fn install() -> Self {
        let _lock = SIGNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let depth = SIGINT_GUARD_DEPTH.load(Ordering::SeqCst);
        if depth == 0 {
            // SAFETY: Standard POSIX `signal(2)` registration with `SIG_IGN`.
            let prev = unsafe { signal(SIGINT, SIG_IGN) };
            SIGINT_PREV_HANDLER.store(prev, Ordering::SeqCst);
        }
        SIGINT_GUARD_DEPTH.store(depth + 1, Ordering::SeqCst);
        Self
    }
}

impl Drop for UnixSigintIgnoreGuard {
    fn drop(&mut self) {
        let _lock = SIGNAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let depth = SIGINT_GUARD_DEPTH.load(Ordering::SeqCst);
        if depth <= 1 {
            SIGINT_GUARD_DEPTH.store(0, Ordering::SeqCst);
            let prev = SIGINT_PREV_HANDLER.swap(SIG_ERR, Ordering::SeqCst);
            if prev != SIG_ERR {
                // SAFETY: Restores the exact prior `SIGINT` disposition returned by `signal(2)`.
                unsafe {
                    let _ = signal(SIGINT, prev);
                }
            }
        } else {
            SIGINT_GUARD_DEPTH.store(depth - 1, Ordering::SeqCst);
        }
    }
}

fn kill_bin_path() -> &'static str {
    if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else {
        "/usr/bin/kill"
    }
}

fn snapshot_descendant_pids(root_pid: u32) -> Vec<u32> {
    let ps_bin = if Path::new("/bin/ps").is_file() {
        "/bin/ps"
    } else {
        "/usr/bin/ps"
    };
    let Ok(out) = Command::new(ps_bin)
        .env_clear()
        .args(["-e", "-o", "pid=,ppid="])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut pairs: Vec<(u32, u32)> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(p_s), Some(pp_s)) = (parts.next(), parts.next()) else {
            continue;
        };
        if let (Ok(p), Ok(pp)) = (p_s.parse::<u32>(), pp_s.parse::<u32>()) {
            if p > 0 {
                pairs.push((p, pp));
            }
        }
    }
    let mut descendants = Vec::new();
    let mut queue = vec![root_pid];
    while let Some(parent) = queue.pop() {
        for &(p, pp) in &pairs {
            if pp == parent && p != root_pid && !descendants.contains(&p) {
                descendants.push(p);
                queue.push(p);
            }
        }
    }
    descendants
}

fn send_signal_to_pids(kill_bin: &str, sig_flag: &str, pids: &[u32]) {
    if pids.is_empty() {
        return;
    }
    let mut cmd = Command::new(kill_bin);
    cmd.env_clear()
        .arg(sig_flag)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for p in pids {
        cmd.arg(p.to_string());
    }
    let _ = cmd.status();
}

fn is_pid_alive(kill_bin: &str, pid: u32) -> bool {
    Command::new(kill_bin)
        .env_clear()
        .args(["-0", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Snapshots direct & transitive descendants of `child`, sends `SIGTERM` to `child`
/// and all descendants, polls `try_wait()` for up to 600 ms so interactive CLIs/shells
/// can clean up gracefully, then escalates to `SIGKILL` for `child` and surviving descendants.
pub(crate) fn terminate_child_gracefully(child: &mut Child) {
    let pid = child.id();
    let kill_bin = kill_bin_path();
    let mut descendants = snapshot_descendant_pids(pid);
    let mut term_targets = Vec::with_capacity(1 + descendants.len());
    term_targets.push(pid);
    term_targets.extend_from_slice(&descendants);
    send_signal_to_pids(kill_bin, "-TERM", &term_targets);

    let deadline = Instant::now() + GRACEFUL_TERM_WAIT;
    let mut child_exited = false;
    loop {
        if !child_exited {
            match child.try_wait() {
                Ok(Some(_)) => child_exited = true,
                Ok(None) => {}
                Err(_) => break,
            }
        }
        if child_exited {
            descendants.retain(|&p| is_pid_alive(kill_bin, p));
            if descendants.is_empty() {
                return;
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    if !child_exited {
        for p in snapshot_descendant_pids(pid) {
            if !descendants.contains(&p) {
                descendants.push(p);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    descendants.retain(|&p| is_pid_alive(kill_bin, p));
    send_signal_to_pids(kill_bin, "-KILL", &descendants);
}

/// Waits on an interactive child with `SIGINT` ignored and graceful `SIGTERM` forwarding.
pub(crate) fn wait_interactive_child(child: &mut Child) -> Result<i32, String> {
    let _term_guard = UnixSigtermGuard::install();
    let _int_guard = UnixSigintIgnoreGuard::install();
    loop {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            return Ok(exit_status_code(st));
        }
        if sigterm_received() {
            terminate_child_gracefully(child);
            return Ok(143);
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn signal_guards_are_refcounted_and_terminate_kills_descendants() {
        // Nested & out-of-order drops under SIGNAL_LOCK must keep refcounts exact.
        let t1 = UnixSigtermGuard::install();
        let t2 = UnixSigtermGuard::install();
        let i1 = UnixSigintIgnoreGuard::install();
        let i2 = UnixSigintIgnoreGuard::install();
        assert_eq!(SIGTERM_GUARD_DEPTH.load(Ordering::SeqCst), 2);
        assert_eq!(SIGINT_GUARD_DEPTH.load(Ordering::SeqCst), 2);
        drop(t1);
        drop(i1);
        assert_eq!(SIGTERM_GUARD_DEPTH.load(Ordering::SeqCst), 1);
        assert_eq!(SIGINT_GUARD_DEPTH.load(Ordering::SeqCst), 1);
        drop(t2);
        drop(i2);
        assert_eq!(SIGTERM_GUARD_DEPTH.load(Ordering::SeqCst), 0);
        assert_eq!(SIGINT_GUARD_DEPTH.load(Ordering::SeqCst), 0);

        // Untrapped shell spawning a background `sleep 30`: terminate_child_gracefully
        // must kill BOTH the shell and the grandchild `sleep 30` (zero orphans).
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 30 & echo $!; wait"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sh + sleep");
        let mut out = child.stdout.take().expect("stdout");
        let mut buf = [0u8; 32];
        let mut line = String::new();
        while !line.contains('\n') {
            let n = out.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            line.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        let gc_pid: u32 = line.trim().parse().expect("grandchild pid");
        let kill_bin = kill_bin_path();
        assert!(is_pid_alive(kill_bin, gc_pid), "grandchild should be alive");

        terminate_child_gracefully(&mut child);
        let wait_dead = Instant::now();
        while is_pid_alive(kill_bin, gc_pid) && wait_dead.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !is_pid_alive(kill_bin, gc_pid),
            "untrapped shell grandchild {gc_pid} must NOT survive terminate_child_gracefully"
        );
    }
}
