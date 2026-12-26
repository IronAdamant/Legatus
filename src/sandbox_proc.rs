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
use std::io::{Read, Write};
#[cfg(windows)]
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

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
