//! Cross-OS exclusive lockfile and atomic JSONL append helper for `RunLedger`.
//!
//! First principles:
//! - Uses `OpenOptions::create_new(true)` with a unique `pid + nonce` token.
//! - Serializes dead-PID or stale-age lock reaping through an atomic `<lock>.reap`
//!   file mutex (`create_new`), re-verifying `<lock>`'s exact nonce/pid/mtime inside
//!   `.reap` before unlinking so two concurrent waiters can never delete a fresh lock.
//! - Sweeps any orphaned `.reap` file older than `LOCK_STALE_AGE`.
//! - Verifies our exact nonce token before unlinking in `Drop`.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crate::ledger::LedgerError;
use crate::path_guard::validate_ledger_path;
use crate::velum::crypto::id_hex;

const LOCK_STALE_AGE: Duration = Duration::from_secs(12);
const LOCK_WAIT_LIMIT: Duration = Duration::from_secs(20);

/// Appends one JSON line to `path` under an exclusive `LedgerLock`.
pub(crate) fn append_jsonl_locked(path: &Path, json_line: &str) -> Result<(), LedgerError> {
    validate_ledger_path(path, "ledger").map_err(LedgerError::UnsafePath)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| LedgerError::Io(e.to_string()))?;
    }
    validate_ledger_path(path, "ledger").map_err(LedgerError::UnsafePath)?;
    let _lock = LedgerLock::acquire(path)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    let mut payload = String::with_capacity(json_line.len() + 1);
    payload.push_str(json_line);
    payload.push('\n');
    file.write_all(payload.as_bytes())
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    file.flush().map_err(|e| LedgerError::Io(e.to_string()))
}

struct LedgerLock {
    path: PathBuf,
    token: String,
}

struct ReapGuard {
    path: PathBuf,
    token: String,
}

impl Drop for ReapGuard {
    fn drop(&mut self) {
        if let Ok(cur) = fs::read_to_string(&self.path) {
            if cur == self.token {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

impl LedgerLock {
    fn acquire(target: &Path) -> Result<Self, LedgerError> {
        let mut os = target.as_os_str().to_os_string();
        os.push(".lock");
        let lock_path = PathBuf::from(os);
        let reap_path = reap_path_for(&lock_path);
        let token = format!("pid={}\nnonce={}\n", std::process::id(), id_hex(8));
        let start = Instant::now();
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(token.as_bytes()).and_then(|_| f.flush()) {
                        let _ = fs::remove_file(&lock_path);
                        return Err(LedgerError::Io(e.to_string()));
                    }
                    let _ = sweep_stale_reap(&reap_path, LOCK_STALE_AGE);
                    return Ok(Self {
                        path: lock_path,
                        token,
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if let Some((obs_raw, obs_mtime, true)) =
                        inspect_lock(&lock_path, LOCK_STALE_AGE)?
                    {
                        if let Some(_reap) = try_acquire_reap(&reap_path, LOCK_STALE_AGE)? {
                            if let Some((cur_raw, cur_mtime, true)) =
                                inspect_lock(&lock_path, LOCK_STALE_AGE)?
                            {
                                if cur_raw == obs_raw && cur_mtime == obs_mtime {
                                    let _ = fs::remove_file(&lock_path);
                                }
                            }
                            drop(_reap);
                            continue;
                        }
                    }
                    if start.elapsed() >= LOCK_WAIT_LIMIT {
                        return Err(LedgerError::Io(format!(
                            "timed out waiting for ledger lock '{}'",
                            lock_path.display()
                        )));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(LedgerError::Io(e.to_string())),
            }
        }
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        if let Ok(cur) = fs::read_to_string(&self.path) {
            if cur == self.token {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

fn reap_path_for(lock_path: &Path) -> PathBuf {
    let mut os = lock_path.as_os_str().to_os_string();
    os.push(".reap");
    PathBuf::from(os)
}

fn inspect_lock(
    lock_path: &Path,
    stale_age_limit: Duration,
) -> Result<Option<(String, Option<SystemTime>, bool)>, LedgerError> {
    let meta = match fs::symlink_metadata(lock_path) {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    if meta.file_type().is_symlink() || crate::path_guard::is_reparse_point(&meta) {
        return Err(LedgerError::Io(format!(
            "refusing symlink or reparse lock path '{}'",
            lock_path.display()
        )));
    }
    let mtime = meta.modified().ok();
    let stale_age = mtime
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .is_some_and(|age| age >= stale_age_limit);
    let raw = fs::read_to_string(lock_path).unwrap_or_default();
    let dead_owner = parse_lock_pid(&raw).is_some_and(crate::sandbox_proc::is_unix_pid_dead);
    Ok(Some((raw, mtime, dead_owner || stale_age)))
}

fn try_acquire_reap(
    reap_path: &Path,
    stale_age_limit: Duration,
) -> Result<Option<ReapGuard>, LedgerError> {
    let token = format!("pid={}\nnonce={}\n", std::process::id(), id_hex(8));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(reap_path)
    {
        Ok(mut f) => {
            if let Err(e) = f.write_all(token.as_bytes()).and_then(|_| f.flush()) {
                let _ = fs::remove_file(reap_path);
                return Err(LedgerError::Io(e.to_string()));
            }
            Ok(Some(ReapGuard {
                path: reap_path.to_path_buf(),
                token,
            }))
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let _ = sweep_stale_reap(reap_path, stale_age_limit)?;
            Ok(None)
        }
        Err(e) => Err(LedgerError::Io(e.to_string())),
    }
}

fn sweep_stale_reap(reap_path: &Path, max_age: Duration) -> Result<bool, LedgerError> {
    let meta = match fs::symlink_metadata(reap_path) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    if meta.file_type().is_symlink() || crate::path_guard::is_reparse_point(&meta) {
        return Err(LedgerError::Io(format!(
            "refusing symlink or reparse reap path '{}'",
            reap_path.display()
        )));
    }
    let expired = meta
        .modified()
        .ok()
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .is_some_and(|age| age >= max_age);
    if expired {
        let _ = fs::remove_file(reap_path);
        return Ok(true);
    }
    Ok(false)
}

fn parse_lock_pid(raw: &str) -> Option<u32> {
    raw.lines()
        .find_map(|l| l.trim().strip_prefix("pid="))
        .and_then(|s| s.trim().parse::<u32>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    #[test]
    fn pid_guard_rejects_zero_overflow_and_self_and_drop_verifies_nonce() {
        assert!(!crate::sandbox_proc::is_unix_pid_dead(0));
        assert!(!crate::sandbox_proc::is_unix_pid_dead(u32::MAX));
        assert!(!crate::sandbox_proc::is_unix_pid_dead(
            (i32::MAX as u32) + 1
        ));
        assert!(!crate::sandbox_proc::is_unix_pid_dead(std::process::id()));

        let dir = env::temp_dir().join(format!("legatus-ll-nonce-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("runs.jsonl");
        let lock = LedgerLock::acquire(&target).expect("acquire");
        let lock_path = lock.path.clone();
        // Simulate another holder replacing the lock file with a different nonce.
        fs::write(&lock_path, "pid=99999\nnonce=other-holder\n").unwrap();
        drop(lock);
        assert!(
            lock_path.exists(),
            "Drop MUST NOT unlink lockfile whose nonce no longer matches"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reap_mutex_sweeps_expired_reap_and_rechecks_nonce_before_unlinking() {
        let dir = env::temp_dir().join(format!("legatus-ll-reap-{}", id_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let lock_path = dir.join("runs.jsonl.lock");
        let reap_path = reap_path_for(&lock_path);

        // 1. Orphaned `.reap` older than max_age is swept cleanly.
        fs::write(&reap_path, "pid=99999\nnonce=orphan\n").unwrap();
        thread::sleep(Duration::from_millis(5));
        assert!(sweep_stale_reap(&reap_path, Duration::ZERO).unwrap());
        assert!(!reap_path.exists());

        // 2. While another holder owns `.reap`, `try_acquire_reap` returns Ok(None).
        let g1 = try_acquire_reap(&reap_path, LOCK_STALE_AGE)
            .unwrap()
            .expect("first reap");
        assert!(try_acquire_reap(&reap_path, LOCK_STALE_AGE)
            .unwrap()
            .is_none());
        drop(g1);
        assert!(!reap_path.exists(), "ReapGuard drop must clean up .reap");

        // 3. Re-check nonce/mtime inside `.reap` prevents deleting a freshly acquired lock.
        fs::write(&lock_path, "pid=1\nnonce=old-stale\n").unwrap();
        thread::sleep(Duration::from_millis(5));
        let (obs_raw, obs_mtime, _) = inspect_lock(&lock_path, Duration::ZERO)
            .unwrap()
            .expect("obs");
        let fresh_body = format!("pid={}\nnonce=brand-new\n", std::process::id());
        fs::write(&lock_path, &fresh_body).unwrap();
        let _g2 = try_acquire_reap(&reap_path, LOCK_STALE_AGE)
            .unwrap()
            .expect("reap");
        let (cur_raw, cur_mtime, cur_stale) = inspect_lock(&lock_path, LOCK_STALE_AGE)
            .unwrap()
            .expect("cur");
        assert!(
            !(cur_stale && cur_raw == obs_raw && cur_mtime == obs_mtime),
            "re-check must detect fresh live lock and refuse unlink"
        );
        drop(_g2);
        let _ = fs::remove_dir_all(&dir);
    }
}
