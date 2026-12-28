//! Landlock ruleset construction for the Linux write-fence.
//!
//! When user-namespace mounts are unavailable, writable directories that contain
//! denied children are split so those children never inherit create/write rights.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use crate::SandboxSysError;

type CInt = core::ffi::c_int;
type CLong = core::ffi::c_long;
type CChar = core::ffi::c_char;

const SYS_LANDLOCK_CREATE_RULESET: CLong = 444;
const SYS_LANDLOCK_ADD_RULE: CLong = 445;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const O_PATH: CInt = 0x0020_0000;
const O_CLOEXEC: CInt = 0x0008_0000;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: CInt,
}

extern "C" {
    fn syscall(num: CLong, ...) -> CLong;
    fn open(path: *const CChar, flags: CInt) -> CInt;
    fn close(fd: CInt) -> CInt;
}

pub(crate) struct RawFdGuard(pub(crate) CInt);

impl Drop for RawFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `RawFdGuard` exclusively owns an open Linux file descriptor.
            unsafe {
                close(self.0);
            }
        }
    }
}

pub(crate) fn create_ruleset(handled_access_fs: u64) -> Result<RawFdGuard, SandboxSysError> {
    let attr = LandlockRulesetAttr { handled_access_fs };
    // SAFETY: `attr` matches `struct landlock_ruleset_attr` in Linux UAPI.
    let fd = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            core::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if fd < 0 {
        return Err(SandboxSysError::SpawnFailed(format!(
            "landlock_create_ruleset failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(RawFdGuard(fd as CInt))
}

pub(crate) fn add_path_rule(
    ruleset_fd: CInt,
    path: &Path,
    allowed_access: u64,
) -> Result<(), SandboxSysError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        SandboxSysError::InvalidSpec(format!("NUL byte in path '{}'", path.display()))
    })?;
    // SAFETY: Opens `O_PATH | O_CLOEXEC` descriptor for Landlock rule registration and closes on Drop.
    let raw_fd = unsafe { open(c_path.as_ptr(), O_PATH | O_CLOEXEC) };
    if raw_fd < 0 {
        return Err(SandboxSysError::SpawnFailed(format!(
            "open('{}') for Landlock failed: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    let fd_guard = RawFdGuard(raw_fd);
    let rule = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: fd_guard.0,
    };
    // SAFETY: `rule` matches packed `struct landlock_path_beneath_attr` in Linux UAPI.
    let ret = unsafe {
        syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd as CLong,
            LANDLOCK_RULE_PATH_BENEATH as CLong,
            &rule as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if ret != 0 {
        return Err(SandboxSysError::SpawnFailed(format!(
            "landlock_add_rule('{}') failed: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

pub(crate) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(cp) = fs::canonicalize(parent) {
            return cp.join(name);
        }
    }
    path.to_path_buf()
}

/// Grants writable paths, splitting ancestors around existing denied children.
pub(crate) fn add_writable_paths_respecting_denies(
    ruleset_fd: CInt,
    writable_paths: &[PathBuf],
    denied: &[PathBuf],
    dir_mask: u64,
    file_mask: u64,
) -> Result<(), SandboxSysError> {
    for raw in writable_paths {
        let path = canonicalize_best_effort(raw);
        if !path.exists() {
            continue;
        }
        add_path_respecting_denies(ruleset_fd, &path, denied, dir_mask, file_mask, 0)?;
    }
    Ok(())
}

/// Grants full create/rename rights on writable paths. Denied children are fenced separately.
pub(crate) fn add_writable_paths_full(
    ruleset_fd: CInt,
    writable_paths: &[PathBuf],
    denied: &[PathBuf],
    dir_mask: u64,
    file_mask: u64,
) -> Result<(), SandboxSysError> {
    for raw in writable_paths {
        let path = canonicalize_best_effort(raw);
        if !path.exists() {
            continue;
        }
        if denied.iter().any(|d| path == *d || path.starts_with(d)) {
            continue;
        }
        let is_dir = fs::metadata(&path).is_ok_and(|m| m.is_dir());
        let mask = if is_dir { dir_mask } else { file_mask };
        add_path_rule(ruleset_fd, &path, mask)?;
    }
    Ok(())
}

fn add_path_respecting_denies(
    ruleset_fd: CInt,
    path: &Path,
    denied: &[PathBuf],
    dir_mask: u64,
    file_mask: u64,
    depth: usize,
) -> Result<(), SandboxSysError> {
    if denied.iter().any(|d| path == *d || path.starts_with(d)) {
        return Ok(());
    }
    let is_dir = fs::metadata(path).is_ok_and(|m| m.is_dir());
    let contains_denied = is_dir && denied.iter().any(|d| d.exists() && d.starts_with(path));
    if !contains_denied {
        let mask = if is_dir { dir_mask } else { file_mask };
        return add_path_rule(ruleset_fd, path, mask);
    }
    if depth >= 8 {
        return Ok(());
    }
    if let Ok(entries) = fs::read_dir(path) {
        for ent in entries.flatten() {
            let child = canonicalize_best_effort(&ent.path());
            add_path_respecting_denies(ruleset_fd, &child, denied, dir_mask, file_mask, depth + 1)?;
        }
    }
    Ok(())
}
