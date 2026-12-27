//! Linux native kernel Landlock LSM write-fence launcher (`LinuxLandlock`).
//!
//! First principles:
//! - Uses direct Linux kernel syscalls (`landlock_create_ruleset`, `landlock_add_rule`,
//!   `landlock_restrict_self`, `prctl`) with ZERO external crates and ZERO third-party
//!   tools (works out-of-the-box on Arch Linux 6.x and Ubuntu kernels >= 5.13).
//! - Restricts ONLY write/remove/make/refer/truncate filesystem flags while allowing
//!   reads, executable libraries, TLS certs, and cloud APIs to function normally.
//! - Builds the entire Landlock ruleset FD BEFORE `fork`. Writable directories keep
//!   create/rename rights even when they contain denied children; those children are
//!   remounted read-only in a private user/mount namespace (`linux_ns`) so `.git`
//!   and `.sigillum` stay unwritable. `pre_exec` then applies `PR_SET_PDEATHSIG`,
//!   `PR_SET_NO_NEW_PRIVS`, and `landlock_restrict_self`.

use std::ffi::CString;
use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use crate::deny_placeholder::{materialize_missing_denied, remove_placeholders};
use crate::linux_ns::{build_deny_mount_plan, enter_deny_mount_namespace};
use crate::unix_signal::{exit_status_code, wait_interactive_child};
use crate::{IsolationTier, KernelProbe, KernelSandboxSpec, SandboxSysError};

type CInt = core::ffi::c_int;
type CLong = core::ffi::c_long;
type CChar = core::ffi::c_char;

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
const SYS_LANDLOCK_CREATE_RULESET: CLong = 444;
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
const SYS_LANDLOCK_ADD_RULE: CLong = 445;
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
const SYS_LANDLOCK_RESTRICT_SELF: CLong = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const PR_SET_PDEATHSIG: CInt = 1;
const PR_SET_NO_NEW_PRIVS: CInt = 38;
const SIGKILL: CInt = 9;
const O_PATH: CInt = 0x0020_0000;
const O_CLOEXEC: CInt = 0x0008_0000;

const FS_WRITE_FILE: u64 = 1 << 1;
const FS_REMOVE_DIR: u64 = 1 << 4;
const FS_REMOVE_FILE: u64 = 1 << 5;
const FS_MAKE_CHAR: u64 = 1 << 6;
const FS_MAKE_DIR: u64 = 1 << 7;
const FS_MAKE_REG: u64 = 1 << 8;
const FS_MAKE_SOCK: u64 = 1 << 9;
const FS_MAKE_FIFO: u64 = 1 << 10;
const FS_MAKE_BLOCK: u64 = 1 << 11;
const FS_MAKE_SYM: u64 = 1 << 12;
const FS_REFER: u64 = 1 << 13;
const FS_TRUNCATE: u64 = 1 << 14;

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
    fn prctl(option: CInt, arg2: CLong, arg3: CLong, arg4: CLong, arg5: CLong) -> CInt;
}

struct RawFdGuard(CInt);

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

/// Live Linux Landlock-sandboxed child handle with RAII pgid cleanup.
pub(crate) struct LinuxKernelChild {
    pid: u32,
    child: Child,
    inherit_stdio: bool,
    exited: bool,
    placeholders: Vec<PathBuf>,
}

impl LinuxKernelChild {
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
            kill_unix_tree(self.pid);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.exited = true;
    }
}

impl Drop for LinuxKernelChild {
    fn drop(&mut self) {
        if !self.exited {
            self.kill_tree();
        } else if !self.inherit_stdio {
            kill_unix_tree(self.pid);
        }
        remove_placeholders(&self.placeholders);
    }
}

/// Queries the running Linux kernel's Landlock ABI version (`>= 1` means supported).
pub(crate) fn probe() -> KernelProbe {
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        return KernelProbe {
            supported: false,
            tier: IsolationTier::PolicyOnly,
            detail: format!(
                "Landlock syscall table not wired for arch '{}'",
                std::env::consts::ARCH
            ),
        };
    }
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))]
    {
        match landlock_abi_version() {
            Ok(abi) => KernelProbe {
                supported: true,
                tier: IsolationTier::KernelLinuxLandlock,
                detail: format!("Linux Kernel Landlock LSM ABI v{abi} (write-fence) ready"),
            },
            Err(e) => KernelProbe {
                supported: false,
                tier: IsolationTier::PolicyOnly,
                detail: format!("Linux Landlock LSM unavailable: {e}"),
            },
        }
    }
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
fn landlock_abi_version() -> Result<i64, String> {
    // SAFETY: Read-only version query defined by Linux Landlock UAPI (`attr = NULL, size = 0`).
    let ret = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            core::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ret >= 1 {
        Ok(ret as i64)
    } else {
        Err(format!("errno={}", io::Error::last_os_error()))
    }
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
fn write_masks_for_abi(abi: i64) -> (u64, u64) {
    let mut dir_mask = FS_WRITE_FILE
        | FS_REMOVE_DIR
        | FS_REMOVE_FILE
        | FS_MAKE_CHAR
        | FS_MAKE_DIR
        | FS_MAKE_REG
        | FS_MAKE_SOCK
        | FS_MAKE_FIFO
        | FS_MAKE_BLOCK
        | FS_MAKE_SYM;
    let mut file_mask = FS_WRITE_FILE;
    if abi >= 2 {
        dir_mask |= FS_REFER;
    }
    if abi >= 3 {
        dir_mask |= FS_TRUNCATE;
        file_mask |= FS_TRUNCATE;
    }
    (dir_mask, file_mask)
}

/// Spawns `spec` under a pre-constructed Linux Landlock write-fence ruleset.
pub(crate) fn spawn(spec: &KernelSandboxSpec) -> Result<LinuxKernelChild, SandboxSysError> {
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        let _ = spec;
        return Err(SandboxSysError::Unsupported(
            "Landlock unsupported on this CPU architecture".into(),
        ));
    }
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))]
    {
        let abi = landlock_abi_version().map_err(SandboxSysError::Unsupported)?;
        let (dir_mask, file_mask) = write_masks_for_abi(abi);
        let ruleset = create_ruleset(dir_mask)?;

        // Always allow `/dev/null` writes; allow `/dev/tty` when inheriting interactive TTY.
        let _ = add_path_rule(ruleset.0, Path::new("/dev/null"), file_mask);
        if spec.inherit_stdio {
            let _ = add_path_rule(ruleset.0, Path::new("/dev/tty"), file_mask);
        }

        let placeholders =
            materialize_missing_denied(&spec.denied_write_paths, &spec.writable_paths);
        let denied: Vec<PathBuf> = spec
            .denied_write_paths
            .iter()
            .map(|p| canonicalize_best_effort(p))
            .collect();

        for raw in &spec.writable_paths {
            let path = canonicalize_best_effort(raw);
            if !path.exists() {
                continue;
            }
            if denied.iter().any(|d| path == *d || path.starts_with(d)) {
                continue;
            }
            let is_dir = fs::metadata(&path).is_ok_and(|m| m.is_dir());
            let mask = if is_dir { dir_mask } else { file_mask };
            if let Err(e) = add_path_rule(ruleset.0, &path, mask) {
                remove_placeholders(&placeholders);
                return Err(e);
            }
        }

        let mount_plan = build_deny_mount_plan(
            &spec.writable_paths,
            &spec.denied_write_paths,
            &spec.denied_unlink_paths,
        );
        let ruleset_fd = ruleset.0;
        let mut cmd = Command::new(&spec.binary);
        cmd.args(&spec.args).current_dir(&spec.cwd).env_clear();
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

        // SAFETY: `pre_exec` runs in the single-threaded post-fork child. It enters a
        // private namespace, remounts denied paths, then applies Landlock on `ruleset_fd`.
        unsafe {
            cmd.pre_exec(move || {
                let _ = prctl(PR_SET_PDEATHSIG, SIGKILL as CLong, 0, 0, 0);
                enter_deny_mount_namespace(&mount_plan)?;
                if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd as CLong, 0 as CLong) != 0 {
                    return Err(io::Error::last_os_error());
                }
                close(ruleset_fd);
                Ok(())
            });
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                remove_placeholders(&placeholders);
                return Err(SandboxSysError::SpawnFailed(format!(
                    "landlock spawn failed: {e}"
                )));
            }
        };
        drop(ruleset);
        let pid = child.id();
        Ok(LinuxKernelChild {
            pid,
            child,
            inherit_stdio: spec.inherit_stdio,
            exited: false,
            placeholders,
        })
    }
}

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
fn create_ruleset(handled_access_fs: u64) -> Result<RawFdGuard, SandboxSysError> {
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

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
fn add_path_rule(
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

#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
fn canonicalize_best_effort(path: &Path) -> PathBuf {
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

fn kill_unix_tree(root: u32) {
    // Process-group SIGKILL does not reliably reach descendants after the child
    // enters a nested user namespace, so also SIGKILL every matching PID.
    for pid in unix_tree_pids(root) {
        kill_unix_pid(pid);
    }
    kill_unix_pgid(root);
}

fn unix_tree_pids(root: u32) -> Vec<u32> {
    let mut found = vec![root];
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    let mut stats = Vec::new();
    for ent in entries.flatten() {
        let name = ent.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Some((ppid, pgrp)) = read_proc_ppid_pgrp(pid) {
            stats.push((pid, ppid, pgrp));
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for &(pid, ppid, pgrp) in &stats {
            if !found.contains(&pid) && (found.contains(&ppid) || pgrp == root) {
                found.push(pid);
                changed = true;
            }
        }
    }
    found
}

fn read_proc_ppid_pgrp(pid: u32) -> Option<(u32, u32)> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = raw.rsplit_once(')')?.1;
    let mut parts = rest.split_whitespace();
    let _state = parts.next()?;
    let ppid = parts.next()?.parse().ok()?;
    let pgrp = parts.next()?.parse().ok()?;
    Some((ppid, pgrp))
}

fn kill_unix_pid(pid: u32) {
    let kill_bin = unix_kill_bin();
    let _ = Command::new(kill_bin)
        .env_clear()
        .args(["-KILL", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn kill_unix_pgid(pid: u32) {
    let kill_bin = unix_kill_bin();
    let _ = Command::new(kill_bin)
        .env_clear()
        .args(["-KILL", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn unix_kill_bin() -> &'static str {
    if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else {
        "/usr/bin/kill"
    }
}
