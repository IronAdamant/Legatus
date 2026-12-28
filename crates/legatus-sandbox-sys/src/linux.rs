//! Linux native kernel Landlock LSM write-fence launcher (`LinuxLandlock`).
//!
//! First principles:
//! - Uses direct Linux kernel syscalls (`landlock_create_ruleset`, `landlock_add_rule`,
//!   `landlock_restrict_self`, `prctl`) with ZERO external crates and ZERO third-party
//!   tools (works out-of-the-box on Arch Linux 6.x and Ubuntu kernels >= 5.13).
//! - Restricts ONLY write/remove/make/refer/truncate filesystem flags while allowing
//!   reads, executable libraries, TLS certs, and cloud APIs to function normally.
//! - Builds the entire Landlock ruleset FD BEFORE `fork`. When user-namespace
//!   mounts work, writable directories keep create/rename rights and denied
//!   children are remounted read-only (`linux_ns`). When those mounts are blocked
//!   (stock Ubuntu 23.10+ AppArmor), spawn falls back to Landlock-only ancestor
//!   splitting so `.git` and `.sigillum` stay unwritable. `pre_exec` then applies
//!   `PR_SET_PDEATHSIG`, `PR_SET_NO_NEW_PRIVS`, and `landlock_restrict_self`.

use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use crate::deny_placeholder::{
    materialize_cwd_boundary_denied, materialize_missing_denied, remove_placeholders,
};
use crate::linux_ns::{build_deny_mount_plan, enter_deny_mount_namespace, userns_mounts_available};
use crate::linux_rules::{
    add_path_rule, add_writable_paths_full, add_writable_paths_respecting_denies,
    canonicalize_best_effort, create_ruleset,
};
use crate::unix_signal::{exit_status_code, wait_interactive_child};
use crate::{IsolationTier, KernelProbe, KernelSandboxSpec, SandboxSysError};

type CInt = core::ffi::c_int;
type CLong = core::ffi::c_long;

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
const SYS_LANDLOCK_RESTRICT_SELF: CLong = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const PR_SET_PDEATHSIG: CInt = 1;
const PR_SET_NO_NEW_PRIVS: CInt = 38;
const SIGKILL: CInt = 9;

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

extern "C" {
    fn syscall(num: CLong, ...) -> CLong;
    fn close(fd: CInt) -> CInt;
    fn prctl(option: CInt, arg2: CLong, arg3: CLong, arg4: CLong, arg5: CLong) -> CInt;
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

        let mounts_available = userns_mounts_available();
        let placeholders = if mounts_available {
            materialize_missing_denied(&spec.denied_write_paths, &spec.writable_paths)
        } else {
            materialize_cwd_boundary_denied(
                &spec.denied_write_paths,
                &spec.writable_paths,
                &spec.cwd,
            )
        };
        let denied: Vec<PathBuf> = spec
            .denied_write_paths
            .iter()
            .map(|p| canonicalize_best_effort(p))
            .collect();
        let mount_plan = build_deny_mount_plan(
            &spec.writable_paths,
            &spec.denied_write_paths,
            &spec.denied_unlink_paths,
        );
        let use_deny_mounts = mount_plan.needs_mounts() && mounts_available;
        if mount_plan.needs_mounts() && !use_deny_mounts {
            eprintln!(
                "legatus wrap warning: Linux user-namespace mounts are unavailable; Landlock-only fallback keeps .git and .sigillum protected, but creating or renaming entries in a writable directory that contains them may fail"
            );
        }
        let rules_result = if use_deny_mounts {
            add_writable_paths_full(
                ruleset.0,
                &spec.writable_paths,
                &denied,
                dir_mask,
                file_mask,
            )
        } else {
            add_writable_paths_respecting_denies(
                ruleset.0,
                &spec.writable_paths,
                &denied,
                dir_mask,
                file_mask,
            )
        };
        if let Err(e) = rules_result {
            remove_placeholders(&placeholders);
            return Err(e);
        }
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

        // SAFETY: `pre_exec` runs in the single-threaded post-fork child. When deny
        // mounts are active it remounts denied paths, then applies Landlock.
        unsafe {
            cmd.pre_exec(move || {
                let _ = prctl(PR_SET_PDEATHSIG, SIGKILL as CLong, 0, 0, 0);
                if use_deny_mounts {
                    enter_deny_mount_namespace(&mount_plan)?;
                }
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
