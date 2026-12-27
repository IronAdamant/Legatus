//! Linux user-namespace + read-only bind mounts for denied write paths.
//!
//! Landlock path-beneath rights are inherited by children, so a writable project
//! root cannot both allow creating files in that root and deny writes inside
//! `.git`. This module isolates the child in a private mount namespace, bind-mounts
//! denied paths read-only, then restores the original uid before Landlock.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

type CInt = core::ffi::c_int;
type CChar = core::ffi::c_char;
type UidT = u32;
type GidT = u32;
type PidT = i32;
type CLong = core::ffi::c_long;

const CLONE_NEWNS: CInt = 0x0002_0000;
const CLONE_NEWUSER: CInt = 0x1000_0000;
const MS_RDONLY: usize = 1;
const MS_REMOUNT: usize = 32;
const MS_BIND: usize = 4096;
const MS_REC: usize = 16384;
const MS_PRIVATE: usize = 1 << 18;
const O_WRONLY: CInt = 1;
const PR_SET_PDEATHSIG: CInt = 1;
const SIGKILL: CInt = 9;
const ROOT_SLASH: &[u8] = b"/\0";

/// Prepared denied-path mounts captured by `pre_exec`.
pub(crate) struct DenyMountPlan {
    pub write_denied: Vec<CString>,
    pub unlink_only: Vec<CString>,
    pub uid: UidT,
    pub gid: GidT,
}

extern "C" {
    fn unshare(flags: CInt) -> CInt;
    fn mount(
        source: *const CChar,
        target: *const CChar,
        fstype: *const CChar,
        flags: usize,
        data: *const CChar,
    ) -> CInt;
    fn open(path: *const CChar, flags: CInt) -> CInt;
    fn close(fd: CInt) -> CInt;
    fn write(fd: CInt, buf: *const u8, count: usize) -> isize;
    fn read(fd: CInt, buf: *mut u8, count: usize) -> isize;
    fn pipe(fds: *mut CInt) -> CInt;
    fn fork() -> PidT;
    fn waitpid(pid: PidT, status: *mut CInt, options: CInt) -> PidT;
    fn getuid() -> UidT;
    fn getgid() -> GidT;
    fn getpid() -> PidT;
    fn prctl(option: CInt, arg2: CLong, arg3: CLong, arg4: CLong, arg5: CLong) -> CInt;
    fn _exit(code: CInt) -> !;
}

/// Collects existing denied paths that sit beneath a writable root.
pub(crate) fn build_deny_mount_plan(
    writable_paths: &[PathBuf],
    denied_write_paths: &[PathBuf],
    denied_unlink_paths: &[PathBuf],
) -> DenyMountPlan {
    let writable: Vec<PathBuf> = writable_paths
        .iter()
        .filter(|p| p.exists())
        .map(|p| canonicalize_best_effort(p))
        .collect();
    let mut write_denied = Vec::new();
    for raw in denied_write_paths {
        if let Some(c) = mount_cstring_if_needed(raw, &writable) {
            if !write_denied.iter().any(|p| p == &c) {
                write_denied.push(c);
            }
        }
    }
    let mut unlink_only = Vec::new();
    for raw in denied_unlink_paths {
        if let Some(c) = mount_cstring_if_needed(raw, &writable) {
            if !write_denied.iter().any(|p| p == &c) && !unlink_only.iter().any(|p| p == &c) {
                unlink_only.push(c);
            }
        }
    }
    DenyMountPlan {
        write_denied,
        unlink_only,
        // SAFETY: `getuid`/`getgid` are always safe identity queries.
        uid: unsafe { getuid() },
        gid: unsafe { getgid() },
    }
}

impl DenyMountPlan {
    pub(crate) fn needs_mounts(&self) -> bool {
        !self.write_denied.is_empty() || !self.unlink_only.is_empty()
    }
}

/// Returns whether this host can create an unprivileged user namespace and mount in it.
///
/// Stock Ubuntu 23.10+ AppArmor often allows the namespace but denies the mount.
/// `LEGATUS_LINUX_LANDLOCK_FALLBACK` forces the Landlock-only path for tests.
pub(crate) fn userns_mounts_available() -> bool {
    static CACHE: OnceLock<bool> = OnceLock::new();
    *CACHE.get_or_init(probe_userns_mounts)
}

fn probe_userns_mounts() -> bool {
    if std::env::var_os("LEGATUS_LINUX_LANDLOCK_FALLBACK").is_some() {
        return false;
    }
    let true_bin = if Path::new("/bin/true").is_file() {
        "/bin/true"
    } else if Path::new("/usr/bin/true").is_file() {
        "/usr/bin/true"
    } else {
        return false;
    };
    let uid = unsafe { getuid() };
    let gid = unsafe { getgid() };
    let mut cmd = Command::new(true_bin);
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: `pre_exec` runs in the single-threaded probe child before exec.
    unsafe {
        cmd.pre_exec(move || {
            if unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 {
                return Err(io::Error::last_os_error());
            }
            write_proc_file(b"/proc/self/setgroups\0", b"deny")?;
            write_self_maps(uid, gid)?;
            if mount(
                core::ptr::null(),
                ROOT_SLASH.as_ptr().cast(),
                core::ptr::null(),
                MS_REC | MS_PRIVATE,
                core::ptr::null(),
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    matches!(cmd.status(), Ok(status) if status.success())
}

/// Enters a private userns/mount ns, binds denied paths, then restores the original uid.
///
/// After this returns `Ok`, the original child continues with its original uid so
/// `Command` can `exec` the wrapped binary.
///
/// # Safety
/// Must run in the single-threaded post-fork child before `exec`.
pub(crate) unsafe fn enter_deny_mount_namespace(plan: &DenyMountPlan) -> io::Result<()> {
    unsafe {
        if plan.write_denied.is_empty() && plan.unlink_only.is_empty() {
            return Ok(());
        }
        if unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0 {
            return Err(userns_mount_error(io::Error::last_os_error()));
        }
        write_proc_file(b"/proc/self/setgroups\0", b"deny")?;
        write_self_maps(plan.uid, plan.gid)?;
        if mount(
            core::ptr::null(),
            ROOT_SLASH.as_ptr().cast(),
            core::ptr::null(),
            MS_REC | MS_PRIVATE,
            core::ptr::null(),
        ) != 0
        {
            return Err(userns_mount_error(io::Error::last_os_error()));
        }
        for path in &plan.write_denied {
            bind_path(path, true)?;
        }
        for path in &plan.unlink_only {
            bind_path(path, false)?;
        }
        remap_back_to_user(plan.uid, plan.gid)
    }
}

unsafe fn remap_back_to_user(uid: UidT, gid: GidT) -> io::Result<()> {
    unsafe {
        let child_pid = getpid();
        let mut ready = [0; 2];
        let mut go = [0; 2];
        if pipe(ready.as_mut_ptr()) != 0 || pipe(go.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let helper = fork();
        if helper < 0 {
            return Err(io::Error::last_os_error());
        }
        if helper == 0 {
            close(ready[1]);
            close(go[0]);
            let _ = prctl(PR_SET_PDEATHSIG, SIGKILL as CLong, 0, 0, 0);
            let mut ch = 0u8;
            if read(ready[0], &mut ch, 1) != 1 {
                _exit(1);
            }
            close(ready[0]);
            if write_child_maps(child_pid, uid, gid).is_err() {
                close(go[1]);
                _exit(1);
            }
            let _ = write(go[1], b"x".as_ptr(), 1);
            close(go[1]);
            _exit(0);
        }
        close(ready[0]);
        close(go[1]);
        if unshare(CLONE_NEWUSER) != 0 {
            close(ready[1]);
            close(go[0]);
            return Err(io::Error::last_os_error());
        }
        let _ = write(ready[1], b"x".as_ptr(), 1);
        close(ready[1]);
        let mut ch = 0u8;
        if read(go[0], &mut ch, 1) != 1 {
            close(go[0]);
            return Err(io::Error::from_raw_os_error(1));
        }
        close(go[0]);
        let mut status = 0;
        let _ = waitpid(helper, &mut status, 0);
        Ok(())
    }
}

unsafe fn bind_path(path: &CString, read_only: bool) -> io::Result<()> {
    unsafe {
        if mount(
            path.as_ptr(),
            path.as_ptr(),
            core::ptr::null(),
            MS_BIND | MS_REC,
            core::ptr::null(),
        ) != 0
        {
            return Err(userns_mount_error(io::Error::last_os_error()));
        }
        if read_only
            && mount(
                path.as_ptr(),
                path.as_ptr(),
                core::ptr::null(),
                MS_BIND | MS_REMOUNT | MS_RDONLY | MS_REC,
                core::ptr::null(),
            ) != 0
        {
            return Err(userns_mount_error(io::Error::last_os_error()));
        }
        Ok(())
    }
}

unsafe fn write_child_maps(pid: PidT, uid: UidT, gid: GidT) -> io::Result<()> {
    unsafe {
        let mut setgroups = [0u8; 64];
        let mut uid_map = [0u8; 64];
        let mut gid_map = [0u8; 64];
        format_proc_path(&mut setgroups, pid, b"/setgroups");
        format_proc_path(&mut uid_map, pid, b"/uid_map");
        format_proc_path(&mut gid_map, pid, b"/gid_map");
        write_proc_file(&setgroups, b"deny")?;
        write_maps_at(&uid_map, &gid_map, uid, 0, gid, 0)
    }
}

unsafe fn write_self_maps(uid: UidT, gid: GidT) -> io::Result<()> {
    unsafe {
        write_maps_at(
            b"/proc/self/uid_map\0",
            b"/proc/self/gid_map\0",
            0,
            uid,
            0,
            gid,
        )
    }
}

unsafe fn write_maps_at(
    uid_path: &[u8],
    gid_path: &[u8],
    uid_left: u32,
    uid_right: u32,
    gid_left: u32,
    gid_right: u32,
) -> io::Result<()> {
    let mut uid_buf = [0u8; 48];
    let mut gid_buf = [0u8; 48];
    let uid_line = format_map_line(&mut uid_buf, uid_left, uid_right);
    let gid_line = format_map_line(&mut gid_buf, gid_left, gid_right);
    unsafe {
        write_proc_file(uid_path, uid_line)?;
        write_proc_file(gid_path, gid_line)
    }
}

unsafe fn write_proc_file(path: &[u8], contents: &[u8]) -> io::Result<()> {
    unsafe {
        let fd = open(path.as_ptr().cast(), O_WRONLY);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = write(fd, contents.as_ptr(), contents.len());
        close(fd);
        if n < 0 || n as usize != contents.len() {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

fn format_map_line(buf: &mut [u8; 48], left: u32, right: u32) -> &[u8] {
    let mut i = write_u32(buf, 0, left);
    buf[i] = b' ';
    i += 1;
    i = write_u32(buf, i, right);
    buf[i] = b' ';
    i += 1;
    buf[i] = b'1';
    i += 1;
    buf[i] = b'\n';
    i += 1;
    &buf[..i]
}

fn format_proc_path(buf: &mut [u8; 64], pid: PidT, suffix: &[u8]) {
    let prefix = b"/proc/";
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut i = prefix.len();
    i = write_u32(buf, i, pid as u32);
    buf[i..i + suffix.len()].copy_from_slice(suffix);
    i += suffix.len();
    buf[i] = 0;
}

fn write_u32(buf: &mut [u8], mut i: usize, mut n: u32) -> usize {
    let mut tmp = [0u8; 10];
    let mut len = 0;
    if n == 0 {
        buf[i] = b'0';
        return i + 1;
    }
    while n > 0 {
        tmp[len] = b'0' + (n % 10) as u8;
        n /= 10;
        len += 1;
    }
    while len > 0 {
        len -= 1;
        buf[i] = tmp[len];
        i += 1;
    }
    i
}

fn userns_mount_error(err: io::Error) -> io::Error {
    match err.raw_os_error() {
        Some(1) | Some(13) => io::Error::new(
            err.kind(),
            "unprivileged user-namespace mount blocked; Linux deny mounts need user namespaces that can mount (on Ubuntu 23.10+ set kernel.apparmor_restrict_unprivileged_userns=0)",
        ),
        _ => err,
    }
}

fn mount_cstring_if_needed(raw: &Path, writable: &[PathBuf]) -> Option<CString> {
    let path = canonicalize_best_effort(raw);
    if !path.exists() {
        return None;
    }
    if !writable
        .iter()
        .any(|root| path.starts_with(root) && path != *root)
    {
        return None;
    }
    CString::new(path.as_os_str().as_bytes()).ok()
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = std::fs::canonicalize(path) {
        return c;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(cp) = std::fs::canonicalize(parent) {
            return cp.join(name);
        }
    }
    path.to_path_buf()
}
