//! Minimal pure-`std`, zero-external-dependency OS kernel write-fence and
//! process-tree sandbox launcher (`legatus-sandbox-sys`).
//!
//! First principles:
//! - Isolates the minimal OS kernel ABI calls inside one small TCB crate so the
//!   main `legatus` crate retains `#![forbid(unsafe_code)]` everywhere.
//! - Uses zero external crates and zero third-party software:
//!   - Windows: Low Integrity Token (`S-1-16-4096`, `NO_WRITE_UP`) + RAII SACL
//!     labels + Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
//!   - macOS: built-in `/usr/bin/sandbox-exec` Seatbelt SBPL profile (zero `unsafe`).
//!   - Linux (Arch / Ubuntu): built-in Kernel Landlock LSM (write-fence) +
//!     `PR_SET_NO_NEW_PRIVS` + `PR_SET_PDEATHSIG(SIGKILL)` + `process_group(0)`.

#![deny(unsafe_op_in_unsafe_fn)]

use std::error::Error;
use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", windows))]
mod deny_placeholder;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_ns;
#[cfg(target_os = "linux")]
mod linux_rules;
#[cfg(target_os = "macos")]
mod macos;
mod policy;
mod policy_win;
mod seatbelt;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod unix_signal;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_abi;

pub use policy::{is_forbidden_writable_root, validate_spec};
pub use seatbelt::render_seatbelt_profile;

/// Requested isolation mode for worker execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SandboxMode {
    /// Use native OS kernel write-fence whenever supported; fall back to policy-only otherwise.
    #[default]
    Auto,
    /// Require native OS kernel write-fence (fail closed if unavailable).
    Kernel,
    /// Use rules-based policy & post-run git integrity checks only (no kernel write-fence).
    Policy,
}

impl SandboxMode {
    /// Parses `auto | kernel | policy` (case-insensitive).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "kernel" => Ok(Self::Kernel),
            "policy" => Ok(Self::Policy),
            other => Err(format!(
                "invalid sandbox mode '{other}' (expected auto|kernel|policy)"
            )),
        }
    }

    /// Canonical lowercase mode string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Kernel => "kernel",
            Self::Policy => "policy",
        }
    }
}

/// Exact isolation tier recorded honestly in telemetry (`runs.jsonl`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IsolationTier {
    KernelWindowsLowIl,
    KernelMacosSeatbelt,
    KernelLinuxLandlock,
    PolicyOnly,
}

impl IsolationTier {
    /// Canonical snake_case identifier emitted in JSON reports and `runs.jsonl`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KernelWindowsLowIl => "kernel_windows_low_il",
            Self::KernelMacosSeatbelt => "kernel_macos_seatbelt",
            Self::KernelLinuxLandlock => "kernel_linux_landlock",
            Self::PolicyOnly => "policy_only",
        }
    }

    /// Returns `true` when OS-kernel write-fencing was enforced.
    pub fn is_kernel_enforced(self) -> bool {
        !matches!(self, Self::PolicyOnly)
    }
}

/// Host kernel sandbox capability report returned by [`probe_kernel_support`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelProbe {
    pub supported: bool,
    pub tier: IsolationTier,
    pub detail: String,
}

/// Spawn specification for an OS-kernel write-fenced child process.
#[derive(Debug, Clone)]
pub struct KernelSandboxSpec {
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env_pairs: Vec<(String, String)>,
    /// Existing paths the child is explicitly permitted to write/modify.
    pub writable_paths: Vec<PathBuf>,
    /// Existing paths (such as `.git` or `.sigillum`) explicitly write-denied
    /// even if located beneath a writable directory.
    pub denied_write_paths: Vec<PathBuf>,
    /// Pre-existing paths (such as `.git`, `.git/modules/**`, `.git/worktrees/*`)
    /// explicitly unlink/rename-denied on macOS Seatbelt via `(deny file-write-unlink (literal "..."))`
    /// so `--allow-git-write` cannot rename `.git` away while still allowing scratch worktrees.
    pub denied_unlink_paths: Vec<PathBuf>,
    /// High-value credential paths (such as `~/.ssh`, `~/.aws`, `~/.gnupg`,
    /// `~/Library/Keychains`) explicitly read-denied where supported (macOS Seatbelt).
    pub denied_read_paths: Vec<PathBuf>,
    /// Paths inside `writable_paths` that are ephemeral scratch dirs owned by the
    /// caller and deleted on Drop (so Windows does not need post-exit SACL restoration).
    pub ephemeral_writable_paths: Vec<PathBuf>,
    /// Directory where temporary OS sandbox profiles (e.g. macOS `.sb`) may be staged.
    pub profile_dir: PathBuf,
    /// When `true`, bind `stdin` to a writable pipe; when `false`, bind to null device.
    /// Ignored when `inherit_stdio` is `true`.
    pub stdin_piped: bool,
    /// When `true`, inherit the parent's interactive console/TTY `stdin`/`stdout`/`stderr`
    /// directly without piping or backgrounding the process group (`legatus wrap`).
    pub inherit_stdio: bool,
    /// When `true`, allow non-hook/non-config writes inside `.git` (`--allow-git-write`),
    /// while still unconditionally denying `.sigillum`, `.git/hooks`, `.git/config*`,
    /// `.git/modules/*/hooks|config*`, and `.git/worktrees/*/hooks|config*`.
    pub allow_git_write: bool,
}

/// Failure returned when validating or spawning a kernel-sandboxed child process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxSysError {
    Unsupported(String),
    InvalidSpec(String),
    SpawnFailed(String),
}

impl fmt::Display for SandboxSysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(m) => write!(f, "kernel sandbox unsupported: {m}"),
            Self::InvalidSpec(m) => write!(f, "invalid kernel sandbox spec: {m}"),
            Self::SpawnFailed(m) => write!(f, "kernel sandbox spawn failed: {m}"),
        }
    }
}

impl Error for SandboxSysError {}

/// Live handle to a kernel-sandboxed child process with RAII tree-kill and cleanup.
pub struct KernelChild {
    #[cfg(windows)]
    inner: windows::WindowsKernelChild,
    #[cfg(target_os = "macos")]
    inner: macos::MacOsKernelChild,
    #[cfg(target_os = "linux")]
    inner: linux::LinuxKernelChild,
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    inner: UnsupportedChild,
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
struct UnsupportedChild;

impl KernelChild {
    /// OS process identifier of the direct sandboxed child.
    pub fn pid(&self) -> u32 {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.pid()
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            0
        }
    }

    /// Exact kernel isolation tier enforcing this process.
    pub fn tier(&self) -> IsolationTier {
        #[cfg(windows)]
        {
            IsolationTier::KernelWindowsLowIl
        }
        #[cfg(target_os = "macos")]
        {
            IsolationTier::KernelMacosSeatbelt
        }
        #[cfg(target_os = "linux")]
        {
            IsolationTier::KernelLinuxLandlock
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            IsolationTier::PolicyOnly
        }
    }

    /// Takes ownership of the child's `stdin` pipe writer if `stdin_piped == true`.
    pub fn take_stdin(&mut self) -> Option<File> {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.take_stdin()
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            None
        }
    }

    /// Takes ownership of the child's `stdout` pipe reader.
    pub fn take_stdout(&mut self) -> Option<File> {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.take_stdout()
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            None
        }
    }

    /// Takes ownership of the child's `stderr` pipe reader.
    pub fn take_stderr(&mut self) -> Option<File> {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.take_stderr()
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            None
        }
    }

    /// Non-blocking check returning `Ok(Some(exit_code))` once the child has exited.
    pub fn try_wait(&mut self) -> Result<Option<i32>, String> {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.try_wait()
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            Ok(Some(-1))
        }
    }

    /// Blocks until the sandboxed child exits and returns its OS exit code.
    pub fn wait_blocking(&mut self) -> Result<i32, String> {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.wait_blocking()
        }
        #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
        {
            Ok(-1)
        }
    }

    /// Terminates the child and its entire descendant process tree immediately.
    pub fn kill_tree(&mut self) {
        #[cfg(any(windows, target_os = "macos", target_os = "linux"))]
        {
            self.inner.kill_tree();
        }
    }
}

/// Probes whether the current OS supports native kernel write-fence sandboxing.
pub fn probe_kernel_support() -> KernelProbe {
    #[cfg(windows)]
    {
        windows::probe()
    }
    #[cfg(target_os = "macos")]
    {
        macos::probe()
    }
    #[cfg(target_os = "linux")]
    {
        linux::probe()
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        KernelProbe {
            supported: false,
            tier: IsolationTier::PolicyOnly,
            detail: format!(
                "no native kernel sandbox backend for OS '{}'",
                std::env::consts::OS
            ),
        }
    }
}

/// RAII guard installing a `SIGTERM` trap before scratch allocation so `Drop` cleanups
/// always execute. Caught handlers reset to `SIG_DFL` automatically in children on `exec`.
pub struct SigtermGuard {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    _inner: unix_signal::UnixSigtermGuard,
}

impl SigtermGuard {
    /// Installs the `SIGTERM` trap guard (no-op on non-Unix platforms).
    pub fn install() -> Self {
        Self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            _inner: unix_signal::UnixSigtermGuard::install(),
        }
    }
}

/// RAII guard ignoring `SIGINT` / Ctrl-C while waiting on an interactive child process.
pub struct SigintIgnoreGuard {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    _inner: unix_signal::UnixSigintIgnoreGuard,
    #[cfg(windows)]
    _inner: windows::CtrlHandlerGuard,
}

impl SigintIgnoreGuard {
    /// Installs the `SIGINT` / Ctrl-C ignore guard (install AFTER spawning the child).
    pub fn install() -> Self {
        Self {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            _inner: unix_signal::UnixSigintIgnoreGuard::install(),
            #[cfg(windows)]
            _inner: windows::CtrlHandlerGuard::install(),
        }
    }
}

/// Returns `true` when `SIGTERM` was received while [`SigtermGuard`] was active.
pub fn sigterm_received() -> bool {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        unix_signal::sigterm_received()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

/// Waits on an interactive `std::process::Child` with `SIGINT` ignored and graceful
/// `SIGTERM` -> 600 ms poll -> `SIGKILL` escalation on Unix.
pub fn wait_interactive_child(child: &mut std::process::Child) -> Result<i32, String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        unix_signal::wait_interactive_child(child)
    }
    #[cfg(windows)]
    {
        windows::wait_interactive_child(child)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let st = child.wait().map_err(|e| e.to_string())?;
        Ok(st.code().unwrap_or(1))
    }
}

/// Returns whether Linux can remount denied paths in an unprivileged user namespace.
///
/// Non-Linux hosts return `true` because they do not use this mount path.
pub fn linux_deny_mounts_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_ns::userns_mounts_available()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Spawns `spec.binary` inside the host OS's native kernel write-fence sandbox.
pub fn spawn(spec: &KernelSandboxSpec) -> Result<KernelChild, SandboxSysError> {
    validate_spec(spec)?;
    #[cfg(windows)]
    {
        windows::spawn(spec).map(|inner| KernelChild { inner })
    }
    #[cfg(target_os = "macos")]
    {
        macos::spawn(spec).map(|inner| KernelChild { inner })
    }
    #[cfg(target_os = "linux")]
    {
        linux::spawn(spec).map(|inner| KernelChild { inner })
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        let _ = spec;
        Err(SandboxSysError::Unsupported(format!(
            "unsupported OS '{}'",
            std::env::consts::OS
        )))
    }
}

/// Strips Windows `\\?\`, `\\.\`, and `\\?\UNC\` verbatim/device prefixes so paths
/// stay compatible with OS APIs and canonical root checks.
pub(crate) fn strip_win_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    let has_dev_pfx = b.len() >= 4
        && matches!(b[0], b'\\' | b'/')
        && matches!(b[1], b'\\' | b'/')
        && matches!(b[2], b'?' | b'.')
        && matches!(b[3], b'\\' | b'/');
    if has_dev_pfx
        && b.len() >= 6
        && b[4].is_ascii_alphabetic()
        && b[5] == b':'
        && (b.len() == 6 || matches!(b[6], b'\\' | b'/'))
    {
        if b.len() == 6 {
            return PathBuf::from(format!("{}\\", &s[4..6]));
        }
        return PathBuf::from(&s[4..]);
    }
    if has_dev_pfx
        && b.len() >= 8
        && s.is_char_boundary(7)
        && s[4..7].eq_ignore_ascii_case("UNC")
        && matches!(b[7], b'\\' | b'/')
    {
        let sep = if b[0] == b'/' { "//" } else { r"\\" };
        return PathBuf::from(format!("{sep}{}", &s[8..]));
    }
    path.to_path_buf()
}

/// Quotes a single argument according to Windows CRT `CommandLineToArgvW` rules.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .bytes()
            .any(|b| matches!(b, b' ' | b'\t' | b'"' | b'\n' | b'\r'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_win_verbatim_handles_verbatim_device_and_unc_prefixes() {
        assert_eq!(
            strip_win_verbatim(Path::new(r"\\?\C:\Windows")),
            PathBuf::from(r"C:\Windows")
        );
        assert_eq!(
            strip_win_verbatim(Path::new(r"\\.\C:\Windows")),
            PathBuf::from(r"C:\Windows")
        );
        assert_eq!(
            strip_win_verbatim(Path::new(r"\\?\C:")),
            PathBuf::from(r"C:\")
        );
        assert_eq!(
            strip_win_verbatim(Path::new(r"\\.\C:")),
            PathBuf::from(r"C:\")
        );
        assert_eq!(
            strip_win_verbatim(Path::new(r"\\?\UNC\server\share\dir")),
            PathBuf::from(r"\\server\share\dir")
        );
        assert_eq!(
            strip_win_verbatim(Path::new("//?/unc/server/share")),
            PathBuf::from("//server/share")
        );
    }

    #[test]
    fn validate_spec_rejects_windows_nt_device_volume_and_admin_shares() {
        let cwd = std::env::temp_dir();
        for bad in [
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
            r"\\.\PhysicalDrive0",
            r"\\.\PIPE\docker_engine",
            r"\\127.0.0.1\c$",
            r"\\localhost\c$",
            r"\\?\UNC\127.0.0.1\c$",
            r"\\?\UNC\localhost\admin$",
            r"//?/GLOBALROOT/Device/HarddiskVolume1",
            r"//./PhysicalDrive0",
            r"//?/UNC/localhost/admin$",
        ] {
            assert!(
                is_forbidden_writable_root(Path::new(bad)),
                "is_forbidden_writable_root must reject '{bad}'"
            );
            let spec = KernelSandboxSpec {
                binary: PathBuf::from("echo"),
                args: vec![],
                cwd: cwd.clone(),
                env_pairs: vec![],
                writable_paths: vec![PathBuf::from(bad)],
                denied_write_paths: vec![],
                denied_unlink_paths: vec![],
                denied_read_paths: vec![],
                ephemeral_writable_paths: vec![],
                profile_dir: cwd.clone(),
                stdin_piped: false,
                inherit_stdio: false,
                allow_git_write: false,
            };
            assert!(
                validate_spec(&spec).is_err(),
                "validate_spec must directly reject '{bad}'"
            );
        }
    }
}
