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
use std::fs::{self, File};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
mod windows_abi;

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

/// Validates that no writable path targets `$HOME`, a filesystem root, or contains NUL bytes.
pub fn validate_spec(spec: &KernelSandboxSpec) -> Result<(), SandboxSysError> {
    let bin_s = spec.binary.to_string_lossy();
    if bin_s.trim().is_empty() || bin_s.contains('\0') {
        return Err(SandboxSysError::InvalidSpec(
            "binary path is empty or contains NUL".into(),
        ));
    }
    if !spec.cwd.is_dir() {
        return Err(SandboxSysError::InvalidSpec(format!(
            "cwd does not exist or is not a directory: '{}'",
            spec.cwd.display()
        )));
    }
    for p in &spec.writable_paths {
        let raw = p.to_string_lossy();
        if raw.trim().is_empty() || raw.contains('\0') {
            return Err(SandboxSysError::InvalidSpec(
                "writable path is empty or contains NUL".into(),
            ));
        }
        let canon = fs::canonicalize(p)
            .map(|c| strip_win_verbatim(&c))
            .unwrap_or_else(|_| strip_win_verbatim(p));
        if is_forbidden_writable_root(&canon) {
            return Err(SandboxSysError::InvalidSpec(format!(
                "refusing broad/system root as kernel-writable path: '{}'",
                canon.display()
            )));
        }
    }
    Ok(())
}

/// Strips Windows `\\?\` verbatim prefixes so paths stay compatible with OS APIs.
pub(crate) fn strip_win_verbatim(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    let b = s.as_bytes();
    if b.len() >= 6
        && (&b[..4] == br"\\?\" || &b[..4] == b"//?/")
        && b[4].is_ascii_alphabetic()
        && b[5] == b':'
        && (b.len() == 6 || matches!(b[6], b'\\' | b'/'))
    {
        if b.len() == 6 {
            PathBuf::from(format!("{}\\", &s[4..6]))
        } else {
            PathBuf::from(&s[4..])
        }
    } else {
        path.to_path_buf()
    }
}

fn is_forbidden_writable_root(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('\\', "/");
    let trim = norm.trim_end_matches('/');
    if trim.is_empty() || trim == "/" {
        return true;
    }
    let b = trim.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return true;
    }
    let lo = trim.to_ascii_lowercase();
    if matches!(
        lo.as_str(),
        "/etc"
            | "/private"
            | "/private/etc"
            | "/private/var"
            | "/var"
            | "/usr"
            | "/bin"
            | "/sbin"
            | "/lib"
            | "/lib64"
            | "/system"
            | "/library"
            | "/applications"
            | "/users"
            | "/home"
            | "/root"
            | "/var/root"
            | "/private/var/root"
            | "c:/windows"
            | "c:/windows/system32"
    ) {
        return true;
    }
    for key in ["USERPROFILE", "HOME"] {
        if let Some(h) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            let hc = fs::canonicalize(&h)
                .map(|c| strip_win_verbatim(&c))
                .unwrap_or_else(|_| strip_win_verbatim(Path::new(&h)));
            let hn = hc.to_string_lossy().replace('\\', "/");
            let ht = hn.trim_end_matches('/');
            if (cfg!(windows) && trim.eq_ignore_ascii_case(ht)) || trim == ht {
                return true;
            }
        }
    }
    false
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

/// Builds a macOS Seatbelt SBPL write-fence + secret read-deny + IPC-pivot deny profile
/// (exposed for cross-OS unit testing).
pub fn render_seatbelt_profile(
    writable_paths: &[(PathBuf, bool)],
    denied_write_paths: &[PathBuf],
    denied_read_paths: &[PathBuf],
) -> Result<String, SandboxSysError> {
    let mut out = String::from(
        "(version 1)\n(allow default)\n(deny appleevent-send)\n(deny lsopen)\n(deny file-write*)\n(allow file-write*\n  (literal \"/dev/null\")\n  (literal \"/dev/tty\")\n  (literal \"/dev/dtracehelper\")\n  (literal \"/dev/ptmx\")\n  (regex #\"^/dev/ttys[0-9]+$\")\n",
    );
    for (path, is_dir) in writable_paths {
        let escaped = escape_sbpl_path(path)?;
        let kind = if *is_dir { "subpath" } else { "literal" };
        out.push_str(&format!("  ({kind} \"{escaped}\")\n"));
    }
    out.push_str(")\n");
    if !denied_write_paths.is_empty() {
        out.push_str("(deny file-write*\n");
        for path in denied_write_paths {
            let escaped = escape_sbpl_path(path)?;
            out.push_str(&format!("  (subpath \"{escaped}\")\n"));
        }
        out.push_str(")\n");
    }
    if !denied_read_paths.is_empty() {
        out.push_str("(deny file-read*\n");
        for path in denied_read_paths {
            let escaped = escape_sbpl_path(path)?;
            out.push_str(&format!("  (subpath \"{escaped}\")\n"));
        }
        out.push_str(")\n");
    }
    Ok(out)
}

fn escape_sbpl_path(path: &Path) -> Result<String, SandboxSysError> {
    let raw = path.to_string_lossy();
    if raw.contains(['\0', '\n', '\r']) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "control char forbidden in SBPL path '{}'",
            path.display()
        )));
    }
    Ok(raw.replace('\\', "\\\\").replace('"', "\\\""))
}
