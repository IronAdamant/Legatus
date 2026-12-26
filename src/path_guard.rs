//! Shared host-path and relative `write_set` safety validator (`PathGuard`).
//!
//! First principles: centralises Windows device-prefix detection (`\\?\`, `\\.\`,
//! `//?/`, `//./`, `\??\`), reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`,
//! `COM1..9`, `LPT1..9`, `CONIN$`, `CONOUT$`, `CLOCK$`), NTFS ADS checks, NTFS
//! trailing dot/space alias normalization for `.git` and `.sigillum` internals,
//! and symlink/reparse-point refusal so `ledger`, `envelope`, `cli`, and `worktree`
//! enforce one uniform fail-closed path policy.

use std::fs;
use std::path::{Component, Path};

use crate::velum::root::{has_ntfs_ads, strip_verbatim_prefix};

/// Shared namespace type for Legatus path-safety guards.
pub struct PathGuard;

impl PathGuard {
    /// Validates a user-supplied input file path (`--file`, `--prompt-file`) against
    /// Windows device paths/prefixes, reserved DOS device names, and NTFS ADS before
    /// any filesystem read so console devices like `CON` or `CONIN$` can never hang.
    pub fn validate_input_file_path(path: &Path, label: &str) -> Result<(), String> {
        validate_input_file_path(path, label)
    }

    /// Validates a ledger or Vigil output file path (`LEGATUS_RUNS_FILE`,
    /// `VIGIL_GROUPS_FILE`), refusing `.git`/`.sigillum` internals (including NTFS
    /// trailing-dot/space aliases), Windows device prefixes/names, ADS, and symlinks.
    pub fn validate_ledger_path(path: &Path, label: &str) -> Result<(), String> {
        validate_ledger_path(path, label)
    }

    /// Validates a repo-relative `write_set` entry against traversal, absolute/drive
    /// paths, Windows device prefixes/names, ADS, and `.git`/`.sigillum` internals.
    pub fn validate_relative_write_set_path(entry: &str) -> Result<(), String> {
        validate_relative_write_set_path(entry)
    }
}

/// Returns `true` when `raw` starts with a Windows verbatim or device namespace prefix
/// (`\\?\`, `\\.\`, `//?/`, `//./`, `\??\`, `/??/`).
pub fn has_windows_device_prefix(raw: &str) -> bool {
    let b = raw.as_bytes();
    let match_ns = |bs: &[u8; 3], fs: &[u8; 3]| {
        b.len() >= 3
            && (&b[..3] == bs || &b[..3] == fs)
            && (b.len() == 3 || b[3] == b'\\' || b[3] == b'/')
    };
    match_ns(br"\\?", b"//?")
        || match_ns(br"\\.", b"//.")
        || (b.len() >= 4 && (&b[..4] == br"\??\" || &b[..4] == b"/??/"))
}

/// Returns `Some(".git" | ".sigillum")` when `seg` targets a protected internal directory
/// after stripping ADS suffixes and NTFS trailing ASCII spaces/dots (case-insensitive).
pub fn forbidden_internal_dir(seg: &str) -> Option<&'static str> {
    let base = seg
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    if base.eq_ignore_ascii_case(".git") {
        Some(".git")
    } else if base.eq_ignore_ascii_case(".sigillum") {
        Some(".sigillum")
    } else {
        None
    }
}

/// Returns `true` when `seg` matches a Windows reserved DOS device name (`CON`, `PRN`,
/// `AUX`, `NUL`, `COM1..9`, `LPT1..9`, `CONIN$`, `CONOUT$`, `CLOCK$`), with or without
/// extensions, ADS suffixes, or trailing dots/spaces.
pub fn is_reserved_dos_device_segment(seg: &str) -> bool {
    let trimmed = seg
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ');
    let b = stem.as_bytes();
    (b.len() == 3
        && ["CON", "PRN", "AUX", "NUL"]
            .iter()
            .any(|d| stem.eq_ignore_ascii_case(d)))
        || (b.len() == 4
            && (b[..3].eq_ignore_ascii_case(b"COM") || b[..3].eq_ignore_ascii_case(b"LPT"))
            && matches!(b[3], b'1'..=b'9'))
        || ["CONIN$", "CONOUT$", "CLOCK$"]
            .iter()
            .any(|d| stem.eq_ignore_ascii_case(d))
}

pub(crate) fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Reads a regular, non-symlink file up to `max_bytes` bytes (rejecting FIFOs,
/// sockets, devices, directories, symlinks, and oversized inputs).
pub fn read_regular_file_bounded(
    path: &Path,
    label: &str,
    max_bytes: u64,
) -> Result<String, String> {
    use std::io::Read;
    validate_input_file_path(path, label)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed inspecting {label} '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) {
        return Err(format!(
            "refusing symlink/reparse {label} '{}'",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing non-regular {label} '{}'",
            path.display()
        ));
    }
    let f = fs::File::open(path)
        .map_err(|e| format!("failed opening {label} '{}': {e}", path.display()))?;
    let mut buf = Vec::new();
    f.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading {label} '{}': {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "{label} '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    String::from_utf8(buf)
        .map_err(|e| format!("{label} '{}' is not valid UTF-8: {e}", path.display()))
}

/// Validates a host input file path before opening/reading so device paths cannot hang.
pub fn validate_input_file_path(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.contains('\0') {
        return Err(format!("{label} path cannot be empty or contain NUL"));
    }
    if has_windows_device_prefix(&raw) {
        return Err(format!(
            "refusing Windows device prefix in {label} path '{raw}'"
        ));
    }
    if has_ntfs_ads(path) {
        return Err(format!(
            "refusing NTFS alternate data stream in {label} path '{raw}'"
        ));
    }
    for seg in raw.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if is_reserved_dos_device_segment(seg) {
            return Err(format!(
                "refusing Windows reserved DOS device name '{seg}' in {label} path '{raw}'"
            ));
        }
    }
    for comp in path.components() {
        if let Component::Normal(s) = comp {
            let seg = s.to_string_lossy();
            if is_reserved_dos_device_segment(&seg) {
                return Err(format!(
                    "refusing Windows reserved DOS device name '{seg}' in {label} path '{raw}'"
                ));
            }
        }
    }
    Ok(())
}

/// Validates a ledger or Vigil file/directory path against `.git`/`.sigillum`
/// internals, Windows device paths/prefixes, drive-relative paths (`C:foo`),
/// ADS, and symlink/junction redirection.
pub fn validate_ledger_path(path: &Path, label: &str) -> Result<(), String> {
    validate_input_file_path(path, label)?;
    let raw = path.to_string_lossy();
    let rb = raw.as_bytes();
    if rb.len() >= 2
        && rb[0].is_ascii_alphabetic()
        && rb[1] == b':'
        && !matches!(rb.get(2), Some(b'\\' | b'/'))
    {
        return Err(format!(
            "refusing Windows drive-relative {label} path '{raw}'"
        ));
    }
    for seg in raw.split(['/', '\\']) {
        if let Some(dir) = forbidden_internal_dir(seg) {
            return Err(format!(
                "refusing {label} path targeting {dir} internals: '{raw}'"
            ));
        }
    }
    for comp in path.components() {
        if let Component::Normal(s) = comp {
            let seg = s.to_string_lossy();
            if let Some(dir) = forbidden_internal_dir(&seg) {
                return Err(format!(
                    "refusing {label} path targeting {dir} internals: '{raw}'"
                ));
            }
        }
    }
    let mut checked_canon = false;
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() || anc.parent().is_none() {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(anc.to_str(), Some("/var" | "/tmp" | "/etc")) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(anc) else {
            continue;
        };
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            return Err(format!(
                "refusing symlink/reparse ancestor '{}' for {label}: '{raw}'",
                anc.display()
            ));
        }
        if anc == path && !meta.file_type().is_file() && !meta.is_dir() {
            return Err(format!(
                "refusing non-regular {label} path '{raw}'"
            ));
        }
        if !checked_canon {
            checked_canon = true;
            if let Ok(canon_anc) = fs::canonicalize(anc).map(|p| strip_verbatim_prefix(&p)) {
                for comp in canon_anc.components() {
                    if let Component::Normal(s) = comp {
                        let seg = s.to_string_lossy();
                        if let Some(dir) = forbidden_internal_dir(&seg) {
                            return Err(format!(
                                "refusing {label} canonical path inside {dir} internals: '{}'",
                                canon_anc.display()
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Validates a repo-relative `write_set` entry against traversal, absolute/drive paths,
/// Windows device prefixes/names, ADS (`:`), and `.git`/`.sigillum` internals.
pub fn validate_relative_write_set_path(entry: &str) -> Result<(), String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("write_set path cannot be empty or contain NUL".to_string());
    }
    if has_windows_device_prefix(trimmed) {
        return Err(format!(
            "refusing Windows device prefix in write_set path '{trimmed}'"
        ));
    }
    if trimmed.contains(':') {
        return Err(format!(
            "refusing drive or NTFS ADS colon in repo-relative write_set path '{trimmed}'"
        ));
    }
    let norm = trimmed.replace('\\', "/");
    if norm.starts_with('/') {
        return Err(format!(
            "write_set path '{trimmed}' must be repo-relative without leading slash"
        ));
    }
    for seg in norm.split('/') {
        if seg == ".." {
            return Err(format!(
                "write_set path '{trimmed}' must be repo-relative without '..'"
            ));
        }
        if seg.is_empty() || seg == "." {
            continue;
        }
        if let Some(dir) = forbidden_internal_dir(seg) {
            return Err(format!(
                "refusing write_set path inside {dir} internals: '{trimmed}'"
            ));
        }
        if is_reserved_dos_device_segment(seg) {
            return Err(format!(
                "refusing Windows reserved DOS device name '{seg}' in write_set path '{trimmed}'"
            ));
        }
    }
    Ok(())
}
