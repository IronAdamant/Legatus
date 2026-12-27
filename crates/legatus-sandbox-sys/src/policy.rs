//! Pure-safe policy validation and macOS Seatbelt SBPL profile renderer
//! for `legatus-sandbox-sys` (zero `unsafe`).

use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::{strip_win_verbatim, KernelSandboxSpec, SandboxSysError};

/// Validates that no path contains ASCII control characters or unresolved `..`
/// traversal and no writable path targets `$HOME`, a filesystem root, an OS
/// system directory, or sensitive user subdirs (checking both raw and canonical paths).
pub fn validate_spec(spec: &KernelSandboxSpec) -> Result<(), SandboxSysError> {
    check_path_clean(&spec.binary, "binary")?;
    check_path_clean(&spec.cwd, "cwd")?;
    if !spec.cwd.is_dir() {
        return Err(SandboxSysError::InvalidSpec(format!(
            "cwd does not exist or is not a directory: '{}'",
            spec.cwd.display()
        )));
    }
    for p in &spec.writable_paths {
        check_path_clean(p, "writable")?;
        validate_writable_path(p)?;
    }
    for p in &spec.denied_write_paths {
        check_path_clean(p, "denied_write")?;
    }
    for p in &spec.denied_unlink_paths {
        check_path_clean(p, "denied_unlink")?;
    }
    for p in &spec.denied_read_paths {
        check_path_clean(p, "denied_read")?;
    }
    for p in &spec.ephemeral_writable_paths {
        check_path_clean(p, "ephemeral_writable")?;
    }
    Ok(())
}

fn validate_writable_path(p: &Path) -> Result<(), SandboxSysError> {
    if is_forbidden_writable_root(p) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "refusing broad/system/sensitive/device root as kernel-writable path: '{}'",
            p.display()
        )));
    }
    let stripped = strip_win_verbatim(p);
    if has_parent_dir_through_symlink(&stripped) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "refusing parent-dir traversal through symlink in kernel-writable path: '{}'",
            p.display()
        )));
    }
    let raw_clean = lexically_clean(&stripped);
    if has_parent_dir(&raw_clean) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "refusing unresolved '..' component in kernel-writable path: '{}'",
            p.display()
        )));
    }
    if is_forbidden_writable_root(&raw_clean) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "refusing broad/system/sensitive root as kernel-writable path: '{}'",
            raw_clean.display()
        )));
    }
    let canon = lexically_clean(&strip_win_verbatim(&canonicalize_best_effort(&stripped)));
    if has_parent_dir(&canon) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "refusing unresolved '..' in canonical kernel-writable path: '{}'",
            canon.display()
        )));
    }
    if is_forbidden_writable_root(&canon) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "refusing broad/system/sensitive root as kernel-writable path: '{}'",
            canon.display()
        )));
    }
    Ok(())
}

fn has_parent_dir(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

fn has_parent_dir_through_symlink(path: &Path) -> bool {
    if !has_parent_dir(path) {
        return false;
    }
    let mut cur = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
                    return true;
                }
                cur.push("..");
            }
            other => {
                cur.push(other.as_os_str());
                if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
                    return true;
                }
            }
        }
    }
    false
}

fn check_path_clean(path: &Path, label: &str) -> Result<(), SandboxSysError> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || has_ascii_control(&raw) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "{label} path is empty or contains ASCII control character"
        )));
    }
    Ok(())
}

pub(crate) fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Lexically normalizes `.` and `..` components, saturating `..` at root/prefix
/// while preserving unresolved leading `..` on relative paths.
pub(crate) fn lexically_clean(path: &Path) -> PathBuf {
    let mut prefix: Option<OsString> = None;
    let mut has_root = false;
    let mut parts: Vec<OsString> = Vec::new();
    let mut leading_parents: usize = 0;

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => prefix = Some(p.as_os_str().to_os_string()),
            Component::RootDir => {
                has_root = true;
                parts.clear();
                leading_parents = 0;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !parts.is_empty() {
                    parts.pop();
                } else if !has_root {
                    leading_parents += 1;
                }
            }
            Component::Normal(seg) => parts.push(seg.to_os_string()),
        }
    }

    let mut out = PathBuf::new();
    if let Some(pfx) = prefix {
        out.push(pfx);
    }
    if has_root {
        out.push(std::path::MAIN_SEPARATOR_STR);
    }
    for _ in 0..leading_parents {
        out.push("..");
    }
    for seg in parts {
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Canonicalizes `path` if it exists; otherwise lexically cleans it, canonicalizes
/// its deepest existing ancestor, re-appends non-existent components, and cleans again.
pub(crate) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return lexically_clean(&c);
    }
    let cleaned = lexically_clean(path);
    if let Ok(c) = fs::canonicalize(&cleaned) {
        return lexically_clean(&c);
    }
    let mut tail = Vec::new();
    let mut cur = cleaned.as_path();
    while let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
        tail.push(name.to_os_string());
        if !parent.as_os_str().is_empty() {
            if let Ok(mut base) = fs::canonicalize(parent) {
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                return lexically_clean(&base);
            }
        }
        cur = parent;
    }
    cleaned
}

/// Canonicalizes ancestor directories of `path` while preserving the final leaf component
/// (so symlink entries themselves remain addressable alongside their resolved target).
#[cfg(target_os = "macos")]
pub(crate) fn canonicalize_parent_preserve_leaf(path: &Path) -> PathBuf {
    let cleaned = lexically_clean(path);
    if let (Some(parent), Some(name)) = (cleaned.parent(), cleaned.file_name()) {
        if !parent.as_os_str().is_empty() {
            return canonicalize_best_effort(parent).join(name);
        }
    }
    cleaned
}

/// Collapses slash-separated `.` and `..` on a normalized string (handles Windows `\`
/// paths consistently even when unit-tested on Unix hosts).
fn collapse_slash_dots(norm: &str) -> String {
    let b = norm.as_bytes();
    let (prefix, rest, anchored) = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let after = &norm[2..];
        let rooted = after.starts_with('/');
        (&norm[..2], after.trim_start_matches('/'), rooted)
    } else if norm.starts_with('/') {
        ("", norm.trim_start_matches('/'), true)
    } else {
        ("", norm, false)
    };
    let mut stack: Vec<&str> = Vec::new();
    let mut leading_up = 0usize;
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() {
                    stack.pop();
                } else if !anchored {
                    leading_up += 1;
                }
            }
            other => stack.push(other),
        }
    }
    let mut out = String::from(prefix);
    if anchored {
        out.push('/');
    }
    for i in 0..leading_up {
        if (i > 0 || anchored) && !out.ends_with('/') {
            out.push('/');
        }
        out.push_str("..");
    }
    for seg in stack {
        if !out.is_empty() && !out.ends_with('/') && !out.ends_with(':') {
            out.push('/');
        }
        out.push_str(seg);
    }
    out
}

/// Returns `true` when `path` targets a filesystem root, OS system directory (or subpath),
/// user home root (live `$HOME`/`USERPROFILE` or structural `/Users/<u|home/u|C:/Users/u>`),
/// or a sensitive user subdirectory/persistence file.
pub fn is_forbidden_writable_root(path: &Path) -> bool {
    if crate::policy_win::is_windows_nt_device_or_admin_share(path) {
        return true;
    }
    let stripped = strip_win_verbatim(path);
    let mut norm = stripped.to_string_lossy().replace('\\', "/");
    while norm.contains("//") {
        norm = norm.replace("//", "/");
    }
    norm = collapse_slash_dots(&norm);
    let mut trim = norm.trim_end_matches('/');
    // Strip macOS APFS data-volume firmlink prefix `/System/Volumes/Data` (case-insensitive).
    if trim.eq_ignore_ascii_case("/system/volumes/data") {
        return true;
    }
    if trim.len() > 20
        && trim.is_char_boundary(20)
        && trim[..20].eq_ignore_ascii_case("/system/volumes/data")
        && trim.as_bytes()[20] == b'/'
    {
        trim = &trim[20..];
    }
    if trim.is_empty() || trim == "/" {
        return true;
    }
    let b = trim.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] != b'/')
    {
        return true;
    }

    let lo = trim.to_ascii_lowercase();
    if matches!(
        lo.as_str(),
        "/" | "/private"
            | "/private/var"
            | "/var"
            | "/users"
            | "/home"
            | "/root"
            | "/tmp"
            | "/private/tmp"
            | "/var/tmp"
            | "/private/var/tmp"
            | "/var/folders"
            | "/private/var/folders"
    ) {
        return true;
    }

    const OS_PREFIXES: &[&str] = &[
        "/etc",
        "/private/etc",
        "/private/var/db",
        "/private/var/root",
        "/var/root",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/system",
        "/library",
        "/applications",
        "/dev",
        "c:/windows",
        "c:/program files",
        "c:/program files (x86)",
        "c:/programdata",
    ];
    if OS_PREFIXES.iter().any(|pfx| eq_or_under(&lo, pfx)) {
        return true;
    }

    #[cfg(windows)]
    for key in [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramData",
    ] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            let vp = Path::new(&val);
            for cand in [
                lexically_clean(&strip_win_verbatim(&canonicalize_best_effort(vp))),
                lexically_clean(&strip_win_verbatim(vp)),
            ] {
                let mut n = cand
                    .to_string_lossy()
                    .replace('\\', "/")
                    .to_ascii_lowercase();
                while n.contains("//") {
                    n = n.replace("//", "/");
                }
                let t = n.trim_end_matches('/');
                if !t.is_empty() && t != "/" && eq_or_under(&lo, t) {
                    return true;
                }
            }
        }
    }

    // Structural user home roots + sensitive subdirs EVEN when HOME is unset or empty.
    if let Some((rel, case_insensitive)) = split_structural_home(trim, &lo) {
        if rel.is_empty() || is_sensitive_user_rel(rel, case_insensitive) {
            return true;
        }
    }

    // Live env USERPROFILE / HOME roots + sensitive subdirs.
    let env_ci = cfg!(any(target_os = "macos", windows));
    for key in ["USERPROFILE", "HOME"] {
        if let Some(h) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            let hc = lexically_clean(&strip_win_verbatim(&canonicalize_best_effort(Path::new(
                &h,
            ))));
            for cand in [hc, lexically_clean(&strip_win_verbatim(Path::new(&h)))] {
                let mut hn = cand.to_string_lossy().replace('\\', "/");
                while hn.contains("//") {
                    hn = hn.replace("//", "/");
                }
                let mut ht = hn.trim_end_matches('/');
                if ht.len() > 20
                    && ht.is_char_boundary(20)
                    && ht[..20].eq_ignore_ascii_case("/system/volumes/data")
                    && ht.as_bytes()[20] == b'/'
                {
                    ht = &ht[20..];
                }
                if ht.is_empty() || ht == "/" {
                    continue;
                }
                if let Some(rel) = strip_home_prefix(trim, ht, env_ci) {
                    if rel.is_empty() || is_sensitive_user_rel(rel, env_ci) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn eq_or_under(path: &str, prefix: &str) -> bool {
    path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.as_bytes()[prefix.len()] == b'/')
}

fn split_structural_home<'a>(trim: &'a str, lo: &str) -> Option<(&'a str, bool)> {
    if lo.starts_with("/users/") {
        return split_single_user_rest(&trim[7..]).map(|rel| (rel, true));
    }
    if lo.starts_with("/home/") {
        return split_single_user_rest(&trim[6..])
            .map(|rel| (rel, cfg!(any(target_os = "macos", windows))));
    }
    let lb = lo.as_bytes();
    if lb.len() > 9 && lb[0].is_ascii_alphabetic() && &lo[1..9] == ":/users/" {
        return split_single_user_rest(&trim[9..]).map(|rel| (rel, true));
    }
    None
}

fn split_single_user_rest(rest: &str) -> Option<&str> {
    if rest.is_empty() {
        return None;
    }
    match rest.find('/') {
        None => Some(""),
        Some(0) => None,
        Some(idx) => Some(&rest[idx + 1..]),
    }
}

fn strip_home_prefix<'a>(path: &'a str, home: &str, case_insensitive: bool) -> Option<&'a str> {
    if path.len() < home.len() || !path.is_char_boundary(home.len()) {
        return None;
    }
    let head = &path[..home.len()];
    let matched = if case_insensitive {
        head.eq_ignore_ascii_case(home)
    } else {
        head == home
    };
    if !matched {
        return None;
    }
    if path.len() == home.len() {
        Some("")
    } else if path.as_bytes()[home.len()] == b'/' {
        Some(&path[home.len() + 1..])
    } else {
        None
    }
}

fn is_sensitive_user_rel(rel: &str, case_insensitive: bool) -> bool {
    let cmp_owned;
    let cmp = if case_insensitive {
        cmp_owned = rel.to_ascii_lowercase();
        cmp_owned.as_str()
    } else {
        rel
    };
    let exact_hit = if case_insensitive {
        matches!(cmp, "library" | ".gemini" | ".mem-harness")
    } else {
        matches!(cmp, "Library" | ".gemini" | ".mem-harness")
    };
    if exact_hit {
        return true;
    }
    const SHARED_PREFIXES: &[&str] = &[
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".gemini/config",
        ".config/sigillum",
        ".mem-harness/bin",
        ".mem-harness/harness.json",
        ".zshrc",
        ".bashrc",
        ".zshenv",
        ".zprofile",
        ".bash_profile",
        ".profile",
        ".gitconfig",
        ".claude/hooks",
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".cargo/bin",
        ".local/bin",
    ];
    if SHARED_PREFIXES.iter().any(|p| eq_or_under(cmp, p)) {
        return true;
    }
    let cased: &[&str] = if case_insensitive {
        &[
            "library/keychains",
            "library/launchagents",
            ".claude/claude.md",
        ]
    } else {
        &[
            "Library/Keychains",
            "Library/LaunchAgents",
            ".claude/CLAUDE.md",
        ]
    };
    cased.iter().any(|p| eq_or_under(cmp, p))
}
