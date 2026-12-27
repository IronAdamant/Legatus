//! Pure-safe macOS Seatbelt SBPL profile renderer for `legatus-sandbox-sys` (zero `unsafe`).

use std::path::{Path, PathBuf};

use crate::policy::has_ascii_control;
use crate::SandboxSysError;

const SEATBELT_SIGILLUM_REGEX: &str = r#"(^|/)\.[sS][iI][gG][iI][lL][lL][uU][mM](/|$)"#;
const SEATBELT_GIT_ALL_REGEX: &str = r#"(^|/)\.[gG][iI][tT](/|$)"#;
const SEATBELT_GIT_EXACT_REGEX: &str = r#"(^|/)\.[gG][iI][tT]$"#;
const SEATBELT_GIT_CHILD_REGEX: &str = r#"(^|/)\.[gG][iI][tT]/"#;
const SEATBELT_GIT_GUARDED_REGEX: &str = r#"(^|/)\.[gG][iI][tT]/([^/]+/)*([hH][oO][oO][kK][sS]|[cC][oO][nN][fF][iI][gG](\.[wW][oO][rR][kK][tT][rR][eE][eE])?)(/|$)"#;
const SEATBELT_GIT_REFS_EXEMPT_REGEX: &str =
    r#"(^|/)\.[gG][iI][tT]/([lL][oO][gG][sS]/)?[rR][eE][fF][sS]/"#;
const SEATBELT_GIT_MODULES_REGEX: &str = r#"(^|/)\.[gG][iI][tT]/[mM][oO][dD][uU][lL][eE][sS](/|$)"#;
const SEATBELT_GIT_DIR_CREATE_EXEMPT_REGEX: &str = r#"(^|/)\.[gG][iI][tT]/([oO][bB][jJ][eE][cC][tT][sS]|[rR][eE][fF][sS]|[lL][oO][gG][sS]|[wW][oO][rR][kK][tT][rR][eE][eE][sS]|[rR][eE][bB][aA][sS][eE]-([mM][eE][rR][gG][eE]|[aA][pP][pP][lL][yY])|[sS][eE][qQ][uU][eE][nN][cC][eE][rR]|[iI][nN][fF][oO]|[rR][rR]-[cC][aA][cC][hH][eE])(/|$)"#;
const SEATBELT_GIT_DIR_UNLINK_EXEMPT_REGEX: &str = r#"(^|/)\.[gG][iI][tT]/([wW][oO][rR][kK][tT][rR][eE][eE][sS]/[^/]+|[rR][eE][bB][aA][sS][eE]-([mM][eE][rR][gG][eE]|[aA][pP][pP][lL][yY])|[sS][eE][qQ][uU][eE][nN][cC][eE][rR])(/|$)"#;
const SEATBELT_GATE_WAIVERS_REGEX: &str =
    r#"(^|/)_[hH][aA][rR][nN][eE][sS][sS]/[gG][aA][tT][eE]/[wW][aA][iI][vV][eE][rR][sS](/|$)"#;
const SEATBELT_HARNESS_ANCESTOR_REGEX: &str =
    r#"(^|/)_[hH][aA][rR][nN][eE][sS][sS](/[gG][aA][tT][eE])?$"#;
const SEATBELT_HARNESS_ALL_REGEX: &str = r#"(^|/)_[hH][aA][rR][nN][eE][sS][sS](/|$)"#;

/// Builds a hardened macOS Seatbelt SBPL write-fence + secret read/write-deny +
/// unlink-deny + IPC-pivot/launchd/clipboard/SecurityServer + default-deny Unix-socket
/// profile (exposed for cross-OS unit testing).
pub fn render_seatbelt_profile(
    writable_paths: &[(PathBuf, bool)],
    denied_write_paths: &[PathBuf],
    denied_unlink_paths: &[PathBuf],
    denied_read_paths: &[PathBuf],
    ephemeral_socket_dirs: &[PathBuf],
    allow_git_write: bool,
) -> Result<String, SandboxSysError> {
    let mut out = String::from(
        "(version 1)\n\
(allow default)\n\
(deny appleevent-send)\n\
(deny lsopen)\n\
(deny job-creation)\n\
(deny process-exec (literal \"/bin/launchctl\"))\n\
(deny mach-lookup\n\
  (global-name \"com.apple.pasteboard.1\")\n\
  (global-name \"com.apple.SecurityServer\")\n\
  (global-name \"com.apple.secd\")\n\
  (global-name \"com.apple.securityd.xpc\")\n\
)\n\
(deny network-outbound (remote unix-socket))\n\
(allow network-outbound\n\
  (remote unix-socket (literal \"/private/var/run/mDNSResponder\"))\n\
  (remote unix-socket (literal \"/var/run/mDNSResponder\"))\n\
  (remote unix-socket (literal \"/private/var/run/syslog\"))\n\
  (remote unix-socket (literal \"/var/run/syslog\"))\n",
    );
    let mut emitted_sock_dirs: Vec<String> = Vec::new();
    for dir in ephemeral_socket_dirs {
        let escaped = escape_sbpl_path(dir)?;
        if !emitted_sock_dirs.contains(&escaped) {
            out.push_str(&format!("  (remote unix-socket (subpath \"{escaped}\"))\n"));
            emitted_sock_dirs.push(escaped.clone());
        }
        if let Some(alias) = escaped
            .strip_prefix("/private")
            .filter(|s| s.starts_with("/tmp/") || s.starts_with("/var/"))
        {
            if !emitted_sock_dirs.iter().any(|p| p == alias) {
                out.push_str(&format!("  (remote unix-socket (subpath \"{alias}\"))\n"));
                emitted_sock_dirs.push(alias.to_string());
            }
        }
    }
    out.push_str(
        ")\n\
(deny file-write*)\n\
(allow file-write*\n\
  (literal \"/dev/null\")\n\
  (literal \"/dev/tty\")\n\
  (literal \"/dev/dtracehelper\")\n\
  (literal \"/dev/ptmx\")\n\
  (regex #\"^/dev/ttys[0-9]+$\")\n",
    );
    for (path, is_dir) in writable_paths {
        let escaped = escape_sbpl_path(path)?;
        let kind = if *is_dir { "subpath" } else { "literal" };
        out.push_str(&format!("  ({kind} \"{escaped}\")\n"));
    }
    out.push_str(")\n");

    // Seatbelt last-match-wins: recursive `.sigillum` / `.git` / gate-waiver regexes +
    // explicit denied write paths + credential read-denied paths (also write-denied).
    out.push_str("(deny file-write*\n");
    out.push_str(&format!("  (regex #\"{SEATBELT_SIGILLUM_REGEX}\")\n"));
    out.push_str(&format!("  (regex #\"{SEATBELT_GATE_WAIVERS_REGEX}\")\n"));
    if allow_git_write {
        out.push_str(&format!(
            "  (require-all\n\
               (regex #\"{SEATBELT_GIT_GUARDED_REGEX}\")\n\
               (require-not (regex #\"{SEATBELT_GIT_REFS_EXEMPT_REGEX}\")))\n"
        ));
        out.push_str(&format!("  (regex #\"{SEATBELT_GIT_MODULES_REGEX}\")\n"));
    } else {
        out.push_str(&format!("  (regex #\"{SEATBELT_GIT_ALL_REGEX}\")\n"));
    }
    let mut emitted_write_denies: Vec<String> = Vec::new();
    for path in denied_write_paths.iter().chain(denied_read_paths.iter()) {
        let escaped = escape_sbpl_path(path)?;
        if !emitted_write_denies.contains(&escaped) {
            out.push_str(&format!("  (subpath \"{escaped}\")\n"));
            emitted_write_denies.push(escaped);
        }
    }
    out.push_str(")\n");

    // Lock `_harness` / `_harness/gate` against ancestor-rename & symlink smuggling
    // while keeping `_harness/gate/verdicts/` regular-file writes/renames permitted.
    out.push_str(&format!(
        "(deny file-write-create\n\
           (require-all (vnode-type SYMLINK) (regex #\"{SEATBELT_HARNESS_ALL_REGEX}\"))\n\
         )\n\
         (deny file-write-unlink\n\
           (regex #\"{SEATBELT_HARNESS_ANCESTOR_REGEX}\")\n\
           (require-all (vnode-type DIRECTORY) (regex #\"{SEATBELT_HARNESS_ALL_REGEX}\"))\n\
         )\n"
    ));

    if allow_git_write {
        // Under `--allow-git-write`, block `.git` directory/symlink creation & unlink and
        // arbitrary staging directory creation/rename inside `.git/`, while preserving
        // regular-file `<wt>/.git` worktree pointers and `git worktree add/remove`.
        out.push_str(&format!(
            "(deny file-write-create\n\
               (require-all (vnode-type DIRECTORY) (regex #\"{SEATBELT_GIT_EXACT_REGEX}\"))\n\
               (require-all (vnode-type SYMLINK) (regex #\"{SEATBELT_GIT_ALL_REGEX}\"))\n\
               (require-all\n\
                 (vnode-type DIRECTORY)\n\
                 (regex #\"{SEATBELT_GIT_CHILD_REGEX}\")\n\
                 (require-not (regex #\"{SEATBELT_GIT_DIR_CREATE_EXEMPT_REGEX}\")))\n\
             )\n\
             (deny file-write-unlink\n\
               (require-all (vnode-type DIRECTORY) (regex #\"{SEATBELT_GIT_EXACT_REGEX}\"))\n\
               (require-all (vnode-type SYMLINK) (regex #\"{SEATBELT_GIT_ALL_REGEX}\"))\n\
               (require-all\n\
                 (vnode-type DIRECTORY)\n\
                 (regex #\"{SEATBELT_GIT_CHILD_REGEX}\")\n\
                 (require-not (regex #\"{SEATBELT_GIT_DIR_UNLINK_EXEMPT_REGEX}\")))\n\
             )\n"
        ));
    }
    if !denied_unlink_paths.is_empty() {
        out.push_str("(deny file-write-unlink\n");
        let mut emitted_unlink_denies: Vec<String> = Vec::new();
        for path in denied_unlink_paths {
            let escaped = escape_sbpl_path(path)?;
            if !emitted_unlink_denies.contains(&escaped) {
                out.push_str(&format!("  (literal \"{escaped}\")\n"));
                emitted_unlink_denies.push(escaped);
            }
        }
        out.push_str(")\n");
    }

    if !denied_read_paths.is_empty() {
        out.push_str("(deny file-read*\n");
        let mut emitted_read_denies: Vec<String> = Vec::new();
        for path in denied_read_paths {
            let escaped = escape_sbpl_path(path)?;
            if !emitted_read_denies.contains(&escaped) {
                out.push_str(&format!("  (subpath \"{escaped}\")\n"));
                emitted_read_denies.push(escaped);
            }
        }
        out.push_str(")\n");
    }
    Ok(out)
}

fn escape_sbpl_path(path: &Path) -> Result<String, SandboxSysError> {
    let raw = path.to_string_lossy();
    if has_ascii_control(&raw) {
        return Err(SandboxSysError::InvalidSpec(format!(
            "control char forbidden in SBPL path '{}'",
            path.display()
        )));
    }
    Ok(raw.replace('\\', "\\\\").replace('"', "\\\""))
}
