//! Pure-safe Windows NT device, volume, and UNC/admin-share path detector
//! for `legatus-sandbox-sys` policy validation (zero `unsafe`).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// Returns `true` when `path` uses a Windows NT object-manager/device/volume
/// namespace (`\??\`, `\\?\GLOBALROOT\`, `\\?\Volume{...}\`, non-drive `\\.\`
/// device paths such as `\\.\PhysicalDrive0` or `\\.\PIPE\...`) or targets a
/// loopback/local UNC host or administrative share (`\\127.0.0.1\c$`,
/// `\\localhost\c$`, `\\?\UNC\127.0.0.1\c$`, `\\?\UNC\localhost\admin$`, etc.).
///
/// Valid verbatim drive paths (`\\?\C:\Users\Alice\myproj`, `\\.\C:\...`) and
/// non-loopback, non-admin UNC shares (`\\fileserver\team\proj`) return `false`
/// so callers still run standard root/OS/sensitive-subdir checks on them.
pub(crate) fn is_windows_nt_device_or_admin_share(path: &Path) -> bool {
    let raw = path.to_string_lossy();
    let b = raw.as_bytes();

    // NT object manager prefix: `\??\...` or `/??/...`
    if b.len() >= 4
        && matches!(b[0], b'\\' | b'/')
        && b[1] == b'?'
        && b[2] == b'?'
        && matches!(b[3], b'\\' | b'/')
    {
        return true;
    }

    // Win32 verbatim/device namespaces: `\\?\...`, `\\.\...`, `//?/...`, `//./...`
    if b.len() >= 3
        && matches!(b[0], b'\\' | b'/')
        && matches!(b[1], b'\\' | b'/')
        && matches!(b[2], b'?' | b'.')
        && (b.len() == 3 || matches!(b[3], b'\\' | b'/'))
    {
        if b.len() < 5 {
            return true;
        }
        let rest = &raw[4..];
        let rb = rest.as_bytes();
        let is_drive = rb.len() >= 2
            && rb[0].is_ascii_alphabetic()
            && rb[1] == b':'
            && (rb.len() == 2 || matches!(rb[2], b'\\' | b'/'));
        if is_drive {
            return false;
        }
        if rb.len() >= 4
            && rest.is_char_boundary(3)
            && rest[..3].eq_ignore_ascii_case("UNC")
            && matches!(rb[3], b'\\' | b'/')
        {
            return is_forbidden_unc_tail(&rest[4..], true);
        }
        // Reject `\\?\GLOBALROOT\...`, `\\?\Volume{...}\`, `\\.\PhysicalDrive0`,
        // `\\.\PIPE\...`, `\\?\Device\...`, etc.
        return true;
    }

    // Standard UNC path `\\host\share` (or forward-slash `//host/share`).
    if b.len() >= 2 && ((b[0] == b'\\' && b[1] == b'\\') || (b[0] == b'/' && b[1] == b'/')) {
        let require_share = b[0] == b'\\';
        return is_forbidden_unc_tail(&raw[2..], require_share);
    }

    false
}

fn is_forbidden_unc_tail(tail: &str, require_share: bool) -> bool {
    let trimmed = tail.trim_start_matches(['\\', '/']);
    if trimmed.is_empty() {
        return require_share;
    }
    let mut parts = trimmed.split(['\\', '/']);
    let host = parts.next().unwrap_or("");
    let share = parts.next().unwrap_or("");
    if host.is_empty() {
        return true;
    }
    if is_loopback_or_local_host(host) {
        return true;
    }
    if share.is_empty() {
        return require_share;
    }
    is_windows_admin_share(share)
}

fn is_loopback_or_local_host(host: &str) -> bool {
    let lo = host.trim().to_ascii_lowercase();
    if matches!(
        lo.as_str(),
        "." | "localhost"
            | "localhost."
            | "localhost.localdomain"
            | "0.0.0.0"
            | "::1"
            | "[::1]"
            | "::"
            | "[::]"
            | "--1.ipv6-literal.net"
            | "0--1.ipv6-literal.net"
            | "127.1"
    ) {
        return true;
    }
    if lo.starts_with("127.") && lo.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        return true;
    }
    if let Ok(ip) = lo.parse::<Ipv4Addr>() {
        if ip.is_loopback() || ip.is_unspecified() {
            return true;
        }
    }
    let bare_v6 = lo.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare_v6.parse::<Ipv6Addr>() {
        if ip.is_loopback() || ip.is_unspecified() {
            return true;
        }
    }
    false
}

fn is_windows_admin_share(share: &str) -> bool {
    let base = share
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches([' ', '.']);
    let b = base.as_bytes();
    (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b'$')
        || base.eq_ignore_ascii_case("admin$")
        || base.eq_ignore_ascii_case("ipc$")
        || base.eq_ignore_ascii_case("print$")
}

/// Returns `true` when `candidate` equals or lies beneath any path in `roots`
/// using Windows case-insensitive, slash-normalized path boundary matching.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn is_under_any_win_path(candidate: &Path, roots: &[PathBuf]) -> bool {
    let c = candidate
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let c_trim = c.trim_end_matches('\\');
    roots.iter().any(|r| {
        let rs = r.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
        let r_trim = rs.trim_end_matches('\\');
        !r_trim.is_empty()
            && (c_trim == r_trim
                || (c_trim.len() > r_trim.len()
                    && c_trim.starts_with(r_trim)
                    && c_trim.as_bytes()[r_trim.len()] == b'\\'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_globalroot_volume_non_drive_devices_and_admin_shares() {
        for bad in [
            r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows",
            r"//?/globalroot/Device/HarddiskVolume1",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Users\Alice\proj",
            r"\\.\PhysicalDrive0",
            r"\\.\PIPE\docker_engine",
            r"//./pipe/openssh-ssh-agent",
            r"\??\C:\Windows",
            r"/??/C:/Users/Alice/proj",
            r"\\127.0.0.1\c$",
            r"\\127.0.0.1\c$\Users\Alice\proj",
            r"\\localhost\c$",
            r"\\localhost\admin$",
            r"\\localhost\share\proj",
            r"\\?\UNC\127.0.0.1\c$",
            r"\\?\UNC\localhost\admin$",
            r"//?/UNC/127.0.0.1/c$",
            r"//?/UNC/localhost/ADMIN$",
            r"\\[::1]\c$",
            r"\\--1.ipv6-literal.net\c$",
            r"\\fileserver\c$",
            r"\\fileserver\ADMIN$",
            r"\\fileserver\IPC$",
        ] {
            assert!(
                is_windows_nt_device_or_admin_share(Path::new(bad)),
                "must reject Windows NT device/volume/admin-share path '{bad}'"
            );
        }
    }

    #[test]
    fn allows_verbatim_drive_paths_normal_unc_and_unix_paths() {
        for ok in [
            r"\\?\C:\Users\Alice\myproj",
            r"\\.\C:\Users\Alice\myproj",
            r"C:\Users\Alice\myproj",
            r"\\fileserver\team\proj",
            r"\\?\UNC\fileserver\team\proj",
            "/Users/Alice/myproj",
            "//Users/Alice/myproj",
        ] {
            assert!(
                !is_windows_nt_device_or_admin_share(Path::new(ok)),
                "should not falsely reject '{ok}'"
            );
        }
    }

    #[test]
    fn windows_denied_sacl_filter_skips_unrelated_sibling_repos() {
        let roots = vec![PathBuf::from(r"D:\Coding Projects\Legatus")];
        assert!(is_under_any_win_path(
            Path::new(r"d:/coding projects/legatus/.git"),
            &roots
        ));
        assert!(is_under_any_win_path(
            Path::new(r"D:\Coding Projects\Legatus"),
            &roots
        ));
        assert!(!is_under_any_win_path(
            Path::new(r"D:\Coding Projects\Legatus-other\.git"),
            &roots
        ));
        assert!(!is_under_any_win_path(
            Path::new(r"D:\Coding Projects\Adsertio\.git"),
            &roots
        ));
    }
}
