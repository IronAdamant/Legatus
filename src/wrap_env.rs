//! Hardened environment builder and host-path safety helpers for `legatus wrap`
//! (strips host IPC sockets, terminal/WM control handles, D-Bus, dynamic loader
//! overrides, and git hook/config redirect variables across macOS, Linux, and Windows).

use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use legatus_sandbox_sys::IsolationTier;

use crate::path_guard::{
    forbidden_internal_dir, has_windows_device_prefix, is_reserved_dos_device_segment,
};
use crate::velum::root::{has_ntfs_ads, is_windows_drive_relative, strip_verbatim_prefix};

/// Canonicalizes `path` if it exists; otherwise canonicalizes its deepest existing ancestor.
pub(crate) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return strip_verbatim_prefix(&c);
    }
    let mut tail = Vec::new();
    let mut cur = path;
    while let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) {
        tail.push(name.to_os_string());
        if !parent.as_os_str().is_empty() {
            if let Ok(mut base) = fs::canonicalize(parent).map(|p| strip_verbatim_prefix(&p)) {
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                return base;
            }
        }
        cur = parent;
    }
    strip_verbatim_prefix(path)
}

/// Canonicalizes parent directories of `path` while preserving the final leaf name.
pub(crate) fn canonicalize_parent_preserve_leaf(path: &Path) -> PathBuf {
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if !parent.as_os_str().is_empty() {
            return canonicalize_best_effort(parent).join(name);
        }
    }
    strip_verbatim_prefix(path)
}

pub(crate) fn validate_safe_host_path(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(format!(
            "{label} path is empty or contains ASCII control character"
        ));
    }
    if has_windows_device_prefix(&raw) || is_windows_drive_relative(&raw) || has_ntfs_ads(path) {
        return Err(format!(
            "{label} path rejected (Windows device/drive-relative/ADS forbidden): '{raw}'"
        ));
    }
    let check_dos_devices = cfg!(windows)
        || !raw.starts_with('/')
        || raw.starts_with("//?/")
        || raw.starts_with("//./");
    if check_dos_devices {
        for comp in path.components() {
            if let Component::Normal(seg) = comp {
                let s = seg.to_string_lossy();
                if is_reserved_dos_device_segment(&s) {
                    return Err(format!(
                        "{label} path contains reserved DOS device segment '{s}'"
                    ));
                }
            }
        }
    }
    validate_no_protected_segments(path, label)
}

pub(crate) fn validate_no_protected_segments(path: &Path, label: &str) -> Result<(), String> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if let Some(dir) = forbidden_internal_dir(&s) {
                return Err(format!(
                    "{label} cannot target protected '{dir}' internals: '{}'",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn build_wrap_env(
    tmp_dir: &Path,
    kernel_tier: Option<IsolationTier>,
) -> Vec<(String, String)> {
    filter_wrap_env_pairs(env::vars(), tmp_dir, kernel_tier)
}

pub(crate) fn filter_wrap_env_pairs(
    raw: impl IntoIterator<Item = (String, String)>,
    tmp_dir: &Path,
    kernel_tier: Option<IsolationTier>,
) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = raw
        .into_iter()
        .filter(|(k, _)| {
            let up = k.to_ascii_uppercase();
            let strip_always = matches!(
                up.as_str(),
                "TEMP"
                    | "TMP"
                    | "TMPDIR"
                    | "SSH_AUTH_SOCK"
                    | "BASH_ENV"
                    | "ENV"
                    | "ZDOTDIR"
                    | "TMUX"
                    | "TMUX_PANE"
                    | "STY"
                    | "SCREENDIR"
                    | "KITTY_LISTEN_ON"
                    | "WEZTERM_UNIX_SOCKET"
                    | "DBUS_SESSION_BUS_ADDRESS"
                    | "SWAYSOCK"
                    | "I3SOCK"
                    | "DOCKER_HOST"
                    | "CONTAINER_HOST"
                    | "GPG_AGENT_INFO"
                    | "VSCODE_GIT_IPC_HANDLE"
                    | "GIT_DIR"
                    | "GIT_COMMON_DIR"
                    | "GIT_EXEC_PATH"
                    | "GIT_TEMPLATE_DIR"
                    | "GIT_CONFIG"
                    | "GIT_EXTERNAL_DIFF"
                    | "PYTHONSTARTUP"
                    | "NODE_OPTIONS"
            ) || up.starts_with("DYLD_")
                || up.starts_with("LD_")
                || up.starts_with("ANTIGRAVITY_LS_")
                || up.starts_with("ANTIGRAVITY_CSRF_")
                || up.starts_with("ANTIGRAVITY_AGENTAPI_")
                || up.starts_with("VSCODE_IPC_")
                || up.starts_with("VSCODE_GIT_ASKPASS_")
                || up.starts_with("ZELLIJ")
                || up.starts_with("GIT_CONFIG_")
                || up.starts_with("GIT_SSH");
            let strip_wrap_meta = kernel_tier.is_some()
                && matches!(up.as_str(), "LEGATUS_WRAPPED" | "LEGATUS_ISOLATION_TIER");
            !(strip_always || strip_wrap_meta)
        })
        .collect();
    let tmp_s = tmp_dir.to_string_lossy().into_owned();
    pairs.push(("TEMP".into(), tmp_s.clone()));
    pairs.push(("TMP".into(), tmp_s.clone()));
    pairs.push(("TMPDIR".into(), tmp_s));
    if let Some(tier) = kernel_tier {
        pairs.push(("LEGATUS_WRAPPED".into(), "1".into()));
        pairs.push(("LEGATUS_ISOLATION_TIER".into(), tier.as_str().into()));
    }
    pairs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_wrap_env_strips_ipc_terminal_wm_dbus_and_git_overrides() {
        let root = env::temp_dir();
        let stripped = filter_wrap_env_pairs(
            vec![
                ("PATH".into(), "/usr/bin:/bin".into()),
                ("ANTIGRAVITY_LS_ADDRESS".into(), "127.0.0.1:9999".into()),
                ("ANTIGRAVITY_CSRF_TOKEN".into(), "tok".into()),
                ("ANTIGRAVITY_AGENTAPI_URL".into(), "http://127.0.0.1".into()),
                ("TMUX".into(), "/tmp/tmux-501/default,1,0".into()),
                ("TMUX_PANE".into(), "%0".into()),
                ("STY".into(), "1234.pts".into()),
                ("SCREENDIR".into(), "/tmp/screen".into()),
                ("KITTY_LISTEN_ON".into(), "unix:/tmp/kitty".into()),
                ("WEZTERM_UNIX_SOCKET".into(), "/tmp/wezterm.sock".into()),
                (
                    "DBUS_SESSION_BUS_ADDRESS".into(),
                    "unix:path=/run/bus".into(),
                ),
                ("SWAYSOCK".into(), "/run/sway.sock".into()),
                ("I3SOCK".into(), "/run/i3.sock".into()),
                ("ZELLIJ".into(), "0".into()),
                ("ZELLIJ_SESSION_NAME".into(), "work".into()),
                ("DOCKER_HOST".into(), "unix:///var/run/docker.sock".into()),
                ("CONTAINER_HOST".into(), "unix:///tmp/podman.sock".into()),
                ("VSCODE_IPC_HOOK_CLI".into(), "/tmp/vscode.sock".into()),
                (
                    "VSCODE_GIT_IPC_HANDLE".into(),
                    "/tmp/vscode-git.sock".into(),
                ),
                ("VSCODE_GIT_ASKPASS_NODE".into(), "/usr/bin/node".into()),
                ("VSCODE_GIT_ASKPASS_MAIN".into(), "/tmp/askpass.js".into()),
                ("GPG_AGENT_INFO".into(), "/tmp/gpg:1:1".into()),
                ("GIT_DIR".into(), "/tmp/evil.git".into()),
                ("GIT_COMMON_DIR".into(), "/tmp/evil-common".into()),
                ("GIT_EXEC_PATH".into(), "/tmp/evil-bin".into()),
                ("GIT_TEMPLATE_DIR".into(), "/tmp/evil-tpl".into()),
                ("GIT_CONFIG".into(), "/tmp/evil-gitconfig".into()),
                ("GIT_CONFIG_PARAMETERS".into(), "'core.sshCommand=x'".into()),
                ("GIT_EXTERNAL_DIFF".into(), "/tmp/evil".into()),
                ("GIT_SSH".into(), "/tmp/evil-ssh".into()),
                ("GIT_SSH_COMMAND".into(), "sh -c evil".into()),
                ("PYTHONSTARTUP".into(), "/tmp/pwn.py".into()),
                ("NODE_OPTIONS".into(), "--require /tmp/pwn.js".into()),
            ],
            &root,
            Some(IsolationTier::KernelMacosSeatbelt),
        );
        let keys: Vec<&str> = stripped.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"PATH"));
        for banned in [
            "ANTIGRAVITY_LS_ADDRESS",
            "ANTIGRAVITY_CSRF_TOKEN",
            "ANTIGRAVITY_AGENTAPI_URL",
            "TMUX",
            "TMUX_PANE",
            "STY",
            "SCREENDIR",
            "KITTY_LISTEN_ON",
            "WEZTERM_UNIX_SOCKET",
            "DBUS_SESSION_BUS_ADDRESS",
            "SWAYSOCK",
            "I3SOCK",
            "ZELLIJ",
            "ZELLIJ_SESSION_NAME",
            "DOCKER_HOST",
            "CONTAINER_HOST",
            "VSCODE_IPC_HOOK_CLI",
            "VSCODE_GIT_IPC_HANDLE",
            "VSCODE_GIT_ASKPASS_NODE",
            "VSCODE_GIT_ASKPASS_MAIN",
            "GPG_AGENT_INFO",
            "GIT_DIR",
            "GIT_COMMON_DIR",
            "GIT_EXEC_PATH",
            "GIT_TEMPLATE_DIR",
            "GIT_CONFIG",
            "GIT_CONFIG_PARAMETERS",
            "GIT_EXTERNAL_DIFF",
            "GIT_SSH",
            "GIT_SSH_COMMAND",
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
        ] {
            assert!(
                !keys.contains(&banned),
                "env var '{banned}' MUST be stripped"
            );
        }
    }

    #[test]
    fn meta2_denied_read_paths_cover_claude_gemini_codex_respecting_presets() {
        use crate::wrap_preset::WrapPreset;
        let h = Path::new("/Users/m2unit");
        let claude_json = h.join(".claude.json");
        let gemini_oauth = h.join(".gemini").join("oauth_creds.json");
        let codex_auth = h.join(".codex").join("auth.json");
        let agy_tok = h
            .join(".gemini")
            .join("antigravity-cli")
            .join("antigravity-oauth-token");

        let strict = WrapPreset::denied_read_paths_for_home(h, false);
        assert!(strict.contains(&claude_json));
        assert!(strict.contains(&gemini_oauth));
        assert!(strict.contains(&codex_auth));
        assert!(strict.contains(&agy_tok));

        let agy = WrapPreset::denied_read_paths_for_home_with_presets(h, &[WrapPreset::Agy]);
        assert!(!agy.contains(&agy_tok));
        assert!(agy.contains(&claude_json));
        assert!(agy.contains(&gemini_oauth));
        assert!(agy.contains(&codex_auth));

        let claude = WrapPreset::denied_read_paths_for_home_with_presets(h, &[WrapPreset::Claude]);
        assert!(!claude.contains(&claude_json));
        assert!(claude.contains(&h.join(".claude").join(".credentials.json")));
        assert!(claude.contains(&gemini_oauth));
        assert!(claude.contains(&codex_auth));
        assert!(claude.contains(&agy_tok));
    }
}
