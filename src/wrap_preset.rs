//! Cross-OS least-privilege writable path presets for `legatus wrap --preset`.
//!
//! First principles:
//! - Pure `std`, zero external crates, zero `unsafe` code.
//! - Resolves narrow, app-specific runtime state/cache directories per OS
//!   (macOS, Linux, Windows) while NEVER granting `$HOME`, `~/Library`,
//!   `~/Library/Keychains`, `~/.gemini/config`, `~/.mem-harness/harness.json`,
//!   `~/.mem-harness/bin`, or `~/.config/sigillum`.
//! - Only existing paths are added to `writable_dirs`; missing optional paths
//!   are recorded in `skipped_missing` without creating directories on disk.
//! - Every resolved path still passes through `wrap.rs` canonicalization,
//!   protected-segment, and `legatus_sandbox_sys::validate_spec` root checks.

use std::env;
use std::path::{Path, PathBuf};

pub(crate) use crate::wrap_deny::{
    build_wrap_env, canonicalize_best_effort, canonicalize_parent_preserve_leaf,
    collect_denied_paths, validate_no_protected_segments, validate_safe_host_path,
};

/// Built-in least-privilege writable path presets for `legatus wrap --preset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapPreset {
    Agy,
    Claude,
    MemHarness,
}

/// Output of resolving one or more [`WrapPreset`] values against the host environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedWrapPresets {
    pub writable_dirs: Vec<PathBuf>,
    pub denied_write_paths: Vec<PathBuf>,
    pub skipped_missing: Vec<PathBuf>,
}

impl WrapPreset {
    /// Parses a preset name (`agy`, `claude`, `mem-harness`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "agy" | "antigravity" => Ok(Self::Agy),
            "claude" | "claude-code" => Ok(Self::Claude),
            "mem-harness" | "mem_harness" | "memharness" => Ok(Self::MemHarness),
            other => Err(format!(
                "unknown --preset '{other}' (expected agy, claude, or mem-harness)"
            )),
        }
    }

    /// Canonical CLI/JSON name for this preset.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::MemHarness => "mem-harness",
        }
    }

    /// Parses a comma-separated `--preset` argument and appends unique presets to `out`.
    pub fn parse_csv_into(raw: &str, out: &mut Vec<Self>) -> Result<(), String> {
        let mut parsed_any = false;
        for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let preset = Self::parse(part)?;
            parsed_any = true;
            if !out.contains(&preset) {
                out.push(preset);
            }
        }
        if !parsed_any {
            return Err(
                "empty value for --preset (expected agy, claude, or mem-harness)".to_string(),
            );
        }
        Ok(())
    }

    /// Resolves candidate writable paths against the live host environment.
    pub fn resolve_host(presets: &[Self]) -> Result<ResolvedWrapPresets, String> {
        Self::resolve_with_env(presets, live_env_path)
    }

    /// Resolves candidate writable paths using a custom env lookup (for deterministic tests).
    pub fn resolve_with_env<F>(presets: &[Self], env_get: F) -> Result<ResolvedWrapPresets, String>
    where
        F: Fn(&str) -> Option<PathBuf>,
    {
        if presets.is_empty() {
            return Ok(ResolvedWrapPresets::default());
        }
        let home = resolve_home(&env_get)
            .ok_or_else(|| "cannot resolve user home directory for --preset".to_string())?;
        let mut candidates = Vec::new();
        let mut denied_writes = Vec::new();
        for &preset in presets {
            collect_preset_candidates(preset, &home, &env_get, &mut candidates, &mut denied_writes);
        }
        let mut out = ResolvedWrapPresets {
            denied_write_paths: denied_writes,
            ..ResolvedWrapPresets::default()
        };
        for cand in candidates {
            if cand.exists() {
                push_unique(&mut out.writable_dirs, cand);
            } else {
                push_unique(&mut out.skipped_missing, cand);
            }
        }
        Ok(out)
    }

    /// Returns high-value credential paths under the live user's `$HOME` that
    /// kernel sandboxes read-deny by default (enforced on macOS Seatbelt).
    pub fn default_denied_read_paths() -> Vec<PathBuf> {
        Self::default_denied_read_paths_for(&[])
    }

    /// Returns default read-denied credential paths tailored for active wrap `presets`
    /// (allowing reads of AGY's OAuth token ONLY when `--preset agy` is active),
    /// unioned across BOTH `$HOME` and OS-user home (`/Users/<USER|LOGNAME>` on macOS,
    /// `/home/<USER|LOGNAME>` on Linux) so decoy `HOME` overrides never expose real secrets.
    pub fn default_denied_read_paths_for(presets: &[Self]) -> Vec<PathBuf> {
        Self::denied_read_paths_with_env(presets, live_env_path)
    }

    /// Returns unioned read-denied credential paths using a custom env lookup (for tests).
    pub fn denied_read_paths_with_env<F>(presets: &[Self], env_get: F) -> Vec<PathBuf>
    where
        F: Fn(&str) -> Option<PathBuf>,
    {
        let mut out = Vec::new();
        for home in resolve_all_homes(&env_get) {
            for p in Self::denied_read_paths_for_home_with_presets(&home, presets) {
                push_unique(&mut out, p);
            }
        }
        out
    }

    /// Returns high-value credential paths under `home` to read-deny by default.
    pub fn denied_read_paths_for_home(home: &Path, allow_agy_token: bool) -> Vec<PathBuf> {
        let presets: &[Self] = if allow_agy_token { &[Self::Agy] } else { &[] };
        Self::denied_read_paths_for_home_with_presets(home, presets)
    }

    /// Returns high-value credential paths under `home` tailored for active `presets`:
    /// always denies Gemini CLI (`~/.gemini/oauth_creds.json`) and Codex CLI
    /// (`~/.codex/auth.json`); denies AGY's OAuth token unless `WrapPreset::Agy` is
    /// active and denies `~/.claude.json` unless `WrapPreset::Claude` is active
    /// (Claude Code reads `~/.claude.json` at startup, while it remains write-denied).
    pub fn denied_read_paths_for_home_with_presets(home: &Path, presets: &[Self]) -> Vec<PathBuf> {
        let allow_agy_token = presets.contains(&Self::Agy);
        let allow_claude_config = presets.contains(&Self::Claude);
        let mut out = Vec::with_capacity(36);
        out.extend([
            home.join(".ssh"),
            home.join(".aws"),
            home.join(".gnupg"),
            home.join(".kube"),
            home.join(".netrc"),
            home.join(".pypirc"),
            home.join(".npmrc"),
            home.join(".pgpass"),
            home.join(".my.cnf"),
            home.join(".gem").join("credentials"),
            home.join(".config").join("pip").join("pip.conf"),
            home.join(".vault-token"),
            home.join(".terraform.d").join("credentials.tfrc.json"),
            home.join(".cargo").join("credentials"),
            home.join(".cargo").join("credentials.toml"),
            home.join(".docker").join("config.json"),
            home.join(".config").join("gh"),
            home.join(".git-credentials"),
            home.join(".config").join("gcloud"),
            home.join(".azure"),
            home.join(".config").join("sigillum"),
            home.join(".claude").join(".credentials.json"),
            home.join(".gemini").join("oauth_creds.json"),
            home.join(".codex").join("auth.json"),
            home.join(".zsh_history"),
            home.join(".zsh_sessions"),
            home.join(".bash_history"),
            home.join(".python_history"),
            home.join(".node_repl_history"),
        ]);
        #[cfg(target_os = "macos")]
        out.push(home.join("Library").join("Keychains"));
        if !allow_claude_config {
            out.push(home.join(".claude.json"));
        }
        if !allow_agy_token {
            out.push(
                home.join(".gemini")
                    .join("antigravity-cli")
                    .join("antigravity-oauth-token"),
            );
        }
        out
    }
}

fn live_env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
}

fn resolve_home<F>(env_get: &F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<PathBuf>,
{
    #[cfg(windows)]
    {
        env_get("USERPROFILE")
            .or_else(|| env_get("HOME"))
            .filter(|p| !p.to_string_lossy().trim().is_empty())
    }
    #[cfg(not(windows))]
    {
        if let Some(h) = env_get("HOME").or_else(|| env_get("USERPROFILE")) {
            if !h.to_string_lossy().trim().is_empty() {
                return Some(h);
            }
        }
        for key in ["USER", "LOGNAME"] {
            if let Some(u) = env_get(key) {
                let s = u.to_string_lossy();
                let name = s.trim();
                if !name.is_empty()
                    && name != "."
                    && name != ".."
                    && !name.contains(['/', '\\', '\0'])
                {
                    let base = if cfg!(target_os = "macos") {
                        Path::new("/Users")
                    } else {
                        Path::new("/home")
                    };
                    let cand = base.join(name);
                    if cand.is_dir() {
                        return Some(cand);
                    }
                }
            }
        }
        None
    }
}

fn resolve_all_homes<F>(env_get: &F) -> Vec<PathBuf>
where
    F: Fn(&str) -> Option<PathBuf>,
{
    let mut homes = Vec::new();
    let mut push_home = |cand: PathBuf| {
        let canon = canonicalize_best_effort(&cand);
        let dup = homes
            .iter()
            .any(|h: &PathBuf| h == &cand || canonicalize_best_effort(h) == canon);
        if !dup {
            homes.push(cand);
        }
    };
    #[cfg(windows)]
    {
        for key in ["USERPROFILE", "HOME"] {
            if let Some(h) = env_get(key).filter(|p| !p.to_string_lossy().trim().is_empty()) {
                push_home(h);
            }
        }
    }
    #[cfg(not(windows))]
    {
        for key in ["HOME", "USERPROFILE"] {
            if let Some(h) = env_get(key).filter(|p| !p.to_string_lossy().trim().is_empty()) {
                push_home(h);
            }
        }
        for key in ["USER", "LOGNAME"] {
            if let Some(u) = env_get(key) {
                let s = u.to_string_lossy();
                let name = s.trim();
                if !name.is_empty()
                    && name != "."
                    && name != ".."
                    && !name.contains(['/', '\\', '\0'])
                {
                    let base = if cfg!(target_os = "macos") {
                        Path::new("/Users")
                    } else {
                        Path::new("/home")
                    };
                    let cand = base.join(name);
                    if cand.is_dir() {
                        push_home(cand);
                    }
                }
            }
        }
    }
    homes
}

fn collect_preset_candidates<F>(
    preset: WrapPreset,
    home: &Path,
    env_get: &F,
    out: &mut Vec<PathBuf>,
    denied_writes: &mut Vec<PathBuf>,
) where
    F: Fn(&str) -> Option<PathBuf>,
{
    match preset {
        WrapPreset::Agy => collect_agy(home, env_get, out, denied_writes),
        WrapPreset::Claude => collect_claude(home, env_get, out, denied_writes),
        WrapPreset::MemHarness => collect_mem_harness(home, env_get, out),
    }
}

fn collect_agy<F>(
    home: &Path,
    env_get: &F,
    out: &mut Vec<PathBuf>,
    denied_writes: &mut Vec<PathBuf>,
) where
    F: Fn(&str) -> Option<PathBuf>,
{
    // Narrow CLI state only; `~/.gemini/config` (plugins/hooks/rules) stays read-only,
    // and persistent binaries/shims/settings/MCP/daemon/OAuth token stay write-denied.
    let agy_cli = home.join(".gemini").join("antigravity-cli");
    for sub in [
        "bin",
        "plugin_cli_shims",
        "builtin",
        "settings.json",
        "mcp",
        "daemon",
        "antigravity-oauth-token",
    ] {
        push_unique(denied_writes, agy_cli.join(sub));
    }
    push_unique(out, agy_cli);

    #[cfg(target_os = "macos")]
    {
        let _ = env_get;
        push_unique(
            out,
            home.join("Library")
                .join("Application Support")
                .join("antigravity"),
        );
        push_unique(out, home.join("Library").join("Caches").join("antigravity"));
    }

    #[cfg(windows)]
    {
        if let Some(roaming) = env_get("APPDATA") {
            push_unique(out, roaming.join("antigravity"));
        }
        if let Some(local) = env_get("LOCALAPPDATA") {
            push_unique(out, local.join("antigravity"));
        }
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let cfg_base = env_get("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"));
        let cache_base = env_get("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
        let state_base =
            env_get("XDG_STATE_HOME").unwrap_or_else(|| home.join(".local").join("state"));
        push_unique(out, cfg_base.join("antigravity"));
        push_unique(out, cache_base.join("antigravity"));
        push_unique(out, state_base.join("antigravity"));
    }
}

fn collect_claude<F>(
    home: &Path,
    env_get: &F,
    out: &mut Vec<PathBuf>,
    denied_writes: &mut Vec<PathBuf>,
) where
    F: Fn(&str) -> Option<PathBuf>,
{
    // Note: macOS `~/Library/Keychains` is intentionally never granted, and persistent
    // Claude settings/hooks/plugins/agents/commands/credentials stay write-denied.
    let claude = home.join(".claude");
    for sub in [
        "settings.json",
        "settings.local.json",
        "CLAUDE.md",
        "hooks",
        "plugins",
        "agents",
        "commands",
        ".credentials.json",
    ] {
        push_unique(denied_writes, claude.join(sub));
    }
    #[cfg(target_os = "macos")]
    push_unique(out, claude);
    #[cfg(not(target_os = "macos"))]
    {
        let narrow_subs: Vec<PathBuf> = [
            "projects",
            "todos",
            "debug",
            "file-history",
            "session-env",
            "statsig",
        ]
        .into_iter()
        .map(|s| claude.join(s))
        .filter(|p| p.exists())
        .collect();
        if narrow_subs.is_empty() {
            push_unique(out, claude);
        } else {
            for sub in narrow_subs {
                push_unique(out, sub);
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = env_get;
        push_unique(
            out,
            home.join("Library")
                .join("Caches")
                .join("claude-cli-nodejs"),
        );
    }

    #[cfg(windows)]
    {
        if let Some(local) = env_get("LOCALAPPDATA") {
            push_unique(out, local.join("claude-cli-nodejs"));
        }
    }

    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let cache_base = env_get("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
        push_unique(out, cache_base.join("claude-cli-nodejs"));
    }
}

fn collect_mem_harness<F>(home: &Path, env_get: &F, out: &mut Vec<PathBuf>)
where
    F: Fn(&str) -> Option<PathBuf>,
{
    // Narrow subpaths inside `~/.mem-harness` so `harness.json` and `bin/` remain read-only.
    let mh_home_override = env_get("MEM_HARNESS_HOME");
    let mh_home = mh_home_override
        .clone()
        .unwrap_or_else(|| home.join(".mem-harness"));
    let mh_data = env_get("MEM_HARNESS_DATA_DIR").unwrap_or_else(|| mh_home.join("projects"));
    push_unique(out, mh_data);

    let mh_cache_override = env_get("MEM_HARNESS_CACHE_DIR");
    if mh_cache_override.is_none() || mh_home_override.is_some() {
        push_unique(out, mh_home.join("schema-cache"));
    }

    let mh_cache =
        mh_cache_override.unwrap_or_else(|| os_cache_dir(home, env_get, "mem-harness", true));
    push_unique(out, mh_cache);

    let vigil_dir = env_get("VIGIL_STATE_DIR").unwrap_or_else(|| os_vigil_dir(home, env_get));
    push_unique(out, vigil_dir);

    let mnema_dir = env_get("MNEMA_HOME").unwrap_or_else(|| home.join(".mnema"));
    push_unique(out, mnema_dir);

    let probatio_cache = env_get("PROBATIO_CACHE_DIR")
        .unwrap_or_else(|| os_cache_dir(home, env_get, "probatio", false));
    push_unique(out, probatio_cache);
}

fn os_cache_dir<F>(home: &Path, env_get: &F, app: &str, win_cache_subdir: bool) -> PathBuf
where
    F: Fn(&str) -> Option<PathBuf>,
{
    #[cfg(target_os = "macos")]
    {
        let _ = (env_get, win_cache_subdir);
        home.join("Library").join("Caches").join(app)
    }
    #[cfg(windows)]
    {
        let base = env_get("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData").join("Local"));
        let dir = base.join(app);
        if win_cache_subdir {
            dir.join("cache")
        } else {
            dir
        }
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = win_cache_subdir;
        let cache_base = env_get("XDG_CACHE_HOME").unwrap_or_else(|| home.join(".cache"));
        cache_base.join(app)
    }
}

fn os_vigil_dir<F>(home: &Path, env_get: &F) -> PathBuf
where
    F: Fn(&str) -> Option<PathBuf>,
{
    #[cfg(windows)]
    {
        let base = env_get("LOCALAPPDATA").unwrap_or_else(|| home.join("AppData").join("Local"));
        base.join("vigil")
    }
    #[cfg(not(windows))]
    {
        let state_base =
            env_get("XDG_STATE_HOME").unwrap_or_else(|| home.join(".local").join("state"));
        state_base.join("vigil")
    }
}

fn push_unique(out: &mut Vec<PathBuf>, path: PathBuf) {
    if !out.contains(&path) {
        out.push(path);
    }
}
