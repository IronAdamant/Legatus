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
        Self::resolve_with_env(presets, |key| {
            env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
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
        for &preset in presets {
            collect_preset_candidates(preset, &home, &env_get, &mut candidates);
        }
        let mut out = ResolvedWrapPresets::default();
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
        let env_get = |key: &str| {
            env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let Some(home) = resolve_home(&env_get) else {
            return Vec::new();
        };
        Self::denied_read_paths_for_home(&home)
    }

    /// Returns high-value credential paths under `home` to read-deny by default.
    pub fn denied_read_paths_for_home(home: &Path) -> Vec<PathBuf> {
        let mut out = Vec::with_capacity(11);
        out.extend([
            home.join(".ssh"),
            home.join(".aws"),
            home.join(".gnupg"),
            home.join(".kube"),
            home.join(".netrc"),
            home.join(".pypirc"),
            home.join(".cargo").join("credentials"),
            home.join(".cargo").join("credentials.toml"),
            home.join(".docker").join("config.json"),
            home.join(".config").join("gh"),
        ]);
        #[cfg(target_os = "macos")]
        out.push(home.join("Library").join("Keychains"));
        out
    }
}

fn resolve_home<F>(env_get: &F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<PathBuf>,
{
    #[cfg(windows)]
    {
        env_get("USERPROFILE").or_else(|| env_get("HOME"))
    }
    #[cfg(not(windows))]
    {
        env_get("HOME").or_else(|| env_get("USERPROFILE"))
    }
}

fn collect_preset_candidates<F>(
    preset: WrapPreset,
    home: &Path,
    env_get: &F,
    out: &mut Vec<PathBuf>,
) where
    F: Fn(&str) -> Option<PathBuf>,
{
    match preset {
        WrapPreset::Agy => collect_agy(home, env_get, out),
        WrapPreset::Claude => collect_claude(home, env_get, out),
        WrapPreset::MemHarness => collect_mem_harness(home, env_get, out),
    }
}

fn collect_agy<F>(home: &Path, env_get: &F, out: &mut Vec<PathBuf>)
where
    F: Fn(&str) -> Option<PathBuf>,
{
    // Narrow CLI state only; `~/.gemini/config` (plugins/hooks/rules) stays read-only.
    push_unique(out, home.join(".gemini").join("antigravity-cli"));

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

fn collect_claude<F>(home: &Path, env_get: &F, out: &mut Vec<PathBuf>)
where
    F: Fn(&str) -> Option<PathBuf>,
{
    // Note: macOS `~/Library/Keychains` is intentionally never granted;
    // sandboxed macOS Claude runs should use `claude setup-token` or `ANTHROPIC_API_KEY`.
    push_unique(out, home.join(".claude"));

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
    let mh_home = env_get("MEM_HARNESS_HOME").unwrap_or_else(|| home.join(".mem-harness"));
    let mh_data = env_get("MEM_HARNESS_DATA_DIR").unwrap_or_else(|| mh_home.join("projects"));
    push_unique(out, mh_data);
    push_unique(out, mh_home.join("schema-cache"));

    let mh_cache = env_get("MEM_HARNESS_CACHE_DIR")
        .unwrap_or_else(|| os_cache_dir(home, env_get, "mem-harness", true));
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
