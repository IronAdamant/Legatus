//! Least-privilege permission envelopes breaking the Lethal Trifecta mechanically
//! and hard-refusing dangerous host permission bypass flags.
//!
//! First-principles model:
//! A single agent process able to (1) ingest untrusted external/web content,
//! (2) read private local files or credentials, and (3) execute shell commands
//! or exfiltrate via MCP bridges turns any prompt-injected webpage into a full
//! host compromise. `PermissionEnvelope` prevents this by generating explicit
//! per-dispatch `--settings` JSON presets (`web-ro`, `readonly`, `verify-ro`,
//! `readwrite`) and rejecting incompatible roles or banned bypass flags pre-spawn.

use std::error::Error;
use std::fmt;

use crate::envelope_audit::EnvelopeAuditor;
use crate::path_guard::validate_relative_write_set_path;
use crate::velum::json::JsonValue;

/// Host bypass flags unconditionally refused by Legatus before process spawn.
pub const BANNED_FLAGS: &[&str] = &[
    "--dangerously-skip-permissions",
    "--mode auto",
    "--print-timeout",
];

const WEB_RO_ALLOW: &str = "WebFetch WebSearch";
const WEB_RO_DENY: &str = "Read Write Edit MultiEdit Glob Grep LS Bash Shell Exec NotebookEdit \
    MCP mcp__* mcp_* Task Agent Subagent legatus_* read_file write_file edit_file view_file \
    run_command invoke_subagent dispatch_subagent swarm run_workflow call_mcp_tool";
const READ_TOOLS: &str = "Read Glob Grep LS";
const RO_COMMON_DENY: &str = "Write Edit MultiEdit NotebookEdit WebFetch WebSearch search_web \
    read_url_content browser_subagent open_browser_url Task Agent Subagent invoke_subagent \
    dispatch_subagent swarm run_workflow legatus_*";
const SHELL_DENY: &str =
    "Bash Shell Exec run_command send_command_input powershell pwsh cmd sh terminal";

/// Supported least-privilege permission envelope presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvelopePreset {
    WebRo,
    ReadOnly,
    VerifyRo,
    ReadWrite,
}

impl EnvelopePreset {
    pub fn parse(raw: &str) -> Result<Self, EnvelopeError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "web-ro" => Ok(EnvelopePreset::WebRo),
            "readonly" => Ok(EnvelopePreset::ReadOnly),
            "verify-ro" => Ok(EnvelopePreset::VerifyRo),
            "readwrite" => Ok(EnvelopePreset::ReadWrite),
            other => Err(EnvelopeError::InvalidPreset(other.to_string())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EnvelopePreset::WebRo => "web-ro",
            EnvelopePreset::ReadOnly => "readonly",
            EnvelopePreset::VerifyRo => "verify-ro",
            EnvelopePreset::ReadWrite => "readwrite",
        }
    }

    /// Returns `true` for read-only presets requiring post-run `git status` integrity checks.
    pub fn is_read_only(self) -> bool {
        !matches!(self, EnvelopePreset::ReadWrite)
    }
}

impl fmt::Display for EnvelopePreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Validation failure returned when constructing or auditing an envelope or argv slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    InvalidPreset(String),
    InvalidHost(String),
    InvalidTier(u8),
    BannedFlag(String),
    IncompatibleRole { role: String, preset: String },
    InvalidWriteSet(String),
    LethalTrifectaViolation(String),
    InvalidJson(String),
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnvelopeError::InvalidPreset(p) => write!(
                f,
                "invalid envelope preset '{p}' (expected web-ro|readonly|verify-ro|readwrite)"
            ),
            EnvelopeError::InvalidHost(h) => {
                write!(f, "invalid host '{h}' (expected agy|claude|local)")
            }
            EnvelopeError::InvalidTier(t) => {
                write!(f, "invalid tier '{t}' (expected 0, 1, or 2)")
            }
            EnvelopeError::BannedFlag(flag) => write!(f, "banned bypass flag refused: {flag}"),
            EnvelopeError::IncompatibleRole { role, preset } => {
                write!(f, "role '{role}' is incompatible with envelope '{preset}'")
            }
            EnvelopeError::InvalidWriteSet(msg) => write!(f, "invalid write_set: {msg}"),
            EnvelopeError::LethalTrifectaViolation(msg) => {
                write!(f, "Lethal Trifecta policy violation: {msg}")
            }
            EnvelopeError::InvalidJson(msg) => write!(f, "invalid envelope JSON: {msg}"),
        }
    }
}

impl Error for EnvelopeError {}

/// Structured result returned by [`PermissionEnvelope::validate_json`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeValidation {
    pub valid: bool,
    pub preset: String,
    pub lethal_trifecta_safe: bool,
    pub banned_flags_clean: bool,
    pub detail: String,
}

impl EnvelopeValidation {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("valid", JsonValue::Bool(self.valid)),
            ("envelope", JsonValue::Str(self.preset.clone())),
            (
                "lethal_trifecta_safe",
                JsonValue::Bool(self.lethal_trifecta_safe),
            ),
            (
                "banned_flags_clean",
                JsonValue::Bool(self.banned_flags_clean),
            ),
            ("detail", JsonValue::Str(self.detail.clone())),
        ])
    }
}

/// Least-privilege `--settings` capability profile generated per headless worker dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionEnvelope {
    pub preset: EnvelopePreset,
    pub host: String,
    pub role: Option<String>,
    pub tier: u8,
    pub write_set: Vec<String>,
    pub local_read: bool,
    pub local_write: bool,
    pub shell_exec: &'static str,
    pub web_fetch: bool,
    pub mcp_bridges: &'static str,
    pub subagent_spawn: &'static str,
}

impl PermissionEnvelope {
    /// Builds a validated permission envelope enforcing role/preset consistency,
    /// `write_set` hygiene, banned-flag refusal, and the Lethal Trifecta invariant.
    pub fn build(
        preset: EnvelopePreset,
        host: &str,
        role: Option<&str>,
        tier: u8,
        write_set: Vec<String>,
    ) -> Result<Self, EnvelopeError> {
        if tier > 2 {
            return Err(EnvelopeError::InvalidTier(tier));
        }
        let host_norm = host.trim().to_ascii_lowercase();
        if !matches!(host_norm.as_str(), "agy" | "claude" | "local") {
            return Err(EnvelopeError::InvalidHost(host.to_string()));
        }
        Self::check_text_banned(&host_norm)?;

        let role_norm = role.map(|r| {
            let lowered = r.trim().to_ascii_lowercase();
            crate::routing::Role::canonical_name(&lowered)
                .map(str::to_string)
                .unwrap_or(lowered)
        });
        if let Some(ref r) = role_norm {
            Self::check_text_banned(r)?;
            validate_role_preset(r, preset)?;
        }
        validate_write_set(preset, role_norm.as_deref(), &write_set)?;

        let (local_read, local_write, shell_exec, web_fetch, mcp_bridges) = match preset {
            EnvelopePreset::WebRo => (false, false, "deny", true, "deny"),
            EnvelopePreset::ReadOnly => (true, false, "deny", false, "scoped_ro"),
            EnvelopePreset::VerifyRo => (true, false, "scoped_ro", false, "scoped_ro"),
            EnvelopePreset::ReadWrite => (true, true, "scoped", false, "scoped"),
        };

        if web_fetch && (local_read || local_write || shell_exec != "deny" || mcp_bridges != "deny")
        {
            return Err(EnvelopeError::LethalTrifectaViolation(
                "web_fetch cannot coexist with local read, write, shell, or MCP".to_string(),
            ));
        }

        let subagent_spawn = if tier == 1 && preset != EnvelopePreset::WebRo {
            "tier2_readonly_only"
        } else {
            "deny"
        };

        Ok(Self {
            preset,
            host: host_norm,
            role: role_norm,
            tier,
            write_set,
            local_read,
            local_write,
            shell_exec,
            web_fetch,
            mcp_bridges,
            subagent_spawn,
        })
    }

    /// Scans CLI arguments for banned bypass flags (including two-token `--mode auto`).
    pub fn check_argv_banned(args: &[String]) -> Result<(), EnvelopeError> {
        for (idx, raw) in args.iter().enumerate() {
            let norm = raw.trim().to_ascii_lowercase();
            if norm == "--mode"
                && args
                    .get(idx + 1)
                    .is_some_and(|n| n.trim().eq_ignore_ascii_case("auto"))
            {
                return Err(EnvelopeError::BannedFlag("--mode auto".to_string()));
            }
            Self::check_text_banned(&norm)?;
        }
        Ok(())
    }

    /// Scans raw text (settings JSON or config strings) for banned bypass flags.
    pub fn check_text_banned(text: &str) -> Result<(), EnvelopeError> {
        let lower = text.to_ascii_lowercase();
        let collapsed = lower.split_whitespace().collect::<Vec<&str>>().join(" ");
        if collapsed.contains("--dangerously-skip-permissions")
            || collapsed.contains("dangerouslyskippermissions")
            || collapsed.contains("bypasspermissions")
        {
            return Err(EnvelopeError::BannedFlag(
                "--dangerously-skip-permissions".to_string(),
            ));
        }
        if collapsed.contains("--mode auto") || collapsed.contains("--mode=auto") {
            return Err(EnvelopeError::BannedFlag("--mode auto".to_string()));
        }
        if collapsed.contains("--print-timeout") {
            return Err(EnvelopeError::BannedFlag("--print-timeout".to_string()));
        }
        Ok(())
    }

    /// Renders this envelope into an explicit `--settings` JSON object.
    pub fn to_settings_json(&self) -> JsonValue {
        let (allow, deny) = self.permission_lists();
        let default_mode = match self.preset {
            EnvelopePreset::WebRo => "webReadOnly",
            EnvelopePreset::ReadOnly => "readOnly",
            EnvelopePreset::VerifyRo => "verifyReadOnly",
            EnvelopePreset::ReadWrite => "scopedReadWrite",
        };
        let to_arr = |v: Vec<String>| JsonValue::Array(v.into_iter().map(JsonValue::Str).collect());
        let s = |v: &str| JsonValue::Str(v.to_string());
        let role_val = self.role.as_deref().map_or(JsonValue::Null, s);
        JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("generator", s("legatus")),
            ("envelope", s(self.preset.as_str())),
            ("host", s(&self.host)),
            ("role", role_val),
            ("tier", JsonValue::Int(i64::from(self.tier))),
            (
                "permissions",
                JsonValue::object(vec![
                    ("defaultMode", s(default_mode)),
                    ("allow", to_arr(allow)),
                    ("deny", to_arr(deny)),
                ]),
            ),
            (
                "capabilities",
                JsonValue::object(vec![
                    ("local_read", JsonValue::Bool(self.local_read)),
                    ("local_write", JsonValue::Bool(self.local_write)),
                    ("shell_exec", s(self.shell_exec)),
                    ("web_fetch", JsonValue::Bool(self.web_fetch)),
                    ("mcp_bridges", s(self.mcp_bridges)),
                    ("subagent_spawn", s(self.subagent_spawn)),
                ]),
            ),
            ("write_set", to_arr(self.write_set.clone())),
            (
                "mcp",
                JsonValue::object(vec![
                    ("enabled", JsonValue::Bool(self.mcp_bridges != "deny")),
                    ("policy", s(self.mcp_bridges)),
                    ("denied_tools", JsonValue::Array(vec![s("legatus_*")])),
                ]),
            ),
            (
                "sandbox",
                JsonValue::object(vec![
                    ("env_clear", JsonValue::Bool(true)),
                    ("ephemeral_home", JsonValue::Bool(true)),
                    ("stdin_null_default", JsonValue::Bool(true)),
                ]),
            ),
        ])
    }

    /// Audits an arbitrary `--settings` JSON document for banned flags (including decoded
    /// `\uXXXX` escapes), Lethal Trifecta violations, schema/type bypasses, and lead-only
    /// `legatus_*` exposure.
    pub fn validate_json(raw: &str) -> Result<EnvelopeValidation, EnvelopeError> {
        EnvelopeAuditor::audit(raw)
    }

    fn permission_lists(&self) -> (Vec<String>, Vec<String>) {
        let owned = |s: &str| s.split_whitespace().map(str::to_string).collect::<Vec<_>>();
        match self.preset {
            EnvelopePreset::WebRo => (owned(WEB_RO_ALLOW), owned(WEB_RO_DENY)),
            EnvelopePreset::ReadOnly => {
                let mut deny = owned(RO_COMMON_DENY);
                deny.extend(owned(SHELL_DENY));
                (owned(READ_TOOLS), deny)
            }
            EnvelopePreset::VerifyRo => {
                let mut allow = owned(READ_TOOLS);
                allow.push("Bash(read-only-verify)".to_string());
                (allow, owned(RO_COMMON_DENY))
            }
            EnvelopePreset::ReadWrite => {
                let mut allow = owned(READ_TOOLS);
                allow.push("Bash(scoped)".to_string());
                for path in &self.write_set {
                    allow.push(format!("Write({path})"));
                    allow.push(format!("Edit({path})"));
                }
                let mut deny = owned(
                    "WebFetch WebSearch search_web read_url_content browser_subagent open_browser_url legatus_*",
                );
                if self.tier >= 2 {
                    deny.extend(owned(
                        "Task Agent Subagent invoke_subagent dispatch_subagent swarm run_workflow",
                    ));
                }
                (allow, deny)
            }
        }
    }
}

fn validate_role_preset(role: &str, preset: EnvelopePreset) -> Result<(), EnvelopeError> {
    let ok = match preset {
        EnvelopePreset::WebRo => role == "forager",
        EnvelopePreset::ReadOnly => matches!(role, "forager" | "analyst" | "debugger"),
        EnvelopePreset::VerifyRo => matches!(role, "tester" | "critic"),
        EnvelopePreset::ReadWrite => matches!(role, "writer" | "curator"),
    };
    if ok {
        Ok(())
    } else {
        Err(EnvelopeError::IncompatibleRole {
            role: role.to_string(),
            preset: preset.as_str().to_string(),
        })
    }
}

fn validate_write_set(
    preset: EnvelopePreset,
    role: Option<&str>,
    write_set: &[String],
) -> Result<(), EnvelopeError> {
    if preset != EnvelopePreset::ReadWrite && !write_set.is_empty() {
        return Err(EnvelopeError::InvalidWriteSet(format!(
            "write_set is only permitted for readwrite, not '{}'",
            preset.as_str()
        )));
    }
    if preset == EnvelopePreset::ReadWrite && role == Some("writer") && write_set.is_empty() {
        return Err(EnvelopeError::InvalidWriteSet(
            "writer with readwrite requires at least one explicit write_set path".to_string(),
        ));
    }
    for entry in write_set {
        let trimmed = entry.trim();
        validate_relative_write_set_path(trimmed).map_err(EnvelopeError::InvalidWriteSet)?;
        PermissionEnvelope::check_text_banned(trimmed)?;
    }
    Ok(())
}
