//! Deep decoded-JSON security auditor for permission envelopes (`EnvelopeAuditor`).
//!
//! First principles: audits EVERY decoded JSON string and key post-parse so
//! `\uXXXX` escapes can never hide banned bypass flags, rejects non-object
//! security sections (`permissions`, `capabilities`, `mcp`, `mcpServers`, `env`),
//! enforces a strict web-only tool allowlist whenever `any_web` is true (closing
//! all denylist evasions, path/script extensions, globs, brackets, and commas),
//! audits `allowedTools`/`tools`/`hooks`/`env`, and enforces preset-specific
//! write/exec restrictions on `readonly` and `verify-ro`.

use crate::envelope::{EnvelopeError, EnvelopeValidation, PermissionEnvelope};
use crate::path_guard::validate_relative_write_set_path;
use crate::velum::json::JsonValue;

const SAFE_WEB_ONLY_TOOLS: &str =
    "webfetch websearch search_web read_url_content open_browser_url fetch web";
const WEB_DETECT_TOOLS: &str = "webfetch websearch web search_web read_url_content \
    browser_subagent open_browser_url fetch http curl wget";
const WRITE_TOOLS: &str = "write edit multiedit notebookedit notebook_edit write_file edit_file \
    write_to_file replace_file_content multi_replace_file_content apply_patch delete_file \
    remove_file create_file str_replace_editor";
const EXEC_TOOLS: &str = "bash shell exec terminal run_command send_command_input command_status \
    execute_command run_shell_command shell_exec exec_command powershell pwsh cmd sh manage_task \
    computer";
const SUBAGENT_TOOLS: &str = "task agent subagent invoke_subagent define_subagent \
    manage_subagents dispatch_subagent send_message swarm run_workflow post_message read_board \
    swarm_wait browser_subagent";
const READ_AND_MCP_HOST_TOOLS: &str = "read glob grep ls notebookread notebook_read read_file \
    view_file view_file_outline view_code_item find_by_name grep_search list_dir read_resource \
    list_resources call_mcp_tool use_mcp_tool mcp";
const DANGEROUS_ENV_PREFIXES: &str =
    "LD_ DYLD_ PYTHON CARGO_ GIT_ XDG_ AWS_ GITHUB_ GH_ SSH_ LEGATUS_";
const DANGEROUS_ENV_EXACT: &str = "NODE_OPTIONS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER PATH HOME \
    USERPROFILE APPDATA LOCALAPPDATA COMSPEC PATHEXT";
const SCRIPT_EXTENSIONS: &str = ".exe .bat .cmd .com .ps1 .sh .vbs .js .py";

/// Deep decoded-JSON permission envelope security auditor.
pub struct EnvelopeAuditor;

#[derive(Default)]
struct AllowScan {
    perm_web: bool,
    perm_host: Option<String>,
    perm_write: Option<String>,
    perm_exec: Option<String>,
    perm_subagent: Option<String>,
    non_safe_web_tool: Option<String>,
}

fn has_word(list: &str, needle: &str) -> bool {
    list.split_whitespace().any(|w| w == needle)
}

impl EnvelopeAuditor {
    /// Audits an arbitrary `--settings` JSON document for banned bypass flags (including
    /// decoded `\uXXXX` escapes), Lethal Trifecta violations, schema/type bypasses,
    /// dangerous hooks/env/mcpServers, and read-only preset violations.
    pub fn audit(raw: &str) -> Result<EnvelopeValidation, EnvelopeError> {
        PermissionEnvelope::check_text_banned(raw)?;
        let doc = JsonValue::parse(raw).map_err(|e| EnvelopeError::InvalidJson(e.to_string()))?;
        if doc.as_object().is_none() {
            return Err(EnvelopeError::InvalidJson(
                "settings root must be a JSON object".into(),
            ));
        }
        audit_decoded_banned(&doc)?;

        let preset = match doc.get("envelope") {
            None | Some(JsonValue::Null) => "custom".to_string(),
            Some(JsonValue::Str(s)) => s.clone(),
            Some(_) => {
                return Err(EnvelopeError::InvalidJson(
                    "'envelope' field must be a string".into(),
                ));
            }
        };
        audit_write_set_field(&doc)?;
        audit_security_sections(&doc, &preset)?;

        Ok(EnvelopeValidation {
            valid: true,
            preset,
            lethal_trifecta_safe: true,
            banned_flags_clean: true,
            detail: "envelope passed banned-flag and Lethal-Trifecta validation".into(),
        })
    }
}

fn audit_decoded_banned(val: &JsonValue) -> Result<(), EnvelopeError> {
    match val {
        JsonValue::Str(s) => PermissionEnvelope::check_text_banned(s),
        JsonValue::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                if item
                    .as_str()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("--mode"))
                    && items
                        .get(idx + 1)
                        .and_then(JsonValue::as_str)
                        .is_some_and(|n| n.trim().eq_ignore_ascii_case("auto"))
                {
                    return Err(EnvelopeError::BannedFlag("--mode auto".into()));
                }
                audit_decoded_banned(item)?;
            }
            Ok(())
        }
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                PermissionEnvelope::check_text_banned(k)?;
                let kl = k.trim().to_ascii_lowercase();
                if matches!(kl.as_str(), "mode" | "defaultmode") {
                    match v.as_str() {
                        Some(m) => {
                            let ml = m.trim().to_ascii_lowercase();
                            if matches!(
                                ml.as_str(),
                                "auto"
                                    | "bypasspermissions"
                                    | "dangerouslyskippermissions"
                                    | "*"
                                    | "all"
                            ) {
                                return Err(EnvelopeError::BannedFlag(m.to_string()));
                            }
                        }
                        None if !matches!(v, JsonValue::Null) => {
                            return Err(EnvelopeError::BannedFlag(format!(
                                "non-string {k} mode override"
                            )));
                        }
                        _ => {}
                    }
                }
                audit_decoded_banned(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn audit_write_set_field(doc: &JsonValue) -> Result<(), EnvelopeError> {
    let Some(ws) = doc.get("write_set") else {
        return Ok(());
    };
    if matches!(ws, JsonValue::Null) {
        return Ok(());
    }
    let arr = ws
        .as_array()
        .ok_or_else(|| EnvelopeError::InvalidJson("'write_set' must be an array".into()))?;
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            EnvelopeError::InvalidJson("'write_set' entries must be strings".into())
        })?;
        validate_relative_write_set_path(s).map_err(EnvelopeError::InvalidWriteSet)?;
    }
    Ok(())
}

fn audit_security_sections(doc: &JsonValue, preset: &str) -> Result<(), EnvelopeError> {
    let perms = require_opt_object(doc.get("permissions"), "permissions")?;
    let caps = require_opt_object(doc.get("capabilities"), "capabilities")?;
    let mcp = require_opt_object(doc.get("mcp"), "mcp")?;

    let mut scan = AllowScan::default();
    for container in [perms, Some(doc)].into_iter().flatten() {
        for key in ["allow", "allowedTools", "allowed_tools", "tools"] {
            if let Some(val) = container.get(key) {
                audit_allow_value(key, val, &mut scan)?;
            }
        }
    }

    let mut mcp_active = mcp.is_some_and(|m| {
        m.get("enabled")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
            || m.get("policy")
                .and_then(JsonValue::as_str)
                .is_some_and(|p| !p.trim().eq_ignore_ascii_case("deny"))
    });
    for container in [Some(doc), mcp, perms].into_iter().flatten() {
        for key in ["mcpServers", "mcp_servers"] {
            if audit_mcp_servers(container.get(key), key)? {
                mcp_active = true;
            }
        }
    }

    let has_hooks = audit_hooks(doc.get("hooks"))?
        || perms
            .map(|p| audit_hooks(p.get("hooks")))
            .transpose()?
            .unwrap_or(false);
    let has_env = audit_env_section(doc.get("env"))?
        || perms
            .map(|p| audit_env_section(p.get("env")))
            .transpose()?
            .unwrap_or(false);

    let (caps_present, cap_web, cap_write, cap_shell, cap_sub, cap_host) =
        inspect_capabilities(caps);
    let any_web = preset.eq_ignore_ascii_case("web-ro") || scan.perm_web || cap_web;
    let any_host = scan.perm_host.is_some() || cap_host || mcp_active || has_hooks || has_env;

    if any_web {
        if any_host {
            let detail = match scan.perm_host {
                Some(tool) => format!(
                    "envelope combines web access with local/shell/MCP/subagent tool '{tool}'"
                ),
                None if has_hooks => "web-capable envelope cannot declare executable hooks".into(),
                None if has_env => "web-capable envelope cannot declare env overrides".into(),
                None if mcp_active => "web-capable envelope cannot enable MCP or mcpServers".into(),
                None => "web access combined with local read, write, shell, MCP, or subagent spawn"
                    .into(),
            };
            return Err(EnvelopeError::LethalTrifectaViolation(detail));
        }
        if let Some(unknown) = scan.non_safe_web_tool {
            return Err(EnvelopeError::LethalTrifectaViolation(format!(
                "web-capable envelope allows non-allowlisted tool '{unknown}'"
            )));
        }
        if preset.eq_ignore_ascii_case("web-ro") && caps_present && !cap_web {
            return Err(EnvelopeError::LethalTrifectaViolation(
                "web-ro must declare web_fetch=true and hard-deny all host capabilities".into(),
            ));
        }
    }

    if preset.eq_ignore_ascii_case("readonly") {
        if let Some(bad) = scan.perm_write.or(scan.perm_exec).or(scan.perm_subagent) {
            return Err(EnvelopeError::LethalTrifectaViolation(format!(
                "readonly envelope forbids write/exec/subagent tool '{bad}'"
            )));
        }
        if scan.perm_web || cap_web || has_hooks || cap_write || cap_shell || cap_sub {
            return Err(EnvelopeError::LethalTrifectaViolation(
                "readonly envelope forbids web_fetch, local_write, shell_exec, hooks, or subagent_spawn"
                    .into(),
            ));
        }
    } else if preset.eq_ignore_ascii_case("verify-ro") {
        if let Some(bad) = scan.perm_write.or(scan.perm_subagent) {
            return Err(EnvelopeError::LethalTrifectaViolation(format!(
                "verify-ro envelope forbids write/subagent tool '{bad}'"
            )));
        }
        if scan.perm_web || cap_web || has_hooks || cap_write || cap_sub {
            return Err(EnvelopeError::LethalTrifectaViolation(
                "verify-ro envelope forbids web_fetch, local_write, hooks, or subagent_spawn"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn require_opt_object<'a>(
    val: Option<&'a JsonValue>,
    name: &str,
) -> Result<Option<&'a JsonValue>, EnvelopeError> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) if v.as_object().is_some() => Ok(Some(v)),
        Some(_) => Err(EnvelopeError::LethalTrifectaViolation(format!(
            "'{name}' must be a JSON object"
        ))),
    }
}

fn audit_mcp_servers(val: Option<&JsonValue>, key: &str) -> Result<bool, EnvelopeError> {
    let Some(v) = val else {
        return Ok(false);
    };
    if matches!(v, JsonValue::Null) {
        return Ok(false);
    }
    let entries = v.as_object().ok_or_else(|| {
        EnvelopeError::LethalTrifectaViolation(format!("'{key}' must be a JSON object"))
    })?;
    for (srv_name, _) in entries {
        let low = srv_name.to_ascii_lowercase();
        if low == "legatus" || low.contains("legatus_") || low.starts_with("legatus-") {
            return Err(EnvelopeError::LethalTrifectaViolation(format!(
                "'{key}' must never register lead-only server '{srv_name}'"
            )));
        }
    }
    Ok(!entries.is_empty())
}

fn audit_hooks(val: Option<&JsonValue>) -> Result<bool, EnvelopeError> {
    match val {
        None | Some(JsonValue::Null) => Ok(false),
        Some(JsonValue::Object(entries)) => Ok(!entries.is_empty()),
        Some(JsonValue::Array(items)) => Ok(!items.is_empty()),
        Some(_) => Err(EnvelopeError::LethalTrifectaViolation(
            "'hooks' must be a JSON object or array".into(),
        )),
    }
}

fn audit_env_section(val: Option<&JsonValue>) -> Result<bool, EnvelopeError> {
    let Some(v) = val else {
        return Ok(false);
    };
    if matches!(v, JsonValue::Null) {
        return Ok(false);
    }
    let entries = v.as_object().ok_or_else(|| {
        EnvelopeError::LethalTrifectaViolation("'env' must be a JSON object".into())
    })?;
    for (k, _) in entries {
        let up = k.trim().to_ascii_uppercase();
        if has_word(DANGEROUS_ENV_EXACT, &up)
            || DANGEROUS_ENV_PREFIXES
                .split_whitespace()
                .any(|p| up.starts_with(p))
        {
            return Err(EnvelopeError::LethalTrifectaViolation(format!(
                "envelope env override '{k}' is forbidden"
            )));
        }
    }
    Ok(!entries.is_empty())
}

fn audit_allow_value(
    key: &str,
    val: &JsonValue,
    scan: &mut AllowScan,
) -> Result<(), EnvelopeError> {
    match val {
        JsonValue::Null => Ok(()),
        JsonValue::Array(items) => {
            for item in items {
                let raw = item.as_str().ok_or_else(|| {
                    EnvelopeError::InvalidJson(format!("'{key}' entries must be strings"))
                })?;
                audit_allow_entry(raw, scan)?;
            }
            Ok(())
        }
        JsonValue::Object(entries) if key == "tools" => {
            for (k, v) in entries {
                if matches!(
                    k.as_str(),
                    "allow" | "allowed" | "allowedTools" | "allowed_tools"
                ) {
                    audit_allow_value(k, v, scan)?;
                } else if !matches!(k.as_str(), "deny" | "denied") && v.as_bool() != Some(false) {
                    audit_allow_entry(k, scan)?;
                }
            }
            Ok(())
        }
        _ => Err(EnvelopeError::LethalTrifectaViolation(format!(
            "'{key}' must be an array of tool names"
        ))),
    }
}

fn audit_allow_entry(raw: &str, scan: &mut AllowScan) -> Result<(), EnvelopeError> {
    let trimmed = raw.trim();
    let low = trimmed.to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.chars().any(|c| c.is_control())
        || trimmed.contains([',', '[', ']', '{', '}', '*', '?', ';', '|', '&', '$', '`'])
    {
        return Err(EnvelopeError::LethalTrifectaViolation(format!(
            "invalid, compound, or glob tool grant '{raw}' violates least-privilege isolation"
        )));
    }
    let head = low.split(['(', ' ', '\t']).next().unwrap_or(&low).trim();
    let parts: Vec<&str> = head
        .split([':', '/', '\\'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return Err(EnvelopeError::LethalTrifectaViolation(format!(
            "empty tool grant '{raw}'"
        )));
    }
    if low.contains("legatus_")
        || parts
            .iter()
            .any(|p| *p == "legatus" || p.starts_with("legatus-"))
    {
        return Err(EnvelopeError::LethalTrifectaViolation(
            "sub-agent envelope must never allow lead-only legatus_* tools".into(),
        ));
    }

    for part in &parts {
        let norm = strip_script_ext(part).replace('-', "_");
        if has_word(WEB_DETECT_TOOLS, &norm) {
            scan.perm_web = true;
        }
        if has_word(WRITE_TOOLS, &norm) {
            scan.perm_write = Some(raw.to_string());
            scan.perm_host = Some(raw.to_string());
        }
        if has_word(EXEC_TOOLS, &norm) {
            scan.perm_exec = Some(raw.to_string());
            scan.perm_host = Some(raw.to_string());
        }
        if has_word(SUBAGENT_TOOLS, &norm) {
            scan.perm_subagent = Some(raw.to_string());
            scan.perm_host = Some(raw.to_string());
        }
        if has_word(READ_AND_MCP_HOST_TOOLS, &norm) || norm.starts_with("mcp_") {
            scan.perm_host = Some(raw.to_string());
        }
    }
    if !is_strict_safe_web_entry(&low) {
        scan.non_safe_web_tool = Some(raw.to_string());
    }
    Ok(())
}

fn strip_script_ext(token: &str) -> &str {
    for ext in SCRIPT_EXTENSIONS.split_whitespace() {
        if let Some(stem) = token.strip_suffix(ext) {
            return stem;
        }
    }
    token
}

fn is_strict_safe_web_entry(low: &str) -> bool {
    if low.contains(['/', '\\', '(', ')', ' ', '\t', '.']) {
        return false;
    }
    let parts: Vec<&str> = low.split(':').collect();
    match parts.as_slice() {
        [tool] => has_word(SAFE_WEB_ONLY_TOOLS, tool),
        [ns, tool] => {
            !ns.is_empty()
                && !ns.starts_with("mcp")
                && ns
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                && has_word(SAFE_WEB_ONLY_TOOLS, tool)
        }
        _ => false,
    }
}

fn inspect_capabilities(caps: Option<&JsonValue>) -> (bool, bool, bool, bool, bool, bool) {
    let Some(caps) = caps else {
        return (false, false, false, false, false, false);
    };
    let bflag = |k: &str| caps.get(k).and_then(JsonValue::as_bool).unwrap_or(false);
    let active = |k: &str| match caps.get(k) {
        None | Some(JsonValue::Null) => false,
        Some(JsonValue::Str(s)) => !s.trim().eq_ignore_ascii_case("deny"),
        Some(JsonValue::Bool(b)) => *b,
        Some(_) => true,
    };
    let web = bflag("web_fetch");
    let local_write = bflag("local_write");
    let shell_active = active("shell_exec");
    let subagent_active = active("subagent_spawn");
    let host = bflag("local_read")
        || local_write
        || shell_active
        || active("mcp_bridges")
        || subagent_active;
    (true, web, local_write, shell_active, subagent_active, host)
}
