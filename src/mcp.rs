//! Lead-only MCP JSON-RPC 2.0 handler (`legatus-mcp`) over `velum::mcp`.
//!
//! First-principles lead-only enforcement:
//! Tier 1/2 sub-agents MUST NEVER invoke `legatus_*` tools to recursively spawn
//! worker trees. `LegatusMcpHandler` inspects session environment markers on
//! every call and hard-refuses any sub-agent session with `ErrorClass::PolicyDenied`
//! (`lead_only_refused`), enforces strict parameter typing (zero silent coercion
//! or fallback on invalid params), forbids wire binary/auth overrides, and exposes
//! compact-by-default lead tools (`legatus_ready`, `legatus_dispatch`, `legatus_run`,
//! `legatus_status`, `legatus_runs_status`, `legatus_envelope_inspect`).

use std::path::PathBuf;

use crate::dispatcher::{
    detect_subagent_env_live, detect_subagent_env_pairs, DispatchCoordinator, DispatchParams,
};
use crate::envelope::{EnvelopePreset, PermissionEnvelope};
use crate::ledger::RunLedger;
use crate::ready::{ReadyProbe, LEGATUS_VERSION};
use crate::routing::DEFAULT_WAIT_MS;
use crate::velum::compact::{
    shape_json_items, shape_json_object, CompactConfig, DEFAULT_MAX_BYTES,
};
use crate::velum::json::JsonValue;
use crate::velum::mcp::{
    ErrorClass, McpHandler, McpServerInfo, ToolAnnotations, ToolResult, ToolSpec,
};
use crate::velum::root::RootError;
use legatus_sandbox_sys::SandboxMode;

/// Lead-only MCP server handler for Legatus.
#[derive(Debug, Clone, Default)]
pub struct LegatusMcpHandler {
    env_override: Option<Vec<(String, String)>>,
    host_bin_override: Option<PathBuf>,
}

impl LegatusMcpHandler {
    /// Creates a production handler inspecting live process environment variables.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a deterministic handler inspecting an explicit environment snapshot (for tests).
    pub fn with_env_snapshot(vars: Vec<(String, String)>) -> Self {
        Self {
            env_override: Some(vars),
            host_bin_override: None,
        }
    }

    /// Attaches a trusted binary override (constructor-only, never accepted via MCP wire args).
    pub fn with_host_bin_override(mut self, bin: PathBuf) -> Self {
        self.host_bin_override = Some(bin);
        self
    }

    /// Checks whether any sub-agent session env var is active, returning the offending var name.
    pub fn detect_subagent_env(&self) -> Option<String> {
        match &self.env_override {
            Some(v) => detect_subagent_env_pairs(v),
            None => detect_subagent_env_live(),
        }
    }
}

impl McpHandler for LegatusMcpHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "legatus-mcp".to_string(),
            version: LEGATUS_VERSION.to_string(),
            instructions: "Lead-only stratified cross-model headless dispatcher and Lethal-Trifecta sandbox runner. Sub-agent sessions are hard-refused.".to_string(),
        }
    }

    fn tools(&self) -> Vec<ToolSpec> {
        let ready_s = obj_schema(
            &[],
            &[
                ("project_root", "string"),
                ("allow_home_root", "boolean"),
                ("local_url", "string"),
                ("wait_ms", "integer"),
                ("verbose", "boolean"),
            ],
        );
        let status_s = obj_schema(
            &[],
            &[
                ("limit", "integer"),
                ("project_root", "string"),
                ("allow_home_root", "boolean"),
                ("verbose", "boolean"),
            ],
        );
        let env_s = obj_schema(
            &["envelope"],
            &[
                ("envelope", "string"),
                ("host", "string"),
                ("role", "string"),
                ("tier", "integer"),
                ("write_set", "array"),
            ],
        );
        let dispatch_s = obj_schema(
            &["host", "role", "envelope", "model"],
            &[
                ("host", "string"),
                ("fallback_host", "string"),
                ("fallback_model", "string"),
                ("role", "string"),
                ("envelope", "string"),
                ("model", "string"),
                ("producer_tier", "string"),
                ("write_set", "array"),
                ("prompt_file", "string"),
                ("prompt", "string"),
                ("resume", "string"),
                ("wave_id", "string"),
                ("generation", "integer"),
                ("timeout_secs", "integer"),
                ("notification_timeout_secs", "integer"),
                ("wait_ms", "integer"),
                ("local_url", "string"),
                ("stream_json", "boolean"),
                ("stage4_preflight", "boolean"),
                ("project_root", "string"),
                ("allow_home_root", "boolean"),
                ("sandbox", "string"),
                ("verbose", "boolean"),
            ],
        );
        vec![
            tool_spec("legatus_ready", "Probe 5-state HealthState for runs.jsonl and 5-state ToolLedgerState for agy, claude, local-model, git, and kernel-sandbox.", ready_s, true),
            tool_spec("legatus_dispatch", "Lead-only: dispatch a sandboxed headless cross-model worker under strict 3-tier routing, Lethal-Trifecta envelope, env scrubbing, EDR staging, and NDJSON verification.", dispatch_s.clone(), false),
            tool_spec("legatus_run", "Lead-only alias for legatus_dispatch: dispatch a sandboxed headless worker.", dispatch_s, false),
            tool_spec("legatus_status", "Lead-only: inspect recent privacy-scrubbed runs.jsonl telemetry and Zero-Reuse resumable ratchet status.", status_s.clone(), true),
            tool_spec("legatus_runs_status", "Lead-only alias for legatus_status: inspect runs.jsonl telemetry and resumable ratchet state.", status_s, true),
            tool_spec("legatus_envelope_inspect", "Render and validate a least-privilege permission envelope without spawning a worker.", env_s, true),
        ]
    }

    fn call_tool(&self, name: &str, args: &JsonValue) -> ToolResult {
        if let Some(var) = self.detect_subagent_env() {
            return ToolResult::err(
                ErrorClass::PolicyDenied,
                format!(
                    "lead_only_refused: legatus-mcp tools cannot be invoked from a sub-agent session (detected env '{var}')"
                ),
            );
        }
        match name {
            "legatus_ready" => handle_ready(args),
            "legatus_dispatch" | "legatus_run" => handle_dispatch(
                args,
                self.host_bin_override.clone(),
                self.env_override.as_deref(),
            ),
            "legatus_status" | "legatus_runs_status" => handle_status(args),
            "legatus_envelope_inspect" => handle_envelope_inspect(args),
            _ => ToolResult::err(ErrorClass::NotFound, format!("unknown tool '{name}'")),
        }
    }
}

fn handle_ready(args: &JsonValue) -> ToolResult {
    let root = match opt_str_checked(args, "project_root") {
        Ok(v) => v.map(PathBuf::from),
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let allow_home = match opt_bool_checked(args, "allow_home_root", false) {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let verbose = match opt_bool_checked(args, "verbose", false) {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let wait_ms = match opt_u64_checked(args, "wait_ms", DEFAULT_WAIT_MS) {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let local_url = match opt_str_checked(args, "local_url") {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let mut probe = ReadyProbe::default();
    if let Some(url) = local_url {
        probe.local_url = url;
    }
    probe.wait_ms = wait_ms;

    match probe.check(root.as_deref(), allow_home) {
        Ok(report) => {
            let cfg = compact_cfg(verbose);
            ToolResult::ok(shape_json_object(report.to_json(), &cfg).serialized)
        }
        Err(e) => map_root_err(e),
    }
}

fn handle_dispatch(
    args: &JsonValue,
    host_bin_override: Option<PathBuf>,
    env_override: Option<&[(String, String)]>,
) -> ToolResult {
    for forbidden in ["host_bin", "fallback_bin", "auth_env", "caller_tier"] {
        if args.get(forbidden).is_some() {
            return ToolResult::err(
                ErrorClass::PolicyDenied,
                format!("parameter '{forbidden}' is forbidden over MCP"),
            );
        }
    }
    let params = match parse_dispatch_params(args, host_bin_override) {
        Ok(p) => p,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let (code, payload) = DispatchCoordinator::dispatch_with_env(&params, env_override);
    if code == 0 {
        ToolResult::ok(payload.to_json_string())
    } else {
        ToolResult {
            text: payload.to_json_string(),
            is_error: true,
            fence_stored_data: false,
        }
    }
}

fn parse_dispatch_params(
    args: &JsonValue,
    host_bin_override: Option<PathBuf>,
) -> Result<DispatchParams, String> {
    Ok(DispatchParams {
        host: req_str_checked(args, "host")?,
        fallback_host: opt_str_checked(args, "fallback_host")?,
        fallback_model: opt_str_checked(args, "fallback_model")?,
        role: req_str_checked(args, "role")?,
        envelope: req_str_checked(args, "envelope")?,
        model: req_str_checked(args, "model")?,
        producer_tier: opt_str_checked(args, "producer_tier")?,
        write_set: opt_str_array_checked(args, "write_set")?,
        prompt_file: opt_str_checked(args, "prompt_file")?.map(PathBuf::from),
        prompt_text: opt_str_checked(args, "prompt")?,
        resume_session: opt_str_checked(args, "resume")?,
        wave_id: opt_str_checked(args, "wave_id")?,
        generation: u32::try_from(opt_u64_checked(args, "generation", 1)?)
            .map_err(|_| "'generation' exceeds u32::MAX".to_string())?,
        timeout_secs: opt_u64_checked(args, "timeout_secs", 120)?,
        notification_timeout_secs: opt_u64_checked(args, "notification_timeout_secs", 60)?,
        wait_ms: opt_u64_checked(args, "wait_ms", DEFAULT_WAIT_MS)?,
        local_url: opt_str_checked(args, "local_url")?,
        host_bin: host_bin_override.clone(),
        fallback_bin: host_bin_override,
        auth_env_var: None,
        stream_json_stdin: opt_bool_checked(args, "stream_json", false)?,
        stage4_preflight: opt_bool_checked(args, "stage4_preflight", false)?,
        caller_tier: 0,
        project_root: opt_str_checked(args, "project_root")?.map(PathBuf::from),
        allow_home_root: opt_bool_checked(args, "allow_home_root", false)?,
        sandbox_mode: match opt_str_checked(args, "sandbox")? {
            Some(s) => SandboxMode::parse(&s)?,
            None => SandboxMode::Auto,
        },
        verbose: opt_bool_checked(args, "verbose", false)?,
    })
}

fn handle_status(args: &JsonValue) -> ToolResult {
    let root_opt = match opt_str_checked(args, "project_root") {
        Ok(v) => v.map(PathBuf::from),
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let allow_home = match opt_bool_checked(args, "allow_home_root", false) {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let limit = match opt_u64_checked(args, "limit", 20) {
        Ok(v) => v as usize,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let verbose = match opt_bool_checked(args, "verbose", false) {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };

    let root = match ReadyProbe::resolve_project_root(root_opt.as_deref(), allow_home) {
        Ok(r) => r,
        Err(e) => return map_root_err(e),
    };
    let ledger = RunLedger::for_project(&root);
    if let Err(e) = ledger.validate_paths() {
        return ToolResult::err(ErrorClass::PolicyDenied, e.to_string());
    }
    let (health, total, _) = ledger.inspect_health();
    let runs = match ledger.read_recent(limit) {
        Ok(r) => r,
        Err(e) => return ToolResult::err(ErrorClass::Internal, e.to_string()),
    };
    let shaped = shape_json_items(
        vec![
            ("schema_version", JsonValue::Int(1)),
            ("tool", JsonValue::Str("legatus".to_string())),
            ("health", JsonValue::Str(health.as_str().to_string())),
            ("total_runs", JsonValue::Int(total as i64)),
        ],
        "runs",
        runs,
        &compact_cfg(verbose),
    );
    ToolResult::ok(shaped.serialized)
}

fn handle_envelope_inspect(args: &JsonValue) -> ToolResult {
    let envelope = match req_str_checked(args, "envelope") {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let host = match opt_str_checked(args, "host") {
        Ok(v) => v.unwrap_or_else(|| "agy".to_string()),
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let role = match opt_str_checked(args, "role") {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let tier_raw = match opt_u64_checked(args, "tier", 2) {
        Ok(v) if v <= 2 => v as u8,
        Ok(v) => {
            return ToolResult::err(
                ErrorClass::InvalidParams,
                format!("'tier' must be 0, 1, or 2 (got {v})"),
            )
        }
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };
    let tier = tier_raw;
    let write_set = match opt_str_array_checked(args, "write_set") {
        Ok(v) => v,
        Err(m) => return ToolResult::err(ErrorClass::InvalidParams, m),
    };

    let preset = match EnvelopePreset::parse(&envelope) {
        Ok(p) => p,
        Err(e) => return ToolResult::err(ErrorClass::PolicyDenied, e.to_string()),
    };
    let env = match PermissionEnvelope::build(preset, &host, role.as_deref(), tier, write_set) {
        Ok(e) => e,
        Err(e) => return ToolResult::err(ErrorClass::PolicyDenied, e.to_string()),
    };
    let rendered = env.to_settings_json();
    let validation = match PermissionEnvelope::validate_json(&rendered.to_json_string()) {
        Ok(v) => v.to_json(),
        Err(e) => return ToolResult::err(ErrorClass::PolicyDenied, e.to_string()),
    };
    ToolResult::ok(
        JsonValue::object(vec![("validation", validation), ("settings", rendered)])
            .to_json_string(),
    )
}

fn map_root_err(e: RootError) -> ToolResult {
    match e {
        RootError::HomeDirRefused(_)
        | RootError::FilesystemRootRefused(_)
        | RootError::UnsafePath(_) => ToolResult::err(ErrorClass::PolicyDenied, e.to_string()),
        RootError::InvalidPath(_)
        | RootError::NotGitRepo(_)
        | RootError::NoValidWorkspace { .. } => {
            ToolResult::err(ErrorClass::InvalidParams, e.to_string())
        }
    }
}

fn req_str_checked(args: &JsonValue, key: &str) -> Result<String, String> {
    opt_str_checked(args, key)?.ok_or_else(|| format!("missing required string '{key}'"))
}

fn opt_str_checked(args: &JsonValue, key: &str) -> Result<Option<String>, String> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Err(format!("'{key}' cannot be empty or whitespace"))
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        Some(_) => Err(format!("'{key}' must be a non-empty string")),
    }
}

fn opt_bool_checked(args: &JsonValue, key: &str, default: bool) -> Result<bool, String> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(JsonValue::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("'{key}' must be a boolean")),
    }
}

fn opt_u64_checked(args: &JsonValue, key: &str, default: u64) -> Result<u64, String> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(default),
        Some(v) => v
            .as_u64()
            .ok_or_else(|| format!("'{key}' must be a non-negative integer")),
    }
}

fn opt_str_array_checked(args: &JsonValue, key: &str) -> Result<Vec<String>, String> {
    match args.get(key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("'{key}' elements must be strings"))?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(format!("'{key}' must be an array of strings")),
    }
}

fn compact_cfg(verbose: bool) -> CompactConfig {
    if verbose {
        CompactConfig::verbose()
    } else {
        CompactConfig::compact(DEFAULT_MAX_BYTES)
    }
}

fn tool_spec(name: &str, desc: &str, schema: JsonValue, read_only: bool) -> ToolSpec {
    ToolSpec {
        name: name.to_string(),
        description: desc.to_string(),
        input_schema: schema,
        annotations: ToolAnnotations {
            title: name.to_string(),
            read_only_hint: read_only,
            destructive_hint: !read_only,
            idempotent_hint: read_only,
            open_world_hint: !read_only,
        },
    }
}

fn obj_schema(required: &[&str], props: &[(&str, &str)]) -> JsonValue {
    let prop_entries = props
        .iter()
        .map(|(k, t)| {
            (
                *k,
                JsonValue::object(vec![("type", JsonValue::Str((*t).into()))]),
            )
        })
        .collect();
    let mut fields = vec![("type", JsonValue::Str("object".into()))];
    if !required.is_empty() {
        fields.push((
            "required",
            JsonValue::Array(
                required
                    .iter()
                    .map(|r| JsonValue::Str((*r).into()))
                    .collect(),
            ),
        ));
    }
    fields.push(("properties", JsonValue::object(prop_entries)));
    JsonValue::object(fields)
}
