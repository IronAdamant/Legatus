//! End-to-end dispatch coordinator unifying root validation, Zero-Reuse checks,
//! stratified routing, sandboxed execution, NDJSON verification, telemetry
//! persistence, and compact JSON response shaping.
//!
//! First-principles DRY design:
//! Both the `legatus` CLI and the lead-only `legatus-mcp` server call
//! [`DispatchCoordinator::dispatch`] so every safety invariant executes along a
//! single auditable code path.

use std::env;
use std::path::{Path, PathBuf};

use crate::envelope::EnvelopePreset;
use crate::ledger::{RunLedger, RunRecord};
use crate::ready::ReadyProbe;
use crate::routing::{HostKind, Role, RoutingDecision, RoutingRequest, StratifiedRouter, Tier};
use crate::sandbox::{SandboxError, SandboxOutcome, SandboxRequest, SandboxedRunner};
use crate::stream::StreamResultParser;
use crate::velum::compact::{shape_json_object, CompactConfig, DEFAULT_MAX_BYTES};
use crate::velum::json::JsonValue;
use crate::worktree::WorktreeGuard;
use legatus_sandbox_sys::{IsolationTier, SandboxMode};

const SUBAGENT_BOOL_ENV_VARS: &[&str] = &[
    "LEGATUS_SUBAGENT",
    "MEM_HARNESS_SUBAGENT",
    "HARNESS_SUBAGENT",
    "CLAUDE_SUBAGENT",
    "CLAUDE_CODE_SUBAGENT",
    "CLAUDE_AGENT_ID",
    "AGY_SUBAGENT",
    "AGY_SUBAGENT_ID",
    "ANTIGRAVITY_SUBAGENT",
    "SUBAGENT_ID",
    "SWARM_WORKER",
    "SUBAGENT_SESSION",
    "IS_SUBAGENT",
    "LEGATUS_RUN_ID",
];

const SUBAGENT_ROLE_VALUES: &[&str] = &[
    "forager", "tester", "writer", "critic", "analyst", "debugger", "curator", "scout", "builder",
    "runner", "steward", "worker", "subagent",
];

/// Inspects an explicit `(key, value)` environment snapshot and returns the first
/// active sub-agent session indicator (case-insensitive).
pub fn detect_subagent_env_pairs(pairs: &[(String, String)]) -> Option<String> {
    let mut agy_conv: Option<&str> = None;
    let mut agy_root_conv: Option<&str> = None;
    for (k, v) in pairs {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key_up = k.to_ascii_uppercase();
        let val_lo = trimmed.to_ascii_lowercase();
        if key_up == "ANTIGRAVITY_CONVERSATION_ID" {
            agy_conv = Some(trimmed);
        } else if key_up == "ANTIGRAVITY_ROOT_CONVERSATION_ID" {
            agy_root_conv = Some(trimmed);
        }
        if SUBAGENT_BOOL_ENV_VARS.contains(&key_up.as_str())
            && !matches!(val_lo.as_str(), "0" | "false" | "no" | "off")
        {
            return Some(k.clone());
        }
        if key_up == "MEM_HARNESS_AGENT_ID"
            && !matches!(val_lo.as_str(), "main" | "lead" | "coordinator")
        {
            return Some(k.clone());
        }
        if matches!(key_up.as_str(), "LEGATUS_TIER" | "AGENT_TIER")
            && !matches!(val_lo.as_str(), "0" | "tier0" | "lead" | "coordinator")
        {
            return Some(k.clone());
        }
        if matches!(key_up.as_str(), "LEGATUS_ROLE" | "AGENT_ROLE")
            && SUBAGENT_ROLE_VALUES.contains(&val_lo.as_str())
        {
            return Some(k.clone());
        }
    }
    if let (Some(conv), Some(root)) = (agy_conv, agy_root_conv) {
        if !conv.eq_ignore_ascii_case(root) {
            return Some("ANTIGRAVITY_CONVERSATION_ID!=ANTIGRAVITY_ROOT_CONVERSATION_ID".into());
        }
    }
    None
}

/// Inspects the live process environment for any active sub-agent session indicator.
pub fn detect_subagent_env_live() -> Option<String> {
    let pairs: Vec<(String, String)> = env::vars().collect();
    detect_subagent_env_pairs(&pairs)
}

/// Shared dispatch parameters passed by `legatus run` and `legatus_dispatch` / `legatus_run`.
#[derive(Debug, Clone)]
pub struct DispatchParams {
    pub host: String,
    pub fallback_host: Option<String>,
    pub fallback_model: Option<String>,
    pub role: String,
    pub envelope: String,
    pub model: String,
    pub producer_tier: Option<String>,
    pub write_set: Vec<String>,
    pub prompt_file: Option<PathBuf>,
    pub prompt_text: Option<String>,
    pub resume_session: Option<String>,
    pub wave_id: Option<String>,
    pub generation: u32,
    pub timeout_secs: u64,
    pub notification_timeout_secs: u64,
    pub wait_ms: u64,
    pub local_url: Option<String>,
    pub host_bin: Option<PathBuf>,
    pub fallback_bin: Option<PathBuf>,
    pub auth_env_var: Option<String>,
    pub stream_json_stdin: bool,
    pub stage4_preflight: bool,
    pub caller_tier: u8,
    pub project_root: Option<PathBuf>,
    pub allow_home_root: bool,
    pub sandbox_mode: SandboxMode,
    pub verbose: bool,
}

/// Stateless end-to-end worker dispatch coordinator.
#[derive(Debug, Default, Clone, Copy)]
pub struct DispatchCoordinator;

impl DispatchCoordinator {
    /// Runs the full fail-closed dispatch pipeline against live process env and returns
    /// `(exit_code, json_payload)`.
    pub fn dispatch(params: &DispatchParams) -> (u8, JsonValue) {
        Self::dispatch_with_env(params, None)
    }

    /// Runs the full fail-closed dispatch pipeline using an optional env snapshot
    /// (live `std::env::vars()` when `None`), enforcing lead-only subagent refusal
    /// identically for both CLI `legatus run` and MCP `legatus_dispatch`.
    pub fn dispatch_with_env(
        params: &DispatchParams,
        env_override: Option<&[(String, String)]>,
    ) -> (u8, JsonValue) {
        let subagent_var = match env_override {
            Some(pairs) => detect_subagent_env_pairs(pairs),
            None => detect_subagent_env_live(),
        };
        if let Some(var) = subagent_var {
            return (
                1,
                refusal_json(
                    "lead_only_refused",
                    &format!(
                        "lead_only_refused: legatus dispatch cannot be invoked from a sub-agent session (detected env '{var}')"
                    ),
                ),
            );
        }
        if params.timeout_secs == 0 {
            return (
                1,
                refusal_json(
                    "policy_refused",
                    "timeout_secs == 0 (fail-closed: zero budget)",
                ),
            );
        }
        let root = match ReadyProbe::resolve_project_root(
            params.project_root.as_deref(),
            params.allow_home_root,
        ) {
            Ok(r) => r,
            Err(e) => return (1, refusal_json("policy_refused", &e.to_string())),
        };

        let ledger = RunLedger::for_project(&root);
        if let Err(e) = ledger.validate_paths() {
            return (1, refusal_json("policy_refused", &e.to_string()));
        }
        if let Some(ref sess) = params.resume_session {
            if let Err(e) = ledger.check_resume_allowed(sess) {
                return (1, refusal_json("resume_blocked_zero_reuse", &e.to_string()));
            }
        }

        let prompt_text = match load_prompt(
            &root,
            params.prompt_file.as_deref(),
            params.prompt_text.as_deref(),
        ) {
            Ok(p) => p,
            Err((code, status, msg)) => return (code, refusal_json(status, &msg)),
        };

        let decision = match build_routing_decision(params, &root) {
            Ok(d) => d,
            Err(msg) => return (1, refusal_json("policy_refused", &msg)),
        };

        let run_id = RunRecord::new_run_id();
        let session_id = params
            .resume_session
            .clone()
            .unwrap_or_else(RunRecord::new_session_id);
        let bin_override = if decision.fallback_triggered {
            params.fallback_bin.clone()
        } else {
            params.host_bin.clone()
        };

        let sb_req = SandboxRequest {
            run_id: run_id.clone(),
            session_id: session_id.clone(),
            role: decision.role.as_str().to_string(),
            project_root: root,
            effective_host: decision.effective_host,
            effective_model: decision.effective_model.clone(),
            envelope: decision.envelope.clone(),
            prompt_text,
            stream_json_stdin: params.stream_json_stdin,
            resume_session: params.resume_session.clone(),
            timeout_secs: params.timeout_secs,
            notification_timeout_secs: params.notification_timeout_secs.max(1),
            binary_override: bin_override,
            auth_env_var: params.auth_env_var.clone(),
            extra_args: Vec::new(),
            skip_git_integrity: false,
            sandbox_mode: params.sandbox_mode,
        };

        let outcome = match SandboxedRunner.execute(&sb_req, Some(&ledger)) {
            Ok(o) => o,
            Err(SandboxError::PolicyRefused(m))
            | Err(SandboxError::KernelUnsupported(m))
            | Err(SandboxError::EdrArgvViolation(m)) => {
                return (1, refusal_json("policy_refused", &m));
            }
            Err(e) => {
                let mut rec =
                    failed_record(&run_id, &session_id, params, &decision, &e.to_string());
                if let Err(le) = ledger.append_run(&rec) {
                    rec.summary = RunLedger::scrub_text(&format!(
                        "{}; ledger write failed: {le}",
                        rec.summary
                    ));
                }
                return (
                    1,
                    shape_dispatch_json(&rec, None, &decision, params.verbose),
                );
            }
        };

        let (status, resumable, stream_ok, raw_summary, raw_events) = classify_run(&outcome);
        let scrubbed_events =
            raw_events.map(|evs| evs.into_iter().map(RunLedger::scrub_json).collect());
        let mut record = RunRecord {
            run_id,
            session_id,
            wave_id: params.wave_id.as_deref().map(RunLedger::scrub_text),
            generation: params.generation,
            tier: decision.tier.as_u8(),
            role: decision.role.as_str().to_string(),
            envelope: decision.envelope.preset.as_str().to_string(),
            requested_host: decision.requested_host.as_str().to_string(),
            effective_host: decision.effective_host.as_str().to_string(),
            effective_model: decision.effective_model.clone(),
            fallback_triggered: decision.fallback_triggered,
            fallback_reason: decision
                .fallback_reason
                .as_deref()
                .map(RunLedger::scrub_text),
            status: status.to_string(),
            resumable,
            stream_result_verified: stream_ok,
            worktree_clean_verified: outcome.worktree_clean_verified,
            argv_edr_clean: outcome.argv_edr_clean,
            env_scrubbed: outcome.env_scrubbed,
            isolation_tier: outcome.isolation_tier.as_str().to_string(),
            wall_ms: outcome.wall_ms,
            pid_group: Some(outcome.pid_group),
            summary: RunLedger::scrub_text(&raw_summary),
            timestamp_unix_ms: RunRecord::now_unix_ms(),
        };

        // Fail closed when runs.jsonl cannot be persisted so Zero-Reuse telemetry is never bypassed.
        let persisted = match ledger.append_run(&record) {
            Ok(p) => p,
            Err(le) => {
                record.status = "failed".to_string();
                record.resumable = false;
                record.summary = RunLedger::scrub_text(&format!(
                    "ledger persistence failed ({le}); prior summary: {}",
                    record.summary
                ));
                record
            }
        };
        let code = if persisted.status == "ok" { 0 } else { 1 };
        (
            code,
            shape_dispatch_json(&persisted, scrubbed_events, &decision, params.verbose),
        )
    }
}

/// Builds a canonical privacy-scrubbed refusal JSON envelope.
pub fn refusal_json(status: &str, detail: &str) -> JsonValue {
    JsonValue::object(vec![
        ("schema_version", JsonValue::Int(1)),
        ("tool", JsonValue::Str("legatus".to_string())),
        ("status", JsonValue::Str(status.to_string())),
        ("resumable", JsonValue::Bool(false)),
        ("error", JsonValue::Str(RunLedger::scrub_text(detail))),
    ])
}

fn build_routing_decision(params: &DispatchParams, root: &Path) -> Result<RoutingDecision, String> {
    let caller_tier = Tier::parse(&params.caller_tier.to_string()).map_err(|e| e.to_string())?;
    let requested_host = HostKind::parse(&params.host).map_err(|e| e.to_string())?;
    let fallback_host = match params.fallback_host.as_deref() {
        Some(raw) => Some(HostKind::parse(raw).map_err(|e| e.to_string())?),
        None => None,
    };
    let role = Role::parse(&params.role).map_err(|e| e.to_string())?;
    let preset = EnvelopePreset::parse(&params.envelope).map_err(|e| e.to_string())?;

    let mut router = StratifiedRouter::default();
    if let Some(ref url) = params.local_url {
        router.local_url = url.clone();
    }
    router.wait_ms = params.wait_ms.clamp(50, 60_000);

    router
        .route(&RoutingRequest {
            caller_tier,
            requested_host,
            fallback_host,
            fallback_model: params.fallback_model.clone(),
            role,
            envelope: preset,
            model: params.model.clone(),
            producer_tier: params.producer_tier.clone(),
            write_set: params.write_set.clone(),
            stage4_preflight: params.stage4_preflight,
            project_root: Some(root.to_path_buf()),
            detached_head_override: None,
            uncommitted_diff_override: None,
        })
        .map_err(|e| e.to_string())
}

fn classify_run(
    outcome: &SandboxOutcome,
) -> (&'static str, bool, bool, String, Option<Vec<JsonValue>>) {
    if outcome.timed_out {
        return (
            "timeout",
            false,
            false,
            format!("watchdog killed worker after {} ms", outcome.wall_ms),
            None,
        );
    }
    if !outcome.worktree_clean_verified {
        return (
            "readonly_worktree_violation",
            false,
            false,
            "read-only worker mutated git worktree state (git status --short changed)".to_string(),
            None,
        );
    }
    match StreamResultParser::parse(&outcome.stdout) {
        Err(e) => ("malformed_stream_result", false, false, e.to_string(), None),
        Ok(parsed) => {
            if outcome.exit_code == 0 && parsed.status_ok {
                ("ok", true, true, parsed.summary, Some(parsed.events))
            } else {
                let msg = if parsed.summary.is_empty() {
                    format!(
                        "worker failed (exit_code={}, result_status={})",
                        outcome.exit_code, parsed.status_label
                    )
                } else {
                    parsed.summary
                };
                ("failed", false, true, msg, Some(parsed.events))
            }
        }
    }
}

fn load_prompt(
    root: &Path,
    file: Option<&Path>,
    text: Option<&str>,
) -> Result<String, (u8, &'static str, String)> {
    if let Some(p) = file {
        let safe_path =
            WorktreeGuard::ensure_within_root(root, p).map_err(|e| (1, "policy_refused", e))?;
        return crate::path_guard::read_regular_file_bounded(
            &safe_path,
            "--prompt-file",
            4 * 1024 * 1024,
        )
        .map_err(|e| (1, "policy_refused", e));
    }
    text.map(str::to_string).ok_or_else(|| {
        (
            2,
            "usage_error",
            "either --prompt-file or --prompt is required".to_string(),
        )
    })
}

fn failed_record(
    run_id: &str,
    session_id: &str,
    params: &DispatchParams,
    decision: &RoutingDecision,
    summary: &str,
) -> RunRecord {
    RunRecord {
        run_id: run_id.to_string(),
        session_id: session_id.to_string(),
        wave_id: params.wave_id.as_deref().map(RunLedger::scrub_text),
        generation: params.generation,
        tier: decision.tier.as_u8(),
        role: decision.role.as_str().to_string(),
        envelope: decision.envelope.preset.as_str().to_string(),
        requested_host: decision.requested_host.as_str().to_string(),
        effective_host: decision.effective_host.as_str().to_string(),
        effective_model: decision.effective_model.clone(),
        fallback_triggered: decision.fallback_triggered,
        fallback_reason: decision
            .fallback_reason
            .as_deref()
            .map(RunLedger::scrub_text),
        status: "failed".to_string(),
        resumable: false,
        stream_result_verified: false,
        worktree_clean_verified: true,
        argv_edr_clean: true,
        env_scrubbed: true,
        isolation_tier: IsolationTier::PolicyOnly.as_str().to_string(),
        wall_ms: 0,
        pid_group: None,
        summary: RunLedger::scrub_text(summary),
        timestamp_unix_ms: RunRecord::now_unix_ms(),
    }
}

fn shape_dispatch_json(
    rec: &RunRecord,
    events: Option<Vec<JsonValue>>,
    decision: &RoutingDecision,
    verbose: bool,
) -> JsonValue {
    let fb_reason = rec
        .fallback_reason
        .as_ref()
        .map_or(JsonValue::Null, |r| JsonValue::Str(r.clone()));
    let mut fields = vec![
        ("schema_version", JsonValue::Int(1)),
        ("tool", JsonValue::Str("legatus".to_string())),
        ("run_id", JsonValue::Str(rec.run_id.clone())),
        ("session_id", JsonValue::Str(rec.session_id.clone())),
        ("tier", JsonValue::Int(i64::from(rec.tier))),
        ("role", JsonValue::Str(rec.role.clone())),
        ("envelope", JsonValue::Str(rec.envelope.clone())),
        ("requested_host", JsonValue::Str(rec.requested_host.clone())),
        ("effective_host", JsonValue::Str(rec.effective_host.clone())),
        (
            "effective_model",
            JsonValue::Str(rec.effective_model.clone()),
        ),
        (
            "fallback_triggered",
            JsonValue::Bool(rec.fallback_triggered),
        ),
        ("fallback_reason", fb_reason),
        ("status", JsonValue::Str(rec.status.clone())),
        ("resumable", JsonValue::Bool(rec.resumable)),
        (
            "stream_result_verified",
            JsonValue::Bool(rec.stream_result_verified),
        ),
        (
            "worktree_clean_verified",
            JsonValue::Bool(rec.worktree_clean_verified),
        ),
        ("argv_edr_clean", JsonValue::Bool(rec.argv_edr_clean)),
        ("env_scrubbed", JsonValue::Bool(rec.env_scrubbed)),
        ("isolation_tier", JsonValue::Str(rec.isolation_tier.clone())),
        (
            "wall_ms",
            JsonValue::Int(rec.wall_ms.min(i64::MAX as u64) as i64),
        ),
        (
            "result",
            JsonValue::object(vec![
                ("event", JsonValue::Str("result".to_string())),
                ("summary", JsonValue::Str(rec.summary.clone())),
            ]),
        ),
        ("truncated_count", JsonValue::Int(0)),
        ("verbose_hint", JsonValue::Null),
    ];
    if verbose {
        fields.push(("rendered_envelope", decision.envelope.to_settings_json()));
        if let Some(ev) = events {
            fields.push(("events", JsonValue::Array(ev)));
        }
        if let Some(hook) = RunLedger::coordination_hub_release_payload(rec) {
            fields.push(("coordination_hub_release_hook", hook));
        }
    }
    let cfg = if verbose {
        CompactConfig::verbose()
    } else {
        CompactConfig::compact(DEFAULT_MAX_BYTES)
    };
    shape_json_object(JsonValue::object(fields), &cfg).value
}
