//! Stratified 3-tier acyclic delegation router, explicit full model ID validator,
//! detached-`HEAD` local-model guardrail, and presence-gated local-model failover.
//!
//! First-principles model:
//! - Tier 0 (Coordinator) delegates to Tier 1 frontier specialists or Tier 2 leaves.
//! - Tier 1 (`writer`, `analyst`, `debugger`, `critic`) enforces `Critic >= Producer`
//!   and may delegate only read-only Tier 2 `forager` leaves (strictly acyclic).
//! - Tier 2 (`forager`, `tester`, `curator`) holds zero spawn capability and enforces
//!   `forager != thinker` so raw exploratory noise never pollutes frontier context.
//! - Local-model probes validate endpoints via `velum::ssrf` (strict loopback pin)
//!   and `velum::http::check_host_header`, failing over cleanly on
//!   `NEMOTRON_UNAVAILABLE` to the configured cloud tier with structured logging.

use std::error::Error;
use std::fmt;
use std::path::PathBuf;

use crate::envelope::{EnvelopeError, EnvelopePreset, PermissionEnvelope};
pub use crate::local_probe::{LocalModelProbe, LocalProbeOutcome};
use crate::velum::ssrf::ResolvedTarget;
use crate::worktree::WorktreeGuard;

/// Default loopback endpoint for presence-gated local OpenAI-compatible/Nemotron servers.
pub const DEFAULT_LOCAL_URL: &str = "http://127.0.0.1:11434/v1/models";

/// Default bounded probe timeout in milliseconds (`wait_ms`).
pub const DEFAULT_WAIT_MS: u64 = 5000;

const AMBIGUOUS_ALIASES: &[&str] = &[
    "default", "auto", "latest", "fast", "smart", "best", "cheap", "frontier", "local", "none",
    "inherit", "sonnet", "opus", "haiku", "flash", "pro", "neon", "helium", "carbon", "nemotron",
    "ollama", "gpt", "claude", "gemini",
];

/// Delegation hierarchy tier (`Tier 0 -> Tier 1 -> Tier 2`, strictly acyclic).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Tier0 = 0,
    Tier1 = 1,
    Tier2 = 2,
}

impl Tier {
    pub fn parse(raw: &str) -> Result<Self, RoutingError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "tier0" | "lead" | "coordinator" => Ok(Self::Tier0),
            "1" | "tier1" | "frontier" => Ok(Self::Tier1),
            "2" | "tier2" | "leaf" => Ok(Self::Tier2),
            other => Err(RoutingError::InvalidTier(other.to_string())),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Worker role mapped deterministically to Tier 1 or Tier 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Writer,
    Analyst,
    Debugger,
    Critic,
    Forager,
    Tester,
    Curator,
}

impl Role {
    /// Parses Legatus native role names (`writer|analyst|debugger|critic|forager|tester|curator`)
    /// and Mem-Harness Role Kernel aliases (`scout` -> `forager`, `builder` -> `writer`,
    /// `runner` -> `tester`, `steward` -> `curator`).
    pub fn parse(raw: &str) -> Result<Self, RoutingError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "writer" | "builder" => Ok(Self::Writer),
            "analyst" => Ok(Self::Analyst),
            "debugger" => Ok(Self::Debugger),
            "critic" => Ok(Self::Critic),
            "forager" | "scout" => Ok(Self::Forager),
            "tester" | "runner" => Ok(Self::Tester),
            "curator" | "steward" => Ok(Self::Curator),
            other => Err(RoutingError::InvalidRole(other.to_string())),
        }
    }

    /// Maps any accepted role name or Mem-Harness alias to its canonical Legatus role string.
    pub fn canonical_name(raw: &str) -> Option<&'static str> {
        Self::parse(raw).ok().map(Self::as_str)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Writer => "writer",
            Self::Analyst => "analyst",
            Self::Debugger => "debugger",
            Self::Critic => "critic",
            Self::Forager => "forager",
            Self::Tester => "tester",
            Self::Curator => "curator",
        }
    }

    pub fn tier(self) -> Tier {
        match self {
            Self::Writer | Self::Analyst | Self::Debugger | Self::Critic => Tier::Tier1,
            Self::Forager | Self::Tester | Self::Curator => Tier::Tier2,
        }
    }
}

/// Target model host adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostKind {
    Agy,
    Claude,
    Local,
}

impl HostKind {
    pub fn parse(raw: &str) -> Result<Self, RoutingError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "agy" => Ok(Self::Agy),
            "claude" => Ok(Self::Claude),
            "local" => Ok(Self::Local),
            other => Err(RoutingError::InvalidHost(other.to_string())),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Local => "local",
        }
    }

    pub fn default_binary(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Local => "ollama",
        }
    }

    /// Single allowlisted auth environment variable permitted for this host.
    pub fn auth_env_var(self) -> &'static str {
        match self {
            Self::Agy => "ANTIGRAVITY_API_KEY",
            Self::Claude => "ANTHROPIC_API_KEY",
            Self::Local => "LOCAL_MODEL_API_KEY",
        }
    }
}

/// Capability rank used mechanically for `Critic >= Producer` and `forager != thinker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ModelRank {
    Leaf = 1,
    StandardFrontier = 2,
    HighFrontier = 3,
}

/// Input parameters for a stratified routing decision.
#[derive(Debug, Clone)]
pub struct RoutingRequest {
    pub caller_tier: Tier,
    pub requested_host: HostKind,
    pub fallback_host: Option<HostKind>,
    pub fallback_model: Option<String>,
    pub role: Role,
    pub envelope: EnvelopePreset,
    pub model: String,
    pub producer_tier: Option<String>,
    pub write_set: Vec<String>,
    pub stage4_preflight: bool,
    pub project_root: Option<PathBuf>,
    pub detached_head_override: Option<bool>,
    pub uncommitted_diff_override: Option<bool>,
}

/// Resolved execution plan returned by [`StratifiedRouter::route`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingDecision {
    pub tier: Tier,
    pub role: Role,
    pub envelope: PermissionEnvelope,
    pub requested_host: HostKind,
    pub effective_host: HostKind,
    pub effective_model: String,
    pub model_rank: ModelRank,
    pub fallback_triggered: bool,
    pub fallback_reason: Option<String>,
    pub fallback_detail: Option<String>,
}

/// Fail-closed routing error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingError {
    InvalidTier(String),
    InvalidRole(String),
    InvalidHost(String),
    AcyclicViolation(String),
    AmbiguousModelId(String),
    ForagerThinkerViolation(String),
    CriticBelowProducer {
        critic_model: String,
        critic_rank: u8,
        producer_rank: u8,
    },
    DetachedHeadGuardrail(String),
    SsrfBlocked(String),
    LocalUnavailableNoFallback(String),
    Envelope(EnvelopeError),
}

impl fmt::Display for RoutingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTier(t) => write!(f, "invalid tier '{t}'"),
            Self::InvalidRole(r) => write!(f, "invalid role '{r}'"),
            Self::InvalidHost(h) => write!(f, "invalid host '{h}'"),
            Self::AcyclicViolation(m) => write!(f, "acyclic tier violation: {m}"),
            Self::AmbiguousModelId(m) => write!(f, "explicit full model ID required: {m}"),
            Self::ForagerThinkerViolation(m) => write!(f, "forager != thinker: {m}"),
            Self::CriticBelowProducer {
                critic_model,
                critic_rank,
                producer_rank,
            } => write!(
                f,
                "Critic >= Producer violated: '{critic_model}' (rank {critic_rank}) < producer (rank {producer_rank})"
            ),
            Self::DetachedHeadGuardrail(m) => write!(f, "detached-HEAD guardrail refused: {m}"),
            Self::SsrfBlocked(m) => write!(f, "SSRF check blocked endpoint: {m}"),
            Self::LocalUnavailableNoFallback(m) => {
                write!(f, "NEMOTRON_UNAVAILABLE with no valid fallback: {m}")
            }
            Self::Envelope(e) => write!(f, "{e}"),
        }
    }
}

impl Error for RoutingError {}

struct ResolvedHost {
    host: HostKind,
    model: String,
    rank: ModelRank,
    fallback_triggered: bool,
    reason: Option<String>,
    detail: Option<String>,
}

/// Stratified 3-tier delegation router and presence-gated local-model failover engine.
#[derive(Debug, Clone)]
pub struct StratifiedRouter {
    pub local_url: String,
    pub wait_ms: u64,
}

impl Default for StratifiedRouter {
    fn default() -> Self {
        let local_url = std::env::var("LEGATUS_LOCAL_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_LOCAL_URL.to_string());
        Self {
            local_url,
            wait_ms: DEFAULT_WAIT_MS,
        }
    }
}

impl StratifiedRouter {
    pub fn new(local_url: impl Into<String>, wait_ms: u64) -> Self {
        Self {
            local_url: local_url.into(),
            wait_ms: wait_ms.clamp(100, 60_000),
        }
    }

    /// Validates an explicit full model ID (rejecting aliases/whitespace/banned flags).
    pub fn validate_explicit_model_id(model: &str) -> Result<ModelRank, RoutingError> {
        let trimmed = model.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(RoutingError::AmbiguousModelId(
                "model ID must be non-empty without whitespace or control chars".into(),
            ));
        }
        if trimmed.starts_with('-') {
            return Err(RoutingError::AmbiguousModelId(format!(
                "model ID '{trimmed}' must not start with '-' (flag injection refused)"
            )));
        }
        if PermissionEnvelope::check_text_banned(trimmed).is_err() {
            return Err(RoutingError::AmbiguousModelId(
                "model ID contains a banned flag token".into(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if AMBIGUOUS_ALIASES.contains(&lower.as_str()) {
            return Err(RoutingError::AmbiguousModelId(format!(
                "ambiguous short alias '{trimmed}' is forbidden"
            )));
        }
        if trimmed.len() < 6
            || trimmed.starts_with(['/', '.'])
            || trimmed.ends_with('/')
            || trimmed.contains("..")
            || !trimmed.contains(['-', '/', ':', '.'])
            || !trimmed.chars().any(|c| c.is_ascii_digit())
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
        {
            return Err(RoutingError::AmbiguousModelId(format!(
                "'{trimmed}' is not an explicit full versioned model ID"
            )));
        }
        Ok(infer_model_rank(&lower))
    }

    /// Validates a local-model endpoint via `velum::ssrf` (strict loopback pin)
    /// and `velum::http::check_host_header`.
    pub fn validate_local_url(url: &str) -> Result<ResolvedTarget, RoutingError> {
        LocalModelProbe::validate_url(url).map_err(RoutingError::SsrfBlocked)
    }

    /// Performs a bounded loopback HTTP/1.1 health probe within `wait_ms`.
    pub fn probe_local_endpoint(url: &str, wait_ms: u64) -> LocalProbeOutcome {
        LocalModelProbe::probe(url, wait_ms)
    }

    /// Evaluates tier topology, model ladder, detached-`HEAD` guardrails, and
    /// local-model presence failover into a concrete [`RoutingDecision`].
    pub fn route(&self, req: &RoutingRequest) -> Result<RoutingDecision, RoutingError> {
        let target_tier = req.role.tier();
        enforce_acyclic(req.caller_tier, target_tier, req.role, req.envelope)?;
        let primary_rank = Self::validate_explicit_model_id(&req.model)?;
        enforce_forager_not_thinker(req.role, req.requested_host, primary_rank, &req.model)?;
        enforce_critic_parity(
            req.role,
            &req.model,
            primary_rank,
            req.producer_tier.as_deref(),
        )?;
        if req.requested_host == HostKind::Local {
            enforce_local_detached_head_guardrail(req)?;
        }

        let resolved = self.resolve_host_and_failover(req, primary_rank)?;
        let envelope = PermissionEnvelope::build(
            req.envelope,
            resolved.host.as_str(),
            Some(req.role.as_str()),
            target_tier.as_u8(),
            req.write_set.clone(),
        )
        .map_err(RoutingError::Envelope)?;

        Ok(RoutingDecision {
            tier: target_tier,
            role: req.role,
            envelope,
            requested_host: req.requested_host,
            effective_host: resolved.host,
            effective_model: resolved.model,
            model_rank: resolved.rank,
            fallback_triggered: resolved.fallback_triggered,
            fallback_reason: resolved.reason,
            fallback_detail: resolved.detail,
        })
    }

    fn resolve_host_and_failover(
        &self,
        req: &RoutingRequest,
        primary_rank: ModelRank,
    ) -> Result<ResolvedHost, RoutingError> {
        if req.requested_host != HostKind::Local {
            return Ok(ResolvedHost {
                host: req.requested_host,
                model: req.model.trim().to_string(),
                rank: primary_rank,
                fallback_triggered: false,
                reason: None,
                detail: None,
            });
        }
        match Self::probe_local_endpoint(&self.local_url, self.wait_ms) {
            LocalProbeOutcome::SsrfBlocked(msg) => Err(RoutingError::SsrfBlocked(msg)),
            LocalProbeOutcome::Available(_) => Ok(ResolvedHost {
                host: HostKind::Local,
                model: req.model.trim().to_string(),
                rank: primary_rank,
                fallback_triggered: false,
                reason: None,
                detail: None,
            }),
            LocalProbeOutcome::Unavailable(detail) => {
                let fb_host = req
                    .fallback_host
                    .filter(|h| *h != HostKind::Local)
                    .ok_or_else(|| RoutingError::LocalUnavailableNoFallback(detail.clone()))?;
                let fb_model = req
                    .fallback_model
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RoutingError::LocalUnavailableNoFallback("fallback_model required".into())
                    })?;
                let fb_rank = Self::validate_explicit_model_id(fb_model)?;
                enforce_forager_not_thinker(req.role, fb_host, fb_rank, fb_model)?;
                enforce_critic_parity(req.role, fb_model, fb_rank, req.producer_tier.as_deref())?;
                Ok(ResolvedHost {
                    host: fb_host,
                    model: fb_model.to_string(),
                    rank: fb_rank,
                    fallback_triggered: true,
                    reason: Some("NEMOTRON_UNAVAILABLE".into()),
                    detail: Some(detail),
                })
            }
        }
    }
}

fn enforce_acyclic(
    caller: Tier,
    target: Tier,
    role: Role,
    envelope: EnvelopePreset,
) -> Result<(), RoutingError> {
    match caller {
        Tier::Tier0 => Ok(()),
        Tier::Tier1
            if target == Tier::Tier2 && role == Role::Forager && envelope.is_read_only() =>
        {
            Ok(())
        }
        Tier::Tier1 => Err(RoutingError::AcyclicViolation(
            "Tier 1 specialists may delegate only read-only Tier 2 forager leaves".into(),
        )),
        Tier::Tier2 => Err(RoutingError::AcyclicViolation(
            "Tier 2 terminal leaves hold zero sub-agent spawn capability".into(),
        )),
    }
}

fn enforce_forager_not_thinker(
    role: Role,
    host: HostKind,
    rank: ModelRank,
    model: &str,
) -> Result<(), RoutingError> {
    if role == Role::Forager && rank != ModelRank::Leaf {
        return Err(RoutingError::ForagerThinkerViolation(format!(
            "forager leaf must not run on frontier thinker model '{model}'"
        )));
    }
    if role.tier() == Tier::Tier1 && host == HostKind::Local {
        return Err(RoutingError::ForagerThinkerViolation(format!(
            "Tier 1 specialist '{}' cannot route to local leaf host",
            role.as_str()
        )));
    }
    Ok(())
}

fn enforce_critic_parity(
    role: Role,
    critic_model: &str,
    critic_rank: ModelRank,
    producer_tier: Option<&str>,
) -> Result<(), RoutingError> {
    if role != Role::Critic {
        return Ok(());
    }
    let Some(raw) = producer_tier.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    let prod_rank = match raw.to_ascii_lowercase().as_str() {
        "2" | "tier2" | "leaf" | "low" => ModelRank::Leaf,
        "1" | "tier1" | "standard" | "medium" => ModelRank::StandardFrontier,
        "3" | "high" | "frontier" | "carbon" | "opus" | "neon-high" => ModelRank::HighFrontier,
        other => infer_model_rank(other),
    };
    if critic_rank < prod_rank {
        return Err(RoutingError::CriticBelowProducer {
            critic_model: critic_model.to_string(),
            critic_rank: critic_rank as u8,
            producer_rank: prod_rank as u8,
        });
    }
    Ok(())
}

fn infer_model_rank(lower: &str) -> ModelRank {
    const HIGH: &[&str] = &[
        "carbon",
        "opus",
        "neon-high",
        "helium-xhigh",
        "frontier",
        "ultra",
        "gpt-5",
    ];
    const LEAF: &[&str] = &[
        "helium-low",
        "helium-medium",
        "haiku",
        "nano",
        "mini",
        "flash",
        "nemotron",
        "ollama/",
        "local-",
        "-low",
    ];
    if LEAF.iter().any(|k| lower.contains(k)) {
        ModelRank::Leaf
    } else if HIGH.iter().any(|k| lower.contains(k)) {
        ModelRank::HighFrontier
    } else {
        ModelRank::StandardFrontier
    }
}

fn enforce_local_detached_head_guardrail(req: &RoutingRequest) -> Result<(), RoutingError> {
    if req.role != Role::Curator && !req.stage4_preflight {
        return Ok(());
    }
    let detached = req.detached_head_override.unwrap_or_else(|| {
        req.project_root
            .as_deref()
            .is_some_and(WorktreeGuard::is_detached_head)
    });
    if req.role == Role::Curator && (detached || req.envelope == EnvelopePreset::ReadWrite) {
        return Err(RoutingError::DetachedHeadGuardrail(
            "card-governed curators cannot run in detached-HEAD local-model worktrees".into(),
        ));
    }
    if req.stage4_preflight {
        let dirty = req.uncommitted_diff_override.unwrap_or_else(|| {
            req.project_root
                .as_deref()
                .is_some_and(WorktreeGuard::has_uncommitted_diff)
        });
        if detached || dirty {
            return Err(RoutingError::DetachedHeadGuardrail(
                "uncommitted-diff Stage 4 pre-flights cannot run in detached-HEAD local worktrees"
                    .into(),
            ));
        }
    }
    Ok(())
}
