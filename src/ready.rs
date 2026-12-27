//! Readiness probe combining 5-state `HealthState` for the `runs.jsonl` ledger
//! with 5-state `ToolLedgerState` for out-of-process host adapters (`agy`,
//! `claude`, `local-model`, `git`) and `$HOME`/root refusal via `velum::root`.
//!
//! First-principles separation:
//! Store/ledger health (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`)
//! MUST NEVER be conflated with binary/probe outcomes (`PASS | FAIL |
//! NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`). `ReadyProbe` inspects both
//! without mutating disk and enforces bounded `wait_ms` on every probe.

use std::env;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::git_exec::GitExec;
use crate::ledger::RunLedger;
use crate::routing::{LocalProbeOutcome, StratifiedRouter, DEFAULT_WAIT_MS};
use crate::velum::health::{HealthState, ReadyEnvelope};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, run_with_deadline, ToolLedgerState};
use crate::velum::root::{discover_git_root, normalize_separators, RootError};

/// Package version reported in readiness envelopes.
pub const LEGATUS_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Single adapter probe result inside `tool_ledger[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterProbe {
    pub tool: String,
    pub status: ToolLedgerState,
    pub evidence: String,
}

impl AdapterProbe {
    /// Serializes this probe using canonical uppercase `ToolLedgerState` tokens.
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("tool", JsonValue::Str(self.tool.clone())),
            (
                "status",
                JsonValue::Str(self.status.as_str().to_ascii_uppercase()),
            ),
            ("evidence", JsonValue::Str(self.evidence.clone())),
        ])
    }
}

/// Complete readiness report emitted by `legatus ready --json` and `legatus_ready`.
#[derive(Debug, Clone)]
pub struct ReadyReport {
    pub project_root: PathBuf,
    pub envelope: ReadyEnvelope,
    pub run_count: usize,
    pub tool_ledger: Vec<AdapterProbe>,
}

impl ReadyReport {
    /// Serializes the readiness report matching `spec-project.md` Section 11.1.
    pub fn to_json(&self) -> JsonValue {
        let ledger_arr =
            JsonValue::Array(self.tool_ledger.iter().map(AdapterProbe::to_json).collect());
        let fix_val = match &self.envelope.fix {
            Some(f) => JsonValue::Str(f.clone()),
            None => JsonValue::Null,
        };
        JsonValue::object(vec![
            ("schema_version", JsonValue::Int(1)),
            ("tool", JsonValue::Str(self.envelope.tool.clone())),
            ("version", JsonValue::Str(self.envelope.version.clone())),
            (
                "project_root",
                JsonValue::Str(normalize_separators(&self.project_root)),
            ),
            ("ready", JsonValue::Bool(self.envelope.ready)),
            (
                "health",
                JsonValue::Str(self.envelope.health.as_str().to_string()),
            ),
            ("state", JsonValue::Str(self.envelope.state.clone())),
            ("summary", JsonValue::Str(self.envelope.summary.clone())),
            ("fix", fix_val),
            ("run_count", JsonValue::Int(self.run_count as i64)),
            ("tool_ledger", ledger_arr),
        ])
    }
}

/// Stateless readiness inspector honoring per-call `project_root`, `$HOME` guard,
/// and bounded `wait_ms` probes.
#[derive(Debug, Clone)]
pub struct ReadyProbe {
    pub local_url: String,
    pub wait_ms: u64,
}

impl Default for ReadyProbe {
    fn default() -> Self {
        let router = StratifiedRouter::default();
        Self {
            local_url: router.local_url,
            wait_ms: DEFAULT_WAIT_MS,
        }
    }
}

impl ReadyProbe {
    /// Creates a readiness probe pinned to a specific local endpoint and `wait_ms`.
    pub fn new(local_url: impl Into<String>, wait_ms: u64) -> Self {
        Self {
            local_url: local_url.into(),
            wait_ms: wait_ms.clamp(50, 30_000),
        }
    }

    /// Resolves `project_root` via `velum::root::discover_git_root` (enforcing `$HOME`
    /// and filesystem-root refusal unless `allow_home_root == true`).
    pub fn resolve_project_root(
        project_root: Option<&Path>,
        allow_home_root: bool,
    ) -> Result<PathBuf, RootError> {
        let start = match project_root {
            Some(p) => p.to_path_buf(),
            None => env::current_dir().map_err(|e| RootError::InvalidPath(e.to_string()))?,
        };
        discover_git_root(&start, allow_home_root)
    }

    /// Runs a read-only readiness probe across the ledger and all 4 host adapters,
    /// sharing a single overall `wait_ms` wall-clock deadline across all probes.
    pub fn check(
        &self,
        project_root: Option<&Path>,
        allow_home_root: bool,
    ) -> Result<ReadyReport, RootError> {
        let root = Self::resolve_project_root(project_root, allow_home_root)?;
        let ledger = RunLedger::for_project(&root);
        let (health, run_count, ledger_summary) = ledger.inspect_health();

        let deadline = Instant::now() + Duration::from_millis(self.wait_ms.clamp(50, 30_000));
        let agy_bin = env::var("LEGATUS_AGY_BIN").unwrap_or_else(|_| "agy".to_string());
        let claude_bin = env::var("LEGATUS_CLAUDE_BIN").unwrap_or_else(|_| "claude".to_string());
        let local_url = self.local_url.as_str();

        // Run all 4 independent probes concurrently against one shared `wait_ms` deadline
        // so one slow host CLI cannot starve `local-model` or `git`.
        let (agy, claude, local, git) = std::thread::scope(|s| {
            let h_agy = s.spawn(|| Self::probe_cli_binary("agy", &agy_bin, deadline));
            let h_claude = s.spawn(|| Self::probe_cli_binary("claude", &claude_bin, deadline));
            let h_local = s.spawn(|| probe_local_adapter(local_url, deadline));
            let h_git = s.spawn(|| GitExec::probe_version(deadline));
            (
                h_agy.join().unwrap_or_else(|_| panicked_probe("agy")),
                h_claude.join().unwrap_or_else(|_| panicked_probe("claude")),
                h_local
                    .join()
                    .unwrap_or_else(|_| panicked_probe("local-model")),
                h_git.join().unwrap_or_else(|_| panicked_probe("git")),
            )
        });

        let kernel_probe = legatus_sandbox_sys::probe_kernel_support();
        let kernel = AdapterProbe {
            tool: "kernel-sandbox".to_string(),
            status: if kernel_probe.supported {
                ToolLedgerState::Pass
            } else {
                ToolLedgerState::UnsupportedEnv
            },
            evidence: kernel_probe.detail,
        };
        let tool_ledger = vec![agy, claude, local, git, kernel];
        let adapter_summary = summarize_adapters(&tool_ledger);
        let full_summary = format!("{ledger_summary} {adapter_summary}");

        let mut env_out = ReadyEnvelope::new("legatus", LEGATUS_VERSION, health, full_summary);
        if let Some(fix) = remediation_for(health) {
            env_out = env_out.with_fix(fix);
        }

        Ok(ReadyReport {
            project_root: root,
            envelope: env_out,
            run_count,
            tool_ledger,
        })
    }

    /// Probes a single external CLI binary against `deadline`, reporting `PASS`,
    /// `FAIL` (non-zero exit or timeout), `NOT_INSTALLED`, or `NOT_RUN` if the
    /// shared `wait_ms` deadline was already exhausted.
    pub fn probe_cli_binary(label: &str, bin: &str, deadline: Instant) -> AdapterProbe {
        if bin == "git" {
            return GitExec::probe_version(deadline);
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return AdapterProbe {
                tool: label.to_string(),
                status: ToolLedgerState::NotRun,
                evidence: "wait_ms deadline exhausted before probe started".to_string(),
            };
        }
        let state = probe_binary(bin);
        if state != ToolLedgerState::Pass {
            return AdapterProbe {
                tool: label.to_string(),
                status: ToolLedgerState::NotInstalled,
                evidence: format!("{label} not found in PATH"),
            };
        }
        match run_with_deadline(bin, &["--version"], None, rem, 4096, &[]) {
            Ok(out) if !out.timed_out && out.exit_code == 0 => {
                let line = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let evidence = if line.is_empty() {
                    format!("{label} CLI found")
                } else {
                    line
                };
                AdapterProbe {
                    tool: label.to_string(),
                    status: ToolLedgerState::Pass,
                    evidence,
                }
            }
            Ok(out) if out.timed_out => AdapterProbe {
                tool: label.to_string(),
                status: ToolLedgerState::Fail,
                evidence: format!("{label} --version timed out"),
            },
            Ok(out) => AdapterProbe {
                tool: label.to_string(),
                status: ToolLedgerState::Fail,
                evidence: format!("{label} --version failed with exit code {}", out.exit_code),
            },
            Err(e) => AdapterProbe {
                tool: label.to_string(),
                status: e.state,
                evidence: e.message,
            },
        }
    }
}

fn probe_local_adapter(url: &str, deadline: Instant) -> AdapterProbe {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return AdapterProbe {
            tool: "local-model".to_string(),
            status: ToolLedgerState::NotRun,
            evidence: "wait_ms deadline exhausted before probe started".to_string(),
        };
    }
    let rem_ms = (rem.as_millis() as u64).max(50);
    match StratifiedRouter::probe_local_endpoint(url, rem_ms) {
        LocalProbeOutcome::Available(ev) => AdapterProbe {
            tool: "local-model".to_string(),
            status: ToolLedgerState::Pass,
            evidence: format!("loopback endpoint healthy ({ev})"),
        },
        LocalProbeOutcome::Unavailable(ev) => AdapterProbe {
            tool: "local-model".to_string(),
            status: ToolLedgerState::UnsupportedEnv,
            evidence: ev,
        },
        LocalProbeOutcome::SsrfBlocked(ev) => AdapterProbe {
            tool: "local-model".to_string(),
            status: ToolLedgerState::Fail,
            evidence: format!("SSRF check refused endpoint: {ev}"),
        },
    }
}

fn panicked_probe(label: &str) -> AdapterProbe {
    AdapterProbe {
        tool: label.to_string(),
        status: ToolLedgerState::Fail,
        evidence: format!("{label} probe thread panicked"),
    }
}

fn summarize_adapters(entries: &[AdapterProbe]) -> String {
    let parts: Vec<String> = entries
        .iter()
        .map(|e| format!("{}={}", e.tool, e.status.as_str().to_ascii_uppercase()))
        .collect();
    format!("Adapters: {}.", parts.join(", "))
}

fn remediation_for(health: HealthState) -> Option<&'static str> {
    match health {
        HealthState::Unindexed => {
            Some("Run a 'legatus run ...' dispatch to initialize runs.jsonl.")
        }
        HealthState::Indexing => Some("Wait for active ledger operation to finish."),
        HealthState::Error => Some("Inspect or repair malformed lines in runs.jsonl."),
        HealthState::ReadyEmpty | HealthState::Ready => None,
    }
}
