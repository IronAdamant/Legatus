//! Privacy-scrubbed `runs.jsonl` telemetry ledger, Zero-Reuse failed-session
//! ratchet, `Vigil` process-group registration, and `CoordinationHub` kill hooks.
//!
//! First-principles model:
//! - Every dispatched run is persisted to `.legatus/runs.jsonl` (or a configured
//!   `<harness>/runs.jsonl`) AFTER passing all free-text fields through
//!   `velum::privacy::redact` so host/model secrets never hit disk.
//! - Any failed, timed-out, malformed-stream, or integrity-violating session is
//!   monotonically stamped `resumable: false`; subsequent `--resume <session_id>`
//!   attempts are hard-refused (`resume_blocked_zero_reuse`).
//! - Spawned worker process groups are recorded for `Vigil` stale-session monitoring,
//!   and watchdog kills emit structured `CoordinationHub` lock-release payloads.

use std::error::Error;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LOCK_WAIT_LIMIT: Duration = Duration::from_secs(15);
const LOCK_STALE_AGE: Duration = Duration::from_secs(30);

use crate::path_guard::validate_ledger_path;
use crate::velum::crypto::id_hex;
use crate::velum::health::HealthState;
use crate::velum::json::JsonValue;
use crate::velum::privacy::{redact, PrivacyMode};

/// Canonical telemetry record persisted to `runs.jsonl`.
#[derive(Debug, Clone)]
pub struct RunRecord {
    pub run_id: String,
    pub session_id: String,
    pub wave_id: Option<String>,
    pub generation: u32,
    pub tier: u8,
    pub role: String,
    pub envelope: String,
    pub requested_host: String,
    pub effective_host: String,
    pub effective_model: String,
    pub fallback_triggered: bool,
    pub fallback_reason: Option<String>,
    pub status: String,
    pub resumable: bool,
    pub stream_result_verified: bool,
    pub worktree_clean_verified: bool,
    pub argv_edr_clean: bool,
    pub env_scrubbed: bool,
    pub wall_ms: u64,
    pub pid_group: Option<u32>,
    pub summary: String,
    pub timestamp_unix_ms: u64,
}

impl RunRecord {
    /// Generates a non-secret unique run ID (`leg-<16 hex>`).
    pub fn new_run_id() -> String {
        format!("leg-{}", id_hex(8))
    }

    /// Generates a non-secret unique session ID (`sess-<16 hex>`).
    pub fn new_session_id() -> String {
        format!("sess-{}", id_hex(8))
    }

    /// Current Unix timestamp in milliseconds.
    pub fn now_unix_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    /// Serializes this run record to canonical RFC 8259 JSON.
    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("run_id", JsonValue::Str(self.run_id.clone())),
            ("session_id", JsonValue::Str(self.session_id.clone())),
            ("wave_id", opt_str_json(self.wave_id.as_deref())),
            ("generation", JsonValue::Int(i64::from(self.generation))),
            ("tier", JsonValue::Int(i64::from(self.tier))),
            ("role", JsonValue::Str(self.role.clone())),
            ("envelope", JsonValue::Str(self.envelope.clone())),
            (
                "requested_host",
                JsonValue::Str(self.requested_host.clone()),
            ),
            (
                "effective_host",
                JsonValue::Str(self.effective_host.clone()),
            ),
            (
                "effective_model",
                JsonValue::Str(self.effective_model.clone()),
            ),
            (
                "fallback_triggered",
                JsonValue::Bool(self.fallback_triggered),
            ),
            (
                "fallback_reason",
                opt_str_json(self.fallback_reason.as_deref()),
            ),
            ("status", JsonValue::Str(self.status.clone())),
            ("resumable", JsonValue::Bool(self.resumable)),
            (
                "stream_result_verified",
                JsonValue::Bool(self.stream_result_verified),
            ),
            (
                "worktree_clean_verified",
                JsonValue::Bool(self.worktree_clean_verified),
            ),
            ("argv_edr_clean", JsonValue::Bool(self.argv_edr_clean)),
            ("env_scrubbed", JsonValue::Bool(self.env_scrubbed)),
            (
                "wall_ms",
                JsonValue::Int(self.wall_ms.min(i64::MAX as u64) as i64),
            ),
            (
                "pid_group",
                match self.pid_group {
                    Some(p) => JsonValue::Int(i64::from(p)),
                    None => JsonValue::Null,
                },
            ),
            ("summary", JsonValue::Str(self.summary.clone())),
            (
                "timestamp_unix_ms",
                JsonValue::Int(self.timestamp_unix_ms.min(i64::MAX as u64) as i64),
            ),
        ];
        if let Some(hook) = RunLedger::coordination_hub_release_payload(self) {
            fields.push(("coordination_hub_release_hook", hook));
        }
        JsonValue::object(fields)
    }
}

/// Process-group registration record written for `Vigil` stale-session monitoring.
#[derive(Debug, Clone)]
pub struct VigilRegistration {
    pub run_id: String,
    pub session_id: String,
    pub pid_group: u32,
    pub role: String,
    pub host: String,
    pub state: String,
    pub timestamp_unix_ms: u64,
}

impl VigilRegistration {
    /// Serializes the registration record to JSON.
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("tool", JsonValue::Str("legatus".to_string())),
            ("run_id", JsonValue::Str(self.run_id.clone())),
            ("session_id", JsonValue::Str(self.session_id.clone())),
            ("pid_group", JsonValue::Int(i64::from(self.pid_group))),
            ("role", JsonValue::Str(self.role.clone())),
            ("host", JsonValue::Str(self.host.clone())),
            ("state", JsonValue::Str(self.state.clone())),
            (
                "timestamp_unix_ms",
                JsonValue::Int(self.timestamp_unix_ms.min(i64::MAX as u64) as i64),
            ),
        ])
    }
}

/// Ledger persistence or Zero-Reuse ratchet error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    Io(String),
    UnsafePath(String),
    CorruptedLedger(String),
    ResumeBlockedZeroReuse(String),
    UnknownSession(String),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LedgerError::Io(msg) => write!(f, "ledger I/O error: {msg}"),
            LedgerError::UnsafePath(msg) => write!(f, "unsafe ledger path refused: {msg}"),
            LedgerError::CorruptedLedger(msg) => write!(f, "corrupted runs.jsonl ledger: {msg}"),
            LedgerError::ResumeBlockedZeroReuse(sess) => write!(
                f,
                "resume_blocked_zero_reuse: session '{sess}' is stamped resumable=false (Zero-Reuse ratchet forbids resuming failed sessions)"
            ),
            LedgerError::UnknownSession(sess) => write!(
                f,
                "resume_blocked_zero_reuse: session '{sess}' has no verified succeeded record in runs.jsonl"
            ),
        }
    }
}

impl Error for LedgerError {}

/// Append-only privacy-scrubbed telemetry ledger and Zero-Reuse session enforcer.
#[derive(Debug, Clone)]
pub struct RunLedger {
    pub dir: PathBuf,
    pub runs_file: PathBuf,
    pub vigil_file: PathBuf,
}

impl RunLedger {
    /// Opens the ledger view resolving precedence (`LEGATUS_RUNS_FILE` / `VIGIL_GROUPS_FILE`
    /// over `LEGATUS_DIR/{runs.jsonl,vigil-groups.jsonl}` over `<project_root>/.legatus/...`)
    /// without writing disk.
    pub fn for_project(project_root: &Path) -> Self {
        let dir =
            env_non_empty_path("LEGATUS_DIR").unwrap_or_else(|| project_root.join(".legatus"));
        let runs_file =
            env_non_empty_path("LEGATUS_RUNS_FILE").unwrap_or_else(|| dir.join("runs.jsonl"));
        let vigil_file = env_non_empty_path("VIGIL_GROUPS_FILE")
            .unwrap_or_else(|| dir.join("vigil-groups.jsonl"));
        Self {
            dir,
            runs_file,
            vigil_file,
        }
    }

    /// Opens a ledger anchored at an explicit `runs.jsonl` path (useful for harness integration/tests).
    pub fn with_runs_file(runs_file: PathBuf) -> Self {
        let dir = runs_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let vigil_file = dir.join("vigil-groups.jsonl");
        Self {
            dir,
            runs_file,
            vigil_file,
        }
    }

    /// Scrubs secrets from arbitrary free text via `velum::privacy::redact`.
    pub fn scrub_text(raw: &str) -> String {
        match redact(raw, PrivacyMode::Redact) {
            Ok(res) => res.text,
            Err(_) => "[REDACTED:privacy_budget_exceeded]".to_string(),
        }
    }

    /// Recursively scrubs both object keys AND string values inside a `JsonValue`.
    pub fn scrub_json(val: JsonValue) -> JsonValue {
        match val {
            JsonValue::Str(s) => JsonValue::Str(Self::scrub_text(&s)),
            JsonValue::Array(items) => {
                JsonValue::Array(items.into_iter().map(Self::scrub_json).collect())
            }
            JsonValue::Object(entries) => JsonValue::Object(
                entries
                    .into_iter()
                    .map(|(k, v)| (Self::scrub_text(&k), Self::scrub_json(v)))
                    .collect(),
            ),
            other => other,
        }
    }

    /// Produces a structured `CoordinationHub` lock-release hook payload when a run
    /// failed or was killed by the watchdog (`resumable == false`).
    pub fn coordination_hub_release_payload(record: &RunRecord) -> Option<JsonValue> {
        if record.resumable {
            return None;
        }
        Some(JsonValue::object(vec![
            ("event", JsonValue::Str("worker_terminated".to_string())),
            ("run_id", JsonValue::Str(record.run_id.clone())),
            ("session_id", JsonValue::Str(record.session_id.clone())),
            ("wave_id", opt_str_json(record.wave_id.as_deref())),
            ("generation", JsonValue::Int(i64::from(record.generation))),
            ("status", JsonValue::Str(record.status.clone())),
            ("resumable", JsonValue::Bool(false)),
            ("release_locks", JsonValue::Bool(true)),
        ]))
    }

    /// Validates `LEGATUS_DIR`, `runs_file`, and `vigil_file` against `.git`/`.sigillum`
    /// internals, Windows device prefixes/names, drive-relative paths, ADS, and symlink/junctions.
    pub fn validate_paths(&self) -> Result<(), LedgerError> {
        validate_ledger_path(&self.dir, "LEGATUS_DIR").map_err(LedgerError::UnsafePath)?;
        validate_ledger_path(&self.runs_file, "LEGATUS_RUNS_FILE")
            .map_err(LedgerError::UnsafePath)?;
        validate_ledger_path(&self.vigil_file, "VIGIL_GROUPS_FILE")
            .map_err(LedgerError::UnsafePath)?;
        Ok(())
    }

    /// Appends a privacy-scrubbed [`RunRecord`] atomically to `runs.jsonl`.
    pub fn append_run(&self, record: &RunRecord) -> Result<RunRecord, LedgerError> {
        validate_ledger_path(&self.dir, "LEGATUS_DIR").map_err(LedgerError::UnsafePath)?;
        validate_ledger_path(&self.runs_file, "LEGATUS_RUNS_FILE")
            .map_err(LedgerError::UnsafePath)?;
        let mut clean = record.clone();
        clean.run_id = Self::scrub_text(&clean.run_id);
        clean.session_id = Self::scrub_text(&clean.session_id);
        clean.wave_id = clean.wave_id.as_deref().map(Self::scrub_text);
        clean.role = Self::scrub_text(&clean.role);
        clean.envelope = Self::scrub_text(&clean.envelope);
        clean.effective_model = Self::scrub_text(&clean.effective_model);
        clean.summary = Self::scrub_text(&clean.summary);
        clean.fallback_reason = clean.fallback_reason.as_deref().map(Self::scrub_text);
        let line = clean.to_json().to_json_string();
        append_jsonl_locked(&self.runs_file, &line)?;
        Ok(clean)
    }

    /// Registers a spawned worker process group atomically for `Vigil` monitoring.
    pub fn register_vigil_group(&self, reg: &VigilRegistration) -> Result<(), LedgerError> {
        validate_ledger_path(&self.dir, "LEGATUS_DIR").map_err(LedgerError::UnsafePath)?;
        validate_ledger_path(&self.vigil_file, "VIGIL_GROUPS_FILE")
            .map_err(LedgerError::UnsafePath)?;
        let clean = VigilRegistration {
            run_id: Self::scrub_text(&reg.run_id),
            session_id: Self::scrub_text(&reg.session_id),
            pid_group: reg.pid_group,
            role: Self::scrub_text(&reg.role),
            host: Self::scrub_text(&reg.host),
            state: Self::scrub_text(&reg.state),
            timestamp_unix_ms: reg.timestamp_unix_ms,
        };
        let line = clean.to_json().to_json_string();
        append_jsonl_locked(&self.vigil_file, &line)
    }

    /// Enforces the monotonic Zero-Reuse failed-session ratchet: permits `--resume`
    /// ONLY when `session_id` has >= 1 recorded succeeded entry and ZERO `resumable: false` entries.
    pub fn check_resume_allowed(&self, session_id: &str) -> Result<(), LedgerError> {
        validate_ledger_path(&self.dir, "LEGATUS_DIR").map_err(LedgerError::UnsafePath)?;
        validate_ledger_path(&self.runs_file, "LEGATUS_RUNS_FILE")
            .map_err(LedgerError::UnsafePath)?;
        let trimmed = session_id.trim();
        if trimmed.is_empty() {
            return Err(LedgerError::UnknownSession(String::new()));
        }
        if !self.runs_file.exists() {
            return Err(LedgerError::UnknownSession(trimmed.to_string()));
        }
        let entries = self.read_all()?;
        let mut found_ok = false;
        for entry in entries {
            if entry.get("session_id").and_then(JsonValue::as_str) != Some(trimmed) {
                continue;
            }
            let resumable = entry
                .get("resumable")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let status = entry
                .get("status")
                .and_then(JsonValue::as_str)
                .unwrap_or("failed");
            if !resumable || status != "ok" {
                return Err(LedgerError::ResumeBlockedZeroReuse(trimmed.to_string()));
            }
            found_ok = true;
        }
        if !found_ok {
            return Err(LedgerError::UnknownSession(trimmed.to_string()));
        }
        Ok(())
    }

    /// Reads up to the `limit` most recent `runs.jsonl` records (newest first).
    /// Returns an empty list cleanly when `limit == 0`.
    pub fn read_recent(&self, limit: usize) -> Result<Vec<JsonValue>, LedgerError> {
        validate_ledger_path(&self.dir, "LEGATUS_DIR").map_err(LedgerError::UnsafePath)?;
        validate_ledger_path(&self.runs_file, "LEGATUS_RUNS_FILE")
            .map_err(LedgerError::UnsafePath)?;
        if limit == 0 || !self.runs_file.exists() {
            return Ok(Vec::new());
        }
        let mut all = self.read_all()?;
        all.reverse();
        if all.len() > limit {
            all.truncate(limit);
        }
        Ok(all)
    }

    /// Returns the path to `runs.jsonl`.
    pub fn runs_file_path(&self) -> &Path {
        &self.runs_file
    }

    /// Computes unambiguous 5-state `HealthState` for the `runs.jsonl` store without writing disk.
    pub fn inspect_health(&self) -> (HealthState, usize, String) {
        if let Err(e) = self.validate_paths() {
            return (HealthState::Error, 0, format!("Ledger error: {e}"));
        }
        if let Ok(meta) = fs::symlink_metadata(&self.dir) {
            if !meta.is_dir() {
                return (
                    HealthState::Error,
                    0,
                    "Ledger error: LEGATUS_DIR path exists and is not a directory".to_string(),
                );
            }
        }
        if self.dir.join(".indexing").exists() {
            return (
                HealthState::Indexing,
                0,
                "Ledger warming/indexing in progress (.indexing present).".to_string(),
            );
        }
        if !self.runs_file.exists() {
            if self.dir.is_dir() {
                return (
                    HealthState::ReadyEmpty,
                    0,
                    "Ledger directory initialized (0 runs).".to_string(),
                );
            }
            return (
                HealthState::Unindexed,
                0,
                "Ledger not yet initialized (runs.jsonl absent).".to_string(),
            );
        }
        match self.read_all() {
            Ok(records) if records.is_empty() => (
                HealthState::ReadyEmpty,
                0,
                "Ledger initialized (0 runs).".to_string(),
            ),
            Ok(records) => (
                HealthState::Ready,
                records.len(),
                format!("Ledger ready ({} runs recorded).", records.len()),
            ),
            Err(e) => (HealthState::Error, 0, format!("Ledger error: {e}")),
        }
    }

    fn read_all(&self) -> Result<Vec<JsonValue>, LedgerError> {
        const MAX_LEDGER_BYTES: u64 = 16 * 1024 * 1024;
        const MAX_LEDGER_LINE_BYTES: usize = 1024 * 1024;
        let content = crate::path_guard::read_regular_file_bounded(
            &self.runs_file,
            "runs.jsonl",
            MAX_LEDGER_BYTES,
        )
        .map_err(LedgerError::Io)?;
        let mut out = Vec::new();
        for (idx, raw) in content.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if line.len() > MAX_LEDGER_LINE_BYTES {
                return Err(LedgerError::CorruptedLedger(format!(
                    "line {}: exceeds maximum line length ({MAX_LEDGER_LINE_BYTES} bytes)",
                    idx + 1
                )));
            }
            let val = JsonValue::parse(line)
                .map_err(|e| LedgerError::CorruptedLedger(format!("line {}: {e}", idx + 1)))?;
            if val.as_object().is_none() {
                return Err(LedgerError::CorruptedLedger(format!(
                    "line {}: expected JSON object",
                    idx + 1
                )));
            }
            out.push(val);
        }
        Ok(out)
    }
}

fn append_jsonl_locked(path: &Path, json_line: &str) -> Result<(), LedgerError> {
    validate_ledger_path(path, "ledger").map_err(LedgerError::UnsafePath)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| LedgerError::Io(e.to_string()))?;
    }
    validate_ledger_path(path, "ledger").map_err(LedgerError::UnsafePath)?;
    let _lock = LedgerLock::acquire(path)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    let mut payload = String::with_capacity(json_line.len() + 1);
    payload.push_str(json_line);
    payload.push('\n');
    file.write_all(payload.as_bytes())
        .map_err(|e| LedgerError::Io(e.to_string()))?;
    file.flush().map_err(|e| LedgerError::Io(e.to_string()))
}

struct LedgerLock(PathBuf);

impl LedgerLock {
    fn acquire(target: &Path) -> Result<Self, LedgerError> {
        let mut os = target.as_os_str().to_os_string();
        os.push(".lock");
        let lock_path = PathBuf::from(os);
        let start = Instant::now();
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(mut f) => {
                    let _ = writeln!(f, "pid={}", std::process::id());
                    return Ok(Self(lock_path));
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    if let Ok(meta) = fs::symlink_metadata(&lock_path) {
                        if meta.file_type().is_symlink()
                            || crate::path_guard::is_reparse_point(&meta)
                        {
                            return Err(LedgerError::Io(format!(
                                "refusing symlink or reparse lock path '{}'",
                                lock_path.display()
                            )));
                        }
                        if let Ok(age) = meta.modified().and_then(|m| {
                            SystemTime::now()
                                .duration_since(m)
                                .map_err(|_| std::io::Error::other("clock"))
                        }) {
                            if age >= LOCK_STALE_AGE {
                                let _ = fs::remove_file(&lock_path);
                                continue;
                            }
                        }
                    }
                    if start.elapsed() >= LOCK_WAIT_LIMIT {
                        return Err(LedgerError::Io(format!(
                            "timed out waiting for ledger lock '{}'",
                            lock_path.display()
                        )));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => return Err(LedgerError::Io(e.to_string())),
            }
        }
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn env_non_empty_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key)
        .filter(|v| !v.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
}

fn opt_str_json(opt: Option<&str>) -> JsonValue {
    match opt {
        Some(s) => JsonValue::Str(s.to_string()),
        None => JsonValue::Null,
    }
}
