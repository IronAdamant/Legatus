# Legatus — Project Engineering Specification (Phase 0.0)

> **Project Name:** `Legatus` (*Latin: "delegated envoy under strict mandate"*)  
> **Suite Slot:** Standalone Binary + Optional Lead-Only `Mem-Harness` Backend `#19` (`stratified-headless-dispatcher`)  
> **Source Spec:** Idea 2.5 — *Stratified Cross-Model Headless Dispatcher and Lethal-Trifecta Sandbox Runner*  
> **Status:** Phase 0.0 Approved Blueprint (`2026-12-25`) — No code authored yet.

---

## 1. Objective & First-Principles Motivation

Running every sub-agent on the same frontier model with unrestricted host permissions triggers four compounding failures:

1. **The Lethal Trifecta:** A single agent process able to (a) read untrusted external/web content, (b) read private local files/credentials, and (c) execute shell commands or exfiltrate data converts any prompt-injected webpage into a full host compromise.
2. **KV Prefix Pollution & Cost Explosion:** Using frontier reasoning models for broad grep sweeps, log parsing, or raw test runs burns budget and contaminates frontier attention with exploratory noise (`forager != thinker`).
3. **Silent Stalls, Hung Stdin & Fake Exit `0`:** Headless child workers launched without OS-level `Stdio::null()` stdin closure hang on `fd 0`, run without hard watchdog wakeups, or exit `0` after an instant crash or truncated output.
4. **EDR/AV Command-Line Kills:** Passing multi-line prompts, CVE IDs, exploit prose, or banned flag names directly in `argv` triggers Windows Defender/EDR substring kills (`Access is denied` / silent exit `1`).

**Legatus** solves all four from first principles as a standalone, pure-`std` Rust dispatcher and hardened OS sandbox runner.

---

## 2. Non-Goals & Why Legatus Must Be Standalone

| Existing Tool | Single-Owner Scope | Why Headless Cross-Model Dispatch Does NOT Belong There |
| :--- | :--- | :--- |
| `Mem-Harness` | Passive MCP proxy & lifecycle hook router | Explicitly never spawns external model CLIs (`agy -p`, `claude -p`, local Nemotron/Ollama), generates OS-level headless permission envelopes, or routes cross-model failover. |
| `Vigil` | Passive stale-session watchman | Monitors registered process groups and heartbeats; does not launch or sandbox model workers. |
| `CoordinationHub` | Worktree locks, waves & session ledger | Tracks locks and `resumable: false` wave state; delegates OS worker sandboxing to Legatus. |

**Explicit Non-Goals:**
- Legatus is **lead-only** — Tier 2 workers and sub-agents are never allowed to call `legatus_*` tools (omitted from sub-agent allow-lists and hard-denied in `Mem-Harness` `PreToolUse`).
- Legatus **never** silently installs `agy`, `claude`, Ollama, or local model servers.
- Legatus **never** launches a child process with `--dangerously-skip-permissions`, `--mode auto`, or `--print-timeout`.

---

## 3. Architectural & Modularity Invariants

- **Language & Toolchain:** Pure-`std` Rust `1.83.0` (`edition = "2021"`), `#![forbid(unsafe_code)]`.
- **Zero External Dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` all empty; `Cargo.lock` contains strictly `1` package (`legatus`); enforced by `tests/zero_deps.rs`.
- **Extreme Modularity:** Every `.rs` source file stays strictly `<500` executable LOC, defines at most **one primary domain type**, keeps control-flow nesting `<= 50 LOC`, and contains zero unresolved `// TODO` markers.
- **Root Documentation Discipline:** Strictly `README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `LLM_Development.md` at root; detailed docs live exclusively in `wiki-local/` (Markdown only).

---

## 4. The Four Shared Standalone Conventions

1. **Per-Call `project_root` & `$HOME`/Root Guard (`velum::root`):**
   - Every CLI subcommand (`--project-root <path>`) and MCP tool (`project_root?: string`) resolves the nearest `.git` root (handling linked worktrees and Windows `\\?\`/NTFS sanitization).
   - Hard-refuses `$HOME` (`USERPROFILE`, `HOME`, `C:\Users\*`, `/Users/*`, `/home/*`) and filesystem roots (`C:\`, `/`) unless explicit `allow_home_root: true` (`--allow-home-root`) is passed.
2. **Compact-by-Default Outputs (`velum::compact`):**
   - Default CLI `--json` and MCP responses target `<= 2–4 KB` (surfacing `run_id`, `status`, `effective_host`, `effective_model`, `fallback_triggered`, `result_summary`, `wall_ms`, `worktree_clean`) with `truncated_count` and `verbose_hint`; pass `--verbose` / `verbose: true` for full event streams and rendered settings envelopes.
3. **Unambiguous 5-State `HealthState` Distinct from `ToolLedgerState` (`velum::health` + `velum::os_tools`):**
   - `legatus ready --json` and `legatus_ready` emit `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) for the `runs.jsonl` telemetry store, strictly separated from `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`) for `agy`, `claude`, local model endpoint, and `git`.
4. **Bounded Watchdog & Synchronous `wait_ms` Deadlines:**
   - Local model health probes honor `wait_ms` (default `5000 ms`, failing over cleanly on timeout/unavailable).
   - Dispatched headless workers enforce explicit `notification_timeout_s` and `hard_timeout_s` (`--timeout-secs`, default `120 s`) with process-group/tree kill so no worker can hang indefinitely.

---

## 5. Stratified 3-Tier Delegation & Model Ladder (`src/routing.rs`)

### 5.1 Acyclic 3-Tier Topology
- **Tier 0 (Executive Coordinator):** Dispatches Tier 1 and Tier 2 workers; never edits repository code directly.
- **Tier 1 (Frontier Specialists — `writer`, `analyst`, `debugger`, `critic`):**
  - Routed to frontier models (`Neon medium/high`, optional `Carbon` escalation, `Helium high/xhigh` for light Green Zone or orthogonal cross-model peer review).
  - **Mechanical `Critic >= Producer` Invariant:** When dispatching a `critic` alongside a recorded producer tier (`--producer-tier`), Legatus refuses any critic model ranked below the producer's capability tier.
  - May delegate ONLY read-only Tier 2 forager leaves (strictly acyclic; cannot spawn Tier 0 or Tier 1).
- **Tier 2 (Disposable Terminal Leaves — `forager`, `tester`, `curator`):**
  - Routed to fast/low-cost cloud models (`Helium low/medium`) or **presence-gated local models** (Nemotron/Ollama), enforcing **`forager != thinker`** so raw exploratory noise never enters frontier context windows.
  - Holds **zero** sub-agent spawning capability (hard-denied in generated settings envelope).

### 5.2 Explicit Full Model IDs & Local-Model Failover
- **Zero Ambiguous Aliases:** Rejects empty model fields or ambiguous aliases (`"default"`, `"auto"`, `"latest"`, `"fast"`, `"smart"`). Requires an explicit live-discovered full model identifier.
- **Presence-Gated Local-Model Probe (`velum::ssrf` Loopback-Pinned):**
  - When `--host local` is selected, Legatus validates the endpoint URL via `velum::ssrf` (loopback-pinned by default; refuses non-ASCII hosts, embedded credentials, and cloud metadata IPs) and performs a bounded health probe (`wait_ms`).
  - If the local server is unreachable or returns `UNAVAILABLE` (`NEMOTRON_UNAVAILABLE`), Legatus fails over cleanly to the configured `--fallback-host` (`agy` or `claude`) + `--fallback-model` and logs `fallback_triggered: true`, `fallback_reason: "NEMOTRON_UNAVAILABLE"` in both the JSON response and `runs.jsonl`.
- **Local-Model Detached-`HEAD` Guardrails:** Hard-refuses routing card-governed `curator` roles or uncommitted-diff Stage 4 pre-flight checks (`--stage4-preflight`) into detached-`HEAD` local-model worktrees.

---

## 6. Least-Privilege Permission Envelopes (`src/envelope.rs`)

Every child worker launches with an explicit pre-rolled `--settings <ephemeral_preset.json>` (deleted in `Drop`) rather than inheriting unrestricted host permissions:

| Preset Envelope | Local Read | Local Write | Shell Exec | Web Fetch | MCP Bridges | Allowed Roles |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `web-ro` | **DENY** | **DENY** | **DENY** | **ALLOW** | **DENY** | `forager` (breaks Lethal Trifecta completely) |
| `readonly` | ALLOW | **DENY** | **DENY** | **DENY** | Scoped RO | `forager`, `analyst`, `debugger` |
| `verify-ro` | ALLOW | **DENY** | Scoped RO | **DENY** | Scoped RO | `tester`, `critic` (`verify-breaker` uses OS temp only) |
| `readwrite` | ALLOW | `write_set` only | Scoped | **DENY** | Scoped | Disjoint Tier 1 `writer` (`curator` on clean HEAD) |

- **Role/Envelope Consistency Check:** Refuses incompatible pairs (e.g., `forager` requesting `readwrite`, or `writer` requesting `web-ro`).
- **Banned Flag Guard:** Hard-refuses launching or validating any envelope/command containing `--dangerously-skip-permissions`, `--mode auto`, or `--print-timeout` (even obfuscated across args).

---

## 7. Hardened Process Sandbox Controls (`src/sandbox.rs`)

1. **Allowlist-Only Environment Scrubbing & Ephemeral `HOME`/`USERPROFILE`:**
   - Calls `Command::env_clear()` before populating the child environment.
   - Injects ONLY minimal OS runtime vars:
     - Windows: `PATH`, `SystemRoot`, `SystemDrive`, `ProgramData`, `TEMP`, `TMP`
     - POSIX: `PATH`, `TMPDIR`
   - Creates a fresh isolated ephemeral directory under OS temp and binds `HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `APPDATA`, and `LOCALAPPDATA` to it (cleaned up unconditionally in `Drop`), guaranteeing zero access to real `~/.ssh`, `~/.aws`, `~/.config`, `AWS_*`, `GITHUB_TOKEN`, `SSH_AUTH_SOCK`, or unrelated host credentials.
   - Passes strictly the single explicitly allowlisted auth/config variable required by the chosen `--host` (and **zero** host secrets into `web-ro` workers beyond what is required to talk to the model API).
2. **EDR-Safe Argv Hygiene & Prompt Staging:**
   - Never places multi-line prompts, CVE IDs, exploit/security prose, or banned CLI flag names in child `argv`.
   - Stages prompts into an untracked handoff file (or ephemeral `$env:TEMP` / `TMPDIR` file owned by a `Drop` guard for read-only workers) and passes either a short neutral pointer `-p "Read <staged_path> and execute."` OR structured UTF-8 NDJSON via `--input-format stream-json --output-format stream-json`.
3. **OS-Level Stdin Closure (`Stdio::null()`):**
   - Binds child `stdin` to `Stdio::null()` (`DEVNULL`) unless streaming structured `stream-json` input (in which case the pipe is flushed and dropped/closed immediately after writing the single NDJSON frame), guaranteeing immediate EOF instead of hanging on `fd 0`.
4. **Watchdog Timeout & Process-Tree Kill:**
   - Monitors child wall-time against `notification_timeout_s` and `hard_timeout_s` (`--timeout-secs`), terminating the entire Unix process group (`SIGKILL`) or Windows process tree (`taskkill /F /T` + `Child::kill()`) on expiration so orphaned grandchildren/fork-bombs cannot survive.
5. **Post-Run Read-Only Worktree Integrity Check:**
   - Captures `git --no-optional-locks status --short` (with `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `Stdio::null()`) before AND after `web-ro`, `readonly`, and `verify-ro` runs; fails closed (`status: "readonly_worktree_violation"`, `exit 1`) if any tracked or worktree state changed.
6. **Guaranteed RAII Cleanup (`Drop`):**
   - Ephemeral `HOME`/`USERPROFILE`, staged prompt files, rendered `--settings` JSON files, and write-mode local-model git worktrees are always removed on normal exit, timeout, error, or panic.

---

## 8. Structured `stream-json` Verification & Zero-Reuse Ratchet (`src/stream.rs`, `src/ledger.rs`)

- **Never Trust Exit `0` Alone:** `StreamResultParser` parses stdout line-by-line as strict RFC 8259 NDJSON (`velum::json`) and requires a valid terminal `{"event": "result", "status": "ok" | "error", ...}` object. Empty stdout, instant exit `0`, or truncated/partial JSON streams fail closed (`status: "malformed_stream_result"`, `exit 1`).
- **Zero-Reuse Failed-Agent Ratchet (Idea 1.10):**
  - Every run appends a privacy-scrubbed (`velum::privacy`) record to `<harness>/runs.jsonl` (or `<repo>/.legatus/runs.jsonl` standalone) containing `run_id`, `session_id`, `wave_id`, `generation`, `role`, `envelope`, `host`, `model`, `fallback_triggered`, `outcome`, `resumable`, `wall_ms`, and `pid_group`.
  - Any failed, timed-out, malformed-stream, or integrity-violating run is stamped `resumable: false`.
  - Invoking `legatus run --resume <session_id>` against any `resumable: false` session is **hard-refused** (`exit 1`, `resume_blocked_zero_reuse`) — permitting resume strictly on the 4-item Succeeded-Only Allowlist.

---

## 9. Exact CLI Contract (`legatus`)

| Subcommand | Key Flags | Writes Disk? | Exit Codes |
| :--- | :--- | :---: | :--- |
| `legatus ready --json` | `--project-root`, `--allow-home-root`, `--wait-ms`, `--verbose` | No | `0` ok, `1` refused, `2` usage/IO |
| `legatus run` | `--host agy\|claude\|local`, `--fallback-host agy\|claude`, `--fallback-model <id>`, `--role forager\|tester\|writer\|critic\|analyst\|debugger\|curator`, `--envelope web-ro\|readonly\|verify-ro\|readwrite`, `--model <explicit-id>`, `--producer-tier <tier>`, `--write-set <paths...>`, `--prompt-file <path>`, `--resume <session_id>`, `--wave-id <id>`, `--generation <n>`, `--timeout-secs <s>`, `--notification-timeout-secs <s>`, `--stream-json`, `--project-root`, `--verbose`, `--json` | Ephemeral temp + `runs.jsonl` (or `write_set` for `readwrite`) | `0` valid `result` + clean integrity, `1` policy/ratchet/sandbox/stream/timeout failure, `2` usage/IO |
| `legatus envelope render` | `--envelope <preset>`, `--host agy\|claude\|local`, `--write-set <paths...>`, `--json` | No | `0` ok, `1` invalid combo / banned flag, `2` usage/IO |
| `legatus envelope validate` | `--file <path>`, `--json` | No | `0` valid, `1` banned flag / Lethal Trifecta violation, `2` usage/IO |
| `legatus runs` | `--limit <n>`, `--project-root`, `--verbose`, `--json` | No | `0` ok, `1` refused, `2` usage/IO |

---

## 10. Exact MCP Contract (`legatus-mcp` — Strictly Lead-Only)

Transport: newline-delimited JSON-RPC 2.0 over stdio via `velum::mcp`. **Lead-only policy:** omitted from sub-agent allow-lists and hard-blocked for sub-agents in `Mem-Harness` `PreToolUse`.

| MCP Tool | Lead-Only | Input Parameters | Purpose |
| :--- | :---: | :--- | :--- |
| `legatus_ready` | Yes | `project_root?`, `allow_home_root?`, `wait_ms?`, `verbose?` | Reports 5-state `HealthState` and host adapter `tool_ledger` (`agy`, `claude`, `local`, `git`). |
| `legatus_run` | Yes | `host`, `role`, `envelope`, `model`, `prompt_file`, `fallback_host?`, `fallback_model?`, `producer_tier?`, `write_set?`, `resume?`, `wave_id?`, `generation?`, `timeout_secs?`, `project_root?`, `allow_home_root?`, `verbose?` | Dispatches a sandboxed headless worker with full env scrubbing, EDR staging, watchdog, NDJSON verification, and Zero-Reuse enforcement. |
| `legatus_envelope_inspect` | Yes | `envelope`, `host`, `write_set?` | Renders and validates a least-privilege permission envelope without spawning a worker. |
| `legatus_runs_status` | Yes | `limit?`, `project_root?`, `allow_home_root?`, `verbose?` | Inspects recent `runs.jsonl` telemetry and `resumable` ratchet entries. |

---

## 11. Exact JSON Schemas

### 11.1 Readiness Envelope (`legatus ready --json` / `legatus_ready`)
```json
{
  "schema_version": 1,
  "tool": "legatus",
  "version": "0.1.0",
  "project_root": "/abs/path/to/repo",
  "ready": true,
  "health": "READY_EMPTY",
  "state": "ready_empty",
  "summary": "Ledger initialized (0 runs); agy CLI available, local model endpoint unavailable.",
  "fix": null,
  "tool_ledger": [
    { "tool": "agy", "status": "PASS", "evidence": "agy CLI found" },
    { "tool": "claude", "status": "NOT_INSTALLED", "evidence": "not found in PATH" },
    { "tool": "local-model", "status": "UNSUPPORTED_ENV", "evidence": "NEMOTRON_UNAVAILABLE (loopback probe refused)" },
    { "tool": "git", "status": "PASS", "evidence": "git 2.47.0" }
  ]
}
```

### 11.2 Dispatch Result Envelope (`legatus run --json` / `legatus_run`)
```json
{
  "schema_version": 1,
  "tool": "legatus",
  "run_id": "leg-0194...",
  "session_id": "sess-0194...",
  "tier": 2,
  "role": "forager",
  "envelope": "web-ro",
  "requested_host": "local",
  "effective_host": "agy",
  "effective_model": "gemini-helium-low-2026",
  "fallback_triggered": true,
  "fallback_reason": "NEMOTRON_UNAVAILABLE",
  "status": "ok",
  "resumable": true,
  "stream_result_verified": true,
  "worktree_clean_verified": true,
  "argv_edr_clean": true,
  "env_scrubbed": true,
  "wall_ms": 4120,
  "result": {
    "event": "result",
    "summary": "Extracted API contract from vendor documentation."
  },
  "truncated_count": 0,
  "verbose_hint": null
}
```
Allowed `status` values: `"ok" | "failed" | "timeout" | "malformed_stream_result" | "readonly_worktree_violation" | "policy_refused" | "resume_blocked_zero_reuse"`.

---

## 12. Fail-Closed Invariants & Honest Threat Model

1. **Lethal Trifecta Broken Mechanically:** `web-ro` hard-denies local read/write/shell/MCP AND scrubs inherited env + isolates `HOME`/`USERPROFILE`.
2. **Banned Flags Impossible:** `--dangerously-skip-permissions`, `--mode auto`, and `--print-timeout` are unconditionally rejected before spawn.
3. **Zero Argv Prompt Leakage:** Sensitive/multi-line prompt contents never appear in process command-line arguments.
4. **Honest Threat Model:**
   - **Stops:** Lethal-Trifecta prompt-injection exfiltration via `web-ro`, host secret leakage (`AWS_*`, `GITHUB_TOKEN`, `~/.ssh`, `~/.aws`), Windows EDR argv kills, hung-stdin deadlocks, silent exit-`0` crashes, read-only worker tree tampering, and failed-session resume loops.
   - **Does NOT stop:** A compromised kernel or malicious host-level model CLI binary ignoring its own `--settings` file when granted OS network access (mitigated by `Command::env_clear()`, ephemeral empty `HOME`/`USERPROFILE`, and post-run `git status --short` integrity checks).

---

## 13. Embedded `Velum v0.3.0` Core Subset (`src/velum/`)

Verbatim copy of **26 files** (25 modules + subset `mod.rs`), closed under `super::*` and verified via `velum embed-check src/velum` + `tests/velum_copy.rs`:
- `crypto.rs`, `stamp.rs` — Run IDs (`id_hex`), SHA-256 digests, canonical stamps.
- `json.rs`, `json_parse.rs` — Strict RFC 8259 JSON parser/serializer for envelopes, `stream-json` NDJSON, and `runs.jsonl`.
- `unicode.rs`, `unicode_nfkc.rs`, `unicode_tables.rs`, `fence.rs` — Prompt fencing and privacy/MCP dependencies.
- `mcp.rs`, `mcp_dispatch.rs` — Stdio JSON-RPC 2.0 MCP server engine.
- `os_tools.rs` — 5-state `ToolLedgerState`, `probe_binary`, bounded-deadline `run_with_deadline`.
- `ssrf.rs` — Loopback-pinned URL validation for local OpenAI-compatible/Nemotron/Ollama endpoints (rejects metadata IPs, embedded creds, non-ASCII hosts).
- `privacy.rs`, `privacy_context.rs`, `privacy_context_eval.rs`, `privacy_pem.rs`, `privacy_placeholders.rs`, `privacy_tokens.rs`, `privacy_tokens_helpers.rs`, `privacy_tokens_more.rs`, `privacy_tokens_prefixes.rs`, `privacy_tokens_urls.rs` — Scrubs secrets from `runs.jsonl` telemetry and diagnostics before persistence.
- `root.rs`, `health.rs`, `compact.rs` (`Velum v0.3.0`) — Nearest `.git` root + `$HOME` refusal, 5-state `HealthState`, compact response shaping.

---

## 14. Suite Integration Matrix

| Integration Seam | Direction | Contract |
| :--- | :--- | :--- |
| `Mem-Harness` (Backend `#19`, Lead-Only) | Host -> Legatus | Omitted from sub-agent allow-lists; blocked for sub-agents in `PreToolUse`; logs scrubbed runs into `<harness>/runs.jsonl` for `harness_measure`. |
| `Vigil` | Legatus -> Vigil | Registers spawned child process groups so `vigil_stale` monitors long-running headless workers. |
| `CoordinationHub` | Bidirectional | Enforces Zero-Reuse `resumable: false` on failed sessions and triggers lock release on watchdog kill. |

---

## 15. Verification & Acceptance Criteria

- [ ] Pure `std`-only Rust (`Cargo.lock` has 1 package, 0 external crates; `tests/zero_deps.rs` passes; `#![forbid(unsafe_code)]`).
- [ ] `velum embed-check src/velum` and `tests/velum_copy.rs` pass against `Velum v0.3.0`.
- [ ] Every `.rs` source file stays `<500` executable LOC with 1 primary domain type and zero unresolved TODOs.
- [ ] `web-ro` envelope test proves local file read/write, shell exec, and MCP bridges are hard-denied.
- [ ] Environment scrubbing test proves child process receives cleared env + ephemeral `HOME`/`USERPROFILE` with zero `AWS_*`, `GITHUB_TOKEN`, `~/.ssh`, or `~/.aws` exposure.
- [ ] Prompt containing CVE IDs / multi-line security text is staged to temp/handoff file (verified child `argv` contains zero sensitive substrings; ephemeral temp file deleted in `Drop`).
- [ ] Child process attempting to read stdin receives immediate EOF (`Stdio::null()`) instead of hanging.
- [ ] Watchdog timeout kills hanging child process tree cleanly and cleans up temp/worktree artifacts in `Drop`.
- [ ] Local model server returning `UNAVAILABLE` falls back cleanly to configured headless cloud tier and records `fallback_triggered: true` + `fallback_reason: "NEMOTRON_UNAVAILABLE"` in JSON output.
- [ ] Banned flags (`--dangerously-skip-permissions`, `--mode auto`, `--print-timeout`), ambiguous model aliases, `Critic < Producer`, detached-`HEAD` curators, Zero-Reuse failed-session resumes, exit-`0`-without-`result`, partial JSON streams, and read-only worktree mutations ALL fail closed (`exit 1`).
- [ ] All 4 Shared Standalone Conventions pass (`$HOME` refusal, compact `<= 2–4 KB`, honest 5-state `HealthState` + `tool_ledger`, bounded `wait_ms` / watchdog).
- [ ] `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`, and `cargo test --locked` pass cleanly.
