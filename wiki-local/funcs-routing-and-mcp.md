# Legatus — Stratified Routing, Telemetry Ledger, CLI & Lead-Only MCP Reference

First-principles reference for 3-tier stratified delegation, SSRF-pinned local-model failover, Zero-Reuse telemetry, readiness probing, CLI subcommands, and the lead-only `legatus-mcp` server.

---

## 1. `src/local_probe.rs` — `LocalModelProbe`

**First-Principles Invariant:** Local model probes must never become an SSRF primitive against private LANs or cloud metadata endpoints (`169.254.169.254`).

- **`LocalModelProbe::validate_url(url)`**: Resolves `url` via `velum::ssrf::validate_and_resolve(url, true)`, enforces `target.addr.ip().is_loopback()`, and validates the HTTP `Host` header via `velum::http::check_host_header`.
- **`LocalModelProbe::probe(url, wait_ms)`**: Connects over loopback TCP with `TcpStream::connect_timeout` bounded to `wait_ms`, issues an HTTP/1.1 `GET`, and returns `Available` (HTTP `2xx` without `UNAVAILABLE` payload), `Unavailable` (`NEMOTRON_UNAVAILABLE`), or `SsrfBlocked` (fail-closed without failover).

---

## 2. `src/routing.rs` — `StratifiedRouter`

**First-Principles Invariant:** Enforce acyclic 3-tier delegation (`Tier 0 -> Tier 1 -> Tier 2`), reserve frontier reasoning models for thinkers (`forager != thinker`), forbid weak critics (`Critic >= Producer`), require explicit versioned model IDs, and guard detached-`HEAD` local worktrees.

- **`Role::parse` / `canonical_name`**: Accepts all 7 native Legatus roles (`writer|analyst|debugger|critic|forager|tester|curator`) plus `Mem-Harness` Role Kernel aliases (`scout` -> `forager`, `builder` -> `writer`, `runner` -> `tester`, `steward` -> `curator`).
- **`StratifiedRouter::validate_explicit_model_id(model)`**: Rejects empty values, leading-`-` flag injection, whitespace/control chars, banned flag tokens, ambiguous aliases (`default`, `auto`, `latest`, `fast`, `smart`, `opus`, `sonnet`, `nemotron`, etc.), and unversioned identifiers; classifies rank (`Leaf`, `StandardFrontier`, `HighFrontier`).
- **`StratifiedRouter::route(req)`**:
  - Enforces acyclic caller tiers (`Tier0` -> any; `Tier1` -> read-only `Tier2` `Forager` only; `Tier2` -> zero spawn).
  - Enforces `forager != thinker` (refuses `HighFrontier` models for `Forager` and refuses `HostKind::Local` for Tier 1 frontier roles).
  - Enforces `Critic >= Producer` parity when `role == Critic` and `producer_tier` is provided.
  - Enforces detached-`HEAD` local-model guardrails (refuses card-governed `Curator` roles and uncommitted-diff `--stage4-preflight` checks on detached-`HEAD` local worktrees).
  - Probes `local_url` via `LocalModelProbe::probe`; on `Unavailable`, fails over cleanly to configured cloud `fallback_host` (`agy | claude`) + explicit `fallback_model` and sets `fallback_triggered = true`, `fallback_reason = Some("NEMOTRON_UNAVAILABLE")`.

---

## 3. `src/ledger.rs` — `RunLedger`

**First-Principles Invariant:** Never persist unredacted secrets to telemetry logs, and never allow a failed session to be resumed (`Zero-Reuse` monotonic ratchet).

- **`RunLedger::scrub_text(raw)`**: Passes free-text fields through `velum::privacy::redact(..., PrivacyMode::Redact)` (fail-closed marker on budget overflow).
- **`RunLedger::for_project` / `validate_paths` / `append_run(record)` / `register_vigil_group(reg)`**: Resolves storage precedence (`LEGATUS_RUNS_FILE`/`VIGIL_GROUPS_FILE` > `LEGATUS_DIR/{runs,vigil-groups}.jsonl` > `<repo>/.legatus/...`), validates `LEGATUS_DIR`, `runs.jsonl`, and `vigil-groups.jsonl` via `PathGuard::validate_ledger_path` (refusing `.git`/`.sigillum` internals including NTFS aliases, Windows device prefixes/names, drive-relative `C:foo`, ADS, and symlinks/junctions), and scrubs all free-text fields (including `wave_id`, `summary`, `fallback_reason`, `effective_model`, IDs) through `velum::privacy::redact` before lock-serialized single-write JSONL persistence.
- **`RunLedger::read_recent(limit)`**: Returns `Ok(Vec::new())` when `limit == 0` and otherwise returns up to `limit` newest records.
- **`RunLedger::coordination_hub_release_payload(record)`**: Emits structured `worker_terminated` / `release_locks: true` JSON metadata whenever `record.resumable == false`.
- **`RunLedger::check_resume_allowed(session_id)`**: Enforces the Succeeded-Only Allowlist and monotonic ratchet — rejects any unknown session or any session with even one `resumable == false` / `status != "ok"` record (`resume_blocked_zero_reuse`).
- **`RunLedger::inspect_health()`**: Computes unambiguous 5-state `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`) without mutating disk.

---

## 4. `src/ready.rs` — `ReadyProbe`

- **`ReadyProbe::resolve_project_root`**: Wraps `velum::root::discover_git_root` to discover the nearest `.git` root and hard-refuse `$HOME` and filesystem roots unless `allow_home_root: true`.
- **`ReadyProbe::check`**: Separates 5-state `HealthState` (for `runs.jsonl`) from 5-state `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`) across `agy`, `claude`, `local-model`, and `git` within bounded `wait_ms`.

---

## 5. `src/dispatcher.rs`, `src/cli.rs`, `src/mcp.rs`

- **`DispatchCoordinator::dispatch`**: Single DRY pipeline shared by `legatus run` and `legatus_dispatch` / `legatus_run`: enforces lead-only `detect_subagent_env` refusal (`lead_only_refused`, exit `1`) -> validates root & ledger paths -> verifies Zero-Reuse resume -> loads `path_guard`-checked prompt -> routes + fails over -> executes sandbox -> verifies `stream-json` + worktree integrity -> persists fully scrubbed `RunRecord` -> shapes compact JSON (`<= 2048 B` default via `velum::compact`, full trace on `verbose: true`).
- **`CliRunner::run`**: Pre-scans `argv` for banned bypass flags (exiting `1` with `policy_refused` before flag parsing), validates `envelope validate --file` via `PathGuard` before opening (preventing `CON`/`CONIN$`/`\\?\CON` hangs), and dispatches `ready`, `run`, `envelope render|validate`, and `runs`.
- **`LegatusMcpHandler`**: Served by `src/bin/legatus-mcp.rs` (rejecting unknown CLI args with exit `2`). Shares `detect_subagent_env` with `DispatchCoordinator`, refuses sub-agent sessions with `ErrorClass::PolicyDenied` (`lead_only_refused`), and exposes `legatus_ready`, `legatus_dispatch`, `legatus_run`, `legatus_status`, `legatus_runs_status`, and `legatus_envelope_inspect`.
