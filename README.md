# Legatus

**Standalone, zero-dependency Rust stratified 3-tier cross-model headless dispatcher and Lethal-Trifecta sandbox runner.**

> **Status:** `v0.1.0` implemented, verified, and installed (`pure-std` Rust `1.83.0`, `#![forbid(unsafe_code)]`, zero external crates, `Cargo.lock` = 1 package `legatus`). See [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) and [wiki-local/spec-project.md](wiki-local/spec-project.md).

---

## Why It Matters (Plain English)

Think of **Legatus** (*Latin: "delegated envoy under strict mandate"*) like a **sealed diplomatic courier dispatch office that sends every specialized envoy out with only the exact credentials, permissions, and time budget their mandate requires — and never hands a web scout the keys to your vault**:

- **Breaks the Lethal Trifecta mechanically:** A single agent that can read untrusted web pages, read private local files, and run shell commands turns any prompt-injected webpage into a full compromise. Legatus launches every headless worker with a pre-rolled least-privilege `--settings` envelope (`web-ro`, `readonly`, `verify-ro`, `readwrite`) — where `web-ro` hard-denies local read, local write, shell exec, and MCP bridges.
- **Scrubs secrets from the child environment:** Clears inherited host variables via `Command::env_clear()` and provisions an isolated ephemeral `HOME`/`USERPROFILE` scratch directory so workers cannot read `~/.ssh`, `~/.aws`, `~/.config`, `AWS_*`, `GITHUB_TOKEN`, or `SSH_AUTH_SOCK`.
- **Stratified 3-tier model routing (`forager != thinker`, `Critic >= Producer`):** Keeps exploratory noise on disposable Tier 2 leaves (fast cloud or presence-gated local Nemotron/Ollama with automatic cloud fallback on `NEMOTRON_UNAVAILABLE`), reserves frontier Tier 1 models for writers/analysts/critics, and enforces explicit full model IDs.
- **EDR-safe, hang-proof, and fail-closed:** Stages multi-line or security prompts into untracked temp/handoff files (zero sensitive text in `argv`), closes child `stdin` at the OS level (`Stdio::null()`), enforces watchdog timeouts with process-tree cleanup, verifies structured `{"event":"result",...}` NDJSON output (never trusting exit `0` alone), confirms read-only workers left `git status` untouched, and enforces the Zero-Reuse failed-session ratchet.

### Everyday Examples

- **Dispatching a web-foraging leaf safely:** Run `legatus run --host agy --role forager --envelope web-ro --model <explicit-id> --prompt-file .swarmwork/handoffs/web-research.md --timeout-secs 120 --json` so the worker can fetch docs with zero local filesystem, shell, or credential access.
- **Running a local-model tester with automatic cloud failover:** Run `legatus run --host local --fallback-host agy --role tester --envelope verify-ro --model <explicit-id> --prompt-file .swarmwork/handoffs/test.md --json` — if local Ollama/Nemotron returns `UNAVAILABLE`, Legatus fails over cleanly and logs the fallback in JSON.
- **Auditing permission envelopes before dispatch:** Run `legatus envelope render --envelope web-ro --host agy --json` to inspect the exact deny/allow rules applied to a child worker.

---

## Technical Quickstart

### CLI Commands

```sh
# Readiness & host-adapter probe (5-state HealthState + 5-state ToolLedgerState)
legatus ready --json

# Stratified headless worker dispatch
legatus run \
  --host agy \
  --role forager \
  --envelope web-ro \
  --model <explicit-full-model-id> \
  --prompt-file .swarmwork/handoffs/wave2.md \
  --timeout-secs 120 \
  --json

# Render or validate a least-privilege permission envelope
legatus envelope render --envelope web-ro --host agy --json
legatus envelope validate --file settings.json --json

# Inspect recent runs.jsonl telemetry and resumable/non-resumable session ratchet state
legatus runs --limit 20 --json
```

### Lead-Only MCP Server (`legatus-mcp`)

`legatus-mcp` speaks newline-delimited JSON-RPC 2.0 over stdio (`velum::mcp`) and is strictly **lead-only** (omitted from sub-agent allow-lists and hard-blocked for sub-agents by `Mem-Harness` `PreToolUse`, matching `harness_measure`):

| MCP Tool | Lead-Only | Purpose |
| :--- | :---: | :--- |
| `legatus_ready` | Yes | Probes host adapters (`agy`, `claude`, local OpenAI-compatible/Nemotron, `git`) and ledger health (5-state `HealthState` + `tool_ledger`). |
| `legatus_dispatch` / `legatus_run` | Yes | Dispatches a sandboxed headless worker under a strict tier/envelope/model mandate with EDR-safe staging, env scrubbing, watchdog tree-kill, and NDJSON verification. |
| `legatus_status` / `legatus_runs_status` | Yes | Queries privacy-scrubbed `runs.jsonl` telemetry and Zero-Reuse `resumable: false` ratchet status. |
| `legatus_envelope_inspect` | Yes | Renders and validates the exact least-privilege `--settings` envelope for a `(host, role, envelope)` combination. |

> **Sub-Agent Guard:** `legatus-mcp` inspects session environment markers (`LEGATUS_SUBAGENT`, `MEM_HARNESS_SUBAGENT`, `CLAUDE_SUBAGENT`, `AGY_SUBAGENT`, `SWARM_WORKER`, `LEGATUS_TIER != 0`, `AGENT_ROLE`, `LEGATUS_RUN_ID`) and hard-refuses any sub-agent invocation with `[policy_denied] lead_only_refused`.

### Exit Codes

- `0` — Worker returned valid structured `result` envelope with clean post-run integrity / ready / help displayed.
- `1` — Banned flag refused, `Critic < Producer` or tier violation, ambiguous model alias, Zero-Reuse failed-session resume attempt, read-only worktree mutation, watchdog timeout, missing/malformed `stream-json` result, or `$HOME` root refusal.
- `2` — CLI usage error, invalid UTF-8/JSON, or I/O error.

---

## Zero-Dependency Guarantee

Legatus is a strictly **pure-`std` Rust** binary (`rust-toolchain.toml` pinned to `1.83.0`, `edition = "2021"`):

- `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all **empty**.
- `Cargo.lock` contains strictly **`1` package** (`legatus`), enforced mechanically by `tests/zero_deps.rs`.
- `#![forbid(unsafe_code)]` at crate root.
- Shared primitives (including `velum::privacy` secret scrubbing and `velum::ssrf` loopback pinning for local model probes) are embedded verbatim from **Velum v0.3.6** into `src/velum/` and cryptographically verified via `velum embed-check src/velum` and `tests/velum_copy.rs`.
- External model CLIs (`agy`, `claude`, local Nemotron/Ollama) are invoked strictly out-of-process when already installed; Legatus **never** auto-installs runtimes.

---

## Four Shared Standalone Conventions

1. **Per-call `project_root` & `$HOME` Guard:** Every CLI subcommand and MCP tool accepts an optional `project_root`, resolves the nearest `.git` root via `velum::root`, and hard-refuses `$HOME` and filesystem roots unless `allow_home_root: true` is passed.
2. **Compact-by-Default Outputs:** Default JSON payloads target `<= 2–4 KB` via `velum::compact` with `truncated_count` and `verbose_hint`; pass `--verbose` / `verbose: true` for full event traces and envelope payloads.
3. **Honest 5-State Health vs. Verification Ledger:** `legatus ready --json` separates `HealthState` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR` for `runs.jsonl` ledger state) from `ToolLedgerState` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN` for `agy`, `claude`, local model endpoint, and `git`).
4. **Bounded Watchdog & `wait_ms` Deadlines:** Local-model health probes honor `wait_ms` (default `5000 ms`), and dispatched workers enforce explicit `notification_timeout_s` / `hard_timeout_s` (`--timeout-secs`) with process-group/tree kill and RAII cleanup.

---

## Standalone Usage vs. Mem-Harness Integration

- **100% Standalone:** Any coordinator (AGY, Claude Code, human terminal, or CI) can run `legatus` directly to dispatch sandboxed cross-model workers with zero dependency on `Mem-Harness`.
- **Optional Mem-Harness Suite Integration (Backend `#19`, Lead-Only):**
  - **Mem-Harness:** Fronted strictly as a lead-only backend (`legatus_*` omitted from sub-agent allow-lists and denied to sub-agents in `PreToolUse`); appends scrubbed worker telemetry to `<harness>/runs.jsonl` for `harness_measure`.
  - **Vigil:** Registers spawned child process groups so `vigil_stale` monitors long-running headless workers accurately.
  - **CoordinationHub:** Enforces Zero-Reuse `resumable: false` on failed sessions and triggers immediate lock release on watchdog kill.

---

## Documentation Map

- [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) — Full file and planned module inventory.
- [LLM_Development.md](LLM_Development.md) — Chronological development log and phase tracker.
- [wiki-local/index.md](wiki-local/index.md) — Architecture diagram and complete wiki navigation.
- [wiki-local/spec-project.md](wiki-local/spec-project.md) — Full Phase 0.0 engineering specification.

---

## Licence

MIT.
