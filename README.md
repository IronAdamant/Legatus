# Legatus

**Run headless AI helper agents in locked-down permission sandboxes so web-browsing helpers can never touch your local files, credentials, or shell.**

> **Status (`v0.1.0`):** Complete, pure-`std` Rust (`legatus` CLI + lead-only `legatus-mcp` stdio server), `#![forbid(unsafe_code)]`, zero external crates, verified against `Velum v0.3.6`. See [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) and [wiki-local/spec-project.md](wiki-local/spec-project.md).

---

## What It Does (Plain English)

Think of **Legatus** (*Latin: "delegated envoy under strict mandate"*) as a **sealed dispatch desk that gives every helper agent only the exact permissions, model tier, and time limit its job needs**:

- **Separates web access from local secrets:** Giving one agent untrusted web access, local file reads, and shell execution at the same time (the "Lethal Trifecta") makes prompt-injection attacks dangerous. Legatus launches each worker with a strict permission profile (`web-ro`, `readonly`, `verify-ro`, `readwrite`)—so `web-ro` helpers can fetch docs while being hard-blocked from reading/writing local files, running shell commands, or calling local MCP tools.
- **Strips secrets before launch:** Clears inherited environment variables and starts each worker with a fresh temporary `HOME`/`USERPROFILE` so it cannot see `~/.ssh`, `~/.aws`, `~/.config`, `GITHUB_TOKEN`, or `SSH_AUTH_SOCK`.
- **Routes work across model tiers cleanly:** Sends noisy research or test runs to fast/local Tier 2 models (with automatic cloud failover if a local model server is offline) while keeping Tier 1 frontier models for design, coding, and code review—enforcing `Critic >= Producer` and explicit model IDs.
- **Hang-proof and fail-closed:** Passes long prompts via untracked temp files (never exposing prompt text on the command line), closes child `stdin`, kills runaway process trees on timeout, verifies structured JSON output instead of trusting exit code `0`, confirms read-only workers left `git status` clean, and refuses to resume failed sessions.

### Common Workflows

- **Send a web scout with zero local access:** `legatus run --host agy --role forager --envelope web-ro --model <explicit-id> --prompt-file .swarmwork/handoffs/web-research.md --timeout-secs 120 --json`
- **Run a local-model test worker with cloud failover:** `legatus run --host local --fallback-host agy --role tester --envelope verify-ro --model <explicit-id> --prompt-file .swarmwork/handoffs/test.md --json`
- **Inspect the exact permission rules before running:** `legatus envelope render --envelope web-ro --host agy --json`

### Install from Source

Requires Rust `1.83+` (zero external dependencies):

```sh
git clone https://github.com/IronAdamant/Legatus && cd Legatus
cargo install --path . --locked   # installs `legatus` and `legatus-mcp`
legatus ready --json
```

> Everything below this line is the **Technical Reference**.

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

- [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) — Full file and module inventory.
- [LLM_Development.md](LLM_Development.md) — Chronological development log and phase tracker.
- [wiki-local/index.md](wiki-local/index.md) — Architecture diagram and complete wiki navigation.
- [wiki-local/spec-project.md](wiki-local/spec-project.md) — Full Phase 0.0 engineering specification.

---

## Licence

MIT.
