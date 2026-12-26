# Legatus — Agent Contract (`AGENTS.md`)

**Legatus (`v0.1.0`)** is a standalone, pure-`std`, zero-external-dependency Rust stratified 3-tier cross-model headless dispatcher and Lethal-Trifecta sandbox runner (**Mem-Harness Backend `#19`, strictly lead-only**). It ships two binaries: `legatus` (CLI) and `legatus-mcp` (lead-only stdio JSON-RPC 2.0 MCP server).

Read [README.md](README.md) for the plain-English overview, [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) before any code change, and [wiki-local/spec-project.md](wiki-local/spec-project.md) for the full specification.

---

## Hard Invariants

1. **Zero external dependencies (`tests/zero_deps.rs`):** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` stay empty; `Cargo.lock` contains strictly `1` package (`legatus`).
2. **Rust toolchain & memory safety:** `rust-toolchain.toml` pins `1.83.0` (`edition = "2021"`). Crate roots and binaries enforce `#![forbid(unsafe_code)]`.
3. **Modularity ceiling:** Keep every non-verbatim Rust module in `src/` strictly `<500` executable LOC, single-purpose, one primary domain type per file, and zero unresolved `TODO`s.
4. **Verbatim embedded core (`tests/velum_copy.rs`, never hand-edit):** `src/velum/` embeds 29 leaf files + `mod.rs` (30 files, including `privacy*` and `ssrf`) verbatim from **Velum v0.3.6**, verified by `velum embed-check src/velum`.
5. **Strictly lead-only (CLI + MCP, `src/dispatcher.rs`, `src/mcp.rs`):**
   - Both `legatus run` and all `legatus-mcp` tools inspect live session env vars (`LEGATUS_SUBAGENT`, `MEM_HARNESS_SUBAGENT`, `HARNESS_SUBAGENT`, `CLAUDE_SUBAGENT`, `CLAUDE_CODE_SUBAGENT`, `AGY_SUBAGENT`, `AGY_SUBAGENT_ID`, `SUBAGENT_ID`, `SWARM_WORKER`, `SUBAGENT_SESSION`, `IS_SUBAGENT`, `LEGATUS_RUN_ID`, non-zero `LEGATUS_TIER`/`AGENT_TIER`, and sub-agent `LEGATUS_ROLE`/`AGENT_ROLE` values).
   - Any sub-agent invocation fails closed with `ErrorClass::PolicyDenied` and message prefix `lead_only_refused: ...`.
6. **Lethal-Trifecta permission envelopes (`src/envelope.rs`, `src/envelope_audit.rs`):**
   - Presets: `web-ro`, `readonly`, `verify-ro`, `readwrite` (scoped to validated relative `write_set` paths refusing `.git`/`.sigillum`, traversal, DOS devices, ADS, and symlinks).
   - Post-parse decoded-JSON auditing blocks banned bypass flags (including `\uXXXX` escapes), enforces strict web-only tool allowlists whenever `any_web` is true (never combining untrusted web access with local file/shell/MCP access), and rejects write/exec capabilities in `readonly`/`verify-ro`.
7. **Stratified 3-tier acyclic routing (`src/routing.rs`):**
   - Tiers: `Tier 0` (lead/coordinator) → `Tier 1` (`writer`/`builder`, `analyst`, `debugger`, `critic`) → `Tier 2` (`forager`/`scout`, `tester`/`runner`, `curator`/`steward`, zero spawn capability).
   - Enforces explicit full model IDs (refusing ambiguous aliases like `fast`, `latest`, `auto`, `sonnet`, `pro`, `local`), `forager != thinker`, `Critic >= Producer`, detached-`HEAD` local-model guardrail, and loopback-pinned `velum::ssrf` probes (`http://127.0.0.1:11434/v1/models` default).
   - Local-to-cloud failover (`--host local --fallback-host <agy|claude>`) **requires** `--fallback-model <explicit-cloud-id>`; otherwise fails closed with `NEMOTRON_UNAVAILABLE with no valid fallback: fallback_model required`.
8. **Env scrubbing, EDR hygiene, watchdog & NDJSON verification (`src/sandbox.rs`, `src/sandbox_proc.rs`, `src/stream.rs`, `src/worktree.rs`):**
   - Runs workers under `Command::env_clear()` + ephemeral `HOME`/`USERPROFILE` + the selected host's default allowlisted API key (`ANTIGRAVITY_API_KEY`, `ANTHROPIC_API_KEY`, or `LOCAL_MODEL_API_KEY`, overridden via `--auth-env` from `ANTHROPIC_API_KEY`, `ANTIGRAVITY_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `LOCAL_MODEL_API_KEY`). Note: per-tool restrictions are passed to the host CLI via `--settings` JSON (not an OS kernel sandbox like Landlock/seccomp/bwrap); Legatus itself enforces env scrubbing, ephemeral `HOME`, `web-ro` temp `cwd`, and post-run workspace integrity checks.
   - Stages prompts via untracked temp files (deleted on `Drop`), closes child `stdin` (`Stdio::null()`), kills entire process trees on `--timeout-secs` expiry (Windows `taskkill.exe /F /T /PID` without `env_clear()`, Unix `-pgid` `SIGKILL`), requires explicit NDJSON `{"event":"result","status":"ok"|"error",...}` (never trusting exit `0` alone), checks read-only `git status` cleanliness, verifies `readwrite` edits stay confined to `write_set` (isolating `local`-host `readwrite` runs in detached RAII git worktrees), and enforces monotonic Zero-Reuse `resumable: false` + `velum::privacy` secret scrubbing in `runs.jsonl`.

---

## CLI Surface (`legatus`)

```sh
legatus ready [--project-root <dir>] [--allow-home-root] [--local-url <url>] [--wait-ms <ms>] [--verbose] [--json]
legatus run --host <agy|claude|local> --role <role> --envelope <web-ro|readonly|verify-ro|readwrite> --model <explicit-id> --prompt-file <path> [--fallback-host <agy|claude> --fallback-model <explicit-id>] [--auth-env <VAR>] [--write-set <paths>] [--timeout-secs <s>] [--notification-timeout-secs <s>] [--caller-tier <0|1|2>] [--producer-tier <rank>] [--resume <run-id>] [--wave-id <id>] [--stage4-preflight] [--project-root <dir>] [--allow-home-root] [--verbose] [--json]
legatus envelope render --envelope <web-ro|readonly|verify-ro|readwrite> --host <agy|claude|local> [--role <role>] [--tier <0|1|2>] [--write-set <paths>] [--json]
legatus envelope validate --file <path> [--json]
legatus runs [--limit <n>] [--project-root <dir>] [--allow-home-root] [--verbose] [--json]
```

**Exit codes:** `0` = valid `result` envelope + clean integrity / ready / help; `1` = policy/subagent/banned-flag/tier/model/Zero-Reuse/worktree/watchdog/NDJSON/`$HOME` failure; `2` = CLI usage, UTF-8/JSON, or I/O error.

---

## MCP Surface (`legatus-mcp`)

Lead-only newline-delimited JSON-RPC 2.0 over stdio (`velum::mcp`). Supports `--help` / `--version`; exits `2` on unknown CLI args.

| Tool | `read_only_hint` | Purpose |
| :--- | :---: | :--- |
| `legatus_ready` | `true` | Probes 5-state `runs.jsonl` `HealthState` and 5-state `tool_ledger` (`agy`, `claude`, `local-model`, `git`). |
| `legatus_dispatch` / `legatus_run` | `false` | Dispatches a sandboxed headless worker under strict 3-tier routing, envelope, env scrubbing, watchdog, and NDJSON verification. |
| `legatus_status` / `legatus_runs_status` | `true` | Reads privacy-scrubbed `runs.jsonl` telemetry and Zero-Reuse `resumable: false` ratchet status. |
| `legatus_envelope_inspect` | `true` | Renders and validates a least-privilege permission envelope without spawning a worker. |

---

## Storage & Suite Integration

- **Ledger resolution precedence:** `LEGATUS_RUNS_FILE` / `VIGIL_GROUPS_FILE` > `LEGATUS_DIR` > `<repo>/.legatus/`.
- **Mem-Harness (`default-harness.json`, Backend `#19`, Lead-Only):** Omitted from sub-agent allow-lists and blocked in `PreToolUse` for sub-agents; routes `LEGATUS_DIR` to `~/.mem-harness/projects/<project-id>/legatus` and ingests `runs.jsonl` in `harness_measure`.
- **Vigil & CoordinationHub:** Registers spawned worker process groups for `vigil_stale` and emits Zero-Reuse lock-release metadata on watchdog termination.

---

## Acceptance Gates

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```
