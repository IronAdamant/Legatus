# Changelog

All notable changes to **Legatus** (Stratified 3-Tier Cross-Model Headless Dispatcher & Lethal-Trifecta Sandbox Runner — Backend `#19`, Lead-Only) are documented in this file.

## [0.1.0] - 2026-12-26

### Added
- **Pure-`std` Zero-Dependency Rust Crate (`#![forbid(unsafe_code)]`, `Cargo.lock` = 1 package):** Two binaries (`legatus`, `legatus-mcp`) with strictly `<500` executable LOC per module and full `wiki-local/` documentation.
- **Stratified Routing & Lethal-Trifecta Permission Envelopes (`src/routing.rs`, `src/envelope.rs`):** Enforces 3-tier stratified delegation (`forager != thinker`, blocking non-Leaf models on forager lanes), 4 Lethal-Trifecta permission envelopes blocking simultaneous web access + local read/write/shell/MCP capabilities, and hard subagent refusal (`LEGATUS_SUBAGENT` / `MEM_HARNESS_SUBAGENT` / `CLAUDE_AGENT_ID` / `AGY_SUBAGENT`).
- **Hardened Sandbox, EDR Hygiene & Watchdog (`src/sandbox.rs`, `src/worktree.rs`, `src/stream_parse.rs`, `src/git_exec.rs`):** Scrubbed env + ephemeral `HOME`, `Stdio::null()` stdin, EDR-safe staged prompts, bounded process-tree watchdog termination, NDJSON `stream-json` parsing, and local-first Windows `core.autocrlf` lookup.
- **Zero-Reuse Failed-Agent Ratchet & Run Ledger (`src/ledger.rs`, `src/dispatcher.rs`, `src/ready.rs`):** Fail-closed append-only `runs.jsonl` ledger with recursive privacy scrubbing on verbose events, Zero-Reuse failed-agent enforcement, and concurrent shared-deadline `ready --json` probing (`agy`, `claude`, local OpenAI-compatible/Nemotron, `git`).
- **Shared Suite Conventions (`src/cli.rs`, `src/mcp.rs`):** Embedded 30-file **`Velum v0.3.6`** core subset (`stamp=e7bc70fb...`), 5-state `HealthState`, per-call `project_root`, compact-by-default MCP output, and `>4 MiB` MCP `-32600` primitive `id` preservation.

### Security & Adversarial Hardening
- Completed Pass #1 Adversarial QA (`L1–L8`), Meta-Review #1 (`MR1-23`), Pass #2 Adversarial QA (`L-P2-1..10`), Combined Suites #1 & #2 (`C1-RT-4`, `C2-E2E-1`), and Meta-Review #2 (`Velum v0.3.6` sync), verified at **93/93** tests passing.
