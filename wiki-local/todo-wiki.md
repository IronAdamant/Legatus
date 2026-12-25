# Legatus — Implementation & Wiki Checklist

> **Zero-TODO Policy:** Unresolved `// TODO` markers are forbidden in committed source code. Every code change MUST update `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`, relevant `wiki-local/` pages (`funcs-*.md`), and `wiki-local/versions/`.

---

## Phase 0.0 — Specification & Wiki Bootstrap
- [x] Lock project name **`Legatus`** and lead-only Backend `#19` (`stratified-headless-dispatcher`).
- [x] Author root 3-file doc set (`README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`).
- [x] Author `wiki-local/spec-project.md` covering 3-tier stratified delegation, 4 Lethal-Trifecta permission envelopes, `Command::env_clear()` + ephemeral `HOME`, EDR-safe prompt staging, `Stdio::null()`, watchdog tree-kill, read-only `git status` integrity check, NDJSON `stream-json` verification, Zero-Reuse failed-session ratchet, `Velum v0.3.0` subset, 4 Shared Standalone Conventions, and acceptance criteria.
- [x] Author `wiki-local/index.md` (with valid Mermaid `flowchart TD`), `glossary.md`, `libraries-internal.md`, `libraries-external.md`, `todo-wiki.md`, and `versions/v0.1.0.md`.
- [x] Pass Phase 0.0 audit cleanly.

## Phase 1 — Pure-`std` Core, Velum v0.3.0 Embed, Permission Envelopes & Hardened Sandbox
- [x] Create `Cargo.toml` (`legatus`, zero external deps, `edition = "2021"`), `rust-toolchain.toml` (`1.83.0`), `.gitignore`, `LICENSE`, `Cargo.lock` (1 package).
- [x] Embed verbatim `Velum v0.3.0` 28-file subset into `src/velum/`; add `tests/zero_deps.rs` and `tests/velum_copy.rs`; verify `velum embed-check src/velum`.
- [x] Implement `src/envelope.rs` (`PermissionEnvelope`, `<500` exec LOC) for `web-ro`, `readonly`, `verify-ro`, `readwrite` and banned bypass flag refusal.
- [x] Implement `src/worktree.rs` (`WorktreeGuard`) and `src/sandbox.rs` (`SandboxedRunner`, `<500` exec LOC each) with `Command::env_clear()`, ephemeral `HOME`/`USERPROFILE`, EDR-safe staging, `Stdio::null()`, watchdog tree-kill, pre/post read-only `git status --short`, and RAII `Drop` cleanup.
- [x] Add `wiki-local/funcs-sandbox.md` and `tests/sandbox_and_edr.rs`.

## Phase 2 — Stratified Router, Local-Model Failover & `stream-json` Verifier
- [x] Implement `src/local_probe.rs` (`LocalModelProbe`) and `src/routing.rs` (`StratifiedRouter`, `<500` exec LOC) enforcing 3-tier acyclic delegation, `Critic >= Producer`, `forager != thinker`, explicit full model IDs, detached-`HEAD` guardrails, and SSRF + HTTP loopback presence-gated local-model (`NEMOTRON_UNAVAILABLE`) cloud failover.
- [x] Implement `src/stream.rs` (`StreamResultParser`, `<500` exec LOC) enforcing explicit `{"event":"result",...}` NDJSON verification.
- [x] Add `tests/envelope_and_routing.rs`.

## Phase 3 — Zero-Reuse Ledger, Telemetry, CLI/MCP & Release Verification
- [x] Implement `src/ledger.rs` (`RunLedger`, `<500` exec LOC) with `velum::privacy`-scrubbed `runs.jsonl`, monotonic Zero-Reuse `resumable: false` blocking, `Vigil` process-group registration, and `CoordinationHub` kill-release payloads.
- [x] Implement `src/ready.rs`, `src/dispatcher.rs`, `src/cli.rs`, `src/mcp.rs` (refusing sub-agent session env vars and exposing `legatus_ready`, `legatus_dispatch`, `legatus_run`, `legatus_status`, `legatus_runs_status`, `legatus_envelope_inspect`), `src/main.rs`, `src/bin/legatus-mcp.rs`.
- [x] Add `tests/stream_and_zero_reuse.rs` and `tests/conventions_and_mcp.rs`.
- [x] Update `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`, `wiki-local/funcs-*.md`, and `wiki-local/versions/v0.2.0.md`.
- [x] Pass `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2`, `velum embed-check src/velum`, `cargo build --release --locked -j 2`, and `cargo install --path . --locked --force -j 2`.
- [ ] External suite wiring (outside Legatus repo): register lead-only Backend `#19` in `Mem-Harness` `PreToolUse` and complete independent verifier audit.
