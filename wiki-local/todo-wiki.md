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
- [x] External suite wiring (outside Legatus repo): registered lead-only Backend `#19` in `Mem-Harness` `PreToolUse` and completed independent verifier & adversarial audits (`v0.2.1`–`v0.2.10`).

## Phase 4 (1A) — Zero-Dependency OS-Native Kernel Write-Fence Sandbox (`v0.3.0`)
- [x] Convert Legatus to 2-crate local workspace (`legatus` + `crates/legatus-sandbox-sys`) with zero external crates (`Cargo.lock` = 2 local packages, `#![forbid(unsafe_code)]` preserved across 100% of `legatus` core).
- [x] Implement Windows non-admin Low-IL MIC + Job Object (`windows.rs`, `windows_abi.rs`), macOS zero-`unsafe` Seatbelt `/usr/bin/sandbox-exec` (`macos.rs`), and Linux direct Landlock LSM syscalls (`linux.rs`).
- [x] Wire `--sandbox <auto|kernel|policy>`, `isolation_tier` in `runs.jsonl`, and 5th `kernel-sandbox` probe in `legatus ready` / `legatus_ready`.
- [x] Add live OS kernel write-fence & atomic tree-kill tests (`tests/kernel_sandbox.rs`), upgrade `tests/zero_deps.rs`, and update `.github/workflows/ci.yml` for workspace-wide 3-OS CI.

## Phase 5 (2) — Interactive CLI-Only `legatus wrap` (`v0.3.1`)
- [x] Extend `crates/legatus-sandbox-sys` with `inherit_stdio`, `wait_blocking()`, Windows Ctrl+C SACL cleanup guard, nested Low-IL detection, macOS `/private/*` root blocking & foreground TTY preservation, and Linux `/dev/tty` + existing-only denied-path splitting.
- [x] Implement CLI-only `InteractiveWrapper` (`src/wrap.rs`, `#![forbid(unsafe_code)]`, physically omitted from `legatus-mcp`) with `--rw`/`--allow-write`, `--cwd`, `--allow-git-write`, `--sandbox kernel|auto`, `--dry-run [--json]`, ephemeral writable `TEMP`/`TMP`/`TMPDIR`, and verbatim exit-code passthrough.
- [x] Add `tests/wrap_sandbox.rs` and update all root docs + `wiki-local/` (`v0.3.1.md`).
- [ ] Native macOS refinement phase (on user's Mac instance) and future Arch Linux live verification.
