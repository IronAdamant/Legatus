# Legatus — Complete Project Documentation

> First-line invariant: **Read this file before any code change.** Legatus is a pure-`std`, zero-external-dependency Rust 2-crate local workspace (`legatus` + `crates/legatus-sandbox-sys`) implementing a stratified 3-tier cross-model headless dispatcher and OS-native kernel write-fence / Lethal-Trifecta sandbox runner (Backend `#19`, lead-only). Every new or modified Rust source file MUST stay strictly `<500` executable LOC, define at most one primary domain type, contain zero unresolved TODOs, enforce `#![forbid(unsafe_code)]` across 100% of `legatus` core (`src/`), and isolate minimal OS kernel ABI FFI strictly inside `crates/legatus-sandbox-sys/` (`#![deny(unsafe_op_in_unsafe_fn)]`, 0 `unsafe` in `lib.rs`/`macos.rs`).

Updated: 2026-12-27 (`v0.3.0` — Phase 1A Zero-Dependency OS-Native Kernel Write-Fence Sandbox).

## Repository Documentation Policy

- **Root directory:** Strictly `README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, and `LLM_Development.md` (no stray `.md` or `.txt` files at root; any future auxiliary notes go under `Text Files/`).
- **Wiki directory (`wiki-local/`):** Markdown only. Update relevant wiki pages, `wiki-local/versions/`, and this file on every file add, rename, or removal.

---

## Documentation & Wiki Files

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `README.md` | Non-technical plain-English overview, everyday usage guide, and quickstart. | None | [index.md](wiki-local/index.md) |
| `AGENTS.md` | Deep technical reference and agent contract (hard invariants, CLI/MCP specs, 3-tier routing, Lethal-Trifecta envelopes, suite integration). | None | [spec-project.md](wiki-local/spec-project.md) |
| `CHANGELOG.md` | Release changelog summarizing v0.1.0 features, Velum v0.3.6 alignment, adversarial QA hardening, and v0.3.0 OS-native kernel write-fence sandbox. | None | [v0.3.0.md](wiki-local/versions/v0.3.0.md) |
| `COMPLETE_PROJECT_DOCUMENTATION.md` | Master file inventory and modularity contract (`<500` LOC, 1 primary type per file). | None | [index.md](wiki-local/index.md) |
| `LLM_Development.md` | Append-only chronological development log and phase table. | None | [v0.2.0.md](wiki-local/versions/v0.2.0.md) |
| `wiki-local/spec-project.md` | Phase 0.0 engineering spec: 3-tier stratified delegation, 4 Lethal-Trifecta envelopes, env scrubbing + ephemeral `HOME`, EDR-safe staging, `Stdio::null()`, watchdog tree-kill, NDJSON `stream-json`, Zero-Reuse ratchet, CLI/MCP contracts, acceptance criteria. | None | [spec-project.md](wiki-local/spec-project.md) |
| `wiki-local/index.md` | Mermaid `flowchart TD` architecture tree and wiki navigation hub. | None | [index.md](wiki-local/index.md) |
| `wiki-local/glossary.md` | First-principles glossary of Lethal Trifecta, stratified delegation, EDR hygiene, Zero-Reuse, and suite terms. | None | [glossary.md](wiki-local/glossary.md) |
| `wiki-local/libraries-internal.md` | Implemented `<500` LOC internal module breakdown and embedded 30-file `Velum v0.3.6` subset. | None | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `wiki-local/libraries-external.md` | Zero external Rust crate policy + presence-gated out-of-process host CLI adapters (`agy`, `claude`, local OpenAI-compatible/Nemotron, `git`). | None | [libraries-external.md](wiki-local/libraries-external.md) |
| `wiki-local/funcs-sandbox.md` | First-principles reference for `PermissionEnvelope`, `WorktreeGuard`, `SandboxedRunner`, and `StreamResultParser`. | None | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `wiki-local/funcs-routing-and-mcp.md` | First-principles reference for `LocalModelProbe`, `StratifiedRouter`, `RunLedger`, `ReadyProbe`, `DispatchCoordinator`, `CliRunner`, and `LegatusMcpHandler`. | None | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `wiki-local/todo-wiki.md` | Phased implementation and verification checklist. | None | [todo-wiki.md](wiki-local/todo-wiki.md) |
| `wiki-local/versions/v0.1.0.md` | Initial Phase 0.0 specification log. | None | [v0.1.0.md](wiki-local/versions/v0.1.0.md) |
| `wiki-local/versions/v0.2.0.md` | Phases 1–3 implementation & verification release log. | None | [v0.2.0.md](wiki-local/versions/v0.2.0.md) |
| `wiki-local/versions/v0.2.1.md` | Pass #1 Adversarial QA remediation log (`L1–L8`). | None | [v0.2.1.md](wiki-local/versions/v0.2.1.md) |
| `wiki-local/versions/v0.2.2.md` | Embedded `Velum v0.3.1` core subset sync log. | None | [v0.2.2.md](wiki-local/versions/v0.2.2.md) |
| `wiki-local/versions/v0.2.3.md` | Meta-Adversarial Review #1 remediation log (`MR1-23`). | None | [v0.2.3.md](wiki-local/versions/v0.2.3.md) |
| `wiki-local/versions/v0.2.4.md` | Embedded `Velum v0.3.2` core subset sync log. | None | [v0.2.4.md](wiki-local/versions/v0.2.4.md) |
| `wiki-local/versions/v0.2.5.md` | Pass #2 Adversarial QA remediation log (`L-P2-1`..`L-P2-10`). | None | [v0.2.5.md](wiki-local/versions/v0.2.5.md) |
| `wiki-local/versions/v0.2.6.md` | Embedded `Velum v0.3.3` core subset sync log. | None | [v0.2.6.md](wiki-local/versions/v0.2.6.md) |
| `wiki-local/versions/v0.2.7.md` | Combined Suite #1 remediation log (`C1-E2E-6`, `C1-CB-4`, `C1-RT-4`). | None | [v0.2.7.md](wiki-local/versions/v0.2.7.md) |
| `wiki-local/versions/v0.2.8.md` | Embedded `Velum v0.3.4` core subset sync log. | None | [v0.2.8.md](wiki-local/versions/v0.2.8.md) |
| `wiki-local/versions/v0.2.9.md` | Embedded `Velum v0.3.5` core subset sync (`git_config.rs`, `mcp.rs`, `mcp_dispatch.rs`, `os_tools.rs`, `os_tools_resolve.rs`) + `C2-E2E-1` local-first Windows `core.autocrlf` in `git_exec.rs`. | None | [v0.2.9.md](wiki-local/versions/v0.2.9.md) |
| `wiki-local/versions/v0.2.10.md` | Embedded `Velum v0.3.6` core subset sync (`git_config.rs` `MR2-S-15` BOM/bare-boolean/worktreeConfig/pre-canonicalization symlink hardening). | None | [v0.2.10.md](wiki-local/versions/v0.2.10.md) |
| `wiki-local/versions/v0.3.0.md` | Phase 1A zero-dependency OS-native kernel write-fence sandbox (`crates/legatus-sandbox-sys`, `--sandbox auto|kernel|policy`, `isolation_tier`, `kernel-sandbox` probe). | None | [v0.3.0.md](wiki-local/versions/v0.3.0.md) |

---

## Workspace Root & Build Files

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `Cargo.toml` | 2-crate local workspace root (`members = [".", "crates/legatus-sandbox-sys"]`, `edition = "2021"`, `rust-version = "1.83"`, zero external crates, local path dep `legatus-sandbox-sys` only, binaries `legatus` and `legatus-mcp`). | `std`, `legatus-sandbox-sys` | [libraries-external.md](wiki-local/libraries-external.md) |
| `crates/legatus-sandbox-sys/Cargo.toml` | Isolated zero-dependency TCB crate manifest for OS-native kernel write-fence sandboxing (`edition = "2021"`, `rust-version = "1.83"`, empty dep tables). | `std` only | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `Cargo.lock` | Locked manifest containing strictly `2` local workspace packages (`legatus`, `legatus-sandbox-sys`) and zero `source =`. | `Cargo.toml` | [libraries-external.md](wiki-local/libraries-external.md) |
| `rust-toolchain.toml` | Pins Rust `1.83.0` toolchain. | None | [spec-project.md](wiki-local/spec-project.md) |
| `.github/workflows/ci.yml` | 3-OS (`ubuntu-latest`, `macos-latest`, `windows-latest`) GitHub Actions CI running `fmt --all --check`, `clippy --workspace --locked --all-targets -D warnings`, `test --workspace --locked`, and `build --workspace --release --locked` on Rust `1.83.0`. | None | [spec-project.md](wiki-local/spec-project.md) |
| `.gitignore` | Ignores `/target/`, `.legatus/`, and scratch artifacts. | None | [spec-project.md](wiki-local/spec-project.md) |
| `LICENSE` | MIT licence text. | None | [spec-project.md](wiki-local/spec-project.md) |

---

## Rust Source Modules (`src/`, Strictly `<500` Exec LOC & 1 Primary Type Per File)

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `src/lib.rs` | Crate root enforcing `#![forbid(unsafe_code)]` and exporting all domain modules. | `std`, internal modules | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `src/main.rs` | Thin entrypoint for the `legatus` CLI binary. | `std`, `cli` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/bin/legatus-mcp.rs` | Thin entrypoint for the lead-only `legatus-mcp` stdio JSON-RPC 2.0 MCP server supporting `--help`/`--version` and rejecting unknown CLI args with exit `2`. | `std`, `mcp`, `velum::mcp` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/path_guard.rs` | `PathGuard` — shared host/ledger/relative-`write_set` path validator refusing `.git`/`.sigillum` internals (including NTFS trailing-dot/space aliases), Windows device prefixes/names (`CON`, `CONIN$`, `\\?\CON`, etc.), NTFS ADS, and symlinks/reparse points. | `std`, `velum::root` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `src/envelope.rs` | `PermissionEnvelope` — generates least-privilege `--settings` presets (`web-ro`, `readonly`, `verify-ro`, `readwrite` scoped to validated `write_set`, Tier-2 AGY subagent denies), delegates JSON validation to `envelope_audit`, and hard-refuses banned bypass flags. | `std`, `envelope_audit`, `path_guard`, `velum::json` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `src/envelope_audit.rs` | `EnvelopeAuditor` — post-parse decoded-JSON banned-flag auditor (catching `\uXXXX` escapes), strict web-only tool allowlist when `any_web` is true, backslash/script-extension/glob/comma blocking, `mcpServers`/`allowedTools`/`tools`/`hooks`/`env` auditing, non-object security-section rejection, and `readonly`/`verify-ro` write/exec refusal. | `std`, `envelope`, `path_guard`, `velum::json` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `src/git_exec.rs` | `GitExec` — trusted fixed-OS-path `git` locator (never `.cmd`/`.bat` or caller `PATH`) and `GIT_*`-scrubbed bounded executor setting `-c core.fsmonitor=false -c core.quotepath=false`, local-first Windows `core.autocrlf` preservation (`velum::git_config::windows_system_autocrlf_arg`), `GIT_CONFIG_NOSYSTEM=1`, and `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`. | `std`, `path_guard`, `ready`, `sandbox_proc`, `velum::git_config`, `velum::os_tools`, `velum::root` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `src/local_probe.rs` | `LocalModelProbe` — SSRF loopback-pinned (`velum::ssrf`) + HostGuard (`velum::http`) bounded HTTP/1.1 health probe returning `Available`, `Unavailable` (`NEMOTRON_UNAVAILABLE`), or `SsrfBlocked`. | `std`, `velum::ssrf`, `velum::http` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/routing.rs` | `StratifiedRouter` — 3-tier acyclic delegation (`Tier 0/1/2`), native roles (`writer|analyst|debugger|critic|forager|tester|curator`) + `Mem-Harness` Role Kernel aliases (`scout|builder|runner|steward`), `Critic >= Producer` parity, `forager != thinker`, explicit full model ID validation (rejecting leading-`-` flag injection), detached-`HEAD` local-model guardrail, and presence-gated cloud failover. | `std`, `envelope`, `local_probe`, `worktree` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/worktree.rs` | `WorktreeGuard` — RAII `Drop` owner for ephemeral `HOME`/scratch dirs, staged prompt/settings files, detached write-mode local git worktrees via `GitExec`, `path_guard`-validated prompt containment, and scrubbed read-only `git status --short` integrity checks. | `std`, `git_exec`, `path_guard`, `velum::root` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `src/sandbox.rs` | `SandboxedRunner` — `Command::env_clear()` strict explicit API-key `--auth-env` allowlist + un-overwritable ephemeral `HOME`/`USERPROFILE`, EDR-safe prompt staging & pre-spawn argv auditor, `Stdio::null()` stdin closure, `SandboxMode` (`auto|kernel|policy`) kernel write-fence dispatch with fail-closed `InvalidSpec`/`SpawnFailed`, watchdog orchestration via `sandbox_proc`, and `Vigil` lifecycle registration. | `std`, `legatus_sandbox_sys`, `envelope`, `ledger`, `routing`, `sandbox_proc`, `worktree`, `velum::json` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `src/sandbox_proc.rs` | `ProcessWatchdog` — kernel sandbox writable/denied path specification (`apply_sandbox_paths`), bounded child pipe capture, `KernelChild` & `std::process::Child` watchdog loops, and direct OS process-tree kill (Windows Job Object / `taskkill.exe /F /T /PID` without `env_clear()`, `CREATE_NO_WINDOW`, `Stdio::null()`; Unix `-pgid` `SIGKILL`). | `std`, `legatus_sandbox_sys`, `envelope`, `worktree` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `src/stream.rs` | `StreamResultParser` — strict RFC 8259 NDJSON `stream-json` verifier requiring an explicit `{"event":"result","status":"ok"|"error",...}` envelope (rejects empty stdout, exit `0` alone, and partial/malformed JSON). | `std`, `velum::json` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `src/ledger.rs` | `RunLedger` — `path_guard`-validated `LEGATUS_RUNS_FILE`/`VIGIL_GROUPS_FILE` > `LEGATUS_DIR` > `<repo>/.legatus/` ledger persisting `isolation_tier`, full free-text secret scrubbing (including `wave_id`), monotonic Zero-Reuse `resumable: false` enforcement, `limit == 0` empty result handling, `CoordinationHub` lock-release payloads, and 5-state `HealthState` inspection. | `std`, `path_guard`, `velum::json`, `velum::privacy`, `velum::crypto`, `velum::health` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/ready.rs` | `ReadyProbe` — per-call `project_root` & `$HOME`/root guard (`velum::root`), 5-state `HealthState` (`UNINDEXED..ERROR`), and 5-state `ToolLedgerState` (`agy`, `claude`, `local-model`, trusted `GitExec` `git`, and native `kernel-sandbox`). | `std`, `legatus_sandbox_sys`, `git_exec`, `ledger`, `routing`, `velum::health`, `velum::os_tools`, `velum::root` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/dispatcher.rs` | `DispatchCoordinator` — single shared end-to-end dispatch pipeline invoked by both CLI (`legatus run`) and MCP (`legatus_dispatch`/`legatus_run`), enforcing lead-only `detect_subagent_env` refusal, `SandboxMode` routing & `isolation_tier` persistence, ledger path validation, pre-persist secret scrubbing, and compact-by-default output shaping (`velum::compact`). | `std`, `legatus_sandbox_sys`, `envelope`, `ledger`, `ready`, `routing`, `sandbox`, `stream`, `velum::compact` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/cli.rs` | `CliRunner` — parses CLI flags (`ready`, `run` with `--sandbox auto|kernel|policy`, `envelope render|validate` with pre-read device-path guard, `runs`), enforces banned bypass flags pre-parse (`exit 1`), and shapes outputs via `velum::compact`. | `std`, `legatus_sandbox_sys`, `dispatcher`, `envelope`, `ledger`, `path_guard`, `ready`, `routing`, `velum::compact` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/mcp.rs` | `LegatusMcpHandler` — lead-only MCP JSON-RPC 2.0 handler refusing sub-agent session env vars and exposing `legatus_ready`, `legatus_dispatch`/`legatus_run` (with `"sandbox"` mode), `legatus_status`, `legatus_runs_status`, and `legatus_envelope_inspect`. | `std`, `legatus_sandbox_sys`, `dispatcher`, `envelope`, `ledger`, `ready`, `routing`, `velum::mcp`, `velum::compact` | [funcs-routing-and-mcp.md](wiki-local/funcs-routing-and-mcp.md) |
| `src/velum/mod.rs` | Valid subset `Velum v0.3.6` manifest (`#![allow(dead_code)]` + 29 `pub mod <name>;` declarations; passes `velum embed-check src/velum`). | `std`, `velum/*` | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `src/velum/{compact,crypto,fence,git_config,health,http,http_parse,json,json_parse,mcp,mcp_dispatch,os_tools,os_tools_resolve,privacy*,root,ssrf,stamp,unicode*}.rs` | Verbatim embedded `Velum v0.3.6` core subset (29 leaf files + `mod.rs` = 30 files), verified against `Velum/conformance/core-stamps.txt` (`stamp=e7bc70fbd0cddd3be3c8b1107822d065e32ceb49effde4be49333437b91eb81f`). | `std`, `super::*` | [libraries-internal.md](wiki-local/libraries-internal.md) |

---

## Isolated OS Kernel Sandbox TCB Crate (`crates/legatus-sandbox-sys/src/`, Strictly `<500` Exec LOC)

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `crates/legatus-sandbox-sys/src/lib.rs` | Zero-`unsafe` safe facade (`#![deny(unsafe_op_in_unsafe_fn)]`): `SandboxMode`, `IsolationTier`, `KernelProbe`, `KernelSandboxSpec`, `SandboxSysError`, `KernelChild`, `probe_kernel_support()`, `spawn()`, `validate_spec()` (refuses `$HOME`/roots/system dirs), `quote_windows_arg()`, and `render_seatbelt_profile()`. | `std` only | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `crates/legatus-sandbox-sys/src/windows_abi.rs` | Minimal raw Win32 `kernel32`/`advapi32` FFI bindings and `#[repr(C)]` struct layouts for Low-IL MIC tokens, SACLs, pipes, and Job Objects. | `std` only | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `crates/legatus-sandbox-sys/src/windows.rs` | `WindowsKernelChild` — non-admin Low-IL (`S-1-16-4096`) token derivation + `CreateProcessAsUserW(CREATE_SUSPENDED)` + Job Object (`KILL_ON_JOB_CLOSE`), Low-IL SACLs on writable paths, Medium-IL protection on `.git`/`.sigillum`, and RAII Medium-IL restoration on `Drop` and error rollback. | `std`, `windows_abi` | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `crates/legatus-sandbox-sys/src/macos.rs` | `MacOsKernelChild` — **zero-`unsafe`** `/usr/bin/sandbox-exec` Seatbelt SBPL write-fence launcher with canonicalized writable & denied paths, explicit `.git`/`.sigillum` last-match-wins denies, `process_group(0)` tree-kill, and RAII `.sb` deletion. | `std` only | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |
| `crates/legatus-sandbox-sys/src/linux.rs` | `LinuxKernelChild` — direct Linux Kernel Landlock LSM syscalls (`444`/`445`/`446`, ABI `v1..v3`, dir vs file write masks, recursive ancestor splitting around `.git`/`.sigillum`) + async-signal-safe `pre_exec` (`PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, `landlock_restrict_self`). | `std` only | [funcs-sandbox.md](wiki-local/funcs-sandbox.md) |

---

## Test Suites (`tests/`)

| Path | Purpose | Deps | Wiki Link |
| :--- | :--- | :--- | :--- |
| `tests/common/mod.rs` | Shared deterministic pure-`std` mock worker compiler and RAII `TempGitRepo` fixture. | `std`, `legatus::velum` | [libraries-external.md](wiki-local/libraries-external.md) |
| `tests/zero_deps.rs` | Enforces zero external dependencies in both `Cargo.toml` manifests, `Cargo.lock` == strictly `2` local packages with zero `source =`, `#![forbid(unsafe_code)]` across `legatus` core roots, `#![deny(unsafe_op_in_unsafe_fn)]` + 0-`unsafe` `macos.rs`/`lib.rs`, and `<500` exec LOC + 0 `// TODO` in `crates/legatus-sandbox-sys/src/`. | `std` | [libraries-external.md](wiki-local/libraries-external.md) |
| `tests/kernel_sandbox.rs` | Live OS kernel write-fence & atomic tree-kill integration tests proving `PermissionDenied` on outside-repo, repo-file, `.git/hooks/*`, and `.sigillum/spec-lock.manifest` writes, selective `readwrite --write-set` allowance, Job-Object / `-pgid` grandchild tree-kill, unit Seatbelt/quoting/forbidden-root checks, and MCP `sandbox` parameter validation. | `std`, `legatus`, `legatus_sandbox_sys` | [v0.3.0.md](wiki-local/versions/v0.3.0.md) |
| `tests/velum_copy.rs` | Verifies per-file SHA-256 parity of all 29 verbatim leaf modules in `src/velum/` against `Velum v0.3.6`. | `std`, `legatus::velum` | [libraries-internal.md](wiki-local/libraries-internal.md) |
| `tests/envelope_and_routing.rs` | Verifies `web-ro` Lethal Trifecta hard-denies, banned flag refusal, explicit model IDs, 3-tier acyclic routing, `forager != thinker`, `Critic >= Producer`, detached-`HEAD` guardrails, SSRF loopback pinning, healthy local probe, and live `velum::http` `NEMOTRON_UNAVAILABLE` cloud failover. | `std`, `legatus` | [spec-project.md](wiki-local/spec-project.md) |
| `tests/sandbox_and_edr.rs` | Verifies `Command::env_clear()` + ephemeral `HOME` isolation (zero `AWS_*`/`GITHUB_TOKEN`/`SSH_AUTH_SOCK` leakage), EDR-safe argv prompt staging + `Drop` deletion, `Stdio::null()` immediate EOF, `stream-json` stdin framing, watchdog tree-kill + `Vigil`/`CoordinationHub` hooks, read-only `git status` mutation failure, and detached local worktree RAII `Drop` cleanup. | `std`, `legatus` | [spec-project.md](wiki-local/spec-project.md) |
| `tests/stream_and_zero_reuse.rs` | Verifies NDJSON `{"event":"result"}` requirement (rejecting exit `0` alone / empty / missing result / partial JSON / `status: error`), monotonic Zero-Reuse `resumable: false` blocking on `--resume`, and `velum::privacy` secret scrubbing in `runs.jsonl` & output. | `std`, `legatus` | [spec-project.md](wiki-local/spec-project.md) |
| `tests/conventions_and_mcp.rs` | Verifies all 4 Shared Standalone Conventions (`$HOME`/root refusal, compact `<= 2048 B` + `verbose: true`, all 5 `HealthState` transitions distinct from `ToolLedgerState` + exit `1` on `ERROR`, bounded `wait_ms`) and lead-only `legatus-mcp` sub-agent env refusal, `tier > 2` / `timeout_secs=0` checks, and `--help`/`--version`. | `std`, `legatus` | [spec-project.md](wiki-local/spec-project.md) |
| `tests/qa_pass1_regressions.rs` | Pass #1 (`L1–L3`, `L6–L8`) and Meta-Adversarial Review #1 (`MR1-23`) regressions: worker `LEGATUS_*` env injection blocking `legatus-mcp` re-entry, joint Lethal Trifecta across Claude Code/AGY/generic host & web tools (nested + flat `allow`, `mcp_*`, CLI `valid: false`/`lethal_trifecta_safe: false` exit `1`), Windows child+grandchild tree kill, `u64::MAX` timeout & tier-wrap refusal, `gpt-5-nano`/`mini` Leaf ranking, and `--timeout-secs 0` fail-closed. | `std`, `legatus` | [v0.2.3.md](wiki-local/versions/v0.2.3.md) |
| `tests/qa_pass2_sandbox.rs` | Pass #2 (`L-P2-1`..`L-P2-3`) regressions: CLI `legatus run` lead-only subagent recursion & tier-escalation refusal, Windows watchdog child+grandchild tree kill under CPU load, and strict `--auth-env` allowlist enforcement. | `std`, `legatus` | [v0.2.5.md](wiki-local/versions/v0.2.5.md) |
| `tests/qa_pass2_policy.rs` | Pass #2 (`L-P2-4`..`L-P2-10`) regressions: all 17 Lethal Trifecta & decoded `\uXXXX` banned-flag evasions, `LEGATUS_RUNS_FILE`/`VIGIL_GROUPS_FILE` `.sigillum`/`.git` protection, `write_set` hygiene, console device hang prevention, `wave_id` secret scrubbing, Tier-2 curator AGY subagent denies + leading-dash `--model`, `legatus-mcp` unknown CLI args exit `2`, and `runs --limit 0` empty response. | `std`, `legatus` | [v0.2.5.md](wiki-local/versions/v0.2.5.md) |
| `tests/c1_regressions.rs` | Combined Suite #1 (`C1-E2E-6`, `C1-CB-4`, `C1-RT-4`) regressions: `LEGATUS_DIR` precedence + `PathGuard` refusals, `Mem-Harness` Role Kernel aliases (`scout|builder|runner|steward`), and poisoned `PATH` `git.cmd` + `GIT_CONFIG_COUNT` `core.fsmonitor` RCE prevention. | `std`, `legatus` | [v0.2.7.md](wiki-local/versions/v0.2.7.md) |
