# Changelog

All notable changes to **Legatus** (Stratified 3-Tier Cross-Model Headless Dispatcher & OS-Native Kernel Write-Fence / Lethal-Trifecta Sandbox Runner — Backend `#19`, Lead-Only) are documented in this file.

## [Unreleased]

### Fixed
- **Linux `legatus wrap --rw` project-root create/rename/delete:** Landlock path-beneath rights are inherited, so the previous ancestor-splitting around existing `.git`/`.sigillum` children blocked creating, renaming, or deleting entries directly in a Git project root. When the host allows unprivileged user-namespace mounts, writable directories keep full create/rename rights and denied children are remounted read-only. Stock Ubuntu 23.10+ AppArmor usually blocks those mounts, so wrap falls back to Landlock-only ancestor splitting, prints a one-line warning, and still keeps `.git` and `.sigillum` unwritable. On that fallback, `--rw` of a subdirectory such as `src` stays writable; missing `.git`/`.sigillum` placeholders are created only at the wrap cwd boundary. Denied writes may surface as a read-only filesystem error.
- **Missing `.git` / `.sigillum` on non-Git trees:** Linux and Windows now materialize empty placeholders for denied paths that do not exist yet, fence them, and remove still-empty placeholders after the wrapped command exits. A crash can leave those empty placeholders behind. macOS Seatbelt already denied `.git`/`.sigillum` by last-match regex even when those paths were absent.

## [0.3.2] - 2026-12-28

### Fixed & Hardened
- **Windows SACL Scoping & Secondary-Drive Hint (`crates/legatus-sandbox-sys/src/{policy_win,windows,windows_abi}.rs`):** Scoped Windows Medium-IL `SetNamedSecurityInfoW` protection and `Drop` `EmptyAcl` restoration strictly to `denied_write_paths` located beneath `writable_paths` (skipping unrelated sibling repositories discovered under `cwd`, which are already Medium-IL by default on Windows), with cross-OS unit test `windows_denied_sacl_filter_skips_unrelated_sibling_repos`, and added an actionable `status=5` secondary-drive (`D:\`) `icacls` Full Control remediation hint in `windows_abi.rs`. Zero behavioral change to macOS Seatbelt or Linux Landlock.
- **macOS Hardening & Velum `0.3.7` Sync (`4fa25f6`, `9c8602c`, `08ac7ea`):** Cross-OS `legatus wrap --preset <agy|claude|mem-harness>`, macOS Seatbelt PTY device & default-deny socket / IPC-pivot / secret read-deny hardening, `LedgerLock` serialized `.reap`, `SigtermGuard`, and embedded `Velum v0.3.7` core subset.

## [0.3.1] - 2026-12-27

### Added
- **CLI-Only Interactive Kernel Write-Fence Wrapper (`src/wrap.rs`, `legatus wrap`, Phase 2):** Wraps interactive primary agent sessions (`legatus wrap --rw <dir>... [--allow-git-write] [--dry-run] -- <CMD>`) inside the native OS kernel write-fence with inherited TTY and host environment:
  - Physically omitted from `legatus-mcp`; refuses sub-agent sessions, `--sandbox policy`, banned bypass flags, `$HOME`/filesystem/OS system roots (including macOS `/private/etc` and `/private/var`), Windows DOS devices/ADS, and direct `.git`/`.sigillum` targets.
  - Unconditionally protects `.sigillum`, `.git/hooks`, and `.git/config` even with `--allow-git-write` (protects all of `.git` by default), redirects `TEMP`/`TMP`/`TMPDIR` to an ephemeral writable scratch dir deleted on `Drop`, sets `LEGATUS_WRAPPED=1` + `LEGATUS_ISOLATION_TIER`, and propagates exact child exit codes.
- **Interactive TTY & Nested Low-IL Support (`crates/legatus-sandbox-sys/`):**
  - Added `inherit_stdio` + `wait_blocking()` across Windows (inherited console TTY + temporary `SetConsoleCtrlHandler` ensuring `Drop` restores Medium-IL SACLs on Ctrl+C), macOS (foreground TTY preserving `stdin`/`stdout`/`stderr`, zero `unsafe`), and Linux (foreground TTY + `/dev/tty` Landlock write access + only splitting ancestors around existing denied paths).
  - Added Windows `GetTokenInformation(TokenIntegrityLevel)` check so running inside an already-Low-IL outer sandbox reports honestly (`UNSUPPORTED_ENV` / fails closed on `--sandbox kernel`) instead of claiming a nested boundary.
- **Phase 2 Integration Tests (`tests/wrap_sandbox.rs`):** Proves MCP omission, sub-agent/root/device/banned-flag refusals, `--dry-run --json` plans, live kernel write-blocking (`.git` default vs `--allow-git-write` preserving `.git/hooks` + `.git/config` + `.sigillum`), and exit-code passthrough (**101/101** total tests).

## [0.3.0] - 2026-12-27

### Added
- **Zero-Dependency, OS-Native Kernel Write-Fence Sandbox (`crates/legatus-sandbox-sys/`, Phase 1A):** Added a 2nd local workspace crate (`Cargo.lock` = 2 local packages, zero external crates, `#![deny(unsafe_op_in_unsafe_fn)]`) isolating OS kernel FFI while preserving `#![forbid(unsafe_code)]` across 100% of `legatus` core (`src/lib.rs`, `src/main.rs`, `src/bin/legatus-mcp.rs`):
  - **Windows (`windows.rs` + `windows_abi.rs`):** Non-admin Low Integrity Level token (`S-1-16-4096` + `NO_WRITE_UP`) + `CreateProcessAsUserW(CREATE_SUSPENDED)` + Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), Low-IL SACLs strictly on explicitly allowed paths, Medium-IL protection on `.git`/`.sigillum`, and RAII Medium-IL restoration on `Drop` and partial-error rollback.
  - **macOS (`macos.rs`, zero `unsafe`):** Built-in `/usr/bin/sandbox-exec` SBPL write-fence profile generator denying `file-write*` everywhere except canonicalized writable paths (re-denying `.git`/`.sigillum` last for last-match-wins precedence) with `process_group(0)` tree-kill and RAII `.sb` cleanup.
  - **Linux (`linux.rs`):** Direct Landlock LSM syscalls (`444`/`445`/`446`, ABI `v1..v3`, file vs dir write masks, recursive ancestor splitting around `.git`/`.sigillum`) + async-signal-safe `pre_exec` (`PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, `landlock_restrict_self`).
- **CLI, MCP, Ledger & Readiness Integration (`src/sandbox.rs`, `src/sandbox_proc.rs`, `src/cli.rs`, `src/mcp.rs`, `src/dispatcher.rs`, `src/ledger.rs`, `src/ready.rs`):**
  - Added `--sandbox <auto|kernel|policy>` (default `auto`) on `legatus run` and `"sandbox"` on MCP `legatus_dispatch`/`legatus_run`, recording exact `isolation_tier` (`kernel_windows_low_il | kernel_macos_seatbelt | kernel_linux_landlock | policy_only`) in `runs.jsonl` and dispatch JSON.
  - `SandboxMode::Auto` downgrades to `policy_only` strictly on `SandboxSysError::Unsupported`, failing closed on forbidden roots (`InvalidSpec`) and spawn failures.
  - Added 5th `tool_ledger` entry `"kernel-sandbox"` in `legatus ready` / `legatus_ready`.
- **Live Kernel Integration Tests (`tests/kernel_sandbox.rs`, upgraded `tests/zero_deps.rs`):** Added 5 live OS-kernel tests proving `PermissionDenied` on outside-repo, repo-file, `.git/hooks/*`, and `.sigillum/spec-lock.manifest` writes, selective `readwrite --write-set` allowance, atomic grandchild tree-kill, and MCP `sandbox` parameter validation (**98/98** tests passing; 3-OS workspace clippy green).

## [0.1.0] - 2026-12-26

### Added
- **Pure-`std` Zero-Dependency Rust Crate (`#![forbid(unsafe_code)]`, `Cargo.lock` = 1 package):** Two binaries (`legatus`, `legatus-mcp`) with strictly `<500` executable LOC per module and full `wiki-local/` documentation.
- **Stratified Routing & Lethal-Trifecta Permission Envelopes (`src/routing.rs`, `src/envelope.rs`):** Enforces 3-tier stratified delegation (`forager != thinker`, blocking non-Leaf models on forager lanes), 4 Lethal-Trifecta permission envelopes blocking simultaneous web access + local read/write/shell/MCP capabilities, and hard subagent refusal (`LEGATUS_SUBAGENT` / `MEM_HARNESS_SUBAGENT` / `CLAUDE_AGENT_ID` / `AGY_SUBAGENT`).
- **Hardened Sandbox, EDR Hygiene & Watchdog (`src/sandbox.rs`, `src/worktree.rs`, `src/stream_parse.rs`, `src/git_exec.rs`):** Scrubbed env + ephemeral `HOME`, `Stdio::null()` stdin, EDR-safe staged prompts, bounded process-tree watchdog termination, NDJSON `stream-json` parsing, and local-first Windows `core.autocrlf` lookup.
- **Zero-Reuse Failed-Agent Ratchet & Run Ledger (`src/ledger.rs`, `src/dispatcher.rs`, `src/ready.rs`):** Fail-closed append-only `runs.jsonl` ledger with recursive privacy scrubbing on verbose events, Zero-Reuse failed-agent enforcement, and concurrent shared-deadline `ready --json` probing (`agy`, `claude`, local OpenAI-compatible/Nemotron, `git`).
- **Shared Suite Conventions (`src/cli.rs`, `src/mcp.rs`):** Embedded 30-file **`Velum v0.3.6`** core subset (`stamp=e7bc70fb...`), 5-state `HealthState`, per-call `project_root`, compact-by-default MCP output, and `>4 MiB` MCP `-32600` primitive `id` preservation.

### Security & Adversarial Hardening
- Completed Pass #1 Adversarial QA (`L1–L8`), Meta-Review #1 (`MR1-23`), Pass #2 Adversarial QA (`L-P2-1..10`), Combined Suites #1 & #2 (`C1-RT-4`, `C2-E2E-1`), and Meta-Review #2 (`Velum v0.3.6` sync), verified at **93/93** tests passing.
