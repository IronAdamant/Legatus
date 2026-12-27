# Legatus — Internal Libraries & Embedded Core

> **Status:** Implemented (`v0.3.1`, Phase 2 CLI-Only Interactive `legatus wrap` + OS-Native Kernel Write-Fence Sandbox + Embedded `Velum v0.3.6` Core Subset). All `legatus` core crate roots strictly enforce `#![forbid(unsafe_code)]`; minimal OS kernel ABI FFI is strictly isolated inside local workspace crate `crates/legatus-sandbox-sys/` (`#![deny(unsafe_op_in_unsafe_fn)]`, zero `unsafe` in `lib.rs` and `macos.rs`). Every new or modified Rust source module stays strictly `<500` executable LOC with zero external crates.

---

## 1. Internal Rust Modules (`src/`)

| Module | Primary Domain Type | Exec LOC | Internal Deps | Single Responsibility |
| :--- | :--- | :---: | :--- | :--- |
| `src/lib.rs` | *(crate root)* | `18` | All internal modules, `legatus_sandbox_sys` | Declares `#![forbid(unsafe_code)]` and public library exports (re-exporting `SandboxMode`, `IsolationTier`, `KernelProbe`). |
| `src/main.rs` | *(binary entry)* | `15` | `cli` | Runs `legatus` CLI and maps `ExitCode` (`0`/`1`/`2`). |
| `src/bin/legatus-mcp.rs` | *(binary entry)* | `38` | `mcp`, `velum::mcp` | Runs lead-only `legatus-mcp` stdio JSON-RPC 2.0 server (`--help`/`--version` supported; rejects unknown CLI args with exit `2`). |
| `src/path_guard.rs` | `PathGuard` | `222` | `velum::root` | Shared host-file, ledger-path (walking every existing ancestor for symlinks/reparse points and canonical `.git`/`.sigillum` internals before `create_dir_all`), Windows drive-relative (`C:foo`), and relative-`write_set` validator refusing Windows device prefixes/names and NTFS ADS. |
| `src/envelope.rs` | `PermissionEnvelope` | `353` | `envelope_audit`, `path_guard`, `routing`, `velum::json` | Renders least-privilege `--settings` presets (`web-ro`, `readonly`, `verify-ro`, `readwrite` with Tier-2 AGY subagent denies & validated `write_set`, canonicalizing `Mem-Harness` Role Kernel aliases), delegates JSON validation to `EnvelopeAuditor`, and hard-refuses banned bypass flags. |
| `src/envelope_audit.rs` | `EnvelopeAuditor` | `435` | `envelope`, `path_guard`, `velum::json` | Deep post-parse decoded-JSON banned-flag auditor (catching `\uXXXX` escapes), strict web-only tool allowlist when `any_web` is true, backslash/script-extension/glob/comma blocking, `mcpServers`/`allowedTools`/`tools`/`hooks`/`env` audit, non-object section rejection, and `readonly`/`verify-ro` write/exec refusal. |
| `src/git_exec.rs` | `GitExec` | `380` | `path_guard`, `ready`, `sandbox_proc`, `velum::git_config`, `velum::os_tools`, `velum::root` | Trusted OS `git` binary resolver (fixed non-reparse install paths only; never `.cmd`/`.bat` or caller `PATH`) and `GIT_*`-scrubbed bounded executor (`-c core.fsmonitor=false`, local-first Windows `core.autocrlf` preservation via `windows_system_autocrlf_arg`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`). |
| `src/local_probe.rs` | `LocalModelProbe` | `96` | `velum::ssrf`, `velum::http` | Validates local OpenAI-compatible/Nemotron endpoints with strict loopback SSRF pinning + `check_host_header` and runs bounded HTTP/1.1 health probes within `wait_ms`. |
| `src/routing.rs` | `StratifiedRouter` | `480` | `envelope`, `local_probe`, `worktree` | Enforces 3-tier acyclic delegation (`Tier 0/1/2`, native roles + `Mem-Harness` Role Kernel aliases `scout|builder|runner|steward`, `Critic >= Producer` with `LEAF` checked before `HIGH`, `forager != thinker`), explicit full model ID validation (rejecting leading-`-` flag injection), detached-`HEAD` guardrails, and `NEMOTRON_UNAVAILABLE` cloud failover. |
| `src/worktree.rs` | `WorktreeGuard` | `155` | `git_exec`, `path_guard`, `velum::root` | Owns RAII `Drop` cleanup of ephemeral `HOME`/scratch dirs, staged prompt/settings files, and detached write-mode local git worktrees via `GitExec`; runs scrubbed `git status --short` and `path_guard`-hardened `ensure_within_root` containment checks. |
| `src/sandbox.rs` | `SandboxedRunner` | `485` | `legatus_sandbox_sys`, `envelope`, `ledger`, `routing`, `sandbox_proc`, `worktree`, `velum::json` | Executes `Command::env_clear()` strict explicit API-key `--auth-env` allowlist + un-overwritable ephemeral `HOME`/`USERPROFILE` + mandatory `LEGATUS_*` markers, dispatches `SandboxMode::{Auto, Kernel, Policy}` with fail-closed `InvalidSpec`/`SpawnFailed`, audits EDR-safe argv, enforces zero-timeout fail-closed & checked `Instant` deadlines, delegates tree-kill/pipes to `ProcessWatchdog`, and registers `Vigil` process-group states. |
| `src/sandbox_proc.rs` | `ProcessWatchdog` | `350` | `legatus_sandbox_sys`, `envelope`, `worktree` | Computes kernel writable/denied/ephemeral paths (`apply_sandbox_paths`), runs bounded `KernelChild` & `std::process::Child` watchdog loops, and performs direct OS process-tree termination (Windows Job Object / `taskkill.exe /F /T /PID` without `env_clear()`, Unix `-pgid` `SIGKILL`). |
| `src/stream.rs` | `StreamResultParser` | `137` | `velum::json` | Parses strict RFC 8259 NDJSON `stream-json` stdout, requiring a valid `{"event":"result","status":"ok"|"error",...}` envelope and failing closed on empty stdout, exit-`0`-without-result, or truncated/malformed JSON. |
| `src/ledger.rs` | `RunLedger` | `483` | `path_guard`, `velum::json`, `velum::privacy`, `velum::crypto`, `velum::health` | Appends `path_guard`-validated (`LEGATUS_RUNS_FILE`/`VIGIL_GROUPS_FILE` > `LEGATUS_DIR` > `<repo>/.legatus/`), `isolation_tier`-tagged, full free-text secret-scrubbed telemetry (including `wave_id`) atomically via `LedgerLock` to `runs.jsonl` and `vigil-groups.jsonl`, enforces monotonic Zero-Reuse `resumable: false`, returns `[]` on `limit == 0`, and computes 5-state `HealthState`. |
| `src/ready.rs` | `ReadyProbe` | `255` | `legatus_sandbox_sys`, `git_exec`, `ledger`, `routing`, `velum::health`, `velum::os_tools`, `velum::root` | Enforces per-call `project_root` & `$HOME`/root refusal, runs all host adapter probes concurrently (using `GitExec` for `git`) + native `kernel-sandbox` probe against one shared `wait_ms` deadline, and emits 5-state `HealthState` + 5-state `ToolLedgerState`. |
| `src/dispatcher.rs` | `DispatchCoordinator` | `471` | `legatus_sandbox_sys`, `envelope`, `ledger`, `ready`, `routing`, `sandbox`, `stream`, `worktree`, `velum::compact` | Single shared end-to-end dispatch pipeline enforcing lead-only `detect_subagent_env` refusal (including `scout|builder|runner|steward`) across CLI + MCP, `SandboxMode` routing & `isolation_tier` persistence, ledger path validation, `timeout_secs == 0` fail-closed, pre-persist secret scrubbing, and compact response shaping. |
| `src/cli.rs` | `CliRunner` | `463` | `legatus_sandbox_sys`, `dispatcher`, `envelope`, `ledger`, `path_guard`, `ready`, `routing`, `wrap`, `velum::compact` | Parses CLI flags (`ready` exiting `1` on `ERROR`, `run` with `--sandbox auto|kernel|policy`, CLI-only `wrap`, `envelope render|validate` with pre-read device-path guard, `runs`), rejects out-of-range `--caller-tier`/`--tier > 2`, enforces banned bypass flags pre-parse, and shapes outputs via `velum::compact`. |
| `src/wrap.rs` | `InteractiveWrapper` | `450` | `legatus_sandbox_sys`, `cli`, `dispatcher`, `path_guard`, `velum::crypto`, `velum::json`, `velum::root` | CLI-only interactive OS-kernel write-fence wrapper (`legatus wrap`) with inherited TTY/env, ephemeral writable `TEMP`/`TMP`/`TMPDIR`, unconditional `.sigillum`/`.git/hooks`/`.git/config` protection, `--dry-run [--json]`, and verbatim child exit-code passthrough. |
| `src/mcp.rs` | `LegatusMcpHandler` | `435` | `legatus_sandbox_sys`, `dispatcher`, `envelope`, `ledger`, `ready`, `routing`, `velum::mcp`, `velum::compact`, `velum::root` | Lead-only MCP server handler sharing `detect_subagent_env`, enforcing ledger path validation, strict parameter typing + `tier <= 2` + `sandbox` validation, forbidding wire binary/auth overrides, physically omitting `wrap`, and exposing `legatus_*` tools. |

---

## 1B. Isolated Local TCB Crate (`crates/legatus-sandbox-sys/src/`)

| Module | Primary Domain Type | Exec LOC | Unsafe? | Single Responsibility |
| :--- | :--- | :---: | :---: | :--- |
| `crates/legatus-sandbox-sys/src/lib.rs` | `KernelChild` / `KernelSandboxSpec` | `455` | `0` | Safe cross-OS facade (`#![deny(unsafe_op_in_unsafe_fn)]`), `SandboxMode`, `IsolationTier`, `inherit_stdio`, `wait_blocking()`, `validate_spec` (forbidden roots incl. macOS `/private/*`), `quote_windows_arg`, `linux_deny_mounts_available`, and `render_seatbelt_profile`. |
| `crates/legatus-sandbox-sys/src/windows_abi.rs` | *(Win32 ABI bindings)* | `370` | `extern` | Minimal raw `kernel32`/`advapi32` FFI declarations, `#[repr(C)]` layouts, `OwnedHandle`, pipe/NUL/UTF-16 env marshaling, and SDDL/`EmptyAcl` label helpers (zero crates.io deps). |
| `crates/legatus-sandbox-sys/src/windows.rs` | `WindowsKernelChild` | `484` | Scoped | Non-admin Low-IL MIC token (`S-1-16-4096`) + nested-IL check + `CreateProcessAsUserW(CREATE_SUSPENDED)` + Job Object (`KILL_ON_JOB_CLOSE`) + interactive TTY/Ctrl+C SACL guard + RAII `EmptyAcl` restoration, plus empty placeholders for missing denied paths. |
| `crates/legatus-sandbox-sys/src/macos.rs` | `MacOsKernelChild` | `249` | `0` | Built-in `/usr/bin/sandbox-exec` SBPL write-fence launcher with canonicalized writable/denied paths, foreground TTY inheritance for `wrap`, `process_group(0)` tree-kill for headless runs, and RAII `.sb` cleanup. |
| `crates/legatus-sandbox-sys/src/linux.rs` | `LinuxKernelChild` | `401` | Scoped | Direct Linux Landlock LSM launcher, `/dev/tty` allowance in `wrap`, namespace deny mounts when available, Landlock-only fallback otherwise, `/proc` PID tree-kill, and `pre_exec` Landlock restrict. |
| `crates/legatus-sandbox-sys/src/linux_rules.rs` | *(Landlock rules)* | `171` | Scoped | Landlock ruleset creation and writable-path grants, including ancestor splitting around denied children for the stock-Ubuntu fallback. |
| `crates/legatus-sandbox-sys/src/linux_ns.rs` | `DenyMountPlan` | `367` | Scoped | Private user/mount namespace helper that bind-mounts denied paths read-only (or unlink-busy), remaps the child back to the original uid, and probes whether those mounts work. |
| `crates/legatus-sandbox-sys/src/deny_placeholder.rs` | *(RAII placeholders)* | `109` | `0` | Creates empty `.git`/`.sigillum` (and Git metadata file) placeholders for missing denied paths beneath writable roots, then removes still-empty placeholders after exit. |

---

## 2. Embedded `Velum v0.3.6` Core Subset (`src/velum/`)

Legatus embeds strictly the minimal transitive `super::*`-closed subset of `Velum/src/velum_core/` (**30 files total**: 29 verbatim leaf modules + subset `mod.rs`):

| Embedded File | Purpose in Legatus | Direct `super::*` Sibling Deps |
| :--- | :--- | :--- |
| `src/velum/mod.rs` | Valid subset module declarations (`//` comments, `#![allow(dead_code)]`, 29 `pub mod <name>;` declarations only). | Lists the 29 files below |
| `src/velum/crypto.rs` | `id_hex` run/session IDs, SHA-256 digests, constant-time comparisons. | None |
| `src/velum/stamp.rs` | Canonical text stamping helpers. | `crypto.rs` |
| `src/velum/json.rs` | Strict RFC 8259 JSON model/serializer for envelopes, NDJSON `stream-json`, and `runs.jsonl`. | `json_parse.rs` |
| `src/velum/json_parse.rs` | Strict RFC 8259 JSON parser (`MAX_NESTING_DEPTH = 128`). | `json.rs` |
| `src/velum/http.rs` *(v0.3.3)* | Pure-`std` HTTP/1.1 response helpers (with `414`/`415`/`422`/`431`/`504` reason phrases), `check_host_header` re-export, and loopback `HttpServer` used for deterministic local-model failover testing. | `crypto.rs`, `http_parse.rs`, `json.rs` |
| `src/velum/http_parse.rs` | Loopback `check_host_header` HostGuard validation and strict HTTP/1.1 request parser. | None |
| `src/velum/unicode.rs` | Invisible-character helpers required by `fence.rs` and `privacy.rs`. | `crypto.rs`, `unicode_nfkc.rs` |
| `src/velum/unicode_nfkc.rs` | Pure-`std` NFKC subset normalization. | `unicode.rs`, `unicode_tables.rs` |
| `src/velum/unicode_tables.rs` | Compact Unicode 15.1.0 tables. | None |
| `src/velum/fence.rs` *(v0.3.4)* | JSON-safe `<stored-data>` (`stored_data`) / `<untrusted_source>` prompt-injection fencing with automatic prompt-sentinel defanging inside `fence_stored_data`, used by `mcp_dispatch.rs`. | `unicode.rs` |
| `src/velum/mcp.rs` *(v0.3.5)* | MCP protocol types, version negotiation, and bounded `extract_oversized_id` (`C2-CB-1`). | `json.rs`, `mcp_dispatch.rs` |
| `src/velum/mcp_dispatch.rs` *(v0.3.5)* | Newline-delimited JSON-RPC 2.0 stdio transport (`MAX_LINE_BYTES = 4 MiB`, oversized primitive `"id"` echo, `catch_unwind`). | `fence.rs`, `json.rs`, `mcp.rs` |
| `src/velum/os_tools.rs` *(v0.3.5)* | 5-state `ToolLedgerState`, `probe_binary`, bounded-deadline `run_with_deadline` rejecting `.cmd`/`.bat`/`.com` wrappers for `git`/`ssh-keygen`. | `json.rs`, `os_tools_resolve.rs` |
| `src/velum/os_tools_resolve.rs` *(v0.3.5)* | Trusted OS binary resolution (`resolve_trusted_ssh_keygen`, `resolve_trusted_git`, `resolve_trusted_sibling`, `resolve_command`). | None |
| `src/velum/git_config.rs` *(v0.3.6)* | Pure-Rust local-first Windows `core.autocrlf` discovery (`windows_system_autocrlf_arg`, `parse_core_autocrlf`) with UTF-8 BOM stripping, bare boolean keys, `extensions.worktreeConfig` + `.git/config.worktree` lookup, pre-canonicalization component-wise symlink/reparse checks, and `64 KiB` guards (`C2-E2E-1`, `MR2-S-15`). | `root.rs` |
| `src/velum/ssrf.rs` | Validates local OpenAI-compatible/Nemotron/Ollama probe URLs with loopback pinning (rejects metadata IPs, embedded credentials, non-ASCII hosts). | None |
| `src/velum/privacy.rs` + 9 `privacy_*.rs` helpers (`privacy_context`, `privacy_context_eval`, `privacy_pem`, `privacy_placeholders`, `privacy_tokens`, `privacy_tokens_helpers`, `privacy_tokens_more`, `privacy_tokens_prefixes`, `privacy_tokens_urls`) *(v0.3.4)* | Linear-time 30-rule secret redaction (full `[A-Z0-9]{16}` AWS access/IAM key matching, triple-quoted multiline, auth-scheme tokens, case-insensitive/JSON-escaped PEM, escaped URL creds) scrubbing `runs.jsonl` telemetry and error diagnostics before disk write. | `unicode.rs`, internal `privacy_*` siblings |
| `src/velum/root.rs` *(v0.3.4)* | Nearest `.git` root discovery, Windows NTFS/verbatim sanitization, exported `is_windows_device_path`/`is_windows_drive_relative`/`is_os_system_root`, CWD-relative/junction `$HOME`/root/drive-relative/OS-system hard-refusal, unconditional `\\?\CON`/`CONIN$`/`CONOUT$`/`CLOCK$` refusal. | None |
| `src/velum/health.rs` *(v0.3.4)* | 5-state `HealthState` (`UNINDEXED..ERROR`) and `ReadyEnvelope`. | `json.rs` |
| `src/velum/compact.rs` *(v0.3.4)* | Compact `<= 2 KiB` recursive/proportional response shaper preserving top-level metadata and nested summaries with `truncated_count` & `verbose_hint`. | `json.rs` |

### Cryptographic Verification
- `velum embed-check src/velum` validates all 30 files verbatim against `Velum/conformance/core-stamps.txt` (`v0.3.6`) and checks `super::*` closure (`stamp=e7bc70fbd0cddd3be3c8b1107822d065e32ceb49effde4be49333437b91eb81f`).
- `tests/velum_copy.rs` locks all 29 verbatim leaf hashes in CI.
