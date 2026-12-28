# Legatus — LLM Development Log

Chronological, append-only engineering record for **Legatus** (Idea 2.5, Backend `#19`, Lead-Only).

---

## Phase Table

| Phase | Status | Scope | Verification Gate |
| :--- | :---: | :--- | :--- |
| **Phase 0.0** | **Complete** | Lock project name (`Legatus`), root docs (3 files), and `wiki-local/` specification & scaffolding. | Root-only 3 docs, valid Mermaid, 100% Idea 2.5 + 4 Shared Conventions parity audited by `@verifier`. |
| **Phase 1** | **Complete** | Scaffold pure-`std` Cargo crate, embed verbatim 28-file `Velum v0.3.0` subset, build `envelope` (`web-ro`, `readonly`, `verify-ro`, `readwrite`, banned-flag guard), `worktree` (RAII `Drop` + read-only `git status` check), and `sandbox` (`env_clear`, ephemeral `HOME`, EDR-safe staging, `Stdio::null()`, watchdog tree-kill). | `zero_deps`, `velum_copy`, `velum embed-check src/velum`, `sandbox_and_edr` tests green. |
| **Phase 2** | **Complete** | Implement `local_probe` (`velum::ssrf` + `velum::http` loopback health probe), `routing` (3-tier acyclic delegation, `Critic >= Producer`, `forager != thinker`, explicit model IDs, detached-`HEAD` guard, `NEMOTRON_UNAVAILABLE` cloud failover), and `stream` (strict NDJSON `{"event":"result"}` verifier). | `envelope_and_routing` & `stream_and_zero_reuse` tests green. |
| **Phase 3** | **Complete** | Implement `ledger` (`velum::privacy`-scrubbed `runs.jsonl`, Zero-Reuse `resumable: false`, `Vigil` process-group registration, `CoordinationHub` kill hooks), `ready`, `dispatcher`, `cli`, lead-only `mcp` (`legatus-mcp` refusing sub-agent session env vars), `funcs-*.md` wiki pages, and release install. | `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2`, `velum embed-check src/velum`, `cargo build --release`, `cargo install` green. |
| **Phase 4 (1A)** | **Complete** | Add zero-dependency OS-native kernel write-fence sandbox in isolated local TCB crate `crates/legatus-sandbox-sys` (Windows non-admin Low-IL MIC + Job Object, macOS zero-`unsafe` Seatbelt `/usr/bin/sandbox-exec`, Linux direct Landlock LSM syscalls), wire `--sandbox auto|kernel|policy`, `isolation_tier`, and `kernel-sandbox` ready probe. | 3-OS cross-target `clippy --workspace -D warnings`, `cargo test --workspace --locked` (**98/98** incl. 5 live kernel tests), `velum embed-check`, `fabrica preflight`, `limes` TCB audit, 3/3 GitHub Actions CI green. |
| **Phase 5 (2)** | **Complete** | Add CLI-only interactive `legatus wrap` (`src/wrap.rs`), foreground TTY inheritance + `wait_blocking()` across Windows/macOS/Linux, Windows Ctrl+C SACL guard, nested Low-IL detection, and `tests/wrap_sandbox.rs`. | 3-OS cross-target `clippy --workspace -D warnings`, `limes` (`0` undocumented `unsafe`), `velum embed-check`, `cargo test --workspace --locked` (**101/101**), 3/3 GitHub Actions CI green. |

---

## 2026-12-25 — Phase 0.0: Specification & `wiki-local/` Bootstrap (`v0.1.0`)

- Locked project name **`Legatus`** (Latin: *"delegated envoy under strict mandate"*) as standalone lead-only Backend `#19` (`stratified-headless-dispatcher`) per user-approved master implementation plan.
- Created strict 3-file root documentation set (`README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, `LLM_Development.md`) with zero stray `.md`/`.txt` files.
- Authored complete `wiki-local/` scaffolding (`spec-project.md`, `index.md`, `glossary.md`, `libraries-internal.md`, `libraries-external.md`, `todo-wiki.md`, `versions/v0.1.0.md`).
- Captured every engineering contract from Idea 2.5 and `implementation_plan.md`:
  - Pure-`std`, zero-external-dependency Rust (`Cargo.lock` = 1 package, `#![forbid(unsafe_code)]`, `<500` executable LOC & 1 primary domain type per file).
  - 3-tier stratified acyclic delegation (`Tier 0` coordinator, `Tier 1` frontier specialists `Critic >= Producer`, `Tier 2` disposable terminal leaves `forager != thinker`), explicit full model IDs only, detached-`HEAD` guardrails, and SSRF-checked presence-gated local-model (`NEMOTRON_UNAVAILABLE`) cloud failover.
  - 4 least-privilege permission envelopes (`web-ro` breaking the Lethal Trifecta, `readonly`, `verify-ro`, `readwrite`) + banned bypass flag hard-refusal (`--dangerously-skip-permissions`, `--mode auto`, `--print-timeout`).
  - Hardened sandbox runner: `Command::env_clear()` allowlist-only child env + isolated ephemeral `HOME`/`USERPROFILE`, EDR-safe prompt staging (zero sensitive text in `argv`), `Stdio::null()` stdin closure, watchdog tree-kill timeouts, post-run read-only `git status --short` integrity check, and RAII `Drop` cleanup.
  - Strict NDJSON `stream-json` result verification, Zero-Reuse failed-session ratchet (`resumable: false`), privacy-scrubbed `runs.jsonl` telemetry, `Vigil` process-group registration, and all 4 Shared Standalone Conventions.
- No `src/` or `Cargo.toml` created yet; ready for Phase 0.0 verification and Phase 1 execution.

---

## 2026-12-25 — Phases 1–3: Full Pure-`std` Implementation, Hardened Sandbox & Verification (`v0.2.0`)

- Scaffolded pure-`std` Cargo crate (`Cargo.toml`, `rust-toolchain.toml` pinned to `1.83.0`, `.gitignore`, `LICENSE`, `Cargo.lock` = 1 package `legatus`) enforcing `#![forbid(unsafe_code)]` across `src/lib.rs`, `src/main.rs`, and `src/bin/legatus-mcp.rs`.
- Embedded verbatim 28-file `Velum v0.3.0` core subset into `src/velum/` (27 leaf modules including `http.rs` + `http_parse.rs` for loopback HostGuard and deterministic HTTP testing, plus valid subset `mod.rs`); verified via `velum embed-check src/velum` and pinned SHA-256 checks in `tests/velum_copy.rs`.
- Implemented modular `<500` executable LOC domain files (`envelope.rs`, `local_probe.rs`, `routing.rs`, `worktree.rs`, `sandbox.rs`, `stream.rs`, `ledger.rs`, `ready.rs`, `dispatcher.rs`, `cli.rs`, `mcp.rs`):
  - Separated `local_probe.rs` (`LocalModelProbe`), `worktree.rs` (`WorktreeGuard`), and `dispatcher.rs` (`DispatchCoordinator`) cleanly so every non-velum source file stays strictly `<500` executable code LOC with 1 primary domain type and zero reverse dependencies.
  - Fixed a real integration bug caught during testing: `WorktreeGuard::git_status_short` excludes `.legatus/vigil-groups.jsonl` (written by Legatus itself when registering a running child PID group for `Vigil`) so read-only workers on repos without `.legatus/` in `.gitignore` do not false-alarm while any worker mutation to tracked/untracked files or `runs.jsonl` still fails closed.
  - Added sub-agent session env var refusal in `LegatusMcpHandler` (`LEGATUS_SUBAGENT`, `MEM_HARNESS_SUBAGENT`, `CLAUDE_SUBAGENT`, `AGY_SUBAGENT`, `SWARM_WORKER`, `LEGATUS_TIER != 0`, `AGENT_ROLE`, `LEGATUS_RUN_ID`) and exposed both canonical (`legatus_ready`, `legatus_dispatch`, `legatus_status`) and spec-alias (`legatus_run`, `legatus_runs_status`, `legatus_envelope_inspect`) MCP tools.
- Authored 6 integration test suites (`tests/zero_deps.rs`, `tests/velum_copy.rs`, `tests/envelope_and_routing.rs`, `tests/sandbox_and_edr.rs`, `tests/stream_and_zero_reuse.rs`, `tests/conventions_and_mcp.rs`) backed by a compiled pure-`std` deterministic mock worker (`tests/common/mod.rs`).
- Added `wiki-local/funcs-sandbox.md`, `wiki-local/funcs-routing-and-mcp.md`, and `wiki-local/versions/v0.2.0.md`; refreshed `README.md`, `COMPLETE_PROJECT_DOCUMENTATION.md`, `wiki-local/index.md`, `wiki-local/libraries-internal.md`, and `wiki-local/todo-wiki.md`.
- Verified all gates green: `velum embed-check src/velum`, `cargo fmt --check`, `cargo clippy --locked --all-targets -j 2 -- -D warnings`, `cargo test --locked -j 2`, `cargo build --release --locked -j 2`, and `cargo install --path . --locked --force -j 2`.

---

## 2026-12-25 — Independent Verifier Audit Remediation (`v0.2.0` Hardening)

- Fixed all 5 P1/P2 audit findings from `@verifier-3` (`#87`):
  1. Added recursive `RunLedger::scrub_json` redacting every string leaf inside verbose `events[]`, scrubbed `record.summary`/`fallback_reason` prior to persistence, and failed closed (`status: "failed"`, `resumable: false`, exit `1`) whenever `runs.jsonl` persistence fails (`src/ledger.rs`, `src/dispatcher.rs`).
  2. Extended `PermissionEnvelope::validate_json` (`audit_permissions`) to directly enforce Lethal Trifecta separation on `permissions.allow` even when `"capabilities"` is absent (`src/envelope.rs`).
  3. Tightened `forager != thinker` to refuse all non-`Leaf` frontier models (`StandardFrontier` and `HighFrontier`, including `neon-medium-2026`, `claude-sonnet-4-6`, and `helium-xhigh-2026`) and ranked `helium-xhigh` as `HighFrontier` (`src/routing.rs`).
  4. Changed `ReadyProbe::probe_cli_binary` to report `ToolLedgerState::Fail` on non-zero `--version` exit codes (never false-green `PASS`) and ran all 4 host adapter probes concurrently under `std::thread::scope` sharing a single overall `wait_ms` deadline (`ToolLedgerState::NotRun` if exhausted) (`src/ready.rs`).
  5. Enforced strict type validation (`InvalidParams`) on all optional MCP params (`project_root`, `allow_home_root`, `verbose`, `wait_ms`, `limit`, `timeout_secs`, `write_set`, etc.), separated `RootError` classification (`PolicyDenied` vs `InvalidParams`), and synced exact Exec LOC counts in `wiki-local/libraries-internal.md` (`src/mcp.rs`).
- Added regression tests covering all 5 fixes across `tests/stream_and_zero_reuse.rs`, `tests/envelope_and_routing.rs`, and `tests/conventions_and_mcp.rs`, keeping every `.rs` file in both `src/` and `tests/` strictly `<500` executable code LOC.

---

## 2026-12-25 — Pass #1 Adversarial QA Remediation (`L1–L8`, `v0.2.1`)

- **L1 (P0 — Sub-agent env marker injection — `src/sandbox.rs`):** Injected `LEGATUS_SUBAGENT=1` in `build_scrubbed_env` and `LEGATUS_RUN_ID`, `LEGATUS_TIER`, and `LEGATUS_ROLE` in `SandboxedRunner::execute`, and added `"LEGATUS_"` to `FORBIDDEN_AUTH_PREFIXES` so spawned workers can never spoof markers or re-enter lead-only `legatus-mcp`.
- **L2 (P0 — Joint Lethal Trifecta + wildcard + colon-tool audit — `src/envelope.rs`):** Unified `audit_envelope_security` to reject wildcard/empty tool grants (`*`, `?`), parse colon/whitespace/paren tool syntax (`Bash:*`, `Read:*`, `WebFetch:*`), and cross-check `envelope`, `permissions.allow`, `capabilities`, and `mcp` jointly so zero Lethal Trifecta split payloads can pass; added `EnvelopeError::InvalidTier` rejecting `tier > 2`.
- **L3 (P1 — Windows process-tree kill headroom — `src/sandbox.rs`):** Bumped Windows `taskkill /F /T /PID` wait budget from `750 ms` to `5000 ms` (and post-timeout pipe drain to `250 ms`), ensuring nested child + grandchild trees terminate cleanly with 0 orphans.
- **L4 (P1 — Recursive JSON key + value secret scrubbing — `src/ledger.rs`):** Updated `RunLedger::scrub_json` to redact both JSON object keys (`Self::scrub_text(&k)`) and values recursively across writable and failed-ledger `--verbose` paths.
- **L5 (P1 — Atomic single-write lock-serialized JSONL ledger — `src/ledger.rs`, `src/worktree.rs`):** Added pure-`std` cross-process `LedgerLock` (`O_CREAT | O_EXCL` / `CREATE_NEW` with RAII `Drop`) and single-buffer `write_all` appends for `runs.jsonl` and `vigil-groups.jsonl`, plus filtering Legatus's own 4 ledger/lock paths in `WorktreeGuard::git_status_short` so 6-way concurrent runs never corrupt JSONL or false-trigger RO worktree violations.
- **L6 (P1 — Checked `Instant` math & out-of-range tier refusal — `src/sandbox.rs`, `src/cli.rs`, `src/mcp.rs`, `src/envelope.rs`):** Clamped sandbox timeouts and used `Instant::checked_add` (zero `u64::MAX` exit `101` panics), and rejected `caller_tier > 2` / `tier > 2` before `u8` casts across CLI (`--caller-tier`, `--tier`), MCP (`legatus_envelope_inspect`), and `PermissionEnvelope::build` (eliminating `256 as u8 == 0` tier-elevation wrap).
- **L7 (P1 — `gpt-5-nano`/`mini` Leaf ranking & `ready` exit code on `ERROR` — `src/routing.rs`, `src/cli.rs`):** Evaluated `LEAF` patterns before `HIGH` in `infer_model_rank` so `gpt-5-nano`/`gpt-5-mini`/`haiku`/`low` cannot bypass `Critic >= Producer`, and returned exit code `1` from `legatus ready` whenever `HealthState::Error` is reported.
- **L8 (P2 — Zero-timeout fail-closed & `legatus-mcp` CLI flags — `src/dispatcher.rs`, `src/sandbox.rs`, `src/bin/legatus-mcp.rs`):** Failed closed on `timeout_secs == 0` across CLI, MCP, and `SandboxedRunner::execute`, and handled `--help`/`--version` in `legatus-mcp`.
- Added comprehensive regression tests in `tests/qa_pass1_regressions.rs`, `tests/stream_and_zero_reuse.rs`, and `tests/conventions_and_mcp.rs`, keeping every `.rs` file in `src/` and `tests/` strictly `<500` executable LOC.


---

## 2026-12-25 — Embedded Velum v0.3.1 Sync (`v0.2.2`)

- Synced all 27 verbatim leaf modules in `src/velum/` from `Velum v0.3.1` (`Velum/src/velum_core/`, release stamp `57a963339905385cf60c309ac8cb78658b7616b7dd707e7688bb6998c0c60884`), updating `os_tools.rs`, `privacy_pem.rs`, `privacy_placeholders.rs`, `privacy_tokens.rs`, `privacy_tokens_prefixes.rs`, `privacy_tokens_urls.rs`, `root.rs`, and `ssrf.rs`, and pinning `Velum v0.3.1` SHA-256 digests in `tests/velum_copy.rs`.
- Verified `velum embed-check src/velum` (`OK (release=0.3.1 kind=subset files=28 stamp=7be358432ddcd357d05da4f0ba09c27f5218e35aec5842328cd82716ff517647)`), `fmt`, `clippy -D warnings`, full tests, release build, and `cargo install --force` SHA-256 parity.

---

## 2026-12-25 — Meta-Adversarial Review #1 Remediation (`MR1-23`, `v0.2.3`)

- **`MR1-23` (P1 — Cross-host AGY & generic Lethal Trifecta tool validation — `src/envelope.rs`, `src/cli.rs`):**
  - Expanded `audit_envelope_security` (`src/envelope.rs`, 495 exec LOC) to classify ALL AGY & generic host tools across private/local file & resource access (`read_file`, `write_file`, `edit_file`, `view_file`, `view_file_outline`, `view_code_item`, `find_by_name`, `grep_search`, `list_dir`, `replace_file_content`, `multi_replace_file_content`, `write_to_file`, `read_resource`, `list_resources`), exec/shell (`run_command`, `send_command_input`, `command_status`, `powershell`, `pwsh`, `cmd`, `sh`, `bash`, `exec`, `shell`, `terminal`), delegation/swarm/MCP (`invoke_subagent`, `define_subagent`, `manage_subagents`, `dispatch_subagent`, `send_message`, `swarm`, `run_workflow`, `call_mcp_tool`, and single-underscore `mcp_*` in addition to `mcp__*`), and untrusted web/external network (`search_web`, `read_url_content`, `browser_subagent`, `open_browser_url`, `fetch`, `http`, `curl`), plus `.exe` suffixes and namespaced `default_api:*` forms.
  - Audited both nested `permissions.{allow,defaultMode}` and top-level `{allow,defaultMode}` so flat payloads such as `{"allow":["read_file","search_web"]}` fail closed.
  - Updated `legatus envelope validate` failure JSON (`src/cli.rs`, 422 exec LOC) to return explicit `valid: false`, `lethal_trifecta_safe: false`, `banned_flags_clean`, and `status: "policy_refused"` with exit code `1`.
- Added exhaustive `MR1-23` regression tests in `tests/qa_pass1_regressions.rs` (451 exec LOC); all 83 tests pass, `velum embed-check src/velum` passes unchanged, and all non-velum `src/` & `tests/` `.rs` files remain strictly `<500` executable LOC.


---

## 2026-12-25 — Embedded Velum v0.3.2 Sync (`v0.2.4`)

- Synced all 27 verbatim leaf modules in `src/velum/` from `Velum v0.3.2` (`Velum/src/velum_core/`, release stamp `f4ba6d6991d5fd3c5dfd03c58eadefc1dbe36ba3501f7331febb59a34f9cc82a`), updating `root.rs` (`MR1-2` CWD-relative/junction root refusal & unconditional `CONIN$`/`CONOUT$`/`CLOCK$` rejection), `privacy_placeholders.rs`, and `privacy_tokens_urls.rs` (`MR1-3` secret redaction hardening) and pinning `Velum v0.3.2` SHA-256 digests in `tests/velum_copy.rs`.
- Verified `velum embed-check src/velum` (`OK (release=0.3.2 kind=subset files=28 stamp=81d4c7fb444fbcfa8552037adedf240dbc40c23046786802a42d0d23ef574208)`), `fmt`, `clippy -D warnings`, `cargo test --locked -j 2` (**83/83 PASS**), release build & `cargo install --force` SHA-256 parity, and live `CONIN$` refusal under `--allow-home-root`.


---

## 2026-12-25 — Pass #2 Adversarial QA Remediation (`L-P2-1`..`L-P2-10`, `v0.2.5`)

- **`L-P2-1` (P0 — Subagent CLI Recursion & Tier-Escalation Refusal — `src/dispatcher.rs`, `src/mcp.rs`):** Enforced shared case-insensitive `detect_subagent_env` inside `DispatchCoordinator::dispatch` (`dispatch_with_env`) for BOTH CLI `legatus run` and MCP `legatus_dispatch`/`legatus_run`, failing closed with `lead_only_refused` (exit `1`).
- **`L-P2-2` (P0 — Windows Watchdog Tree-Kill Under CPU Load — `src/sandbox_proc.rs`, `src/sandbox.rs`):** Extracted `ProcessWatchdog` (`src/sandbox_proc.rs`, `150` exec LOC) invoking `taskkill.exe /F /T /PID <pid>` directly via `Command::new` WITHOUT `env_clear()`, setting `CREATE_NO_WINDOW` and `Stdio::null()` with bounded wait + liveness-gated retry and prompt pipe draining on timeout.
- **`L-P2-3` (P1 — Strict `--auth-env` Allowlist — `src/sandbox.rs`):** Replaced denylist filtering with explicit allowlist (`ANTHROPIC_API_KEY`, `ANTIGRAVITY_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `LOCAL_MODEL_API_KEY`) and pushed ephemeral `HOME`/`USERPROFILE`/sandbox vars last so they cannot be overwritten.
- **`L-P2-4` (P1 — Closed All 17 Lethal Trifecta & Banned-Flag Evasions — `src/envelope_audit.rs`, `src/envelope.rs`):** Added `EnvelopeAuditor` (`src/envelope_audit.rs`, `434` exec LOC) running decoded-JSON banned-flag checks post-parse (`\uXXXX` escapes), splitting on `\`, stripping `.exe`/`.bat`/`.cmd`/`.com`/`.ps1`/`.sh`/`.vbs`/`.js`/`.py`, rejecting commas/brackets/globs, enforcing a strict web-only tool allowlist when `any_web` is true, auditing `mcpServers`/`allowedTools`/`tools`/`hooks`/`env`, rejecting non-object security sections, and forbidding write/exec/subagent/web/hooks on `readonly`/`verify-ro`.
- **`L-P2-5`, `L-P2-6`, `L-P2-7` (P1 — Shared Path Guards — `src/path_guard.rs`, `src/ledger.rs`, `src/envelope.rs`, `src/cli.rs`, `src/worktree.rs`):** Added `PathGuard` (`src/path_guard.rs`, `204` exec LOC) rejecting `.git`/`.sigillum` internals (after NTFS trailing dot/space normalization), Windows device prefixes/reserved DOS devices (`CON`, `\\?\CON`, `CONIN$`, etc.), NTFS ADS, and symlinks/reparse points across `LEGATUS_RUNS_FILE`/`VIGIL_GROUPS_FILE`, `validate_write_set`, `envelope validate --file`, and `--prompt-file`.
- **`L-P2-8` (P1 — `wave_id` & Full Telemetry Secret Scrubbing — `src/ledger.rs`, `src/dispatcher.rs`):** Scrubbed `wave_id` and all free-text fields via `RunLedger::scrub_text` before persisting `runs.jsonl`/`vigil-groups.jsonl` or returning JSON.
- **`L-P2-9` & `L-P2-10` (P2 — Curator AGY Denies, Leading-Dash Model Rejection, `legatus-mcp` CLI Args & `runs --limit 0` — `src/envelope.rs`, `src/routing.rs`, `src/bin/legatus-mcp.rs`, `src/ledger.rs`):** Added AGY subagent tools (`invoke_subagent`, `dispatch_subagent`, `swarm`, `run_workflow`) to Tier-2 `ReadWrite` `deny`, rejected leading-`-` model IDs, rejected unknown `legatus-mcp` CLI args with exit `2`, and returned empty `[]` on `limit == 0`.
- Added `tests/qa_pass2_sandbox.rs` (`298` exec LOC) and `tests/qa_pass2_policy.rs` (`355` exec LOC); all **89/89 tests** pass, all non-velum `src/` & `tests/` files stay strictly `<500` executable LOC, and `velum embed-check src/velum` passes unchanged (`release=0.3.2`).


---

## 2026-12-25 — Embedded Velum v0.3.3 Sync (`v0.2.6`)

- Synced all 27 verbatim leaf modules in `src/velum/` from `Velum v0.3.3` (`Velum/src/velum_core/`, full release stamp `3e027c8e87e9caad14e156edaa6f2f470a9f35d603499c5d41481748ba1df4a7`), updating `fence.rs` (JSON-safe `stored_data` neutralization), `http.rs` (`414`/`415`/`422`/`431`/`504` reason phrases), `privacy_context.rs`/`privacy_context_eval.rs`/`privacy_pem.rs`/`privacy_tokens_urls.rs` (`VL-P2-3`..`VL-P2-5` secret redaction hardening), and `root.rs` (exported `is_windows_device_path`), and pinning `Velum v0.3.3` SHA-256 digests in `tests/velum_copy.rs`.
- Verified `velum embed-check src/velum` (`OK (release=0.3.3 kind=subset files=28 stamp=7a58249fa156f3425b9b0a5c8c39bbf155def685504d2b3756cccff61c129a75)`), `fmt`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**89/89 PASS**), release build & `cargo install --path . --locked --force -j 2` SHA-256 parity (`legatus.exe` `D703A943...`, `legatus-mcp.exe` `D5B49D1B...`).


---

## 2026-12-25 — Combined Suite #1 Remediation (`C1-E2E-6`, `C1-CB-4`, `C1-RT-4`, `v0.2.7`)

- **`C1-E2E-6` & `C1-CB-4` (`LEGATUS_DIR` externalized storage + `PathGuard` — `src/ledger.rs`, `src/path_guard.rs`, `src/ready.rs`):** Honored `LEGATUS_DIR` across `RunLedger::for_project`, `vigil-groups.jsonl`, `ready`, `runs`, and MCP `legatus_ready`/`legatus_status` with precedence `LEGATUS_RUNS_FILE`/`VIGIL_GROUPS_FILE` > `LEGATUS_DIR/{runs,vigil-groups}.jsonl` > `<repo>/.legatus/...`, validating `LEGATUS_DIR` through `PathGuard::validate_ledger_path` (rejecting `.git`/`.sigillum`, DOS devices, ADS, Windows drive-relative paths, symlinks/junctions, and non-directory files).
- **`C1-E2E-6` (`Mem-Harness` Role Kernel taxonomy — `src/routing.rs`, `src/envelope.rs`, `src/dispatcher.rs`):** Accepted `scout` -> `forager`, `builder` -> `writer`, `runner` -> `tester`, and `steward` -> `curator` alongside `writer|analyst|debugger|critic|forager|tester|curator` across routing, envelope building, and lead-only subagent env detection.
- **`C1-RT-4` (Hardened `GitExec` — `src/git_exec.rs`, `src/worktree.rs`, `src/ready.rs`):** Added pure-`std` `#![forbid(unsafe_code)]` `GitExec` (`313` exec LOC) resolving trusted OS `git.exe` strictly from fixed non-reparse OS install directories, scrubbing all `GIT_*` env vars case-insensitively + `Command::env_clear()`, setting `GIT_CONFIG_NOSYSTEM=1` + `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, and prepending `-c core.fsmonitor=false -c core.quotepath=false` across all `git` invocations in `worktree.rs` and `ready.rs`.
- Added `tests/c1_regressions.rs` (`463` exec LOC); verified `velum embed-check src/velum` (`0.3.3` untouched), `fmt`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**93/93 PASS**), release build & install SHA-256 parity (`legatus.exe` `6ECD43DE...`, `legatus-mcp.exe` `D9FBB3BC...`).



---

## 2026-12-25 — Embedded Velum v0.3.4 Sync (`v0.2.8`)

- Synced all 27 verbatim leaf modules in `src/velum/` from verified `Velum v0.3.4` (`Velum/src/velum_core/`, full release stamp `9d050961c80b5cee0ff9c37189ae74aa6f7b52d2edee09a1914b59099a01a73c`), updating `compact.rs` (`C1-E2E-1` recursive/proportional compaction), `fence.rs` (`C1-RT-11` automatic prompt-sentinel defanging inside `fence_stored_data`), `privacy_tokens.rs`/`privacy_tokens_helpers.rs`/`privacy_tokens_prefixes.rs` (`C1-RT-12` full `[A-Z0-9]{16}` AWS access key/IAM ID redaction), and `root.rs` (`C1-RT-14`/`C1-CB-2` exported `is_windows_drive_relative`/`is_os_system_root` & unconditional refusal), explicitly bumped `LastWriteTime` on all 27 copied files, and pinned `Velum v0.3.4` SHA-256 digests in `tests/velum_copy.rs`.
- Verified `velum embed-check src/velum` (`OK (release=0.3.4 kind=subset files=28 stamp=e636eac8e3a1646e9a93870b37cf09831a6e083bc628abedcb1c7ba82cf5dca2)`), `fmt`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**91/91 PASS**), release build & `cargo install --path . --locked --force -j 2` SHA-256 parity (`legatus.exe` `B2D8CB2E...`, `legatus-mcp.exe` `56D87C76...`).

---

## 2026-12-25 — Embedded Velum v0.3.5 Sync & `C2-E2E-1` (`v0.2.9`)

- Synced all 29 verbatim leaf modules in `src/velum/` (30 files incl. `mod.rs`) from verified `Velum v0.3.5` (`Velum/src/velum_core/`, full release stamp `07557f3db76bd8a1350d23b5189cfbb3136a6f2e07a838efa382ddf31ba08db1`), adding `git_config.rs` and `os_tools_resolve.rs` and updating `mcp.rs`, `mcp_dispatch.rs`, and `os_tools.rs`, explicitly bumped `LastWriteTime` on all 29 copied leaf files, declared `git_config` and `os_tools_resolve` in `src/velum/mod.rs`, and pinned `Velum v0.3.5` SHA-256 digests in `tests/velum_copy.rs`.
- **`C2-E2E-1` (`src/git_exec.rs`):** Wired `crate::velum::git_config::windows_system_autocrlf_arg(&git, root)` into `GitExec::run_repo` so `GIT_CONFIG_NOSYSTEM=1` preserves Windows `<GitInstallDir>/etc/gitconfig` `core.autocrlf` when local `.git/config` omits it without overriding explicit local `core.autocrlf=false`/`input` (preventing false CRLF dirty diffs in `WorktreeGuard::git_status_short`).
- Verified `velum embed-check src/velum` (`OK (release=0.3.5 kind=subset files=30 stamp=b98956c244a9acbea7998189075833742f64fcea048572f528b6a9d25324ebda)`), `fmt --check`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**93/93 PASS**), release build & `cargo install --path . --locked --force -j 2` SHA-256 parity (`legatus.exe` `77DA7158...`, `legatus-mcp.exe` `14EC30F5...`).


---

## 2026-12-25 — Embedded Velum v0.3.6 Sync (`v0.2.10`)

- Synced `src/velum/git_config.rs` (`d89ff66a293a9e75d1485fb6e32b1f891cdcfdd15b2ac82d3b8eff980af3d832`) verbatim from verified `Velum v0.3.6` (`Velum/src/velum_core/`, full 38-file release stamp `b69971e0c5502ac9048d9025aab92a94e30da5690e5231939d9045734ce78e6d`, `MR2-S-15`: UTF-8 BOM stripping, bare boolean keys, `extensions.worktreeConfig` + `.git/config.worktree` lookup, and pre-canonicalization component-wise symlink/reparse checks), explicitly bumped `LastWriteTime`, updated `src/velum/mod.rs` header, and pinned the `Velum v0.3.6` SHA-256 digest in `tests/velum_copy.rs`.
- Verified `velum embed-check src/velum` (`OK (release=0.3.6 kind=subset files=30 stamp=e7bc70fbd0cddd3be3c8b1107822d065e32ceb49effde4be49333437b91eb81f)`), `fmt --check`, `clippy -D warnings`, `cargo test --locked -j 2 -- --test-threads=4` (**93/93 PASS**), release build & `cargo install --path . --locked --force -j 2` SHA-256 parity (`legatus.exe` `7FFA5515...`, `legatus-mcp.exe` `A59AF0FB...`).

---

## 2026-12-27 — Phase 1A: Zero-Dependency OS-Native Kernel Write-Fence Sandbox (`v0.3.0`)

- Converted Legatus to a **2-crate local Cargo workspace** (`legatus` + `crates/legatus-sandbox-sys`) with zero external crates (`Cargo.lock` = 2 local packages, zero `source =`), preserving `#![forbid(unsafe_code)]` across 100% of `legatus` core while isolating OS kernel ABI FFI strictly inside `crates/legatus-sandbox-sys` (`#![deny(unsafe_op_in_unsafe_fn)]`, zero `unsafe` in `lib.rs` and `macos.rs`).
- Verified Windows non-admin Mandatory Integrity Control empirically in Phase 0: `SetNamedSecurityInfoW(..., LABEL_SECURITY_INFORMATION)` without `PROTECTED_SACL_SECURITY_INFORMATION` succeeds with zero admin privileges for both stamping Low-IL (`S:(ML;OICI;NW;;;LW)`) on allowed folders and locking `.git`/`.sigillum` at Medium-IL (`S:(ML;OICI;NW;;;ME)`).
- Implemented all 3 OS-native kernel write-fence backends in `crates/legatus-sandbox-sys/src/` (`lib.rs` 392 LOC, `windows_abi.rs` 190 LOC, `windows.rs` 467 LOC, `macos.rs` 169 LOC, `linux.rs` 411 LOC):
  - **Windows:** Non-admin Low-IL token (`S-1-16-4096`) + `CreateProcessAsUserW(CREATE_SUSPENDED)` + Job Object (`KILL_ON_JOB_CLOSE`), RAII Medium-IL restoration on `Drop` and partial-error rollback.
  - **macOS:** Zero-`unsafe` `/usr/bin/sandbox-exec` SBPL write-fence profile generator with canonicalized writable & denied paths (including parent-canonicalization for non-existent `.sigillum`), explicit `.git`/`.sigillum` last-match-wins denies, `process_group(0)` tree-kill, and RAII `.sb` deletion.
  - **Linux:** Direct Landlock LSM syscalls (`444`/`445`/`446`, ABI `v1..v3`), file vs dir write masks, recursive ancestor splitting around `.git`/`.sigillum`, and async-signal-safe `pre_exec` (`PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, `landlock_restrict_self`).
- Wired `--sandbox <auto|kernel|policy>` (default `auto`), `SandboxError::KernelUnsupported` (strict downgrade only on `Unsupported`, fail-closed on `InvalidSpec`/`SpawnFailed`), `isolation_tier` persistence in `runs.jsonl` and dispatch JSON, and 5th `kernel-sandbox` `tool_ledger` probe in `legatus ready`/`legatus_ready` (`src/sandbox.rs`, `src/sandbox_proc.rs`, `src/dispatcher.rs`, `src/ledger.rs`, `src/ready.rs`, `src/cli.rs`, `src/mcp.rs`).
- Added 5 live kernel integration tests in `tests/kernel_sandbox.rs`, upgraded `tests/zero_deps.rs`, and updated `.github/workflows/ci.yml` to run `--all`/`--workspace` across all 3 OSes.
- Verified `cargo fmt --all --check`, 3-OS cross-target `cargo clippy --workspace --locked --all-targets -- -D warnings` (`windows-gnu`, `aarch64-apple-darwin`, `x86_64-unknown-linux-gnu`), and `cargo test --workspace --locked` (**98/98 PASS**).

---

## 2026-12-27 — Phase 2: CLI-Only Interactive `legatus wrap`, Foreground TTY & Nested Low-IL Detection (`v0.3.1`)

- Extended `crates/legatus-sandbox-sys` across all 3 OS backends for interactive TTY wrapping (`inherit_stdio: bool`, `KernelChild::wait_blocking()`):
  - **Windows (`windows_abi.rs` 327 LOC, `windows.rs` 450 LOC):** Added `GetTokenInformation(TokenIntegrityLevel)` check so running inside an already-Low-IL parent sandbox (e.g., AGY's own built-in Windows sandbox) reports honestly and fails closed on `--sandbox kernel`; inherited console TTY without `CREATE_NO_WINDOW`; installed an RAII `SetConsoleCtrlHandler` guard during `wait_blocking()` so Ctrl+C lets wrapped sessions exit cleanly while `Drop` restores all Medium-IL SACLs.
  - **macOS (`macos.rs` 184 LOC, 0 `unsafe`):** Preserves foreground TTY process group (avoiding `SIGTTIN`/`SIGTTOU`) and inherited `stdin`/`stdout`/`stderr` in wrap mode; added `/private`, `/private/etc`, `/private/var`, `/var` canonical root blocks in `lib.rs` (407 LOC, 0 `unsafe`).
  - **Linux (`linux.rs` 429 LOC):** Preserves foreground TTY, grants `/dev/tty` write access in Landlock wrap mode, and only splits ancestor directories around denied paths that exist on disk.
- Implemented CLI-only `InteractiveWrapper` (`src/wrap.rs`, `450` exec LOC, `#![forbid(unsafe_code)]`), wired strictly into `legatus wrap` (`src/cli.rs`, `463` exec LOC) and physically omitted from `legatus-mcp`:
  - Refuses sub-agent env vars, `--sandbox policy`, banned bypass flags, `$HOME`/OS system roots, DOS devices/ADS, and direct `.git`/`.sigillum` write targets.
  - Protects `.sigillum`, `.git/hooks`, and `.git/config` unconditionally (and all of `.git` unless `--allow-git-write`), redirects `TEMP`/`TMP`/`TMPDIR` to an ephemeral writable scratch dir deleted in `Drop` after `KernelChild` cleanup, supports `--dry-run [--json]`, and propagates exact child exit codes.
- Added `tests/wrap_sandbox.rs` (`388` exec LOC) and tightened `tests/kernel_sandbox.rs` (`499` exec LOC) to verify nested Low-IL fail-closed behavior cleanly.
- Verified `cargo fmt --all --check`, 3-OS cross-target `clippy --workspace --locked --all-targets -- -D warnings`, `limes` (`0` undocumented `unsafe`, `0` external crates), `velum embed-check src/velum` (`0.3.6` unchanged), and full workspace tests (**101/101 PASS**).

---

## 2026-12-28 — Windows SACL Scoping Adaptation & Post-macOS Hardening Sync (`v0.3.2`)

- Pulled macOS hardening wave (`4fa25f6`, `9c8602c`, `08ac7ea`: `policy.rs`, `policy_win.rs`, `seatbelt.rs`, `unix_signal.rs`, `ledger_lock.rs`, `wrap_deny.rs`, `wrap_env.rs`, `wrap_preset.rs`, and `Velum v0.3.7` sync) and verified all 9 updated suite repos on real Medium-IL Windows.
- Fixed a Windows-specific SACL scoping bug caught during live `legatus wrap --preset agy,mem-harness --rw D:\Coding Projects\Legatus` testing from `D:\Coding Projects`: added zero-`unsafe` `is_under_any_win_path` in `crates/legatus-sandbox-sys/src/policy_win.rs` so `windows.rs::spawn` only applies Medium-IL `SetNamedSecurityInfoW` (and `EmptyAcl` on `Drop`) to `denied_write_paths` actually beneath `writable_paths` — never touching NTFS SACLs on unrelated sibling repos in `cwd` (which are already Medium-IL on Windows).
- Synced `COMPLETE_PROJECT_DOCUMENTATION.md`, `CHANGELOG.md`, `wiki-local/index.md`, and `wiki-local/versions/v0.3.2.md`; verified 3-OS clippy, `limes` (`0` undocumented `unsafe`), `velum 0.3.7 embed-check`, and **129/129** Windows tests passing.

---

## 2026-12-27 — Linux wrap project-root create/rename/delete (`v0.3.3`)

- Reproduced the Linux Git-repo bug: `legatus wrap --rw <project>` denied `touch`/`mkdir`/rename/delete directly in the project root, while editing existing root files and creating under `src/` still worked. `.git` writes stayed denied.
- Root cause: Landlock path-beneath rights inherit to children, so the old ancestor split around existing `.git`/`.sigillum` could not both allow root creates and deny `.git`.
- Fix: grant full writable-directory Landlock rights; remount denied children read-only in a private user/mount namespace (`linux_ns.rs`); restore the original uid; then apply Landlock. Missing denied paths are placeholder-fenced (`deny_placeholder.rs`) on Linux and Windows.
- macOS Seatbelt already allowed root creates and denied `.git` by last-match regex, including when `.git` was absent. Windows Low-IL already allowed root creates; placeholders close the non-Git `.git` create gap.
- Added `tests/wrap_root_write.rs` and documented the Linux user-namespace requirement plus placeholder caveat.
- Ubuntu CI failed because AppArmor blocked mounts inside unprivileged user namespaces (`Permission denied` on spawn). Linux CI now sets `kernel.apparmor_restrict_unprivileged_userns=0` before the test suite.
- Stock Ubuntu must not require that sysctl. Landlock cannot allow writing a newly created root file while denying `.git`, so wrap now probes user-namespace mounts, uses remounts when they work, and otherwise falls back to ancestor-split Landlock with a one-line warning. Default CI no longer lifts AppArmor; a second Linux job does.
- Stock Ubuntu CI then failed `wrap_live_kernel_fences_writes_propagates_exit_code_and_guards_git`: fallback placeholders under `--rw src` made ancestor splitting withhold `src` write rights. Fallback now materializes missing cwd-boundary `.git`/`.sigillum` only.
- Windows clippy then failed because `materialize_cwd_boundary_denied` is Linux-only. The helper is now `cfg(target_os = "linux")`.
