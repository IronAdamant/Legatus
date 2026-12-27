# Legatus — Agent Contract (`AGENTS.md`)

**Legatus (`v0.3.1`)** is a standalone, pure-`std`, zero-external-dependency Rust stratified 3-tier cross-model headless dispatcher and OS-native kernel write-fence / Lethal-Trifecta sandbox runner (**Mem-Harness Backend `#19`, strictly lead-only**). It ships two binaries: `legatus` (CLI, including CLI-only `legatus wrap`) and `legatus-mcp` (lead-only stdio JSON-RPC 2.0 MCP server).

Read [README.md](README.md) for the plain-English overview, [COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md) before any code change, and [wiki-local/spec-project.md](wiki-local/spec-project.md) for the full specification.

---

## Hard Invariants

1. **Zero external dependencies (`tests/zero_deps.rs`):** 2-crate local workspace (`legatus` + `crates/legatus-sandbox-sys`). All `[dev-dependencies]` and `[build-dependencies]` stay empty; root `[dependencies]` contains strictly local `legatus-sandbox-sys = { path = "crates/legatus-sandbox-sys" }`; `Cargo.lock` contains strictly `2` local workspace packages with zero `source =`.
2. **Rust toolchain & isolated TCB (`tests/zero_deps.rs`):** `rust-toolchain.toml` pins `1.83.0` (`edition = "2021"`). All `legatus` core crate roots and binaries (`src/lib.rs`, `src/main.rs`, `src/bin/legatus-mcp.rs`) enforce `#![forbid(unsafe_code)]`. Minimal OS kernel ABI FFI is strictly isolated inside `crates/legatus-sandbox-sys` (`#![deny(unsafe_op_in_unsafe_fn)]`, with zero `unsafe` in `lib.rs`, `policy.rs`, and `macos.rs`, and minimal Unix interactive signal FFI isolated in `unix_signal.rs`).
3. **Modularity ceiling:** Keep every non-verbatim Rust module in `src/` and `crates/legatus-sandbox-sys/src/` strictly `<500` executable LOC, single-purpose, one primary domain type per file, and zero unresolved `TODO`s.
4. **Verbatim embedded core (`tests/velum_copy.rs`, never hand-edit):** `src/velum/` embeds 29 leaf files + `mod.rs` (30 files, including `privacy*` and `ssrf`) verbatim from **Velum v0.3.7**, verified by `velum embed-check src/velum`.
5. **Strictly lead-only (CLI + MCP, `src/dispatcher.rs`, `src/mcp.rs`):**
   - Both `legatus run` and all `legatus-mcp` tools inspect live session env vars (`LEGATUS_SUBAGENT`, `MEM_HARNESS_SUBAGENT`, `HARNESS_SUBAGENT`, `CLAUDE_SUBAGENT`, `CLAUDE_CODE_SUBAGENT`, `AGY_SUBAGENT`, `AGY_SUBAGENT_ID`, `SUBAGENT_ID`, `SWARM_WORKER`, `SUBAGENT_SESSION`, `IS_SUBAGENT`, `LEGATUS_RUN_ID`, unequal `ANTIGRAVITY_CONVERSATION_ID != ANTIGRAVITY_ROOT_CONVERSATION_ID`, non-zero `LEGATUS_TIER`/`AGENT_TIER`, and sub-agent `LEGATUS_ROLE`/`AGENT_ROLE` values).
   - Any sub-agent invocation fails closed with `ErrorClass::PolicyDenied` and message prefix `lead_only_refused: ...`.
6. **Lethal-Trifecta permission envelopes (`src/envelope.rs`, `src/envelope_audit.rs`):**
   - Presets: `web-ro`, `readonly`, `verify-ro`, `readwrite` (scoped to validated relative `write_set` paths refusing `.git`/`.sigillum`, traversal, DOS devices, ADS, and symlinks).
   - Post-parse decoded-JSON auditing blocks banned bypass flags (including `\uXXXX` escapes), enforces strict web-only tool allowlists whenever `any_web` is true (never combining untrusted web access with local file/shell/MCP access), and rejects write/exec capabilities in `readonly`/`verify-ro`.
7. **Stratified 3-tier acyclic routing (`src/routing.rs`):**
   - Tiers: `Tier 0` (lead/coordinator) → `Tier 1` (`writer`/`builder`, `analyst`, `debugger`, `critic`) → `Tier 2` (`forager`/`scout`, `tester`/`runner`, `curator`/`steward`, zero spawn capability).
   - Enforces explicit full model IDs (refusing ambiguous aliases like `fast`, `latest`, `auto`, `sonnet`, `pro`, `local`), `forager != thinker`, `Critic >= Producer`, detached-`HEAD` local-model guardrail, and loopback-pinned `velum::ssrf` probes (`http://127.0.0.1:11434/v1/models` default).
   - Local-to-cloud failover (`--host local --fallback-host <agy|claude>`) **requires** `--fallback-model <explicit-cloud-id>`; otherwise fails closed with `NEMOTRON_UNAVAILABLE with no valid fallback: fallback_model required`.
8. **OS-native kernel write-fence, env scrubbing, EDR hygiene, watchdog & NDJSON verification (`crates/legatus-sandbox-sys/`, `src/sandbox.rs`, `src/sandbox_proc.rs`, `src/stream.rs`, `src/worktree.rs`):**
   - **OS Kernel Write-Fence (`--sandbox auto|kernel|policy`, default `auto` on `run`, default `kernel` on `wrap`):**
     - **Windows (`kernel_windows_low_il`):** Non-admin Low Integrity Level token (`S-1-16-4096` + `NO_WRITE_UP`) via `DuplicateTokenEx` + `SetTokenInformation` + `CreateProcessAsUserW(..., CREATE_SUSPENDED)` + Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), verifying the host token is at Medium-IL or higher (`GetTokenInformation` detects nested Low-IL honestly and fails closed under `kernel`), stamping Low-IL strictly on explicitly allowed paths, protecting `.git`/`.sigillum` at Medium-IL (materializing empty placeholders first when those denied paths do not exist yet), restoring non-ephemeral user paths to Medium-IL on `Drop` and error rollback, and installing a temporary console Ctrl+C handler during interactive `legatus wrap` waits so `Drop` always restores SACLs.
     - **macOS (`kernel_macos_seatbelt`):** Zero-`unsafe` built-in `/usr/bin/sandbox-exec` SBPL profile enforcing `(deny appleevent-send)`, `(deny lsopen)`, `(deny job-creation)`, `(deny process-exec (literal "/bin/launchctl"))`, `(deny mach-lookup ...)` on clipboard/keychain services (`com.apple.pasteboard.1`, `com.apple.SecurityServer`, `com.apple.secd`, `com.apple.securityd.xpc`), `(deny network-outbound ...)` on launchd SSH agent Unix sockets, `(deny file-write*)` everywhere except canonicalized writable paths (exact `(literal ...)` for non-existent `write_set` files without widening to `project_root`) and narrow `/dev` terminal/PTY devices (`/dev/null`, `/dev/tty`, `/dev/dtracehelper`, `/dev/ptmx`, `^/dev/ttys[0-9]+$`), recursive case-insensitive last-match-wins `(deny file-write*)` regexes covering all nested `.sigillum` and `.git` (or `.git/{hooks,config,config.worktree,modules/*/hooks|config*,worktrees/*/hooks|config*}` under `--allow-git-write`) plus both symlink-leaf and resolved-target paths and all `denied_read_paths`, and `(deny file-read*)` on high-value user credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, `~/.pypirc`, `~/.cargo/credentials*`, `~/.docker/config.json`, `~/.config/gh`, `~/.git-credentials`, `~/.config/gcloud`, `~/.azure`, `~/.config/sigillum`, `~/.claude/.credentials.json`, `~/.zsh_history`, `~/.bash_history`, `~/Library/Keychains`, and `~/.gemini/antigravity-cli/antigravity-oauth-token` unless `--preset agy`), with live nested-Seatbelt probe detection, interactive `SIGINT`-ignore/`SIGTERM`-cleanup (`143`) + `128 + sig` exit mapping, `process_group(0)` + `-pgid` kill in headless mode, and RAII `.sb` cleanup.
     - **Linux (`kernel_linux_landlock`):** Direct Landlock LSM syscalls (`444`/`445`/`446`, ABI `v1..v3`, write-only masks distinguishing files vs dirs, and allowing `/dev/tty` in `inherit_stdio` wrap mode). When unprivileged user-namespace mounts work, writable directories keep full create/rename rights and denied children such as `.git`/`.sigillum` are remounted read-only in a private user/mount namespace (`linux_ns.rs`). When those mounts are blocked, spawn falls back to Landlock-only ancestor splitting, prints a one-line warning, and still keeps `.git`/`.sigillum` unwritable. Missing denied paths are materialized as empty placeholders and removed after exit if still empty. `pre_exec` then applies `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, and `landlock_restrict_self`. Headless tree-kill walks `/proc` by PID because process-group `SIGKILL` does not reliably reach descendants after the nested user namespace.
   - **CLI-only interactive wrapper (`src/wrap.rs`, `src/wrap_preset.rs`, `legatus wrap`):** Physically omitted from `legatus-mcp`, supports cross-OS least-privilege `--preset <agy|claude|mem-harness>` subpath resolution (write-denying persistent `.claude/{settings.json,settings.local.json,hooks,plugins,agents,commands,.credentials.json}` and `.gemini/antigravity-cli/{bin,plugin_cli_shims,builtin,settings.json,mcp,daemon,antigravity-oauth-token}`, never granting `$HOME`, structural `/Users/<u|home/u>`, APFS `/System/Volumes/Data` aliases, sensitive user subdirs, OS system subpaths, `~/.gemini/config`, `~/.mem-harness/{harness.json,bin}`, or macOS Keychains), strips `SSH_AUTH_SOCK`/`DYLD_*`/`LD_*`/`BASH_ENV`/`ENV`/`ZDOTDIR`, refuses sub-agent env vars, `--sandbox policy`, banned flags, ASCII control characters in all spec paths, special files/FIFOs/devices, symlinked protected `--cwd`, Windows DOS devices/ADS, and direct `.git`/`.sigillum` targets; protects `.sigillum`, linked-worktree `.git` pointer files, `.git/hooks`, `.git/config`, and `.git/config.worktree` unconditionally (and all of `.git` unless `--allow-git-write`), keeps scratch staging dir read-only while granting only `tmp/` for `TEMP`/`TMP`/`TMPDIR`, sets `LEGATUS_WRAPPED=1` + `LEGATUS_ISOLATION_TIER` strictly when kernel wrapping is active (never clobbering outer wrapper markers under `--sandbox auto`), and propagates child exit codes verbatim (including `128 + sig`).
     - **`auto` downgrade rule:** `SandboxMode::Auto` falls back to `policy_only` strictly when the host kernel reports `Unsupported` (e.g. Linux `<5.13`); `InvalidSpec` (forbidden `$HOME`/root/system dir) and `SpawnFailed` ALWAYS fail closed. Every run persists its exact `isolation_tier` in `runs.jsonl` and dispatch JSON.
   - Runs workers under `Command::env_clear()` + ephemeral `HOME`/`USERPROFILE` + the selected host's default allowlisted API key (`ANTIGRAVITY_API_KEY`, `ANTHROPIC_API_KEY`, or `LOCAL_MODEL_API_KEY`, overridden via `--auth-env` from `ANTHROPIC_API_KEY`, `ANTIGRAVITY_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `LOCAL_MODEL_API_KEY`). Per-tool restrictions remain enforced by the host CLI via `--settings` JSON; OS kernel write-fencing does NOT claim network-exfiltration firewalling (cloud agents still read libraries and call model APIs).
   - Stages prompts via untracked temp files (deleted on `Drop`), closes child `stdin` (`Stdio::null()`), kills entire process trees on `--timeout-secs` expiry (Windows Job Object or `taskkill.exe /F /T /PID` without `env_clear()`, Unix `-pgid` `SIGKILL`), requires explicit NDJSON `{"event":"result","status":"ok"|"error",...}` (never trusting exit `0` alone), checks read-only `git status` cleanliness, verifies `readwrite` edits stay confined to `write_set` (isolating `local`-host `readwrite` runs in detached RAII git worktrees), and enforces monotonic Zero-Reuse `resumable: false` + `velum::privacy` secret scrubbing in `runs.jsonl`.

---

## CLI Surface (`legatus`)

```sh
legatus ready [--project-root <dir>] [--allow-home-root] [--local-url <url>] [--wait-ms <ms>] [--verbose] [--json]
legatus run --host <agy|claude|local> --role <role> --envelope <web-ro|readonly|verify-ro|readwrite> --model <explicit-id> --prompt-file <path> [--sandbox <auto|kernel|policy>] [--fallback-host <agy|claude> --fallback-model <explicit-id>] [--auth-env <VAR>] [--write-set <paths>] [--timeout-secs <s>] [--notification-timeout-secs <s>] [--caller-tier <0|1|2>] [--producer-tier <rank>] [--resume <run-id>] [--wave-id <id>] [--stage4-preflight] [--project-root <dir>] [--allow-home-root] [--verbose] [--json]
legatus wrap [--rw <dir>...] [--allow-write <dir>...] [--preset <agy|claude|mem-harness>...] [--cwd <dir>] [--allow-git-write] [--sandbox <kernel|auto>] [--dry-run] [--json] -- <CMD> [ARGS...]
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
| `legatus_ready` | `true` | Probes 5-state `runs.jsonl` `HealthState` and 5-state `tool_ledger` (`agy`, `claude`, `local-model`, `git`, `kernel-sandbox`). |
| `legatus_dispatch` / `legatus_run` | `false` | Dispatches a sandboxed headless worker under strict 3-tier routing, envelope, OS kernel write-fence (`sandbox: auto|kernel|policy`), env scrubbing, watchdog, and NDJSON verification. |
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
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
```
