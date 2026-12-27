# Legatus — Sandbox, Permission Envelope & Stream Verification Reference

First-principles reference for the OS isolation, Lethal-Trifecta enforcement, RAII lifecycle cleanup, and NDJSON output verification modules.

---

## 1. `src/envelope.rs` (`PermissionEnvelope`), `src/envelope_audit.rs` (`EnvelopeAuditor`) & `src/path_guard.rs` (`PathGuard`)

**First-Principles Invariant:** Break the Lethal Trifecta mechanically before spawn. An untrusted web-facing worker (`web-ro`) MUST NEVER combine web ingestion with local filesystem access, shell execution, or MCP bridges, and no worker may launch with host bypass flags (`--dangerously-skip-permissions`, `--mode auto`, `--print-timeout`).

- **`EnvelopePreset::parse` / `is_read_only`**: Parses `web-ro`, `readonly`, `verify-ro`, `readwrite`. The first three require post-run `git status --short` verification.
- **`PermissionEnvelope::build(preset, host, role, tier, write_set)`**:
  - Validates `host` (`agy | claude | local`), role/preset compatibility (`web-ro` -> `forager` only; `readonly` -> `forager | analyst | debugger`; `verify-ro` -> `tester | critic`; `readwrite` -> `writer | curator`), and repo-relative `write_set` paths via `PathGuard::validate_relative_write_set_path` (rejecting absolute/drive paths, NUL, `..`, `.git`/`.sigillum` with NTFS dot/space normalization, ADS `:`, and reserved DOS device names).
  - Enforces the Lethal Trifecta assertion and adds AGY subagent denies (`invoke_subagent`, `dispatch_subagent`, `swarm`, `run_workflow`) to Tier-2 `ReadWrite` (`curator`) and read-only presets.
- **`PermissionEnvelope::check_argv_banned` / `check_text_banned`**: Refuses `--dangerously-skip-permissions`, `--mode auto` (single-arg, `--mode=auto`, or adjacent two-token `["--mode", "auto"]`), `--print-timeout`, `dangerouslySkipPermissions`, and `bypassPermissions`.
- **`EnvelopeAuditor::audit` (`PermissionEnvelope::validate_json`)**: Runs post-parse recursive decoded-JSON banned-flag checks (catching `\uXXXX` escapes), rejects non-object security sections (`permissions`, `capabilities`, `mcp`, `mcpServers`, `env`), splits tool names on `:`, `/`, and `\` while stripping `.exe`/`.bat`/`.cmd`/`.com`/`.ps1`/`.sh`/`.vbs`/`.js`/`.py`, rejects commas/brackets/globs, enforces a strict web-only tool allowlist whenever `any_web` is true, audits `allowedTools`/`tools`/`hooks`/`env`, and forbids write/exec/subagent/web/hooks on `readonly` and write/subagent/web/hooks on `verify-ro`.

---

## 2. `src/worktree.rs` (`WorktreeGuard`) & `src/git_exec.rs` (`GitExec`)

**First-Principles Invariant:** Ephemeral temp state MUST vanish unconditionally in `Drop` (normal exit, error, timeout, or panic), read-only git checks MUST never touch `.git/index.lock`, and every `git` subprocess MUST be immune to `GIT_CONFIG_COUNT` -> `core.fsmonitor` RCE and `PATH` `git.cmd` spoofing (`C1-RT-4`).

- **`GitExec::system_git` / `run` / `run_repo` / `probe_version`**: Resolves trusted OS `git.exe` strictly from fixed non-reparse OS install directories (never `.cmd`/`.bat` or caller `PATH`), scrubs all `GIT_*` env vars case-insensitively + `Command::env_clear()`, pins `PATH` to trusted OS dirs, sets `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL=NUL`/`/dev/null`, prepends `-c core.fsmonitor=false -c core.quotepath=false`, and enforces bounded watchdog deadlines.
- **`WorktreeGuard::create(run_id)`**: Provisions `<temp>/legatus-run-<run_id>/{home/{config,appdata,localappdata},tmp}` for isolated worker execution.
- **`WorktreeGuard::write_staged_files`**: Persists rendered `settings.json` and neutral `prompt.md` inside the run scratch root.
- **`WorktreeGuard::attach_detached_worktree(repo_root)`**: Runs `GitExec::run_repo` (`git --no-optional-locks worktree add --detach <scratch>/worktree HEAD`) for write-mode local-model runs and registers it for unconditional `git worktree remove --force` in `Drop`.
- **`WorktreeGuard::git_status_short(project_root)`**: Runs scrubbed `GitExec::run_repo` (`status --short --untracked-files=all`), filtering strictly Legatus's own `.legatus/{runs,vigil-groups}.jsonl*` markers while preserving detection of any tracked or untracked tampering.
- **`WorktreeGuard::is_detached_head` / `has_uncommitted_diff`**: Read-only scrubbed git queries supporting local-model detached-`HEAD` guardrails.

---

## 3. `src/sandbox.rs` (`SandboxedRunner`), `src/sandbox_proc.rs` (`ProcessWatchdog`) & `crates/legatus-sandbox-sys/`

**First-Principles Invariant:** Assume child prompts or tools may ignore host `--settings` JSON. Enforce an OS-kernel write-fence and atomic process-tree containment using built-in OS primitives (zero external crates, zero third-party containers), isolate the OS environment, keep `argv` strictly neutral, and close `stdin` at the OS level.

- **OS-Native Kernel Write-Fence (`crates/legatus-sandbox-sys/`, `--sandbox auto|kernel|policy`, default `auto`):**
  - `validate_spec`: Hard-refuses `$HOME`, filesystem roots (`/`, `C:\`), OS system directories (`/etc`, `C:\Windows`, etc.), and NUL bytes as kernel-writable paths. Under `SandboxMode::Auto`, `InvalidSpec` and `SpawnFailed` ALWAYS fail closed; only `SandboxSysError::Unsupported` downgrades to `policy_only`.
  - **Windows (`windows.rs` + `windows_abi.rs`, `kernel_windows_low_il`):** Derives a non-admin Low Integrity Level (`S-1-16-4096` + `NO_WRITE_UP`) token via `OpenProcessToken` + `DuplicateTokenEx` + `SetTokenInformation`, spawns `CreateProcessAsUserW(..., CREATE_SUSPENDED)`, binds a Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), stamps Low-IL SACLs strictly on explicitly allowed paths, protects `.git`/`.sigillum` at Medium-IL (`S:(ML;OICI;NW;;;ME)`), materializes empty placeholders for missing denied paths beneath writable roots, and restores non-ephemeral paths to Medium-IL on `Drop` and partial-error rollback.
  - **macOS (`macos.rs`, `kernel_macos_seatbelt`, zero `unsafe`):** Generates an ephemeral SBPL write-fence profile denying `file-write*` everywhere except canonicalized writable paths (re-denying `.git`/`.sigillum` last for Seatbelt last-match-wins precedence), spawns `/usr/bin/sandbox-exec -f <profile.sb> -- <binary>`, sets `process_group(0)`, and deletes `.sb` on `Drop`.
  - **Linux (`linux.rs` + `linux_rules.rs` + `linux_ns.rs` + `deny_placeholder.rs`, `kernel_linux_landlock`):** Invokes Linux Landlock LSM syscalls (`444`/`445`/`446`, ABI `v1..v3`) with file vs directory write masks. When unprivileged user-namespace mounts work, writable directories keep full create/rename rights and denied children are remounted read-only; unlink-only paths are bind-mounted without the read-only remount so rename fails with `EBUSY`. When those mounts are blocked, spawn falls back to Landlock-only ancestor splitting, prints a one-line warning, and still keeps `.git`/`.sigillum` unwritable. Missing denied paths are materialized as empty placeholders before spawn and removed after exit if still empty. `pre_exec` applies `PR_SET_PDEATHSIG(SIGKILL)`, `PR_SET_NO_NEW_PRIVS`, and `landlock_restrict_self`.
- **`SandboxedRunner::verify_argv_edr_clean`**: Pre-spawn mechanical auditor rejecting banned bypass flags, newlines/NULs, arguments `> 512` bytes, and EDR-triggering markers (`cve-`, `reverse shell`, `shellcode`, `privilege escalation`, `exploit payload`, `mimikatz`, `invoke-expression`, `powershell -enc`, `-----begin`, `private key`).
- **`SandboxedRunner::build_scrubbed_env`**: Constructs the allowlist applied after `Command::env_clear()`: minimal OS runtime vars, strictly allowlisted host API key (`ANTHROPIC_API_KEY`, `ANTIGRAVITY_API_KEY`, `GEMINI_API_KEY`, `GOOGLE_API_KEY`, `LOCAL_MODEL_API_KEY`), and ephemeral `HOME`/`USERPROFILE`/`XDG_CONFIG_HOME`/`APPDATA`/`LOCALAPPDATA`/`TEMP`/`TMP`/`LEGATUS_SUBAGENT=1` pushed last so they can never be overwritten.
- **`ProcessWatchdog::apply_sandbox_paths`, `watch_kernel_child`, `watch_std_child` & `kill_process_tree`**: Computes exact writable/denied/ephemeral paths (routing `verify-ro` `CARGO_TARGET_DIR` into scratch), drives bounded `KernelChild` and `std::process::Child` watchdog loops, and terminates descendant trees atomically via Windows Job Object (or `taskkill.exe /F /T /PID` without `env_clear()` in `policy_only` mode) and Unix `-pgid` `SIGKILL`.
- **`src/wrap.rs` (`InteractiveWrapper`, CLI-only `legatus wrap`):** Physically omitted from `legatus-mcp`; launches interactive primary sessions (`agy`, `claude`) inside `legatus_sandbox_sys::spawn` with `inherit_stdio: true`, inherited host env, ephemeral writable `TEMP`/`TMP`/`TMPDIR`, unconditional `.sigillum`/`.git/hooks`/`.git/config` protection (plus all of `.git` unless `--allow-git-write`), `--dry-run [--json]`, Windows Ctrl+C SACL restoration guard, nested Low-IL detection, and verbatim exit-code propagation.

---

## 4. `src/stream.rs` — `StreamResultParser`

**First-Principles Invariant:** Exit code `0` alone proves nothing — a crashed or truncated worker can still exit `0`.

- **`StreamResultParser::parse(stdout)`**: Parses every non-empty line via strict RFC 8259 `velum::json::JsonValue::parse`, requires every line to be a JSON object, rejects empty stdout / partial JSON / missing `{"event":"result",...}` / invalid `status`, and extracts `status_ok` (`"ok"` vs `"error"`) plus `summary` and full `events`.
