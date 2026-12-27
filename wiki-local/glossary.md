# Legatus — Glossary

First-principles definitions for **Legatus** (Idea 2.5, Backend `#19`, Lead-Only).

---

- **Banned Flag Guard:** Pre-spawn fail-closed validator rejecting dangerous host permission bypass flags (`--dangerously-skip-permissions`, `--mode auto`, `--print-timeout`).
- **`Critic >= Producer` Parity:** Stratification law forbidding a reviewing/critic worker from running on a weaker capability tier than the producer worker that authored the artifact under review.
- **EDR-Safe Argv Hygiene:** Rule forbidding multi-line prompts, CVE IDs, exploit prose, or banned flag substrings inside OS process command-line arguments (`argv`). Legatus stages prompts into untracked handoff/temp files (deleted in `Drop`) or streams UTF-8 NDJSON over `stream-json` stdin.
- **Environment Scrubbing & Ephemeral `HOME`:** Sandbox discipline calling `Command::env_clear()` to strip inherited secrets (`AWS_*`, `GITHUB_TOKEN`, `SSH_AUTH_SOCK`) and binding `HOME`/`USERPROFILE` to an empty temporary directory so workers cannot access real `~/.ssh`, `~/.aws`, or `~/.config`.
- **`forager != thinker`:** Architectural separation isolating raw exploratory sweeps (grep, logs, web fetching) onto disposable Tier 2 leaves so frontier Tier 1 KV prefixes remain unpolluted.
- **`HealthState` (5-State):** Ledger/service readiness enum from `Velum v0.3.0` (`UNINDEXED | INDEXING | READY_EMPTY | READY | ERROR`), strictly distinct from `ToolLedgerState`.
- **`IsolationTier` / OS Kernel Write-Fence (`crates/legatus-sandbox-sys`):** Native OS filesystem write containment (`kernel_windows_low_il` via Windows Low-IL MIC + Job Object, `kernel_macos_seatbelt` via `/usr/bin/sandbox-exec`, `kernel_linux_landlock` via Linux Kernel Landlock LSM, or `policy_only` fallback) physically blocking writes outside explicitly allowed paths (including `.git` and `.sigillum`) without third-party container runtimes.
- **Lead-Only Backend:** Security tier for `legatus_*` tools: omitted from sub-agent allow-lists and hard-denied for sub-agents in `Mem-Harness` `PreToolUse` (preventing runaway recursive worker spawning).
- **Lethal Trifecta:** Security failure mode where a single agent holds (1) untrusted external/web ingestion, (2) local private data/credential access, and (3) shell execution or outbound exfiltration. Broken mechanically by the `web-ro` envelope plus env scrubbing.
- **Permission Envelope (`web-ro`, `readonly`, `verify-ro`, `readwrite`):** Pre-rolled least-privilege `--settings <preset.json>` capability profile generated per dispatch rather than inheriting full host permissions.
- **Presence-Gated Local-Model Fallback (`NEMOTRON_UNAVAILABLE`):** SSRF-safe loopback health probe before local-model dispatch; if the local server is absent or unhealthy, Legatus fails over cleanly to the configured cloud tier and logs the failover.
- **`Stdio::null()` Stdin Closure:** OS-level `DEVNULL` binding on child `fd 0` when not streaming NDJSON input, preventing silent hangs when a child process attempts interactive stdin reads.
- **Stratified 3-Tier Acyclic Delegation:** Strict hierarchy (`Tier 0` Coordinator -> `Tier 1` Frontier Specialists -> `Tier 2` Disposable Terminal Leaves with zero sub-agent spawning).
- **`stream-json` Verification:** Requirement that headless workers emit a parseable NDJSON `{"event":"result",...}` envelope rather than trusting process exit code `0` alone.
- **`ToolLedgerState` (5-State):** Probed host-adapter status enum from `Velum` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`).
- **Zero-Reuse Failed-Agent Ratchet:** Governance rule (Idea 1.10) stamping every failed/timed-out session `resumable: false` and hard-refusing `--resume` / `-r` attempts on failed sessions.
