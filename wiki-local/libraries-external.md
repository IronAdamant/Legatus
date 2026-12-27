# Legatus — External Dependencies & Out-of-Process Adapters

---

## 1. Zero External Rust Crate Dependencies (Hard Invariant)

Legatus compiles strictly against the Rust standard library (`std`, `core`, `alloc`) on Rust `1.83.0` (`edition = "2021"`) as a 2-crate local workspace (`legatus` + `crates/legatus-sandbox-sys`):

- Root `[dependencies]` — strictly local path crate `legatus-sandbox-sys = { path = "crates/legatus-sandbox-sys" }` (zero crates.io/git deps)
- `crates/legatus-sandbox-sys` `[dependencies]` — **EMPTY**
- All `[dev-dependencies]` & `[build-dependencies]` — **EMPTY**
- `Cargo.lock` — strictly **`2` local workspace packages** (`legatus`, `legatus-sandbox-sys`), zero `source =`
- `#![forbid(unsafe_code)]` enforced across 100% of `legatus` core (`src/lib.rs`, `src/main.rs`, `src/bin/legatus-mcp.rs`); OS kernel ABI FFI isolated strictly in `crates/legatus-sandbox-sys/` (`#![deny(unsafe_op_in_unsafe_fn)]`, 0 `unsafe` in `lib.rs` and `macos.rs`)

**Mechanical Enforcement:** `tests/zero_deps.rs` verifies zero external deps, `Cargo.lock` package count == `2` with zero `source =`, `#![forbid(unsafe_code)]` across core, and `<500` exec LOC + 0 `unsafe` in `macos.rs`/`lib.rs` on every `cargo test --workspace --locked` run.

---

## 2. Out-of-Process Host & Model CLI Adapters (Presence-Gated, Zero Auto-Install)

Legatus never embeds LLM SDKs or network HTTP crate stacks and **never auto-installs host CLIs or local model runtimes**. Every adapter is probed via `velum::os_tools::probe_binary` (or SSRF-checked loopback TCP probe for local endpoints), reported honestly in 5-state `tool_ledger[]` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`), and executed inside `SandboxedRunner` with `Command::env_clear()`, ephemeral `HOME`/`USERPROFILE`, EDR-safe prompt staging, `Stdio::null()`, and watchdog tree-kill.

| Adapter / CLI | Role | Detection Probe | Hardening & Fallback Posture | Missing / Unavailable Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `agy` | Antigravity headless CLI (`agy -p ... --settings <envelope.json> --output-format stream-json`). | `agy --version` | Strict explicit full `--model` ID, pre-rolled `--settings` envelope, banned-flag guard, EDR-safe staged prompt pointer or NDJSON stdin. | Emits `{"tool": "agy", "status": "NOT_INSTALLED"}` in `tool_ledger`. |
| `claude` | Claude Code headless CLI (`claude -p ... --settings <envelope.json> --output-format stream-json`). | `claude --version` | Same strict envelope, env-scrub, banned-flag guard (`--dangerously-skip-permissions` hard-refused), and NDJSON `{"event":"result"}` verification. | Emits `{"tool": "claude", "status": "NOT_INSTALLED"}` in `tool_ledger`. |
| Local Model (`local`: Nemotron / Ollama / OpenAI-compatible) | Disposable Tier 2 local inference worker (`forager`, `tester`). | Loopback-pinned SSRF-validated health probe within `wait_ms` | Detached-`HEAD` guard refuses `curator` and Stage 4 pre-flights; RAII `Drop` cleans up any temporary worktree. | Returns `UNSUPPORTED_ENV` (`NEMOTRON_UNAVAILABLE`) and automatically fails over to configured `--fallback-host` (`agy` or `claude`) with structured fallback logging. |
| `git` | Pre/post read-only worktree integrity check (`git status --short`) and isolated worktree management. | `git --version` | Always passes `--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `Stdio::null()`. | Fails closed when read-only integrity check or worktree isolation is required. |
| `kernel-sandbox` | Built-in OS kernel write-fence & process-tree containment (Windows Low-IL MIC + Job Object, macOS `/usr/bin/sandbox-exec`, Linux Landlock LSM). | `legatus_sandbox_sys::probe_kernel_support()` | Zero third-party tools; enforces kernel write-fencing by default (`--sandbox auto`) and fails closed on `--sandbox kernel` if unavailable. | Emits `{"tool": "kernel-sandbox", "status": "UNSUPPORTED_ENV"}` in `tool_ledger`; `--sandbox auto` gracefully falls back to `policy_only`. |

---

## 3. Deterministic Mock-CLI Testing Contract

- Integration tests run against deterministic local mock worker executables (never hitting live paid cloud APIs during unit/CI tests) to prove:
  - `Command::env_clear()` + ephemeral `HOME`/`USERPROFILE` isolation (mock worker dumps env & tries reading `HOME` -> verifies zero `AWS_*`/`GITHUB_TOKEN`/`~/.ssh`).
  - EDR-safe `argv` inspection (mock worker logs `argv` -> verifies zero CVE/multi-line prompt text).
  - `Stdio::null()` immediate EOF (mock worker reads stdin -> exits promptly instead of hanging).
  - Watchdog tree-kill cleanup on an intentionally sleeping/forking mock child.
  - Strict `stream-json` validation on instant crash, exit `0` without `result`, and truncated partial JSON.
  - Local loopback mock returning `UNAVAILABLE` triggering automatic failover to mock cloud adapter.
