# Legatus — External Dependencies & Out-of-Process Adapters

---

## 1. Zero External Rust Crate Dependencies (Hard Invariant)

Legatus compiles strictly against the Rust standard library (`std`, `core`, `alloc`) on Rust `1.83.0` (`edition = "2021"`):

- `[dependencies]` — **EMPTY**
- `[dev-dependencies]` — **EMPTY**
- `[build-dependencies]` — **EMPTY**
- `Cargo.lock` — strictly **`1` package** (`legatus`)
- `#![forbid(unsafe_code)]` enforced at crate root

**Mechanical Enforcement:** `tests/zero_deps.rs` verifies empty dependency tables and `Cargo.lock` package count == `1` on every `cargo test --locked` run.

---

## 2. Out-of-Process Host & Model CLI Adapters (Presence-Gated, Zero Auto-Install)

Legatus never embeds LLM SDKs or network HTTP crate stacks and **never auto-installs host CLIs or local model runtimes**. Every adapter is probed via `velum::os_tools::probe_binary` (or SSRF-checked loopback TCP probe for local endpoints), reported honestly in 5-state `tool_ledger[]` (`PASS | FAIL | NOT_INSTALLED | UNSUPPORTED_ENV | NOT_RUN`), and executed inside `SandboxedRunner` with `Command::env_clear()`, ephemeral `HOME`/`USERPROFILE`, EDR-safe prompt staging, `Stdio::null()`, and watchdog tree-kill.

| Adapter / CLI | Role | Detection Probe | Hardening & Fallback Posture | Missing / Unavailable Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `agy` | Antigravity headless CLI (`agy -p ... --settings <envelope.json> --output-format stream-json`). | `agy --version` | Strict explicit full `--model` ID, pre-rolled `--settings` envelope, banned-flag guard, EDR-safe staged prompt pointer or NDJSON stdin. | Emits `{"tool": "agy", "status": "NOT_INSTALLED"}` in `tool_ledger`. |
| `claude` | Claude Code headless CLI (`claude -p ... --settings <envelope.json> --output-format stream-json`). | `claude --version` | Same strict envelope, env-scrub, banned-flag guard (`--dangerously-skip-permissions` hard-refused), and NDJSON `{"event":"result"}` verification. | Emits `{"tool": "claude", "status": "NOT_INSTALLED"}` in `tool_ledger`. |
| Local Model (`local`: Nemotron / Ollama / OpenAI-compatible) | Disposable Tier 2 local inference worker (`forager`, `tester`). | Loopback-pinned SSRF-validated health probe within `wait_ms` | Detached-`HEAD` guard refuses `curator` and Stage 4 pre-flights; RAII `Drop` cleans up any temporary worktree. | Returns `UNSUPPORTED_ENV` (`NEMOTRON_UNAVAILABLE`) and automatically fails over to configured `--fallback-host` (`agy` or `claude`) with structured fallback logging. |
| `git` | Pre/post read-only worktree integrity check (`git status --short`) and isolated worktree management. | `git --version` | Always passes `--no-optional-locks`, `GIT_OPTIONAL_LOCKS=0`, `GIT_TERMINAL_PROMPT=0`, `Stdio::null()`. | Fails closed when read-only integrity check or worktree isolation is required. |

---

## 3. Deterministic Mock-CLI Testing Contract

- Integration tests run against deterministic local mock worker executables (never hitting live paid cloud APIs during unit/CI tests) to prove:
  - `Command::env_clear()` + ephemeral `HOME`/`USERPROFILE` isolation (mock worker dumps env & tries reading `HOME` -> verifies zero `AWS_*`/`GITHUB_TOKEN`/`~/.ssh`).
  - EDR-safe `argv` inspection (mock worker logs `argv` -> verifies zero CVE/multi-line prompt text).
  - `Stdio::null()` immediate EOF (mock worker reads stdin -> exits promptly instead of hanging).
  - Watchdog tree-kill cleanup on an intentionally sleeping/forking mock child.
  - Strict `stream-json` validation on instant crash, exit `0` without `result`, and truncated partial JSON.
  - Local loopback mock returning `UNAVAILABLE` triggering automatic failover to mock cloud adapter.
