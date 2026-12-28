# Legatus — Wiki Index

Local engineering documentation for **Legatus** (Stratified Cross-Model Headless Dispatcher & Lethal-Trifecta Sandbox Runner — Backend `#19`, Lead-Only).

---

## Architecture Overview

```mermaid
flowchart TD
    lead["Tier 0 Lead Coordinator / CLI / Lead-Only MCP"] --> cli["legatus CLI (src/cli.rs)"]
    lead --> mcp["legatus-mcp Lead-Only Server (src/mcp.rs)"]
    cli --> root["Root & $HOME Guard (src/velum/root.rs)"]
    mcp --> root
    cli --> ready["Ready Probe (src/ready.rs)"]
    mcp --> ready
    cli --> dispatch["Dispatch Coordinator (src/dispatcher.rs)"]
    cli -->|"CLI-only legatus wrap"| wrap["Interactive Wrapper (src/wrap.rs)"]
    wrap --> ksys
    mcp --> dispatch
    dispatch --> router["Stratified 3-Tier Router (src/routing.rs)"]
    probe["SSRF + HTTP Loopback Probe (src/local_probe.rs)"] --> router
    router --> env["Least-Privilege Envelope Builder (src/envelope.rs)"]
    env -->|"web-ro / readonly / verify-ro / readwrite"| sandbox["Hardened Sandbox Runner (src/sandbox.rs)"]
    worktree["RAII Worktree & Git Integrity Guard (src/worktree.rs)"] --> sandbox
    sandbox -->|"--sandbox auto/kernel"| ksys["OS Kernel Write-Fence TCB (crates/legatus-sandbox-sys)"]
    ksys -->|"Windows Low-IL+Job / macOS Seatbelt / Linux Landlock"| child["Headless Worker CLI (agy / claude / local)"]
    sandbox -->|"--sandbox policy fallback"| child
    child -->|"NDJSON stream-json"| stream["Strict Stream Result Parser (src/stream.rs)"]
    worktree -->|"Pre/Post git status --short"| ledger["Zero-Reuse Ratchet & Privacy-Scrubbed runs.jsonl (src/ledger.rs)"]
    stream --> ledger
    ledger --> compact["Compact Response Shaper (src/velum/compact.rs)"]
    ledger -->|"Process group registration"| vigil["Vigil Stale-Session Watchman"]
    ledger -->|"resumable=false & kill lock release"| hub["CoordinationHub"]
    ledger -->|"Telemetry feed"| harness["Mem-Harness (Backend 19, Lead-Only)"]
```

---

## Wiki Pages

| Page | Purpose |
| :--- | :--- |
| [spec-project.md](spec-project.md) | Complete Phase 0.0 engineering specification: 3-tier delegation, 4 Lethal-Trifecta envelopes, env scrubbing + ephemeral `HOME`, EDR staging, `Stdio::null()`, watchdog tree-kill, NDJSON `stream-json`, Zero-Reuse ratchet, and acceptance criteria. |
| [glossary.md](glossary.md) | First-principles definitions of Lethal Trifecta, stratified delegation, EDR hygiene, Zero-Reuse, and suite terms. |
| [libraries-internal.md](libraries-internal.md) | Implemented `<500` LOC internal modules (`src/`) and embedded 30-file `Velum v0.3.6` core subset (`src/velum/`). |
| [libraries-external.md](libraries-external.md) | Zero external Rust crate policy + presence-gated out-of-process host CLI adapters (`agy`, `claude`, local Nemotron/Ollama, `git`). |
| [funcs-sandbox.md](funcs-sandbox.md) | First-principles module reference for `PermissionEnvelope`, `WorktreeGuard`, `SandboxedRunner`, and `StreamResultParser`. |
| [funcs-routing-and-mcp.md](funcs-routing-and-mcp.md) | First-principles module reference for `LocalModelProbe`, `StratifiedRouter`, `RunLedger`, `ReadyProbe`, `DispatchCoordinator`, `CliRunner`, and `LegatusMcpHandler`. |
| [todo-wiki.md](todo-wiki.md) | Phased implementation and verification checklist. |
| [versions/v0.1.0.md](versions/v0.1.0.md) | Initial Phase 0.0 specification log (`2026-12-25`). |
| [versions/v0.2.0.md](versions/v0.2.0.md) | Phases 1–3 implementation, verification, and release installation log (`2026-12-25`). |
| [versions/v0.2.1.md](versions/v0.2.1.md) | Pass #1 Adversarial QA remediation log (`L1–L8`, `2026-12-25`). |
| [versions/v0.2.2.md](versions/v0.2.2.md) | Embedded `Velum v0.3.1` core subset sync log (`2026-12-25`). |
| [versions/v0.2.3.md](versions/v0.2.3.md) | Meta-Adversarial Review #1 remediation log (`MR1-23`, `2026-12-25`). |
| [versions/v0.2.4.md](versions/v0.2.4.md) | Embedded `Velum v0.3.2` core subset sync log (`2026-12-25`). |
| [versions/v0.2.5.md](versions/v0.2.5.md) | Pass #2 Adversarial QA remediation log (`L-P2-1`..`L-P2-10`, `2026-12-25`). |
| [versions/v0.2.6.md](versions/v0.2.6.md) | Embedded `Velum v0.3.3` core subset sync log (`2026-12-25`). |
| [versions/v0.2.7.md](versions/v0.2.7.md) | Combined Suite #1 remediation log (`C1-E2E-6`, `C1-CB-4`, `C1-RT-4`, `2026-12-25`). |
| [versions/v0.2.8.md](versions/v0.2.8.md) | Embedded `Velum v0.3.4` core subset sync log (`2026-12-25`). |
| [versions/v0.2.9.md](versions/v0.2.9.md) | Embedded `Velum v0.3.5` core subset sync + `C2-E2E-1` log (`2026-12-25`). |
| [versions/v0.2.10.md](versions/v0.2.10.md) | Embedded `Velum v0.3.6` core subset sync log (`2026-12-25`). |
| [versions/v0.3.0.md](versions/v0.3.0.md) | Phase 1A zero-dependency OS-native kernel write-fence sandbox (`2026-12-27`). |
| [versions/v0.3.1.md](versions/v0.3.1.md) | Phase 2 CLI-only interactive `legatus wrap`, foreground TTY & nested Low-IL detection (`2026-12-27`). |
| [versions/v0.3.2.md](versions/v0.3.2.md) | Windows SACL scoping fix & post-macOS hardening / Velum `0.3.7` sync (`2026-12-28`). |
| [versions/v0.3.3.md](versions/v0.3.3.md) | Linux wrap project-root create/rename/delete fix (`2026-12-27`). |

---

## Top-Level Repository Documents

| Document | Purpose |
| :--- | :--- |
| [README.md](../README.md) | Plain-English overview, CLI/MCP quickstart, zero-dep guarantee, standalone vs. Mem-Harness lead-only integration. |
| [COMPLETE_PROJECT_DOCUMENTATION.md](../COMPLETE_PROJECT_DOCUMENTATION.md) | Full file table (`path \| purpose \| deps \| wiki link`) and modularity ledger. |
| [LLM_Development.md](../LLM_Development.md) | Append-only chronological development log and phase table. |
