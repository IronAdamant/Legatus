# Legatus

[![CI](https://github.com/IronAdamant/Legatus/actions/workflows/ci.yml/badge.svg)](https://github.com/IronAdamant/Legatus/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Run AI helpers in locked-down sandboxes—so an assistant browsing the web can never read your private files, steal passwords, or run commands on your computer.**

> **Want the deep technical details or using this with an AI coding tool?** Jump straight to [AGENTS.md](AGENTS.md) for exact command flags, security guarantees, schemas, and integration specs.

---

## In Plain English

If you give a single AI assistant access to the internet, your local files, and your terminal all at once, one malicious webpage can trick the AI into reading your private keys or running harmful commands.

**Legatus** (*Latin for "envoy sent with strict orders"*) prevents that by splitting work into separate, locked-down helper runs—giving each helper *only* the exact permissions it needs for its one task, and nothing else.

Think of Legatus as a **strict security desk for AI helpers**:

- **Separates web browsing from your computer:** A helper assigned to look up documentation (`web-ro`) can browse the web, while being hard-blocked from reading your files, editing code, or running commands. A helper assigned to read code (`readonly`) can inspect files, while being blocked from editing or browsing the web.
- **Hides your passwords and keys automatically:** Before launching any helper, Legatus hides your computer's saved settings and passwords and gives the helper an empty temporary home folder—so it cannot see your SSH keys, cloud credentials, or personal config files unless you explicitly allow one specific API key.
- **Matches the right AI model to the job:** Sends simple, noisy work (like web searches or test runs) to fast or local AI models—automatically falling back to a cloud model if a local server isn't running—while reserving stronger models for writing and reviewing code.
- **Never hangs and never trusts guesswork:** Enforces strict time limits, shuts down stuck background processes cleanly, verifies structured completion output instead of blindly trusting a "finished" status, double-checks that read-only helpers didn't touch your project files, and blocks reusing failed sessions.

---

## How to Use It (Plain-English Guide)

Legatus works **completely on its own** from your terminal whenever you want to launch a sandboxed AI helper (using `agy`, `claude`, or a local model server you already have installed). It does not require [Mem-Harness](https://github.com/IronAdamant/Mem-Harness), though if you use Mem-Harness it plugs in automatically as a coordinator-only tool.

### 1. Install It

You only need [Rust](https://www.rust-lang.org/tools/install) (version `1.83` or newer). Legatus uses zero third-party packages:

```sh
git clone https://github.com/IronAdamant/Legatus
cd Legatus
cargo install --path . --locked
```

This installs `legatus` (for terminal use) and `legatus-mcp` (for connecting to a lead AI coordinator).

### 2. Check What Is Ready

Run this inside a project folder to see which AI CLIs (`agy`, `claude`, local model server) and `git` are installed:

```sh
legatus ready --json
```

Legatus **never** downloads or installs AI runtimes on its own—it reports honestly what is available and what isn't.

### 3. Everyday Commands

- **Preview the exact permission rules** Legatus will enforce before running anything:
  ```sh
  legatus envelope render --envelope web-ro --host agy --json
  ```
- **Validate an existing settings file** to verify it cannot combine web access with local file or shell access:
  ```sh
  legatus envelope validate --file settings.json --json
  ```
- **Send a web-only research helper** (zero local file or terminal access):
  ```sh
  legatus run --host agy --role forager --envelope web-ro --model <explicit-model-id> --prompt-file notes/research.md --timeout-secs 120 --json
  ```
- **Run a local-model test helper with automatic cloud fallback** if your local server is off:
  ```sh
  legatus run --host local --fallback-host agy --fallback-model <explicit-cloud-model-id> --role tester --envelope verify-ro --model <explicit-local-model-id> --prompt-file notes/test.md --json
  ```
- **See recent helper runs** (with secrets automatically scrubbed from logs):
  ```sh
  legatus runs --limit 20 --json
  ```

### Built to Stay Safe and Predictable

- **Helpers cannot spawn their own helpers endlessly:** Only the top-level coordinator can launch workers; sub-agent sessions are automatically blocked from calling `legatus` or `legatus-mcp`.
- **Refuses vague model shortcuts:** Requires explicit model names instead of ambiguous aliases like `fast` or `latest` so you always know what actually ran.
- **Protects your workspace:** Read-only runs verify your project stayed completely untouched afterward, and edit-permitted runs (`--envelope readwrite --write-set ...`) work inside an isolated temporary copy of your project.
- **Zero outside dependencies:** Written purely with Rust's safe built-in standard library, verified automatically on Linux, macOS, and Windows.

---

## Curious for More?

- **[AGENTS.md](AGENTS.md)** — Full technical reference for AI coding agents and curious engineers (every CLI flag, lead-only MCP contract, 3-tier routing rules, sandbox permission rules, sub-agent env guards, exit codes, and suite integration).
- **[COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md)** — File-by-file inventory of the codebase.
- **[wiki-local/index.md](wiki-local/index.md)** — Architecture overview and detailed internal notes.
- **[wiki-local/spec-project.md](wiki-local/spec-project.md)** — Original engineering specification.
- **[LLM_Development.md](LLM_Development.md)** — Chronological development log.

## License

MIT — see [LICENSE](LICENSE).
