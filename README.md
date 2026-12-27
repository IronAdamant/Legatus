# Legatus

[![CI](https://github.com/IronAdamant/Legatus/actions/workflows/ci.yml/badge.svg)](https://github.com/IronAdamant/Legatus/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Run AI helpers inside an OS-enforced write-fence sandbox with strict job-specific permissions and a clean temporary environment—using only your operating system's built-in security controls (zero Docker, zero third-party software).**

> **Want the deep technical details or using this with an AI coding tool?** Jump straight to [AGENTS.md](AGENTS.md) for exact command flags, security guarantees, schemas, and integration specs.

---

## In Plain English

If you give a single AI assistant access to the internet, your local files, and your terminal all at once, one malicious webpage can trick the AI into reading your private keys or running harmful commands.

**Legatus** (*Latin for "envoy sent with strict orders"*) prevents that by splitting work into separate, permission-restricted helper runs—giving each helper *only* the exact permissions it needs for its one task, and nothing else.

Think of Legatus as a **strict security desk for AI helpers**:

- **Real OS-enforced write fence (zero extra software):** By default (`--sandbox auto`), Legatus launches each helper inside your operating system's own kernel write-fence—**Windows Mandatory Integrity Control (Low Integrity + Job Object)** with zero admin rights needed, **macOS built-in Seatbelt (`sandbox-exec`)**, or **Linux Kernel Landlock LSM**. Even if a helper ignores its AI settings and tries to edit or delete files outside its allowed area (like your sibling folders, personal dotfiles, `.git`, or `.sigillum`), the operating system itself blocks the write with `Permission Denied`—while still letting cloud AI helpers read libraries and connect to their model APIs.
- **Separates web browsing from your computer:** A helper assigned to look up documentation (`web-ro`) gets permission rules that allow web search/fetch while denying file, edit, and shell tools (and starts inside an empty temporary folder with zero project write access). A helper assigned to read code (`readonly`) gets rules that deny editing and web access. *(Per-tool rules are passed to `agy`/`claude` via `--settings` and enforced by the host CLI; the OS kernel enforces the write fence and process-tree kill, and Legatus itself enforces the cleared environment, empty temp home, and post-run workspace integrity checks.)*
- **Clears your environment and home folder automatically:** Before launching any helper, Legatus clears inherited environment variables (dropping SSH agents, cloud tokens, and other secrets) and gives the helper an empty temporary home folder—so your SSH keys, cloud credentials, and personal configs aren't sitting where it looks. By default, only the selected host's own model API key (`ANTIGRAVITY_API_KEY`, `ANTHROPIC_API_KEY`, or `LOCAL_MODEL_API_KEY`) is passed through so the CLI can authenticate, or you can pick one allowlisted key with `--auth-env`.
- **Keeps simple jobs off the strongest models:** Enforces role and tier rules that keep simple, noisy work (like web searches or test runs) off frontier models—with explicit local-to-cloud fallback (`--fallback-host` + `--fallback-model`) if a local server isn't running—while reserving stronger models for writing and reviewing code.
- **Never hangs and never trusts guesswork:** Enforces strict time limits, shuts down stuck background processes cleanly, verifies structured completion output instead of blindly trusting a "finished" status, double-checks that read-only helpers didn't touch your project files, and blocks reusing failed sessions.

---

## How to Use It (Plain-English Guide)

Legatus works **completely on its own** from your terminal whenever you want to launch a write-fenced, permission-locked AI helper (using `agy`, `claude`, or a local model server you already have installed). It does not require Docker, Podman, VMs, or [Mem-Harness](https://github.com/IronAdamant/Mem-Harness), though if you use Mem-Harness it plugs in automatically as a coordinator-only tool.

### 1. Install It

You only need [Rust](https://www.rust-lang.org/tools/install) (version `1.83` or newer). Legatus uses zero third-party packages:

```sh
git clone https://github.com/IronAdamant/Legatus
cd Legatus
cargo install --path . --locked
```

This installs `legatus` (for terminal use) and `legatus-mcp` (for connecting to a lead AI coordinator).

### 2. Check What Is Ready

Run this inside a project folder to see which AI CLIs (`agy`, `claude`, local model server), `git`, and your OS's built-in `kernel-sandbox` are ready:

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
- **Require strict OS kernel write-fencing** (fail instead of falling back if kernel sandboxing isn't available; default is `--sandbox auto`):
  ```sh
  legatus run --host agy --role forager --envelope readonly --sandbox kernel --model <explicit-model-id> --prompt-file notes/review.md --json
  ```
- **Wrap an interactive AI session in an OS write fence** (lets you run `agy` or `claude` interactively in your terminal while the OS blocks writes anywhere outside the folders you explicitly allow, including creating, renaming, or deleting files directly in a `--rw` project root when the host allows it; supports repeatable/comma-separated `--preset agy,mem-harness` or `--preset claude` to add only narrow existing OS state/cache subpaths without granting `$HOME` or macOS Keychains; keeps `.git` and `.sigillum` protected by default, or add `--allow-git-write` to permit commits while still blocking `.git/hooks`, `.git/config`, and `.sigillum`. On Linux, wrap uses a private user-namespace remount when the host allows unprivileged mounts. Stock Ubuntu 23.10 and later usually block those mounts, so wrap falls back to Landlock-only protection, prints a one-line warning, and still keeps `.git` and `.sigillum` unwritable; creating or renaming entries directly in a writable directory that contains those paths may then fail. If `.git` or `.sigillum` does not exist yet, wrap briefly creates an empty placeholder so the command cannot create those directories, then removes the placeholder if it is still empty when the command exits):
  ```sh
  legatus wrap --rw /path/to/MyApp --preset agy,mem-harness -- agy --no-server
  ```
- **Preview a wrapped sandbox plan without launching anything:**
  ```sh
  legatus wrap --rw . --preset agy,mem-harness --dry-run --json -- agy
  ```
- **See recent helper runs** (including which isolation tier ran, with secrets automatically scrubbed from logs):
  ```sh
  legatus runs --limit 20 --json
  ```

### Built to Stay Safe and Predictable

- **Helpers cannot spawn their own helpers endlessly:** Only the top-level coordinator can launch workers; sub-agent sessions are automatically blocked from calling `legatus` or `legatus-mcp`.
- **Refuses vague model shortcuts:** Requires explicit model names instead of ambiguous aliases like `fast` or `latest` so you always know what actually ran.
- **Protects your workspace:** The OS kernel write-fence physically blocks writes outside allowed paths (including nested `.git`, `.sigillum`, `.legatus`, and persistent AI CLI hooks/settings/bins) during execution — and on macOS Seatbelt also blocks AppleEvents/LaunchServices GUI pivots (`appleevent-send`, `lsopen`), `launchd`/clipboard/keychain/SSH-agent IPC (`job-creation`, `launchctl`, pasteboard, `SecurityServer`/`secd`, launchd Unix sockets), and direct reads/writes of high-value user credential paths (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, `~/.pypirc`, `~/.cargo/credentials*`, `~/.docker/config.json`, `~/.config/gh`, `~/.git-credentials`, `~/.config/gcloud`, `~/.azure`, `~/.config/sigillum`, `~/.claude/.credentials.json`, `~/.zsh_history`, `~/.bash_history`, `~/Library/Keychains`, and AGY OAuth tokens unless `--preset agy`). Read-only runs verify your project stayed completely untouched afterward, and edit-permitted runs (`--envelope readwrite --write-set ...`) confine edits strictly to the allowed paths (running inside an isolated detached worktree for local-model runs).
- **Zero outside dependencies:** Written purely in Rust's standard library (with the tiny OS kernel boundary isolated into its own local workspace crate while 100% of Legatus core forbids `unsafe`), verified automatically on Linux, macOS, and Windows.

---

## Curious for More?

- **[AGENTS.md](AGENTS.md)** — Full technical reference for AI coding agents and curious engineers (every CLI flag, lead-only MCP contract, 3-tier routing rules, permission envelope rules, sub-agent env guards, exit codes, and suite integration).
- **[COMPLETE_PROJECT_DOCUMENTATION.md](COMPLETE_PROJECT_DOCUMENTATION.md)** — File-by-file inventory of the codebase.
- **[wiki-local/index.md](wiki-local/index.md)** — Architecture overview and detailed internal notes.
- **[wiki-local/spec-project.md](wiki-local/spec-project.md)** — Original engineering specification.
- **[LLM_Development.md](LLM_Development.md)** — Chronological development log.

## License

MIT — see [LICENSE](LICENSE).
