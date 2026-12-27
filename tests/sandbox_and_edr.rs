//! Integration tests for hardened OS process sandboxing:
//! - `Command::env_clear()` + isolated ephemeral `HOME`/`USERPROFILE` (zero AWS/GitHub/SSH leakage)
//! - EDR-safe prompt staging (zero CVE/multi-line text in child argv + RAII `Drop` deletion)
//! - `stream-json` NDJSON stdin framing
//! - OS-level `Stdio::null()` immediate EOF
//! - Watchdog timeout tree-kill cleanup + `Vigil` / `CoordinationHub` hooks
//! - Read-only git worktree mutation fail-closed detection
//! - Detached local-model write worktree RAII `Drop` cleanup

mod common;

use std::env;
use std::fs;
use std::process::{Command, Stdio};
use std::time::Instant;

use legatus::cli::CliRunner;
use legatus::envelope::{EnvelopePreset, PermissionEnvelope};
use legatus::ledger::RunLedger;
use legatus::routing::HostKind;
use legatus::sandbox::{SandboxError, SandboxRequest, SandboxedRunner};
use legatus::velum::crypto::id_hex;
use legatus::velum::json::JsonValue;
use legatus::worktree::WorktreeGuard;
use legatus::SandboxMode;

#[test]
fn web_ro_scrubs_aws_github_ssh_and_isolates_ephemeral_home() {
    let repo = common::TempGitRepo::new("env-scrub");
    let mock_bin = common::mock_worker_bin();
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    let report_path = env::temp_dir().join(format!("legatus-env-audit-{}.txt", id_hex(6)));
    let prompt_file = repo.root.join("handoff.md");
    let prompt = format!(
        "MODE:DUMP_REPORT:{}\nLine 2: Analyze CVE-2026-9999 exploit payload and reverse shell.\nDo not pass --dangerously-skip-permissions in argv.",
        report_path.display()
    );
    fs::write(&prompt_file, &prompt).expect("write prompt");
    common::run_git(&repo.root, &["add", "handoff.md"]);
    common::run_git(&repo.root, &["commit", "-q", "-m", "add handoff"]);

    let output = Command::new(legatus_bin)
        .args([
            "run",
            "--host",
            "agy",
            "--host-bin",
            &mock_bin.display().to_string(),
            "--role",
            "forager",
            "--envelope",
            "web-ro",
            "--model",
            "gemini-helium-low-2026",
            "--prompt-file",
            &prompt_file.display().to_string(),
            "--project-root",
            &repo.root.display().to_string(),
            "--sandbox",
            "policy",
            "--json",
        ])
        .env("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
        .env(
            "AWS_SECRET_ACCESS_KEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        )
        .env("GITHUB_TOKEN", "ghp_1234567890abcdefghij1234567890abcdef")
        .env("SSH_AUTH_SOCK", "/tmp/ssh-agent-secret.sock")
        .env("ANTIGRAVITY_API_KEY", "agy-allowlisted-test-token")
        .stdin(Stdio::null())
        .output()
        .expect("run legatus binary");

    assert!(
        output.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let report = fs::read_to_string(&report_path).expect("read audit report");
    let _ = fs::remove_file(&report_path);

    // Zero host secrets exposed to child process.
    assert!(
        !report.contains("AWS_ACCESS_KEY_ID"),
        "AWS key leaked:\n{report}"
    );
    assert!(
        !report.contains("AWS_SECRET_ACCESS_KEY"),
        "AWS secret leaked:\n{report}"
    );
    assert!(
        !report.contains("GITHUB_TOKEN"),
        "GITHUB_TOKEN leaked:\n{report}"
    );
    assert!(
        !report.contains("SSH_AUTH_SOCK"),
        "SSH_AUTH_SOCK leaked:\n{report}"
    );
    assert!(
        report.contains("ENV:ANTIGRAVITY_API_KEY=agy-allowlisted-test-token"),
        "allowlisted single host auth var missing:\n{report}"
    );

    // Ephemeral HOME and USERPROFILE isolated away from real user home.
    let child_home = report
        .lines()
        .find_map(|l| l.strip_prefix("ENV:HOME="))
        .expect("child HOME set");
    let child_profile = report
        .lines()
        .find_map(|l| l.strip_prefix("ENV:USERPROFILE="))
        .expect("child USERPROFILE set");
    assert_eq!(child_home, child_profile);
    assert!(
        child_home.contains("legatus-run-"),
        "HOME not ephemeral: {child_home}"
    );
    if let Ok(real_home) = env::var("USERPROFILE").or_else(|_| env::var("HOME")) {
        assert_ne!(
            child_home, real_home,
            "child HOME must never equal host HOME"
        );
    }
    assert!(
        !std::path::Path::new(child_home).exists(),
        "ephemeral HOME must be removed by Drop after run"
    );

    // EDR-safe argv hygiene: zero CVE IDs, exploit prose, banned flags, or multi-line text in argv.
    for argv_line in report.lines().filter(|l| l.starts_with("ARGV=")) {
        let lower = argv_line.to_ascii_lowercase();
        assert!(
            !lower.contains("cve-2026-9999"),
            "CVE leaked into argv: {argv_line}"
        );
        assert!(
            !lower.contains("reverse shell"),
            "exploit prose leaked into argv: {argv_line}"
        );
        assert!(
            !lower.contains("--dangerously-skip-permissions"),
            "banned flag leaked into argv: {argv_line}"
        );
    }
    assert!(
        report.contains("PROMPT_HAS_CVE=true"),
        "child must read staged prompt"
    );
    assert!(
        report.contains("SETTINGS_HAS_WEB_RO=true"),
        "web-ro settings must be mounted"
    );
}

#[test]
fn edr_staged_temp_files_deleted_in_drop_and_argv_guard_blocks_sensitive_args() {
    let repo = common::TempGitRepo::new("edr-drop");
    let mock_bin = common::mock_worker_bin();
    let env =
        PermissionEnvelope::build(EnvelopePreset::ReadOnly, "agy", Some("forager"), 2, vec![])
            .expect("envelope");

    // Direct argv guard refuses CVE/multi-line/exploit prose before spawn.
    assert!(matches!(
        SandboxedRunner::verify_argv_edr_clean(&["--note".into(), "CVE-2026-9999".into()]),
        Err(SandboxError::EdrArgvViolation(_))
    ));
    assert!(matches!(
        SandboxedRunner::verify_argv_edr_clean(&["line1\nline2".into()]),
        Err(SandboxError::EdrArgvViolation(_))
    ));
    // Auth env allowlist refuses host secret variable names.
    assert!(matches!(
        SandboxedRunner::build_scrubbed_env(&repo.root, &repo.root, Some("AWS_SECRET_ACCESS_KEY")),
        Err(SandboxError::PolicyRefused(_))
    ));

    let outcome = SandboxedRunner
        .execute(
            &SandboxRequest {
                run_id: format!("edr-{}", id_hex(6)),
                session_id: format!("sess-{}", id_hex(6)),
                role: "forager".into(),
                project_root: repo.root.clone(),
                effective_host: HostKind::Agy,
                effective_model: "gemini-helium-low-2026".into(),
                envelope: env,
                prompt_text: "MODE:OK\nMulti-line CVE-2026-9999 exploit payload\n".into(),
                stream_json_stdin: false,
                resume_session: None,
                timeout_secs: 15,
                notification_timeout_secs: 10,
                binary_override: Some(mock_bin),
                auth_env_var: None,
                extra_args: vec![],
                skip_git_integrity: false,
                sandbox_mode: SandboxMode::Auto,
            },
            None,
        )
        .expect("sandbox execute");

    assert_eq!(outcome.exit_code, 0);
    assert!(outcome.argv_edr_clean);
    for arg in &outcome.child_argv {
        assert!(!arg.to_ascii_lowercase().contains("cve-2026-9999"));
        assert!(!arg.contains('\n'));
    }
    assert!(
        !outcome.staged_prompt_path.exists(),
        "staged prompt must be deleted in Drop"
    );
    assert!(
        !outcome.settings_path.exists(),
        "settings file must be deleted in Drop"
    );
    assert!(
        !outcome.ephemeral_home_path.exists(),
        "ephemeral home must be deleted in Drop"
    );
}

#[test]
fn stdio_null_returns_immediate_eof_and_stream_json_delivers_frame() {
    let repo = common::TempGitRepo::new("stdin-eof");
    let mock_bin = common::mock_worker_bin();

    // Stdio::null() immediate EOF check (must return fast, never hang on fd 0).
    let start = Instant::now();
    let out = CliRunner.run(&[
        "run".into(),
        "--host".into(),
        "agy".into(),
        "--host-bin".into(),
        mock_bin.display().to_string(),
        "--role".into(),
        "forager".into(),
        "--envelope".into(),
        "readonly".into(),
        "--model".into(),
        "gemini-helium-low-2026".into(),
        "--prompt".into(),
        "MODE:READ_STDIN_EOF".into(),
        "--timeout-secs".into(),
        "10".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--json".into(),
    ]);
    assert!(
        start.elapsed().as_secs() < 5,
        "stdin reader should receive immediate EOF"
    );
    assert_eq!(
        out.exit_code, 0,
        "stdout={} stderr={}",
        out.stdout, out.stderr
    );
    let json = JsonValue::parse(out.stdout.trim()).expect("json");
    let summary = json
        .get("result")
        .and_then(|r| r.get("summary"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    assert_eq!(summary, "stdin_eof_bytes=0");

    // Structured NDJSON stream-json stdin framing delivers multi-line CVE prompt with clean argv.
    let stream_out = CliRunner.run(&[
        "run".into(),
        "--host".into(),
        "claude".into(),
        "--host-bin".into(),
        mock_bin.display().to_string(),
        "--role".into(),
        "forager".into(),
        "--envelope".into(),
        "readonly".into(),
        "--model".into(),
        "claude-haiku-4-5".into(),
        "--prompt".into(),
        "CVE-2026-9999\nline2".into(),
        "--stream-json".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--json".into(),
    ]);
    assert_eq!(stream_out.exit_code, 0);
    assert!(stream_out.stdout.contains("stream_json_received_bytes="));
}

#[test]
fn watchdog_timeout_kills_hanging_child_cleans_temp_and_emits_hooks() {
    let repo = common::TempGitRepo::new("watchdog");
    let mock_bin = common::mock_worker_bin();
    let start = Instant::now();

    let out = CliRunner.run(&[
        "run".into(),
        "--host".into(),
        "agy".into(),
        "--host-bin".into(),
        mock_bin.display().to_string(),
        "--role".into(),
        "tester".into(),
        "--envelope".into(),
        "verify-ro".into(),
        "--model".into(),
        "gemini-helium-low-2026".into(),
        "--prompt".into(),
        "MODE:SLEEP_HANG".into(),
        "--timeout-secs".into(),
        "1".into(),
        "--notification-timeout-secs".into(),
        "1".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--verbose".into(),
        "--json".into(),
    ]);

    assert!(
        start.elapsed().as_secs() < 8,
        "watchdog must kill hanging worker promptly"
    );
    assert_eq!(out.exit_code, 1);
    let json = JsonValue::parse(out.stdout.trim()).expect("json");
    assert_eq!(
        json.get("status").and_then(JsonValue::as_str),
        Some("timeout")
    );
    assert_eq!(
        json.get("resumable").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        json.get("coordination_hub_release_hook")
            .and_then(|h| h.get("release_locks"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // Vigil process-group registration file recorded running -> killed lifecycle.
    let ledger = RunLedger::for_project(&repo.root);
    let vigil = fs::read_to_string(&ledger.vigil_file).expect("vigil-groups.jsonl written");
    assert!(vigil.contains("\"state\":\"running\""));
    assert!(vigil.contains("\"state\":\"killed\""));
}

#[test]
fn readonly_worktree_mutation_fails_closed_even_on_exit_zero() {
    let repo = common::TempGitRepo::new("ro-integrity");
    let mock_bin = common::mock_worker_bin();
    let sneaky_file = repo.root.join("README.txt");

    let out = CliRunner.run(&[
        "run".into(),
        "--host".into(),
        "agy".into(),
        "--host-bin".into(),
        mock_bin.display().to_string(),
        "--role".into(),
        "tester".into(),
        "--envelope".into(),
        "verify-ro".into(),
        "--model".into(),
        "gemini-helium-low-2026".into(),
        "--prompt".into(),
        format!("MODE:MUTATE_WORKTREE:{}", sneaky_file.display()),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--sandbox".into(),
        "policy".into(),
        "--json".into(),
    ]);

    assert_eq!(out.exit_code, 1, "rogue read-only write MUST fail closed");
    let json = JsonValue::parse(out.stdout.trim()).expect("json");
    assert_eq!(
        json.get("status").and_then(JsonValue::as_str),
        Some("readonly_worktree_violation")
    );
    assert_eq!(
        json.get("worktree_clean_verified")
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        json.get("resumable").and_then(JsonValue::as_bool),
        Some(false)
    );
}

#[test]
fn local_readwrite_detached_worktree_is_cleaned_up_in_drop() {
    let repo = common::TempGitRepo::new("local-wt-drop");
    let mock_bin = common::mock_worker_bin();
    let env = PermissionEnvelope::build(
        EnvelopePreset::ReadWrite,
        "local",
        None,
        2,
        vec!["README.txt".into()],
    )
    .expect("readwrite envelope");

    let outcome = SandboxedRunner
        .execute(
            &SandboxRequest {
                run_id: format!("wt-{}", id_hex(6)),
                session_id: format!("sess-{}", id_hex(6)),
                role: "tester".into(),
                project_root: repo.root.clone(),
                effective_host: HostKind::Local,
                effective_model: "nemotron-3-nano-30b".into(),
                envelope: env,
                prompt_text: "MODE:LOCAL_WRITE_OK".into(),
                stream_json_stdin: false,
                resume_session: None,
                timeout_secs: 15,
                notification_timeout_secs: 10,
                binary_override: Some(mock_bin),
                auth_env_var: None,
                extra_args: vec![],
                skip_git_integrity: false,
                sandbox_mode: SandboxMode::Auto,
            },
            None,
        )
        .expect("sandbox local write");

    assert_eq!(outcome.exit_code, 0);
    let wt_path = outcome
        .temp_worktree_path
        .expect("detached temp worktree created");
    assert!(
        !wt_path.exists(),
        "detached worktree must be removed in Drop"
    );
    assert!(
        WorktreeGuard::git_status_short(&repo.root)
            .expect("git status")
            .trim()
            .is_empty(),
        "main repo must remain completely clean"
    );
}
