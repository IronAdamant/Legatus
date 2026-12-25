//! Integration tests for strict NDJSON `stream-json` result verification,
//! monotonic Zero-Reuse failed-session ratchet, and `velum::privacy` scrubbing
//! of `runs.jsonl` telemetry.

mod common;

use std::fs;

use legatus::cli::CliRunner;
use legatus::ledger::RunLedger;
use legatus::stream::{StreamError, StreamResultParser};
use legatus::velum::json::JsonValue;

#[test]
fn stream_parser_rejects_empty_missing_result_partial_and_invalid_status() {
    assert!(matches!(
        StreamResultParser::parse(b""),
        Err(StreamError::EmptyStdout)
    ));
    assert!(matches!(
        StreamResultParser::parse(b"{\"event\":\"start\"}\n"),
        Err(StreamError::MissingResultEvent)
    ));
    assert!(matches!(
        StreamResultParser::parse(b"{\"event\":\"result\",\"status\":\"o"),
        Err(StreamError::MalformedLine { .. })
    ));
    assert!(matches!(
        StreamResultParser::parse(b"{\"event\":\"result\",\"status\":\"unknown\"}\n"),
        Err(StreamError::InvalidResultStatus(_))
    ));

    let ok = StreamResultParser::parse(
        b"{\"event\":\"start\"}\n{\"event\":\"result\",\"status\":\"ok\",\"summary\":\"done\"}\n",
    )
    .expect("valid stream");
    assert!(ok.status_ok);
    assert_eq!(ok.summary, "done");
    assert_eq!(ok.event_count, 2);
}

#[test]
fn exit_zero_without_valid_result_fails_closed_and_trips_zero_reuse_ratchet() {
    let repo = common::TempGitRepo::new("zero-reuse");
    let mock_bin = common::mock_worker_bin();

    // 1. Exit 0 with empty stdout -> malformed_stream_result, resumable=false.
    let empty_out = run_mock(&repo.root, &mock_bin, "MODE:EXIT_ZERO_EMPTY", None);
    assert_eq!(empty_out.exit_code, 1);
    let empty_j = JsonValue::parse(empty_out.stdout.trim()).expect("json");
    assert_eq!(
        empty_j.get("status").and_then(JsonValue::as_str),
        Some("malformed_stream_result")
    );
    assert_eq!(
        empty_j.get("resumable").and_then(JsonValue::as_bool),
        Some(false)
    );
    let failed_sess = empty_j
        .get("session_id")
        .and_then(JsonValue::as_str)
        .expect("session_id")
        .to_string();

    // 2. Exit 0 without result event -> malformed_stream_result.
    let no_res = run_mock(&repo.root, &mock_bin, "MODE:EXIT_ZERO_NO_RESULT", None);
    assert_eq!(no_res.exit_code, 1);
    assert!(no_res.stdout.contains("malformed_stream_result"));

    // 3. Exit 0 with truncated partial JSON -> malformed_stream_result.
    let partial = run_mock(&repo.root, &mock_bin, "MODE:PARTIAL_JSON", None);
    assert_eq!(partial.exit_code, 1);
    assert!(partial.stdout.contains("malformed_stream_result"));

    // 4. Exit 0 with {"event":"result","status":"error"} -> failed, resumable=false.
    let err_res = run_mock(&repo.root, &mock_bin, "MODE:RESULT_ERROR", None);
    assert_eq!(err_res.exit_code, 1);
    let err_j = JsonValue::parse(err_res.stdout.trim()).expect("json");
    assert_eq!(
        err_j.get("status").and_then(JsonValue::as_str),
        Some("failed")
    );
    assert_eq!(
        err_j.get("resumable").and_then(JsonValue::as_bool),
        Some(false)
    );

    // 5. Zero-Reuse ratchet hard-refuses --resume on failed session AND unknown session.
    let blocked = run_mock(&repo.root, &mock_bin, "MODE:OK", Some(&failed_sess));
    assert_eq!(blocked.exit_code, 1);
    let blocked_j = JsonValue::parse(blocked.stdout.trim()).expect("json");
    assert_eq!(
        blocked_j.get("status").and_then(JsonValue::as_str),
        Some("resume_blocked_zero_reuse")
    );

    let unknown = run_mock(&repo.root, &mock_bin, "MODE:OK", Some("sess-never-existed"));
    assert_eq!(unknown.exit_code, 1);
    assert!(unknown.stdout.contains("resume_blocked_zero_reuse"));

    // 6. Succeeded session IS resumable until a failure monotonically taints it.
    let ok_out = run_mock(&repo.root, &mock_bin, "MODE:OK", None);
    assert_eq!(ok_out.exit_code, 0);
    let ok_j = JsonValue::parse(ok_out.stdout.trim()).expect("json");
    assert_eq!(
        ok_j.get("resumable").and_then(JsonValue::as_bool),
        Some(true)
    );
    let good_sess = ok_j
        .get("session_id")
        .and_then(JsonValue::as_str)
        .expect("session_id")
        .to_string();

    let resumed_ok = run_mock(&repo.root, &mock_bin, "MODE:OK", Some(&good_sess));
    assert_eq!(resumed_ok.exit_code, 0);

    // Taint the previously good session via a failure; subsequent resume MUST be blocked.
    let tainted = run_mock(&repo.root, &mock_bin, "MODE:RESULT_ERROR", Some(&good_sess));
    assert_eq!(tainted.exit_code, 1);
    let blocked_after_taint = run_mock(&repo.root, &mock_bin, "MODE:OK", Some(&good_sess));
    assert_eq!(blocked_after_taint.exit_code, 1);
    assert!(blocked_after_taint
        .stdout
        .contains("resume_blocked_zero_reuse"));
}

#[test]
fn runs_jsonl_and_output_scrub_secrets_via_velum_privacy() {
    let repo = common::TempGitRepo::new("privacy-scrub");
    let mock_bin = common::mock_worker_bin();

    let out = run_mock(&repo.root, &mock_bin, "MODE:SECRET_IN_SUMMARY", None);
    assert_eq!(out.exit_code, 0);

    let raw_aws = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
    let raw_gh = ["gh", "p_1234567890abcdefghij1234567890abcdef"].concat();
    assert!(!out.stdout.contains(&raw_aws), "stdout leaked AWS key");
    assert!(!out.stdout.contains(&raw_gh), "stdout leaked GitHub token");
    assert!(out.stdout.contains("[REDACTED:aws_access_key]"));
    assert!(out.stdout.contains("[REDACTED:github_token]"));

    let ledger = RunLedger::for_project(&repo.root);
    let disk = fs::read_to_string(&ledger.runs_file).expect("read runs.jsonl");
    assert!(!disk.contains(&raw_aws), "runs.jsonl leaked AWS key");
    assert!(!disk.contains(&raw_gh), "runs.jsonl leaked GitHub token");
    assert!(disk.contains("[REDACTED:aws_access_key]"));
    assert!(disk.contains("[REDACTED:github_token]"));

    // Verbose output MUST also redact secrets recursively inside events[].
    let verbose_out = CliRunner.run(&[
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
        "MODE:SECRET_IN_SUMMARY".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--verbose".into(),
        "--json".into(),
    ]);
    assert_eq!(verbose_out.exit_code, 0);
    assert!(
        !verbose_out.stdout.contains(&raw_aws),
        "verbose events[] leaked AWS key: {}",
        verbose_out.stdout
    );
    assert!(
        !verbose_out.stdout.contains(&raw_gh),
        "verbose events[] leaked GitHub token: {}",
        verbose_out.stdout
    );
    let vj = JsonValue::parse(verbose_out.stdout.trim()).expect("verbose json");
    let events_s = vj
        .get("events")
        .expect("verbose events[] present")
        .to_json_string();
    assert!(events_s.contains("[REDACTED:aws_access_key]"));
    assert!(events_s.contains("[REDACTED:github_token]"));

    // Ledger write failure MUST fail closed (exit 1, resumable=false) and still redact secrets.
    let fail_repo = common::TempGitRepo::new("ledger-fail-closed");
    fs::create_dir_all(fail_repo.root.join(".legatus").join("runs.jsonl"))
        .expect("block runs.jsonl with directory");
    let fail_out = run_mock(&fail_repo.root, &mock_bin, "MODE:SECRET_IN_SUMMARY", None);
    assert_eq!(
        fail_out.exit_code, 1,
        "ledger append failure must fail closed"
    );
    assert!(
        !fail_out.stdout.contains(&raw_aws),
        "fail path leaked AWS key"
    );
    assert!(
        !fail_out.stdout.contains(&raw_gh),
        "fail path leaked GH token"
    );
    let fj = JsonValue::parse(fail_out.stdout.trim()).expect("fail json");
    assert_eq!(
        fj.get("resumable").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(fj.get("status").and_then(JsonValue::as_str), Some("failed"));
}

#[test]
fn l4_scrub_json_redacts_secrets_in_json_object_keys_on_writable_and_failed_ledger_paths() {
    let raw_aws = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
    let raw_gh = ["gh", "p_1234567890abcdefghij1234567890abcdef"].concat();
    let mock_bin = common::mock_worker_bin();

    // 1. Writable ledger path with `--verbose`.
    let repo = common::TempGitRepo::new("l4-key-scrub");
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
        "MODE:SECRET_IN_JSON_KEY".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--verbose".into(),
        "--json".into(),
    ]);
    assert_eq!(out.exit_code, 0, "out={}", out.stdout);
    assert!(
        !out.stdout.contains(&raw_gh),
        "verbose events[] leaked GitHub token in JSON key: {}",
        out.stdout
    );
    assert!(
        !out.stdout.contains(&raw_aws),
        "verbose events[] leaked AWS key in JSON key: {}",
        out.stdout
    );
    assert!(out.stdout.contains("[REDACTED:github_token]"));
    assert!(out.stdout.contains("[REDACTED:aws_access_key]"));

    // 2. Blocked/read-only ledger failure path with `--verbose`.
    let fail_repo = common::TempGitRepo::new("l4-key-scrub-ro");
    fs::create_dir_all(fail_repo.root.join(".legatus").join("runs.jsonl"))
        .expect("block runs.jsonl");
    let fail_out = CliRunner.run(&[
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
        "MODE:SECRET_IN_JSON_KEY".into(),
        "--project-root".into(),
        fail_repo.root.display().to_string(),
        "--verbose".into(),
        "--json".into(),
    ]);
    assert_eq!(fail_out.exit_code, 1);
    assert!(!fail_out.stdout.contains(&raw_gh), "ro fail leaked gh key");
    assert!(
        !fail_out.stdout.contains(&raw_aws),
        "ro fail leaked aws key"
    );
}

#[test]
fn l5_six_way_concurrent_runs_produce_six_valid_uncorrupted_jsonl_lines() {
    let repo = common::TempGitRepo::new("l5-concurrent");
    let mock_bin = common::mock_worker_bin();
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    let mut children = Vec::new();
    for _ in 0..6 {
        let child = std::process::Command::new(legatus_bin)
            .args([
                "run",
                "--host",
                "agy",
                "--host-bin",
                &mock_bin.display().to_string(),
                "--role",
                "forager",
                "--envelope",
                "readonly",
                "--model",
                "gemini-helium-low-2026",
                "--prompt",
                "MODE:OK",
                "--project-root",
                &repo.root.display().to_string(),
                "--json",
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn concurrent legatus");
        children.push(child);
    }

    for child in children {
        let out = child.wait_with_output().expect("wait concurrent legatus");
        assert!(
            out.status.success(),
            "concurrent legatus run failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let ledger = RunLedger::for_project(&repo.root);
    let raw = fs::read_to_string(&ledger.runs_file).expect("read runs.jsonl");
    let non_empty: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        non_empty.len(),
        6,
        "expected exactly 6 valid JSONL lines, got:\n{raw}"
    );
    for (idx, line) in non_empty.iter().enumerate() {
        let parsed = JsonValue::parse(line)
            .unwrap_or_else(|e| panic!("corrupted JSONL line {}: {e}\n{line}", idx + 1));
        assert_eq!(parsed.get("status").and_then(JsonValue::as_str), Some("ok"));
    }

    // `legatus runs --json` and `legatus ready --json` must both succeed cleanly.
    let runs_out = CliRunner.run(&[
        "runs".into(),
        "--limit".into(),
        "10".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--verbose".into(),
        "--json".into(),
    ]);
    assert_eq!(runs_out.exit_code, 0, "runs failed: {}", runs_out.stderr);
    let rj = JsonValue::parse(runs_out.stdout.trim()).expect("runs json");
    assert_eq!(rj.get("total_runs").and_then(JsonValue::as_u64), Some(6));
}

fn run_mock(
    root: &std::path::Path,
    mock_bin: &std::path::Path,
    prompt: &str,
    resume: Option<&str>,
) -> legatus::cli::CliOutcome {
    let mut args = vec![
        "run".to_string(),
        "--host".to_string(),
        "agy".to_string(),
        "--host-bin".to_string(),
        mock_bin.display().to_string(),
        "--role".to_string(),
        "forager".to_string(),
        "--envelope".to_string(),
        "readonly".to_string(),
        "--model".to_string(),
        "gemini-helium-low-2026".to_string(),
        "--prompt".to_string(),
        prompt.to_string(),
        "--project-root".to_string(),
        root.display().to_string(),
        "--json".to_string(),
    ];
    if let Some(s) = resume {
        args.push("--resume".to_string());
        args.push(s.to_string());
    }
    CliRunner.run(&args)
}
