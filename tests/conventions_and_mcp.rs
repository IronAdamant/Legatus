//! Integration tests for all 4 Shared Standalone Conventions and the lead-only
//! `legatus-mcp` JSON-RPC 2.0 server (including sub-agent session env refusal).

mod common;

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use legatus::cli::CliRunner;
use legatus::ledger::{RunLedger, RunRecord};
use legatus::mcp::LegatusMcpHandler;
use legatus::ready::ReadyProbe;
use legatus::velum::compact::DEFAULT_MAX_BYTES;
use legatus::velum::health::HealthState;
use legatus::velum::json::JsonValue;
use legatus::velum::mcp::{handle_jsonrpc_line, Access};
use legatus::velum::os_tools::ToolLedgerState;

#[test]
fn convention_1_refuses_home_and_filesystem_roots() {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_else(|_| "/home/testuser".to_string());

    let home_out = CliRunner.run(&[
        "ready".into(),
        "--project-root".into(),
        home.clone(),
        "--json".into(),
    ]);
    assert_eq!(home_out.exit_code, 1, "CLI ready must refuse $HOME");
    assert!(home_out.stdout.contains("policy_refused"));

    let fs_root = if cfg!(windows) { r"C:\" } else { "/" };
    let root_out = CliRunner.run(&[
        "ready".into(),
        "--project-root".into(),
        fs_root.into(),
        "--json".into(),
    ]);
    assert_eq!(
        root_out.exit_code, 1,
        "CLI ready must refuse filesystem root"
    );

    let mcp = LegatusMcpHandler::with_env_snapshot(vec![]);
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("legatus_ready".into())),
                (
                    "arguments",
                    JsonValue::object(vec![("project_root", JsonValue::Str(home))]),
                ),
            ]),
        ),
    ])
    .to_json_string();
    let resp = handle_jsonrpc_line(&mcp, Access::ReadWrite, &req).expect("mcp resp");
    assert!(resp.contains("\"isError\":true"));
    assert!(resp.contains("policy_denied"));
}

#[test]
fn convention_2_compact_default_and_verbose_override() {
    let repo = common::TempGitRepo::new("compact");
    let ledger = RunLedger::for_project(&repo.root);
    for idx in 0..40 {
        let rec = RunRecord {
            run_id: format!("leg-compact-{idx:04}"),
            session_id: format!("sess-compact-{idx:04}"),
            wave_id: Some("wave-1".into()),
            generation: 1,
            tier: 2,
            role: "forager".into(),
            envelope: "web-ro".into(),
            requested_host: "agy".into(),
            effective_host: "agy".into(),
            effective_model: "gemini-helium-low-2026".into(),
            fallback_triggered: false,
            fallback_reason: None,
            status: "ok".into(),
            resumable: true,
            stream_result_verified: true,
            worktree_clean_verified: true,
            argv_edr_clean: true,
            env_scrubbed: true,
            wall_ms: 42,
            pid_group: Some(1234),
            summary: format!("completed forage item {idx} with structured details"),
            timestamp_unix_ms: 1_700_000_000_000 + idx,
        };
        ledger.append_run(&rec).expect("append run");
    }

    let compact = CliRunner.run(&[
        "runs".into(),
        "--limit".into(),
        "40".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--json".into(),
    ]);
    assert_eq!(compact.exit_code, 0);
    let compact_trim = compact.stdout.trim();
    assert!(
        compact_trim.len() <= DEFAULT_MAX_BYTES,
        "compact payload {} bytes exceeded {}",
        compact_trim.len(),
        DEFAULT_MAX_BYTES
    );
    let cj = JsonValue::parse(compact_trim).expect("compact json");
    assert!(
        cj.get("truncated_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            > 0
    );
    assert!(cj.get("verbose_hint").and_then(JsonValue::as_str).is_some());

    let verbose = CliRunner.run(&[
        "runs".into(),
        "--limit".into(),
        "40".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--verbose".into(),
        "--json".into(),
    ]);
    assert_eq!(verbose.exit_code, 0);
    let vj = JsonValue::parse(verbose.stdout.trim()).expect("verbose json");
    assert_eq!(
        vj.get("runs")
            .and_then(JsonValue::as_array)
            .map(|a| a.len()),
        Some(40)
    );
    assert_eq!(
        vj.get("truncated_count").and_then(JsonValue::as_u64),
        Some(0)
    );
}

#[test]
fn convention_3_and_4_five_state_health_distinct_from_tool_ledger_and_bounded_wait_ms() {
    let repo = common::TempGitRepo::new("health-5state");
    let probe = ReadyProbe::new("http://127.0.0.1:9/v1/models", 250);

    // 1. UNINDEXED (no .legatus dir yet)
    let r1 = probe.check(Some(&repo.root), false).expect("probe 1");
    assert_eq!(r1.envelope.health, HealthState::Unindexed);
    assert!(!r1.envelope.ready);
    assert!(r1.envelope.is_consistent());
    let j1 = r1.to_json();
    let ledger_arr = j1
        .get("tool_ledger")
        .and_then(JsonValue::as_array)
        .expect("tool_ledger");
    assert_eq!(ledger_arr.len(), 4);
    let local_entry = ledger_arr
        .iter()
        .find(|e| e.get("tool").and_then(JsonValue::as_str) == Some("local-model"))
        .expect("local-model ledger entry");
    assert_eq!(
        local_entry.get("status").and_then(JsonValue::as_str),
        Some("UNSUPPORTED_ENV")
    );

    // 2. READY_EMPTY (initialized empty runs.jsonl)
    let legatus_dir = repo.root.join(".legatus");
    fs::create_dir_all(&legatus_dir).expect("mkdir .legatus");
    fs::write(legatus_dir.join("runs.jsonl"), "").expect("empty runs.jsonl");
    let r2 = probe.check(Some(&repo.root), false).expect("probe 2");
    assert_eq!(r2.envelope.health, HealthState::ReadyEmpty);
    assert!(r2.envelope.ready);

    // 3. INDEXING (.legatus/.indexing present)
    fs::write(legatus_dir.join(".indexing"), "warming").expect("indexing lock");
    let r3 = probe.check(Some(&repo.root), false).expect("probe 3");
    assert_eq!(r3.envelope.health, HealthState::Indexing);
    assert!(!r3.envelope.ready);
    let _ = fs::remove_file(legatus_dir.join(".indexing"));

    // 4. READY (>= 1 valid record)
    let ledger = RunLedger::for_project(&repo.root);
    ledger
        .append_run(&RunRecord {
            run_id: "leg-health-1".into(),
            session_id: "sess-health-1".into(),
            wave_id: None,
            generation: 1,
            tier: 2,
            role: "forager".into(),
            envelope: "web-ro".into(),
            requested_host: "agy".into(),
            effective_host: "agy".into(),
            effective_model: "gemini-helium-low-2026".into(),
            fallback_triggered: false,
            fallback_reason: None,
            status: "ok".into(),
            resumable: true,
            stream_result_verified: true,
            worktree_clean_verified: true,
            argv_edr_clean: true,
            env_scrubbed: true,
            wall_ms: 10,
            pid_group: Some(1),
            summary: "ok".into(),
            timestamp_unix_ms: 1_700_000_000_000,
        })
        .expect("append");
    let r4 = probe.check(Some(&repo.root), false).expect("probe 4");
    assert_eq!(r4.envelope.health, HealthState::Ready);
    assert!(r4.envelope.ready);

    // 5. ERROR (corrupted runs.jsonl) -> ready returns HealthState::Error AND CLI exits 1!
    fs::write(legatus_dir.join("runs.jsonl"), "{broken json\n").expect("corrupt ledger");
    let r5 = probe.check(Some(&repo.root), false).expect("probe 5");
    assert_eq!(r5.envelope.health, HealthState::Error);
    assert!(!r5.envelope.ready);
    let cli_err_json = CliRunner.run(&[
        "ready".into(),
        "--project-root".into(),
        repo.root.display().to_string(),
        "--local-url".into(),
        "http://127.0.0.1:9/v1/models".into(),
        "--wait-ms".into(),
        "250".into(),
        "--json".into(),
    ]);
    assert_eq!(
        cli_err_json.exit_code, 1,
        "L7: legatus ready --json MUST exit 1 on HealthState::Error, got stdout={}",
        cli_err_json.stdout
    );
    let err_j = JsonValue::parse(cli_err_json.stdout.trim()).expect("ready error json");
    assert_eq!(
        err_j.get("health").and_then(JsonValue::as_str),
        Some("ERROR")
    );
    assert_eq!(err_j.get("ready").and_then(JsonValue::as_bool), Some(false));

    // Non-zero `--version` binary MUST report FAIL (never false-green PASS);
    // exhausted shared deadline MUST report NOT_RUN.
    let mock_bin = common::mock_worker_bin();
    let fail_probe = ReadyProbe::probe_cli_binary(
        "broken-cli",
        &mock_bin.display().to_string(),
        Instant::now() + Duration::from_secs(5),
    );
    assert_eq!(fail_probe.status, ToolLedgerState::Fail);
    assert!(fail_probe.evidence.contains("42"));

    let exhausted = ReadyProbe::probe_cli_binary(
        "git",
        "git",
        Instant::now()
            .checked_sub(Duration::from_millis(1))
            .unwrap_or_else(Instant::now),
    );
    assert_eq!(exhausted.status, ToolLedgerState::NotRun);
}

#[test]
fn lead_only_mcp_refuses_subagent_env_vars_and_dispatches_for_lead() {
    let repo = common::TempGitRepo::new("mcp-lead");
    let mock_bin = common::mock_worker_bin();

    // Verify every sub-agent session env marker is refused with PolicyDenied.
    for (k, v) in [
        ("LEGATUS_SUBAGENT", "1"),
        ("MEM_HARNESS_SUBAGENT", "true"),
        ("CLAUDE_SUBAGENT", "1"),
        ("AGY_SUBAGENT", "yes"),
        ("SWARM_WORKER", "forager-1"),
        ("LEGATUS_TIER", "2"),
        ("AGENT_ROLE", "forager"),
        ("LEGATUS_RUN_ID", "leg-active-123"),
    ] {
        let h = LegatusMcpHandler::with_env_snapshot(vec![(k.into(), v.into())]);
        let call = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"legatus_ready","arguments":{}}}"#;
        let resp = handle_jsonrpc_line(&h, Access::ReadWrite, call).expect("resp");
        assert!(
            resp.contains("lead_only_refused") && resp.contains("\"isError\":true"),
            "env {k}={v} must be refused, got: {resp}"
        );
    }

    // Lead session (no sub-agent env) succeeds across tools/list, legatus_envelope_inspect,
    // legatus_dispatch, and legatus_status.
    let lead = LegatusMcpHandler::with_env_snapshot(vec![]).with_host_bin_override(mock_bin);
    let list_resp = handle_jsonrpc_line(
        &lead,
        Access::ReadWrite,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
    )
    .expect("tools/list");
    for expected_tool in [
        "legatus_ready",
        "legatus_dispatch",
        "legatus_run",
        "legatus_status",
        "legatus_runs_status",
        "legatus_envelope_inspect",
    ] {
        assert!(
            list_resp.contains(expected_tool),
            "missing MCP tool {expected_tool}"
        );
    }

    // Untrusted MCP wire args cannot inject host_bin or escape project_root via prompt_file.
    let call_mcp = |name: &str, args: Vec<(&str, JsonValue)>| -> String {
        let req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(20)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::Str(name.into())),
                    ("arguments", JsonValue::object(args)),
                ]),
            ),
        ])
        .to_json_string();
        handle_jsonrpc_line(&lead, Access::ReadWrite, &req).expect("resp")
    };

    let bad_bin_resp = call_mcp(
        "legatus_dispatch",
        vec![
            ("host", JsonValue::Str("agy".into())),
            ("host_bin", JsonValue::Str("/bin/sh".into())),
            ("role", JsonValue::Str("forager".into())),
            ("envelope", JsonValue::Str("web-ro".into())),
            ("model", JsonValue::Str("gemini-helium-low-2026".into())),
            ("prompt", JsonValue::Str("MODE:OK".into())),
        ],
    );
    assert!(
        bad_bin_resp.contains("\"isError\":true") && bad_bin_resp.contains("policy_denied"),
        "MCP must refuse host_bin parameter, got: {bad_bin_resp}"
    );

    // Explicit empty or non-string project_root must fail closed instead of falling back to CWD.
    for bad_root in [
        JsonValue::Str("".into()),
        JsonValue::Int(123),
        JsonValue::Bool(true),
    ] {
        let resp = call_mcp("legatus_ready", vec![("project_root", bad_root)]);
        assert!(
            resp.contains("\"isError\":true") && resp.contains("invalid_params"),
            "invalid project_root must fail closed, got: {resp}"
        );
    }

    // Explicit wrong-typed optional params and non-git project_root must return InvalidParams.
    let wrong_cases: Vec<(&str, Vec<(&str, JsonValue)>)> = vec![
        (
            "legatus_ready",
            vec![("allow_home_root", JsonValue::Str("true".into()))],
        ),
        ("legatus_ready", vec![("local_url", JsonValue::Int(123))]),
        (
            "legatus_dispatch",
            vec![
                ("host", JsonValue::Str("agy".into())),
                ("role", JsonValue::Str("writer".into())),
                ("envelope", JsonValue::Str("readwrite".into())),
                ("model", JsonValue::Str("neon-high-2026".into())),
                ("write_set", JsonValue::Str("src/a.rs".into())),
            ],
        ),
        (
            "legatus_dispatch",
            vec![
                ("host", JsonValue::Str("agy".into())),
                ("role", JsonValue::Str("writer".into())),
                ("envelope", JsonValue::Str("readwrite".into())),
                ("model", JsonValue::Str("neon-high-2026".into())),
                ("write_set", JsonValue::Array(vec![JsonValue::Int(123)])),
            ],
        ),
        (
            "legatus_dispatch",
            vec![
                ("host", JsonValue::Str("agy".into())),
                ("role", JsonValue::Str("forager".into())),
                ("envelope", JsonValue::Str("web-ro".into())),
                ("model", JsonValue::Str("gemini-helium-low-2026".into())),
                ("timeout_secs", JsonValue::Int(-1)),
            ],
        ),
    ];
    for (tool, args) in wrong_cases {
        let resp = call_mcp(tool, args);
        assert!(
            resp.contains("\"isError\":true") && resp.contains("invalid_params"),
            "wrong-typed arg for {tool} must return invalid_params, got: {resp}"
        );
    }

    // Non-git path classifies as invalid_params (not policy_denied).
    let non_git = std::env::temp_dir().join("legatus-non-git-dir-check");
    let _ = fs::create_dir_all(&non_git);
    let ng_resp = call_mcp(
        "legatus_ready",
        vec![(
            "project_root",
            JsonValue::Str(non_git.display().to_string()),
        )],
    );
    let _ = fs::remove_dir_all(&non_git);
    assert!(
        ng_resp.contains("\"isError\":true") && ng_resp.contains("invalid_params"),
        "non-git project_root must classify as invalid_params, got: {ng_resp}"
    );

    // Outside-repo prompt_file path traversal MUST fail closed.
    let outside_file = std::env::temp_dir().join("legatus-outside-secret-test.txt");
    fs::write(&outside_file, "secret outside repo\n").expect("write outside file");
    let escape_resp = call_mcp(
        "legatus_dispatch",
        vec![
            ("host", JsonValue::Str("agy".into())),
            ("role", JsonValue::Str("forager".into())),
            ("envelope", JsonValue::Str("web-ro".into())),
            ("model", JsonValue::Str("gemini-helium-low-2026".into())),
            (
                "prompt_file",
                JsonValue::Str(outside_file.display().to_string()),
            ),
            (
                "project_root",
                JsonValue::Str(repo.root.display().to_string()),
            ),
        ],
    );
    let _ = fs::remove_file(&outside_file);
    assert!(
        escape_resp.contains("\"isError\":true") && escape_resp.contains("policy_refused"),
        "prompt_file outside project_root must be refused, got: {escape_resp}"
    );

    let dispatch_resp = call_mcp(
        "legatus_dispatch",
        vec![
            ("host", JsonValue::Str("agy".into())),
            ("role", JsonValue::Str("forager".into())),
            ("envelope", JsonValue::Str("web-ro".into())),
            ("model", JsonValue::Str("gemini-helium-low-2026".into())),
            ("prompt", JsonValue::Str("MODE:OK".into())),
            (
                "project_root",
                JsonValue::Str(repo.root.display().to_string()),
            ),
        ],
    );
    assert!(
        dispatch_resp.contains("\"isError\":false"),
        "got: {dispatch_resp}"
    );
    assert!(dispatch_resp.contains("\\\"status\\\":\\\"ok\\\""));

    // Out-of-process stdio test against the actual `legatus-mcp` binary with sub-agent env set.
    let mcp_bin = env!("CARGO_BIN_EXE_legatus-mcp");
    let mut child = Command::new(mcp_bin)
        .env("LEGATUS_SUBAGENT", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn legatus-mcp");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"legatus_status","arguments":{{}}}}}}"#
        )
        .expect("write rpc");
    }
    let out = child.wait_with_output().expect("wait legatus-mcp");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("lead_only_refused") && stdout.contains("LEGATUS_SUBAGENT"),
        "real legatus-mcp binary must refuse sub-agent session env, got: {stdout}"
    );

    // L6: MCP legatus_envelope_inspect(tier=257) MUST NOT wrap 257 as u8 == 1!
    let wrap_tier_resp = call_mcp(
        "legatus_envelope_inspect",
        vec![
            ("envelope", JsonValue::Str("readonly".into())),
            ("tier", JsonValue::Int(257)),
        ],
    );
    assert!(
        wrap_tier_resp.contains("\"isError\":true") && wrap_tier_resp.contains("invalid_params"),
        "L6: tier=257 must return invalid_params, got: {wrap_tier_resp}"
    );

    // L8: MCP legatus_dispatch(timeout_secs=0) MUST fail closed.
    let zero_timeout_resp = call_mcp(
        "legatus_dispatch",
        vec![
            ("host", JsonValue::Str("agy".into())),
            ("role", JsonValue::Str("forager".into())),
            ("envelope", JsonValue::Str("readonly".into())),
            ("model", JsonValue::Str("gemini-helium-low-2026".into())),
            ("prompt", JsonValue::Str("MODE:OK".into())),
            ("timeout_secs", JsonValue::Int(0)),
            (
                "project_root",
                JsonValue::Str(repo.root.display().to_string()),
            ),
        ],
    );
    assert!(
        zero_timeout_resp.contains("\"isError\":true")
            && zero_timeout_resp.contains("policy_refused"),
        "L8: MCP timeout_secs=0 must fail closed, got: {zero_timeout_resp}"
    );

    // L8: `legatus-mcp --help` and `--version` exit 0 immediately without blocking on stdin.
    for flag in ["--help", "--version"] {
        let out = Command::new(mcp_bin)
            .arg(flag)
            .stdin(Stdio::null())
            .output()
            .expect("run legatus-mcp flag");
        assert!(out.status.success(), "legatus-mcp {flag} must exit 0");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("legatus-mcp"),
            "stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
}
