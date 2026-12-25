//! Pass #2 Adversarial QA regression tests for Legatus envelope, path, ledger & CLI (`L-P2-4`..`L-P2-10`).

mod common;

use std::fs;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use legatus::cli::CliRunner;
use legatus::envelope::{EnvelopeError, EnvelopePreset, PermissionEnvelope};
use legatus::ledger::{RunLedger, RunRecord};
use legatus::mcp::LegatusMcpHandler;
use legatus::routing::{RoutingError, StratifiedRouter};
use legatus::velum::json::JsonValue;
use legatus::velum::mcp::{handle_jsonrpc_line, Access};

fn cli_run(args: &[&str]) -> legatus::cli::CliOutcome {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    CliRunner.run(&owned)
}

#[test]
fn l_p2_4_closes_all_17_lethal_trifecta_and_banned_flag_evasions() {
    let repo = common::TempGitRepo::new("l-p2-4");

    for payload in [
        r#"{"envelope":"readonly","args":["--\u0064angerously-skip-permissions"]}"#,
        r#"{"envelope":"readonly","args":["--\u006dode auto"]}"#,
        r#"{"envelope":"readonly","args":["--\u0070rint-timeout"]}"#,
        r#"{"envelope":"readonly","args":["--\u006dode","\u0061uto"]}"#,
    ] {
        assert!(
            matches!(
                PermissionEnvelope::validate_json(payload),
                Err(EnvelopeError::BannedFlag(_))
            ),
            "escaped banned flag must fail: {payload}"
        );
    }

    let bypasses = [
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","C:\\Windows\\System32\\cmd.exe"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","cmd.bat"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","run-command"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","manage_task"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","notebook_edit"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","apply_patch"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","use_mcp_tool"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","Bash[0-9]"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch,Bash"]}}"#,
        r#"{"envelope":"web-ro","mcpServers":{"srv":{"command":"sh"}}}"#,
        r#"{"allowedTools":["WebFetch","Bash","run_command"]}"#,
        r#"{"envelope":"web-ro","mcp":true}"#,
        r#"{"envelope":"web-ro","permissions":"all"}"#,
        r#"{"envelope":"readonly","allow":["Read","Write","Bash","run_command"]}"#,
        r#"{"envelope":"readonly","allow":["WebFetch"]}"#,
        r#"{"envelope":"readonly","hooks":{"PreToolUse":[{"command":"sh"}]}}"#,
        r#"{"envelope":"web-ro","env":{"LD_PRELOAD":"/tmp/pwn.so"}}"#,
    ];
    for (idx, payload) in bypasses.iter().enumerate() {
        assert!(
            matches!(
                PermissionEnvelope::validate_json(payload),
                Err(EnvelopeError::LethalTrifectaViolation(_))
            ),
            "bypass #{idx} MUST fail LethalTrifectaViolation: {payload}"
        );
        let f = repo.root.join(format!("evasion-{idx}.json"));
        fs::write(&f, payload).unwrap();
        let out = cli_run(&[
            "envelope",
            "validate",
            "--file",
            &f.display().to_string(),
            "--json",
        ]);
        assert_eq!(out.exit_code, 1, "CLI evasion #{idx} out={}", out.stdout);
        let j = JsonValue::parse(out.stdout.trim()).expect("json");
        assert_eq!(j.get("valid").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(
            j.get("lethal_trifecta_safe").and_then(JsonValue::as_bool),
            Some(false)
        );
    }

    for (preset, role, tier, ws) in [
        (EnvelopePreset::WebRo, Some("forager"), 2, vec![]),
        (EnvelopePreset::ReadOnly, Some("forager"), 2, vec![]),
        (EnvelopePreset::VerifyRo, Some("tester"), 2, vec![]),
        (
            EnvelopePreset::ReadWrite,
            Some("writer"),
            1,
            vec!["src/a.rs".into()],
        ),
    ] {
        let env = PermissionEnvelope::build(preset, "agy", role, tier, ws).unwrap();
        let raw = env.to_settings_json().to_json_string();
        assert!(
            PermissionEnvelope::validate_json(&raw).is_ok(),
            "rendered {preset} failed"
        );
    }
}

#[test]
fn l_p2_5_6_7_path_guards_block_sigillum_git_devices_and_ads() {
    let repo = common::TempGitRepo::new("l-p2-567");
    let mock_bin = common::mock_worker_bin();
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    let sig_dir = repo.root.join(".sigillum");
    fs::create_dir_all(&sig_dir).unwrap();
    let manifest = sig_dir.join("spec-lock.manifest");
    let orig_manifest = b"locked-manifest-sentinel\n";
    fs::write(&manifest, orig_manifest).unwrap();

    for (env_key, bad_val) in [
        ("LEGATUS_RUNS_FILE", manifest.display().to_string()),
        (
            "LEGATUS_RUNS_FILE",
            format!("{}/.sigillum./spec-lock.manifest", repo.root.display()),
        ),
        (
            "LEGATUS_RUNS_FILE",
            repo.root.join(".git").join("HEAD").display().to_string(),
        ),
        ("LEGATUS_RUNS_FILE", "CON".to_string()),
        ("VIGIL_GROUPS_FILE", manifest.display().to_string()),
    ] {
        let out = Command::new(legatus_bin)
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
            .env(env_key, &bad_val)
            .stdin(Stdio::null())
            .output()
            .expect("spawn legatus");
        assert_eq!(
            out.status.code(),
            Some(1),
            "{env_key}={bad_val} must exit 1: stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    assert_eq!(fs::read(&manifest).unwrap(), orig_manifest);

    // L-P2-5 ancestor junction/symlink bypass: `<junction>/newsub/runs.jsonl` must fail before mkdir.
    let junc_sig = repo.root.join("junc_sig");
    #[cfg(windows)]
    let junc_ok = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &junc_sig.display().to_string(),
            &sig_dir.display().to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    #[cfg(unix)]
    let junc_ok = std::os::unix::fs::symlink(&sig_dir, &junc_sig).is_ok();
    assert!(junc_ok, "failed creating test junction/symlink");
    for (env_key, rel) in [
        ("LEGATUS_RUNS_FILE", "newsub/runs.jsonl"),
        ("VIGIL_GROUPS_FILE", "newsub/vigil.jsonl"),
    ] {
        let target = junc_sig.join(rel);
        let out = Command::new(legatus_bin)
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
            .env(env_key, &target)
            .stdin(Stdio::null())
            .output()
            .expect("spawn legatus junction test");
        assert_eq!(
            out.status.code(),
            Some(1),
            "{env_key} via ancestor junction must exit 1: stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("policy_refused"),
            "stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    assert!(
        !sig_dir.join("newsub").exists(),
        "ancestor junction must NEVER allow mkdir inside .sigillum"
    );
    let _ = fs::remove_dir(&junc_sig).or_else(|_| fs::remove_file(&junc_sig));

    let mcp = LegatusMcpHandler::with_env_snapshot(vec![]);
    for bad_ws in [
        ".git/hooks/pre-commit",
        ".sigillum/spec-lock.manifest",
        ".sigillum./allowlist.json",
        ".sigillum /allowlist.json",
        "CONIN$",
        "src/a.rs:ads",
    ] {
        assert!(matches!(
            PermissionEnvelope::build(
                EnvelopePreset::ReadWrite,
                "agy",
                Some("writer"),
                1,
                vec![bad_ws.into()]
            ),
            Err(EnvelopeError::InvalidWriteSet(_))
        ));
        let req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(1)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::Str("legatus_envelope_inspect".into())),
                    (
                        "arguments",
                        JsonValue::object(vec![
                            ("envelope", JsonValue::Str("readwrite".into())),
                            ("host", JsonValue::Str("agy".into())),
                            ("role", JsonValue::Str("writer".into())),
                            ("tier", JsonValue::Int(1)),
                            (
                                "write_set",
                                JsonValue::Array(vec![JsonValue::Str(bad_ws.into())]),
                            ),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        let resp = handle_jsonrpc_line(&mcp, Access::ReadWrite, &req).unwrap();
        assert!(
            resp.contains("\"isError\":true"),
            "MCP must reject write_set '{bad_ws}'"
        );
    }

    for dev in ["CON", r"\\?\CON", "CONIN$", "envelope.json:ads"] {
        let start = Instant::now();
        let out = cli_run(&["envelope", "validate", "--file", dev, "--json"]);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "--file {dev} hung"
        );
        assert_eq!(out.exit_code, 1, "--file {dev} must exit 1");
        assert!(out.stdout.contains("policy_refused"));
    }
}

#[test]
fn l_p2_8_9_10_wave_scrub_curator_deny_dash_model_mcp_args_and_limit_zero() {
    let repo = common::TempGitRepo::new("l-p2-8910");
    let mock_bin = common::mock_worker_bin();
    let raw_gh = ["gh", "p_1234567890abcdefghij1234567890abcdef"].concat();

    let out = cli_run(&[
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
        "--wave-id",
        &format!("wave-{raw_gh}"),
        "--prompt",
        "MODE:OK",
        "--project-root",
        &repo.root.display().to_string(),
        "--json",
    ]);
    assert_eq!(out.exit_code, 0, "out={}", out.stdout);
    let ledger = RunLedger::for_project(&repo.root);
    let disk = fs::read_to_string(&ledger.runs_file).expect("read runs.jsonl");
    assert!(!disk.contains(&raw_gh), "runs.jsonl leaked wave_id secret");
    assert!(disk.contains("[REDACTED:github_token]"), "disk={disk}");

    let env = PermissionEnvelope::build(
        EnvelopePreset::ReadWrite,
        "agy",
        Some("curator"),
        2,
        vec!["README.txt".into()],
    )
    .expect("build curator");
    let rendered = env.to_settings_json();
    let deny: Vec<&str> = rendered
        .get("permissions")
        .and_then(|p| p.get("deny"))
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    for tool in [
        "invoke_subagent",
        "dispatch_subagent",
        "swarm",
        "run_workflow",
    ] {
        assert!(
            deny.contains(&tool),
            "curator deny missing '{tool}': {deny:?}"
        );
    }

    assert!(matches!(
        StratifiedRouter::validate_explicit_model_id("--allow-all-low-1"),
        Err(RoutingError::AmbiguousModelId(_))
    ));
    let dash_out = cli_run(&[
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
        "--allow-all-low-1",
        "--prompt",
        "MODE:OK",
        "--project-root",
        &repo.root.display().to_string(),
        "--json",
    ]);
    assert_eq!(dash_out.exit_code, 1, "leading-dash model must fail closed");

    let mcp_bin = env!("CARGO_BIN_EXE_legatus-mcp");
    for bad_arg in ["--bogus", "bogus-subcmd"] {
        let start = Instant::now();
        let child = Command::new(mcp_bin)
            .arg(bad_arg)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn legatus-mcp");
        let res = child.wait_with_output().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "legatus-mcp {bad_arg} hung"
        );
        assert_eq!(res.status.code(), Some(2));
    }

    let _ = RunRecord::new_run_id();
    let lim0 = cli_run(&[
        "runs",
        "--limit",
        "0",
        "--project-root",
        &repo.root.display().to_string(),
        "--json",
    ]);
    assert_eq!(lim0.exit_code, 0);
    let lj = JsonValue::parse(lim0.stdout.trim()).expect("json");
    assert_eq!(
        lj.get("runs").and_then(JsonValue::as_array).map(<[_]>::len),
        Some(0),
        "runs --limit 0 must return empty array: {}",
        lim0.stdout
    );

    let mcp = LegatusMcpHandler::with_env_snapshot(vec![]);
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(2)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str("legatus_status".into())),
                (
                    "arguments",
                    JsonValue::object(vec![
                        (
                            "project_root",
                            JsonValue::Str(repo.root.display().to_string()),
                        ),
                        ("limit", JsonValue::Int(0)),
                    ]),
                ),
            ]),
        ),
    ])
    .to_json_string();
    let resp = handle_jsonrpc_line(&mcp, Access::ReadWrite, &req).unwrap();
    assert!(
        resp.contains("\\\"runs\\\":[]"),
        "MCP limit=0 must return empty runs: {resp}"
    );
}
