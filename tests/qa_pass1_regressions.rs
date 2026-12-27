//! Pass #1 Adversarial QA regression tests (`L1`, `L2`, `L3`, `L6`, `L7a`, `L8`).
//!
//! Verifies sub-agent env injection blocking `legatus-mcp` re-entry, joint
//! Lethal Trifecta + wildcard + colon-tool validation, Windows process-tree kill
//! with 0 orphan descendants, checked `Instant` + out-of-range tier refusal,
//! `gpt-5-nano`/`gpt-5-mini` Leaf ranking, and zero-timeout fail-closed behavior.

mod common;

use std::env;
use std::fs;
use std::process::{Command, Stdio};

use legatus::cli::CliRunner;
use legatus::envelope::{EnvelopeError, EnvelopePreset, PermissionEnvelope};
use legatus::routing::{
    HostKind, ModelRank, Role, RoutingError, RoutingRequest, StratifiedRouter, Tier,
};
use legatus::sandbox::{SandboxError, SandboxedRunner};
use legatus::velum::crypto::id_hex;
use legatus::velum::json::JsonValue;

fn cli_run(args: &[&str]) -> legatus::cli::CliOutcome {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    CliRunner.run(&owned)
}

#[test]
fn l1_worker_env_injects_subagent_markers_and_blocks_legatus_mcp_reentry() {
    let repo = common::TempGitRepo::new("l1-subagent-env");
    let mock_bin = common::mock_worker_bin();
    let mcp_bin = env!("CARGO_BIN_EXE_legatus-mcp");

    assert!(matches!(
        SandboxedRunner::build_scrubbed_env(&repo.root, &repo.root, Some("LEGATUS_SUBAGENT")),
        Err(SandboxError::PolicyRefused(_))
    ));
    let scrubbed = SandboxedRunner::build_scrubbed_env(&repo.root, &repo.root, None).unwrap();
    assert!(scrubbed
        .iter()
        .any(|(k, v)| k == "LEGATUS_SUBAGENT" && v == "1"));

    let report_path = env::temp_dir().join(format!("legatus-l1-env-{}.txt", id_hex(6)));
    let out_env = cli_run(&[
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
        &format!("MODE:DUMP_REPORT:{}", report_path.display()),
        "--project-root",
        &repo.root.display().to_string(),
        "--sandbox",
        "policy",
        "--json",
    ]);
    assert_eq!(out_env.exit_code, 0, "out={}", out_env.stdout);
    let report = fs::read_to_string(&report_path).expect("read L1 env report");
    let _ = fs::remove_file(&report_path);
    assert!(report.contains("ENV:LEGATUS_SUBAGENT=1"));
    assert!(report.contains("ENV:LEGATUS_RUN_ID=leg-"));
    assert!(report.contains("ENV:LEGATUS_TIER=2"));
    assert!(report.contains("ENV:LEGATUS_ROLE=forager"));

    let mcp_out_path = env::temp_dir().join(format!("legatus-l1-mcp-{}.txt", id_hex(6)));
    let out_mcp = cli_run(&[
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
        &format!("MODE:CALL_MCP:{mcp_bin}|{}", mcp_out_path.display()),
        "--project-root",
        &repo.root.display().to_string(),
        "--sandbox",
        "policy",
        "--json",
    ]);
    assert_eq!(out_mcp.exit_code, 0, "out={}", out_mcp.stdout);
    let mcp_resp = fs::read_to_string(&mcp_out_path).expect("read worker mcp response");
    let _ = fs::remove_file(&mcp_out_path);
    assert!(
        mcp_resp.contains("lead_only_refused") && mcp_resp.contains("\"isError\":true"),
        "worker calling legatus-mcp MUST receive lead_only_refused, got: {mcp_resp}"
    );
}

#[test]
fn l2_validate_json_blocks_wildcards_colon_tools_and_cross_field_trifecta_splits() {
    let repo = common::TempGitRepo::new("l2-trifecta");
    let payloads = [
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","*"]}}"#,
        r#"{"permissions":{"allow":["*"]}}"#,
        r#"{"capabilities":{"web_fetch":true,"local_read":false,"local_write":false,"shell_exec":"deny","mcp_bridges":"deny"},"permissions":{"allow":["Read","Bash"]}}"#,
        r#"{"capabilities":{"web_fetch":false,"local_read":true,"shell_exec":"scoped"},"permissions":{"allow":["WebFetch"]}}"#,
        r#"{"permissions":{"allow":["WebFetch","Bash:*"]}}"#,
        r#"{"permissions":{"allow":["WebFetch:*","Read:*"]}}"#,
        r#"{"capabilities":{"web_fetch":true},"mcp":{"enabled":true}}"#,
        r#"{"permissions":{"allow":["mcp__*"]}}"#,
    ];

    for (idx, payload) in payloads.iter().enumerate() {
        assert!(
            matches!(
                PermissionEnvelope::validate_json(payload),
                Err(EnvelopeError::LethalTrifectaViolation(_))
            ),
            "payload #{idx} MUST fail LethalTrifectaViolation: {payload}"
        );
        let file = repo.root.join(format!("bad-env-{idx}.json"));
        fs::write(&file, payload).expect("write payload");
        let out = cli_run(&[
            "envelope",
            "validate",
            "--file",
            &file.display().to_string(),
            "--json",
        ]);
        assert_eq!(out.exit_code, 1, "payload #{idx} out={}", out.stdout);
        assert!(out.stdout.contains("policy_refused"));
    }

    assert!(matches!(
        PermissionEnvelope::build(EnvelopePreset::ReadOnly, "agy", None, 3, vec![]),
        Err(EnvelopeError::InvalidTier(3))
    ));
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .stdin(Stdio::null())
            .output()
            .expect("tasklist");
        String::from_utf8_lossy(&out.stdout).contains(&pid.to_string())
    }
    #[cfg(unix)]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

#[test]
fn l3_watchdog_timeout_kills_child_and_grandchild_tree_without_orphans() {
    let repo = common::TempGitRepo::new("l3-grandchild");
    let mock_bin = common::mock_worker_bin();
    let mid_file = env::temp_dir().join(format!("legatus-l3-mid-{}.pid", id_hex(6)));
    let gc_file = env::temp_dir().join(format!("legatus-l3-gc-{}.pid", id_hex(6)));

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
        "--prompt",
        &format!(
            "MODE:SPAWN_GRANDCHILD_HANG:{}|{}",
            mid_file.display(),
            gc_file.display()
        ),
        "--timeout-secs",
        "1",
        "--project-root",
        &repo.root.display().to_string(),
        "--sandbox",
        "policy",
        "--json",
    ]);

    assert_eq!(out.exit_code, 1);
    let json = JsonValue::parse(out.stdout.trim()).expect("json");
    assert_eq!(
        json.get("status").and_then(JsonValue::as_str),
        Some("timeout")
    );
    std::thread::sleep(std::time::Duration::from_millis(200));

    let mid_pid: u32 = fs::read_to_string(&mid_file)
        .expect("mid pid")
        .trim()
        .parse()
        .unwrap();
    let gc_pid: u32 = fs::read_to_string(&gc_file)
        .expect("gc pid")
        .trim()
        .parse()
        .unwrap();
    let _ = fs::remove_file(&mid_file);
    let _ = fs::remove_file(&gc_file);

    assert!(!is_pid_alive(mid_pid), "mid child {mid_pid} leaked");
    assert!(!is_pid_alive(gc_pid), "grandchild {gc_pid} leaked");
}

#[test]
fn l6_and_l8_extreme_timeout_tier_wrap_and_zero_timeout_fail_closed() {
    let repo = common::TempGitRepo::new("l6-l8");
    let mock_bin = common::mock_worker_bin();
    let root_s = repo.root.display().to_string();
    let bin_s = mock_bin.display().to_string();
    let umax = u64::MAX.to_string();

    let max_out = cli_run(&[
        "run",
        "--host",
        "agy",
        "--host-bin",
        &bin_s,
        "--role",
        "forager",
        "--envelope",
        "readonly",
        "--model",
        "gemini-helium-low-2026",
        "--prompt",
        "MODE:OK",
        "--timeout-secs",
        &umax,
        "--notification-timeout-secs",
        &umax,
        "--project-root",
        &root_s,
        "--json",
    ]);
    assert_eq!(max_out.exit_code, 0, "u64::MAX failed: {}", max_out.stdout);

    let wrap_run = cli_run(&[
        "run",
        "--caller-tier",
        "256",
        "--host",
        "claude",
        "--host-bin",
        &bin_s,
        "--role",
        "writer",
        "--envelope",
        "readwrite",
        "--write-set",
        "README.txt",
        "--model",
        "claude-sonnet-4-5",
        "--prompt",
        "MODE:OK",
        "--project-root",
        &root_s,
        "--json",
    ]);
    assert_eq!(wrap_run.exit_code, 2);
    assert!(wrap_run.stderr.contains("--caller-tier"));

    let wrap_env = cli_run(&[
        "envelope",
        "render",
        "--envelope",
        "readonly",
        "--tier",
        "257",
    ]);
    assert_eq!(wrap_env.exit_code, 2);
    assert!(wrap_env.stderr.contains("--tier"));

    let zero_out = cli_run(&[
        "run",
        "--host",
        "agy",
        "--host-bin",
        &bin_s,
        "--role",
        "forager",
        "--envelope",
        "readonly",
        "--model",
        "gemini-helium-low-2026",
        "--prompt",
        "MODE:OK",
        "--timeout-secs",
        "0",
        "--project-root",
        &root_s,
        "--json",
    ]);
    assert_eq!(zero_out.exit_code, 1);
    assert!(zero_out.stdout.contains("policy_refused"));
    assert!(zero_out.stdout.contains("timeout_secs == 0"));
}

#[test]
fn l7_gpt5_nano_and_mini_rank_as_leaf_enforcing_critic_ge_producer() {
    for leaf_model in [
        "gpt-5-nano-2026",
        "gpt-5-mini-2026",
        "gpt-5-haiku-2026",
        "gpt-5-low-2026",
    ] {
        assert_eq!(
            StratifiedRouter::validate_explicit_model_id(leaf_model),
            Ok(ModelRank::Leaf),
            "'{leaf_model}' MUST rank as Leaf"
        );
    }
    assert_eq!(
        StratifiedRouter::validate_explicit_model_id("gpt-5-2026"),
        Ok(ModelRank::HighFrontier)
    );

    let res = StratifiedRouter::default().route(&RoutingRequest {
        caller_tier: Tier::Tier0,
        requested_host: HostKind::Agy,
        fallback_host: None,
        fallback_model: None,
        role: Role::Critic,
        envelope: EnvelopePreset::VerifyRo,
        model: "gpt-5-nano-2026".into(),
        producer_tier: Some("opus".into()),
        write_set: vec![],
        stage4_preflight: false,
        project_root: None,
        detached_head_override: None,
        uncommitted_diff_override: None,
    });
    assert!(matches!(res, Err(RoutingError::CriticBelowProducer { .. })));
}

#[test]
fn mr1_23_lethal_trifecta_blocks_all_agy_and_generic_host_tools() {
    let repo = common::TempGitRepo::new("mr1-23-trifecta");
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    // Exact 4 required payloads from MR1-23 (including top-level `allow` and nested `permissions.allow`).
    let required_cases = [
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","run_command"]}}"#,
        r#"{"allow":["read_file","search_web"]}"#,
        r#"{"allow":["WebFetch","mcp_mem-harness_adsertio_view"]}"#,
        r#"{"allow":["WebFetch","invoke_subagent"]}"#,
    ];
    for (idx, payload) in required_cases.iter().enumerate() {
        assert!(
            matches!(
                PermissionEnvelope::validate_json(payload),
                Err(EnvelopeError::LethalTrifectaViolation(_))
            ),
            "MR1-23 required case #{idx} must fail LethalTrifectaViolation: {payload}"
        );
        let file = repo.root.join(format!("mr1-23-req-{idx}.json"));
        fs::write(&file, payload).expect("write payload");
        let out = Command::new(legatus_bin)
            .args([
                "envelope",
                "validate",
                "--file",
                &file.display().to_string(),
                "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("spawn legatus envelope validate");
        assert_eq!(out.status.code(), Some(1), "case #{idx} must exit 1");
        let stdout = String::from_utf8_lossy(&out.stdout);
        let j = JsonValue::parse(stdout.trim()).expect("valid JSON error payload");
        assert_eq!(j.get("valid").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(
            j.get("lethal_trifecta_safe").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert_eq!(
            j.get("status").and_then(JsonValue::as_str),
            Some("policy_refused")
        );
    }

    // Exhaustive coverage across every AGY & generic private/exec/delegation/MCP tool paired with web.
    let host_tools = [
        "read_file",
        "write_file",
        "edit_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "find_by_name",
        "grep_search",
        "list_dir",
        "replace_file_content",
        "multi_replace_file_content",
        "write_to_file",
        "read_resource",
        "list_resources",
        "run_command",
        "send_command_input",
        "command_status",
        "powershell",
        "powershell.exe",
        "pwsh",
        "cmd",
        "cmd.exe",
        "sh",
        "bash",
        "exec",
        "shell",
        "terminal",
        "invoke_subagent",
        "define_subagent",
        "manage_subagents",
        "dispatch_subagent",
        "send_message",
        "swarm",
        "run_workflow",
        "call_mcp_tool",
        "mcp_mem-harness_adsertio_view",
        "mcp__github__list_issues",
        "default_api:run_command",
    ];
    for tool in host_tools {
        let p_nested = format!(r#"{{"permissions":{{"allow":["search_web","{tool}"]}}}}"#);
        let p_flat = format!(r#"{{"allow":["WebFetch","{tool}"]}}"#);
        for payload in [p_nested, p_flat] {
            assert!(
                matches!(
                    PermissionEnvelope::validate_json(&payload),
                    Err(EnvelopeError::LethalTrifectaViolation(_))
                ),
                "host tool '{tool}' with web MUST fail LethalTrifectaViolation: {payload}"
            );
        }
    }

    // Exhaustive coverage across every untrusted web / external network tool paired with local access.
    for web_tool in [
        "search_web",
        "read_url_content",
        "browser_subagent",
        "open_browser_url",
        "fetch",
        "http",
        "curl",
        "default_api:search_web",
    ] {
        let payload = format!(r#"{{"allow":["{web_tool}","read_file"]}}"#);
        assert!(
            matches!(
                PermissionEnvelope::validate_json(&payload),
                Err(EnvelopeError::LethalTrifectaViolation(_))
            ),
            "web tool '{web_tool}' with read_file MUST fail LethalTrifectaViolation"
        );
    }

    // Wildcard single-underscore `mcp_*` and top-level bypass defaultMode must also fail.
    assert!(matches!(
        PermissionEnvelope::validate_json(r#"{"allow":["mcp_*"]}"#),
        Err(EnvelopeError::LethalTrifectaViolation(_))
    ));
    assert!(matches!(
        PermissionEnvelope::validate_json(r#"{"defaultMode":"bypassPermissions"}"#),
        Err(EnvelopeError::BannedFlag(_))
    ));

    // Clean pure-web AGY envelope and pure-local AGY envelope remain valid (no false positives).
    let web_only = PermissionEnvelope::validate_json(
        r#"{"envelope":"web-ro","permissions":{"allow":["search_web","read_url_content"]}}"#,
    )
    .expect("pure AGY web-ro must pass");
    assert!(web_only.valid && web_only.lethal_trifecta_safe);

    let local_only = PermissionEnvelope::validate_json(
        r#"{"permissions":{"allow":["read_file","edit_file","run_command"]}}"#,
    )
    .expect("pure local AGY envelope without web must pass");
    assert!(local_only.valid && local_only.lethal_trifecta_safe);
}
