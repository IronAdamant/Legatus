//! Integration tests for Lethal-Trifecta permission envelopes, banned bypass flags,
//! stratified 3-tier acyclic routing, `Critic >= Producer`, `forager != thinker`,
//! detached-`HEAD` guardrails, SSRF loopback pinning, and local-model failover.

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

use legatus::cli::CliRunner;
use legatus::envelope::{EnvelopeError, EnvelopePreset, PermissionEnvelope};
use legatus::routing::{
    HostKind, LocalModelProbe, LocalProbeOutcome, Role, RoutingError, RoutingRequest,
    StratifiedRouter, Tier,
};
use legatus::velum::http::{HttpResponse, HttpServer, ServerConfig};
use legatus::velum::json::JsonValue;

#[test]
fn web_ro_envelope_hard_denies_local_read_write_shell_and_mcp() {
    let env = PermissionEnvelope::build(EnvelopePreset::WebRo, "agy", Some("forager"), 2, vec![])
        .expect("build web-ro");
    assert!(!env.local_read);
    assert!(!env.local_write);
    assert_eq!(env.shell_exec, "deny");
    assert!(env.web_fetch);
    assert_eq!(env.mcp_bridges, "deny");
    assert_eq!(env.subagent_spawn, "deny");

    let json = env.to_settings_json();
    let deny = json
        .get("permissions")
        .and_then(|p| p.get("deny"))
        .and_then(JsonValue::as_array)
        .expect("deny array");
    let deny_strs: Vec<&str> = deny.iter().filter_map(JsonValue::as_str).collect();
    for must_deny in [
        "Read",
        "Write",
        "Edit",
        "Bash",
        "Shell",
        "Exec",
        "MCP",
        "mcp__*",
        "legatus_*",
    ] {
        assert!(
            deny_strs.contains(&must_deny),
            "web-ro must hard-deny '{must_deny}'"
        );
    }

    let valid = PermissionEnvelope::validate_json(&json.to_json_string()).expect("validate web-ro");
    assert!(valid.valid && valid.lethal_trifecta_safe && valid.banned_flags_clean);

    // Tampered web-ro with local_read=true or shell_exec="scoped" MUST fail Lethal Trifecta audit.
    let bad_trifecta = r#"{
        "envelope": "web-ro",
        "capabilities": {
            "local_read": true,
            "local_write": false,
            "shell_exec": "deny",
            "web_fetch": true,
            "mcp_bridges": "deny"
        }
    }"#;
    assert!(matches!(
        PermissionEnvelope::validate_json(bad_trifecta),
        Err(EnvelopeError::LethalTrifectaViolation(_))
    ));

    // Sub-agent envelope exposing lead-only legatus_* MUST be refused.
    let bad_lead = r#"{"permissions":{"allow":["Read","legatus_dispatch"]}}"#;
    assert!(matches!(
        PermissionEnvelope::validate_json(bad_lead),
        Err(EnvelopeError::LethalTrifectaViolation(_))
    ));

    // Capabilities-omitted permissions.allow Lethal Trifecta MUST be refused (labeled & unlabeled).
    for bad_allow in [
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","Read","Bash","mcp__github"]}}"#,
        r#"{"permissions":{"allow":["WebFetch","Read","Bash"]}}"#,
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","Bash(ls)"]}}"#,
    ] {
        assert!(
            matches!(
                PermissionEnvelope::validate_json(bad_allow),
                Err(EnvelopeError::LethalTrifectaViolation(_))
            ),
            "must reject Lethal Trifecta permissions.allow: {bad_allow}"
        );
    }
    assert!(PermissionEnvelope::validate_json(
        r#"{"envelope":"web-ro","permissions":{"allow":["WebFetch","WebSearch"]}}"#
    )
    .is_ok());
}

#[test]
fn role_envelope_compatibility_and_write_set_enforced() {
    assert!(matches!(
        PermissionEnvelope::build(
            EnvelopePreset::ReadWrite,
            "agy",
            Some("forager"),
            2,
            vec!["src/a.rs".into()]
        ),
        Err(EnvelopeError::IncompatibleRole { .. })
    ));
    assert!(matches!(
        PermissionEnvelope::build(EnvelopePreset::WebRo, "agy", Some("writer"), 1, vec![]),
        Err(EnvelopeError::IncompatibleRole { .. })
    ));
    assert!(matches!(
        PermissionEnvelope::build(EnvelopePreset::ReadWrite, "agy", Some("writer"), 1, vec![]),
        Err(EnvelopeError::InvalidWriteSet(_))
    ));
    assert!(matches!(
        PermissionEnvelope::build(
            EnvelopePreset::ReadWrite,
            "agy",
            Some("writer"),
            1,
            vec!["../escape.rs".into()]
        ),
        Err(EnvelopeError::InvalidWriteSet(_))
    ));
    assert!(PermissionEnvelope::build(
        EnvelopePreset::ReadWrite,
        "claude",
        Some("writer"),
        1,
        vec!["src/routing.rs".into()]
    )
    .is_ok());
}

#[test]
fn banned_bypass_flags_hard_refused_in_api_settings_and_cli() {
    for bad_args in [
        vec!["--dangerously-skip-permissions".to_string()],
        vec!["--mode".to_string(), "auto".to_string()],
        vec!["--mode=auto".to_string()],
        vec!["--print-timeout".to_string(), "60".to_string()],
        vec!["--print-timeout=60".to_string()],
    ] {
        assert!(
            matches!(
                PermissionEnvelope::check_argv_banned(&bad_args),
                Err(EnvelopeError::BannedFlag(_))
            ),
            "expected banned flag error for {bad_args:?}"
        );
        let mut cli_args = vec!["run".to_string()];
        cli_args.extend(bad_args.clone());
        let out = CliRunner.run(&cli_args);
        assert_eq!(
            out.exit_code, 1,
            "CLI must exit 1 on banned flag {bad_args:?}"
        );
        assert!(out.stdout.contains("policy_refused"));
    }

    let bad_settings = r#"{"permissions":{"defaultMode":"bypassPermissions"}}"#;
    assert!(matches!(
        PermissionEnvelope::validate_json(bad_settings),
        Err(EnvelopeError::BannedFlag(_))
    ));
}

#[test]
fn explicit_model_ids_acyclic_tiers_forager_thinker_and_critic_parity() {
    for alias in [
        "", "default", "auto", "latest", "fast", "smart", "opus", "sonnet", "nemotron",
    ] {
        assert!(
            matches!(
                StratifiedRouter::validate_explicit_model_id(alias),
                Err(RoutingError::AmbiguousModelId(_))
            ),
            "alias '{alias}' must be refused"
        );
    }
    assert!(StratifiedRouter::validate_explicit_model_id("gemini-helium-low-2026").is_ok());
    assert!(StratifiedRouter::validate_explicit_model_id("claude-opus-4-6").is_ok());
    assert!(StratifiedRouter::validate_explicit_model_id("nemotron-3-nano-30b").is_ok());

    let router = StratifiedRouter::default();
    let mk_req =
        |caller_tier, host, role, envelope, model: &str, producer: Option<&str>| RoutingRequest {
            caller_tier,
            requested_host: host,
            fallback_host: None,
            fallback_model: None,
            role,
            envelope,
            model: model.into(),
            producer_tier: producer.map(str::to_string),
            write_set: if envelope == EnvelopePreset::ReadWrite {
                vec!["src/lib.rs".into()]
            } else {
                vec![]
            },
            stage4_preflight: false,
            project_root: None,
            detached_head_override: None,
            uncommitted_diff_override: None,
        };

    // Tier 2 leaf holds ZERO spawn capability.
    assert!(matches!(
        router.route(&mk_req(
            Tier::Tier2,
            HostKind::Agy,
            Role::Forager,
            EnvelopePreset::WebRo,
            "gemini-helium-low-2026",
            None
        )),
        Err(RoutingError::AcyclicViolation(_))
    ));

    // Tier 1 specialist may delegate read-only Tier 2 forager, NEVER another Tier 1 writer.
    assert!(router
        .route(&mk_req(
            Tier::Tier1,
            HostKind::Agy,
            Role::Forager,
            EnvelopePreset::ReadOnly,
            "gemini-helium-low-2026",
            None
        ))
        .is_ok());
    assert!(matches!(
        router.route(&mk_req(
            Tier::Tier1,
            HostKind::Agy,
            Role::Writer,
            EnvelopePreset::ReadWrite,
            "neon-high-2026",
            None
        )),
        Err(RoutingError::AcyclicViolation(_))
    ));

    // forager != thinker: refuse ALL Tier 1 frontier thinkers (StandardFrontier & HighFrontier),
    // while accepting Leaf models.
    for thinker in [
        "claude-opus-4-6",
        "claude-sonnet-4-6",
        "neon-medium-2026",
        "helium-xhigh-2026",
    ] {
        assert!(
            matches!(
                router.route(&mk_req(
                    Tier::Tier0,
                    HostKind::Claude,
                    Role::Forager,
                    EnvelopePreset::ReadOnly,
                    thinker,
                    None
                )),
                Err(RoutingError::ForagerThinkerViolation(_))
            ),
            "forager must refuse frontier thinker '{thinker}'"
        );
    }
    for leaf in ["gemini-helium-low-2026", "claude-haiku-4-5"] {
        assert!(
            router
                .route(&mk_req(
                    Tier::Tier0,
                    HostKind::Agy,
                    Role::Forager,
                    EnvelopePreset::ReadOnly,
                    leaf,
                    None
                ))
                .is_ok(),
            "forager must accept leaf model '{leaf}'"
        );
    }

    // Critic >= Producer parity (including helium-xhigh ranked HighFrontier).
    assert!(matches!(
        router.route(&mk_req(
            Tier::Tier0,
            HostKind::Agy,
            Role::Critic,
            EnvelopePreset::VerifyRo,
            "gemini-helium-low-2026",
            Some("neon-high-2026")
        )),
        Err(RoutingError::CriticBelowProducer { .. })
    ));
    assert!(matches!(
        router.route(&mk_req(
            Tier::Tier0,
            HostKind::Agy,
            Role::Critic,
            EnvelopePreset::VerifyRo,
            "neon-medium-2026",
            Some("helium-xhigh-2026")
        )),
        Err(RoutingError::CriticBelowProducer { .. })
    ));
    assert!(router
        .route(&mk_req(
            Tier::Tier0,
            HostKind::Agy,
            Role::Critic,
            EnvelopePreset::VerifyRo,
            "helium-xhigh-2026",
            Some("neon-high-2026")
        ))
        .is_ok());
    assert!(router
        .route(&mk_req(
            Tier::Tier0,
            HostKind::Claude,
            Role::Critic,
            EnvelopePreset::VerifyRo,
            "claude-opus-4-6",
            Some("neon-high-2026")
        ))
        .is_ok());
}

#[test]
fn detached_head_local_model_guardrails_refuse_curator_and_stage4_preflight() {
    let repo = common::TempGitRepo::new("detached-guard");
    repo.detach_head();
    let router = StratifiedRouter::new("http://127.0.0.1:9/v1/models", 200);

    let curator_err = router.route(&RoutingRequest {
        caller_tier: Tier::Tier0,
        requested_host: HostKind::Local,
        fallback_host: Some(HostKind::Agy),
        fallback_model: Some("gemini-helium-low-2026".into()),
        role: Role::Curator,
        envelope: EnvelopePreset::ReadWrite,
        model: "nemotron-3-nano-30b".into(),
        producer_tier: None,
        write_set: vec!["README.txt".into()],
        stage4_preflight: false,
        project_root: Some(repo.root.clone()),
        detached_head_override: None,
        uncommitted_diff_override: None,
    });
    assert!(matches!(
        curator_err,
        Err(RoutingError::DetachedHeadGuardrail(_))
    ));

    let stage4_err = router.route(&RoutingRequest {
        caller_tier: Tier::Tier0,
        requested_host: HostKind::Local,
        fallback_host: Some(HostKind::Agy),
        fallback_model: Some("gemini-helium-low-2026".into()),
        role: Role::Tester,
        envelope: EnvelopePreset::VerifyRo,
        model: "nemotron-3-nano-30b".into(),
        producer_tier: None,
        write_set: vec![],
        stage4_preflight: true,
        project_root: Some(repo.root.clone()),
        detached_head_override: Some(false),
        uncommitted_diff_override: Some(true),
    });
    assert!(matches!(
        stage4_err,
        Err(RoutingError::DetachedHeadGuardrail(_))
    ));
}

#[test]
fn local_model_ssrf_blocks_metadata_creds_and_non_loopback() {
    for bad in [
        "http://169.254.169.254/latest/meta-data/",
        "http://user:pass@127.0.0.1:11434/v1/models",
        "http://93.184.216.34:11434/v1/models",
        "file:///etc/passwd",
        "http://b\u{00fc}cher.test:11434/v1/models",
    ] {
        assert!(
            matches!(
                LocalModelProbe::probe(bad, 200),
                LocalProbeOutcome::SsrfBlocked(_)
            ),
            "SSRF check must block '{bad}'"
        );
    }
}

fn cli_run(args: &[&str]) -> legatus::cli::CliOutcome {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    CliRunner.run(&owned)
}

fn spawn_mock_http(status: u16) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let server = HttpServer::bind(ServerConfig::default()).expect("bind mock local server");
    let addr = server.local_addr().expect("local addr");
    let shutdown = Arc::new(AtomicBool::new(false));
    let sh_clone = Arc::clone(&shutdown);
    let handle = thread::spawn(move || {
        let handler = Arc::new(move |_req: &legatus::velum::http::HttpRequest, _auth| {
            if status == 200 {
                HttpResponse::json(
                    200,
                    &JsonValue::object(vec![("status", JsonValue::Str("ready".into()))]),
                )
            } else {
                HttpResponse::error_json(status, "NEMOTRON_UNAVAILABLE", "local GPU offline")
            }
        });
        let _ = server.serve(sh_clone, handler);
    });
    (format!("http://{addr}/v1/models"), shutdown, handle)
}

#[test]
fn local_model_unavailable_fails_over_to_cloud_tier_with_structured_log() {
    let repo = common::TempGitRepo::new("failover");
    let mock_bin = common::mock_worker_bin().display().to_string();
    let root_s = repo.root.display().to_string();
    let (local_url, shutdown, handle) = spawn_mock_http(503);

    let out = cli_run(&[
        "run",
        "--host",
        "local",
        "--local-url",
        &local_url,
        "--wait-ms",
        "1000",
        "--fallback-host",
        "agy",
        "--fallback-model",
        "gemini-helium-low-2026",
        "--fallback-bin",
        &mock_bin,
        "--role",
        "tester",
        "--envelope",
        "verify-ro",
        "--model",
        "nemotron-3-nano-30b",
        "--prompt",
        "MODE:OK",
        "--project-root",
        &root_s,
        "--json",
    ]);
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();

    assert_eq!(out.exit_code, 0, "out={} err={}", out.stdout, out.stderr);
    let p = JsonValue::parse(out.stdout.trim()).expect("dispatch JSON");
    let s = |k| p.get(k).and_then(JsonValue::as_str);
    assert_eq!(s("requested_host"), Some("local"));
    assert_eq!(s("effective_host"), Some("agy"));
    assert_eq!(s("effective_model"), Some("gemini-helium-low-2026"));
    assert_eq!(
        p.get("fallback_triggered").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(s("fallback_reason"), Some("NEMOTRON_UNAVAILABLE"));
    assert_eq!(s("status"), Some("ok"));
}

#[test]
fn local_model_healthy_runs_locally_and_cli_envelope_render_validate_roundtrip() {
    let repo = common::TempGitRepo::new("local-healthy");
    let mock_bin = common::mock_worker_bin().display().to_string();
    let root_s = repo.root.display().to_string();
    let (local_url, shutdown, handle) = spawn_mock_http(200);

    let out = cli_run(&[
        "run",
        "--host",
        "local",
        "--host-bin",
        &mock_bin,
        "--local-url",
        &local_url,
        "--wait-ms",
        "1000",
        "--role",
        "forager",
        "--envelope",
        "web-ro",
        "--model",
        "nemotron-3-nano-30b",
        "--prompt",
        "MODE:OK",
        "--project-root",
        &root_s,
        "--json",
    ]);
    shutdown.store(true, Ordering::Relaxed);
    let _ = handle.join();

    assert_eq!(out.exit_code, 0, "out={} err={}", out.stdout, out.stderr);
    let p = JsonValue::parse(out.stdout.trim()).expect("dispatch json");
    assert_eq!(
        p.get("effective_host").and_then(JsonValue::as_str),
        Some("local")
    );
    assert_eq!(
        p.get("fallback_triggered").and_then(JsonValue::as_bool),
        Some(false)
    );

    let rendered = cli_run(&[
        "envelope",
        "render",
        "--envelope",
        "web-ro",
        "--host",
        "agy",
        "--role",
        "forager",
        "--json",
    ]);
    assert_eq!(rendered.exit_code, 0);
    let sf = repo.root.join("rendered-web-ro.json");
    std::fs::write(&sf, &rendered.stdout).expect("write rendered settings");
    let validated = cli_run(&[
        "envelope",
        "validate",
        "--file",
        &sf.display().to_string(),
        "--json",
    ]);
    assert_eq!(validated.exit_code, 0, "stdout={}", validated.stdout);
    assert!(validated.stdout.contains("\"valid\":true"));
}
