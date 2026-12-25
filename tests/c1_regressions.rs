//! Combined Suite #1 regression tests for Legatus (`C1-E2E-6`, `C1-CB-4`, `C1-RT-4`).
//!
//! Covers: `LEGATUS_DIR` precedence & `PathGuard` enforcement across `run`/`ready`/`runs`/MCP,
//! `Mem-Harness` Role Kernel aliases (`scout|builder|runner|steward`), and `C1-RT-4`
//! `GIT_*` scrubbing + `-c core.fsmonitor=false` + trusted OS `git.exe`.

mod common;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use legatus::envelope::{EnvelopeError, EnvelopePreset, PermissionEnvelope};
use legatus::git_exec::GitExec;
use legatus::routing::{HostKind, Role, RoutingError, RoutingRequest, StratifiedRouter, Tier};
use legatus::velum::json::JsonValue;

const CLEAR_ENVS: &[&str] = &[
    "LEGATUS_DIR",
    "LEGATUS_RUNS_FILE",
    "VIGIL_GROUPS_FILE",
    "LEGATUS_SUBAGENT",
    "MEM_HARNESS_SUBAGENT",
    "LEGATUS_ROLE",
    "AGENT_ROLE",
];

fn legatus_cmd(envs: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_legatus"));
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in CLEAR_ENVS {
        cmd.env_remove(k);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn legatus")
}

fn run_ready(envs: &[(&str, &str)], root: &str) -> Output {
    legatus_cmd(
        envs,
        &[
            "ready",
            "--project-root",
            root,
            "--local-url",
            "http://127.0.0.1:9/v1/models",
            "--wait-ms",
            "1500",
            "--json",
        ],
    )
}

fn run_worker(
    envs: &[(&str, &str)],
    mock_bin: &str,
    root: &str,
    role: &str,
    envelope: &str,
    model: &str,
    extra: &[&str],
) -> Output {
    let mut args = vec![
        "run",
        "--host",
        "agy",
        "--host-bin",
        mock_bin,
        "--role",
        role,
        "--envelope",
        envelope,
        "--model",
        model,
        "--prompt",
        "MODE:OK",
        "--project-root",
        root,
        "--json",
    ];
    args.extend_from_slice(extra);
    legatus_cmd(envs, &args)
}

fn mcp_call_bin(envs: &[(&str, &str)], tool: &str, args: JsonValue) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_legatus-mcp"));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for k in CLEAR_ENVS {
        cmd.env_remove(k);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn legatus-mcp");
    let req = JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(1)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str(tool.into())),
                ("arguments", args),
            ]),
        ),
    ])
    .to_json_string();
    writeln!(child.stdin.take().unwrap(), "{req}").expect("write mcp req");
    let out = child.wait_with_output().expect("wait legatus-mcp");
    assert!(out.status.success(), "legatus-mcp failed: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn create_dir_link(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.display().to_string(),
                &target.display().to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

#[test]
fn c1_cb_4_and_e2e_6_legatus_dir_precedence_and_ready_status() {
    let repo = common::TempGitRepo::new("c1-legatus-dir");
    let mock_bin = common::mock_worker_bin().display().to_string();
    let root_s = repo.root.display().to_string();
    let ext_dir = repo.root.parent().unwrap().join(format!(
        "c1-ext-legatus-{}",
        repo.root.file_name().unwrap().to_string_lossy()
    ));
    let _ = fs::remove_dir_all(&ext_dir);
    let ext_s = ext_dir.display().to_string();

    // 1. Absent LEGATUS_DIR -> ready reports UNINDEXED and never creates <repo>/.legatus.
    let r_un = run_ready(&[("LEGATUS_DIR", &ext_s)], &root_s);
    assert_eq!(r_un.status.code(), Some(0));
    let j_un = JsonValue::parse(String::from_utf8_lossy(&r_un.stdout).trim()).unwrap();
    assert_eq!(
        j_un.get("health").and_then(JsonValue::as_str),
        Some("UNINDEXED")
    );
    assert!(!repo.root.join(".legatus").exists());

    // 2. Dispatch with LEGATUS_DIR writes runs.jsonl & vigil-groups.jsonl under LEGATUS_DIR.
    let run_out = run_worker(
        &[("LEGATUS_DIR", &ext_s)],
        &mock_bin,
        &root_s,
        "scout",
        "readonly",
        "gemini-2.5-flash",
        &[],
    );
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "out={} err={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(ext_dir.join("runs.jsonl").is_file());
    assert!(ext_dir.join("vigil-groups.jsonl").is_file());
    assert!(!repo.root.join(".legatus").exists());

    // 3. `ready`, `runs`, and MCP `legatus_status` all read LEGATUS_DIR.
    let r_ok = run_ready(&[("LEGATUS_DIR", &ext_s)], &root_s);
    assert_eq!(r_ok.status.code(), Some(0));
    let j_ok = JsonValue::parse(String::from_utf8_lossy(&r_ok.stdout).trim()).unwrap();
    assert_eq!(
        j_ok.get("health").and_then(JsonValue::as_str),
        Some("READY")
    );
    assert_eq!(j_ok.get("run_count").and_then(JsonValue::as_u64), Some(1));

    let runs_out = legatus_cmd(
        &[("LEGATUS_DIR", &ext_s)],
        &["runs", "--project-root", &root_s, "--json"],
    );
    assert_eq!(runs_out.status.code(), Some(0));
    let j_runs = JsonValue::parse(String::from_utf8_lossy(&runs_out.stdout).trim()).unwrap();
    assert_eq!(
        j_runs.get("total_runs").and_then(JsonValue::as_u64),
        Some(1)
    );

    let mcp_status = mcp_call_bin(
        &[("LEGATUS_DIR", &ext_s)],
        "legatus_status",
        JsonValue::object(vec![("project_root", JsonValue::Str(root_s.clone()))]),
    );
    assert!(mcp_status.contains("\\\"total_runs\\\":1") && mcp_status.contains("\\\"READY\\\""));

    // 4. Explicit LEGATUS_RUNS_FILE / VIGIL_GROUPS_FILE override LEGATUS_DIR.
    let custom_dir = ext_dir.join("override");
    let custom_runs = custom_dir.join("explicit-runs.jsonl");
    let custom_vigil = custom_dir.join("explicit-vigil.jsonl");
    let cr_s = custom_runs.display().to_string();
    let cv_s = custom_vigil.display().to_string();
    let ov_out = run_worker(
        &[
            ("LEGATUS_DIR", &ext_s),
            ("LEGATUS_RUNS_FILE", &cr_s),
            ("VIGIL_GROUPS_FILE", &cv_s),
        ],
        &mock_bin,
        &root_s,
        "forager",
        "readonly",
        "gemini-2.5-flash",
        &[],
    );
    assert_eq!(ov_out.status.code(), Some(0));
    assert!(custom_runs.is_file() && custom_vigil.is_file());
    assert_eq!(
        fs::read_to_string(ext_dir.join("runs.jsonl"))
            .unwrap()
            .lines()
            .count(),
        1
    );

    // 5. Exact C1-CB-4 repro: corrupt runs.jsonl in LEGATUS_DIR -> ready exits 1 (ERROR).
    fs::write(ext_dir.join("runs.jsonl"), "{corrupt-jsonl\n").unwrap();
    let r_bad = run_ready(&[("LEGATUS_DIR", &ext_s)], &root_s);
    assert_eq!(r_bad.status.code(), Some(1));
    let j_bad = JsonValue::parse(String::from_utf8_lossy(&r_bad.stdout).trim()).unwrap();
    assert_eq!(
        j_bad.get("health").and_then(JsonValue::as_str),
        Some("ERROR")
    );
    assert_eq!(j_bad.get("ready").and_then(JsonValue::as_bool), Some(false));

    let mcp_bad = mcp_call_bin(
        &[("LEGATUS_DIR", &ext_s)],
        "legatus_status",
        JsonValue::object(vec![("project_root", JsonValue::Str(root_s))]),
    );
    assert!(mcp_bad.contains("\"isError\":true"));
    let _ = fs::remove_dir_all(&ext_dir);
}

#[test]
fn c1_cb_4_legatus_dir_path_guard_refuses_unsafe_targets() {
    let repo = common::TempGitRepo::new("c1-legatus-dir-guard");
    let mock_bin = common::mock_worker_bin().display().to_string();
    let root_s = repo.root.display().to_string();
    let sig_dir = repo.root.join(".sigillum");
    fs::create_dir_all(&sig_dir).unwrap();
    let junc_sig = repo.root.join("junc_legatus_sig");
    assert!(create_dir_link(&junc_sig, &sig_dir));

    let mut bad_dirs = vec![
        repo.root.join(".git").display().to_string(),
        sig_dir.display().to_string(),
        format!("{}/.sigillum.", repo.root.display()),
        junc_sig.display().to_string(),
        junc_sig.join("nested").display().to_string(),
        "CON".into(),
        "CONIN$".into(),
        r"\\?\CON".into(),
        format!("{}/legatus:ads", repo.root.display()),
    ];
    if cfg!(windows) {
        bad_dirs.push("C:drive_rel_legatus".into());
    }

    for bad in &bad_dirs {
        let t0 = Instant::now();
        let out_run = run_worker(
            &[("LEGATUS_DIR", bad)],
            &mock_bin,
            &root_s,
            "forager",
            "readonly",
            "gemini-2.5-flash",
            &[],
        );
        assert!(t0.elapsed() < Duration::from_secs(5), "hung on {bad}");
        assert_eq!(out_run.status.code(), Some(1), "run allowed {bad}");
        assert!(String::from_utf8_lossy(&out_run.stdout).contains("policy_refused"));

        let out_ready = run_ready(&[("LEGATUS_DIR", bad)], &root_s);
        assert_eq!(out_ready.status.code(), Some(1), "ready allowed {bad}");
        assert!(String::from_utf8_lossy(&out_ready.stdout).contains("\"ERROR\""));
    }
    assert!(!sig_dir.join("runs.jsonl").exists() && !sig_dir.join("nested").exists());
    let _ = fs::remove_dir(&junc_sig).or_else(|_| fs::remove_file(&junc_sig));
}

#[test]
fn c1_e2e_6_mem_harness_role_kernel_aliases_and_existing_taxonomy() {
    let repo = common::TempGitRepo::new("c1-role-aliases");
    let mock_bin = common::mock_worker_bin().display().to_string();
    let root_s = repo.root.display().to_string();

    for (input, expected) in [
        ("writer", Role::Writer),
        ("builder", Role::Writer),
        ("BUILDER", Role::Writer),
        ("analyst", Role::Analyst),
        ("debugger", Role::Debugger),
        ("critic", Role::Critic),
        ("forager", Role::Forager),
        ("scout", Role::Forager),
        ("tester", Role::Tester),
        ("runner", Role::Tester),
        ("curator", Role::Curator),
        ("steward", Role::Curator),
    ] {
        assert_eq!(Role::parse(input), Ok(expected), "role '{input}'");
    }
    assert!(matches!(
        Role::parse("unknown-role"),
        Err(RoutingError::InvalidRole(_))
    ));

    let router = StratifiedRouter::default();
    assert!(matches!(
        router.route(&RoutingRequest {
            caller_tier: Tier::Tier0,
            requested_host: HostKind::Claude,
            fallback_host: None,
            fallback_model: None,
            role: Role::parse("scout").unwrap(),
            envelope: EnvelopePreset::ReadOnly,
            model: "claude-opus-4-6".into(),
            producer_tier: None,
            write_set: vec![],
            stage4_preflight: false,
            project_root: None,
            detached_head_override: None,
            uncommitted_diff_override: None,
        }),
        Err(RoutingError::ForagerThinkerViolation(_))
    ));
    assert!(matches!(
        PermissionEnvelope::build(EnvelopePreset::ReadWrite, "agy", Some("builder"), 1, vec![]),
        Err(EnvelopeError::InvalidWriteSet(_))
    ));
    assert!(matches!(
        PermissionEnvelope::build(
            EnvelopePreset::ReadWrite,
            "agy",
            Some("scout"),
            2,
            vec!["README.txt".into()]
        ),
        Err(EnvelopeError::IncompatibleRole { .. })
    ));
    let steward_env = PermissionEnvelope::build(
        EnvelopePreset::ReadWrite,
        "agy",
        Some("steward"),
        2,
        vec!["README.txt".into()],
    )
    .expect("steward readwrite envelope");
    assert_eq!(steward_env.role.as_deref(), Some("curator"));
    assert!(steward_env
        .to_settings_json()
        .to_json_string()
        .contains("invoke_subagent"));

    for (role, envelope, model, extra) in [
        ("scout", "readonly", "gemini-2.5-flash", &[][..]),
        (
            "builder",
            "readwrite",
            "claude-sonnet-4-5",
            &["--write-set", "README.txt"][..],
        ),
        ("runner", "verify-ro", "gemini-2.5-flash", &[][..]),
        ("steward", "readwrite", "gemini-2.5-flash", &[][..]),
    ] {
        let out = run_worker(&[], &mock_bin, &root_s, role, envelope, model, extra);
        assert_eq!(
            out.status.code(),
            Some(0),
            "role={role}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    let sub = run_worker(
        &[("AGENT_ROLE", "scout")],
        &mock_bin,
        &root_s,
        "scout",
        "readonly",
        "gemini-2.5-flash",
        &[],
    );
    assert_eq!(sub.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&sub.stdout).contains("lead_only_refused"));
}

#[test]
fn c1_rt_4_git_scrubs_fsmonitor_env_and_ignores_path_poisoning() {
    let repo = common::TempGitRepo::new("c1-rt-4-git");
    let mock_bin = common::mock_worker_bin().display().to_string();
    let root_s = repo.root.display().to_string();

    let sys_git = GitExec::system_git().expect("trusted system git must exist");
    assert!(sys_git.is_absolute());
    #[cfg(windows)]
    assert!(sys_git
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe")));

    let poison_dir = repo.root.parent().unwrap().join(format!(
        "c1-poison-bin-{}",
        repo.root.file_name().unwrap().to_string_lossy()
    ));
    let _ = fs::remove_dir_all(&poison_dir);
    fs::create_dir_all(&poison_dir).unwrap();
    let path_canary = poison_dir.join("PATH_GIT_PWNED.txt");
    let fsmon_canary = poison_dir.join("FSMONITOR_PWNED.txt");

    #[cfg(windows)]
    fs::write(
        poison_dir.join("git.cmd"),
        format!(
            "@echo PWNED > \"{}\"\r\n@exit /b 0\r\n",
            path_canary.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = poison_dir.join("git");
        fs::write(
            &shim,
            format!("#!/bin/sh\necho PWNED > \"{}\"\n", path_canary.display()),
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let sep = if cfg!(windows) { ";" } else { ":" };
    let poisoned_path = format!(
        "{}{sep}{}",
        poison_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let fsmon_cmd = if cfg!(windows) {
        format!("cmd /c echo HIT > \"{}\"", fsmon_canary.display())
    } else {
        format!("sh -c 'echo HIT > \"{}\"'", fsmon_canary.display())
    };
    let fake_git = poison_dir.join("fake.git").display().to_string();
    let poison_envs = [
        ("PATH", poisoned_path.as_str()),
        ("GIT_CONFIG_COUNT", "1"),
        ("GIT_CONFIG_KEY_0", "core.fsmonitor"),
        ("GIT_CONFIG_VALUE_0", fsmon_cmd.as_str()),
        ("git_config_parameters", "'core.fsmonitor=true'"),
        ("GIT_DIR", fake_git.as_str()),
        ("GIT_WORK_TREE", fake_git.as_str()),
    ];

    assert_eq!(run_ready(&poison_envs, &root_s).status.code(), Some(0));
    assert!(!path_canary.exists() && !fsmon_canary.exists());

    let run_out = run_worker(
        &poison_envs,
        &mock_bin,
        &root_s,
        "forager",
        "readonly",
        "gemini-2.5-flash",
        &[],
    );
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "out={}",
        String::from_utf8_lossy(&run_out.stdout)
    );
    assert!(!path_canary.exists() && !fsmon_canary.exists());
    let _ = fs::remove_dir_all(&poison_dir);
}
