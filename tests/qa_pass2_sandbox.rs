//! Pass #2 Adversarial QA regression tests for Legatus sandbox & dispatch (`L-P2-1`..`L-P2-3`).

mod common;

use std::env;
use std::fs;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use legatus::cli::CliRunner;
use legatus::sandbox::{SandboxError, SandboxedRunner};
use legatus::velum::crypto::id_hex;

fn cli_run(args: &[&str]) -> legatus::cli::CliOutcome {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    CliRunner.run(&owned)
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
fn l_p2_1_cli_run_refuses_subagent_recursion_and_tier_escalation() {
    let repo = common::TempGitRepo::new("l-p2-1");
    let mock_bin = common::mock_worker_bin();
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    for (k, v) in [
        ("LEGATUS_SUBAGENT", "1"),
        ("legatus_subagent", "true"),
        ("LEGATUS_TIER", "2"),
        ("LEGATUS_RUN_ID", "leg-parent-123"),
        ("MEM_HARNESS_SUBAGENT", "1"),
        ("HARNESS_SUBAGENT", "yes"),
        ("SWARM_WORKER", "worker-1"),
    ] {
        let out = Command::new(legatus_bin)
            .args([
                "run",
                "--host",
                "claude",
                "--host-bin",
                &mock_bin.display().to_string(),
                "--role",
                "writer",
                "--envelope",
                "readwrite",
                "--write-set",
                "README.txt",
                "--model",
                "claude-opus-4-20250514",
                "--prompt",
                "MODE:OK",
                "--project-root",
                &repo.root.display().to_string(),
                "--json",
            ])
            .env(k, v)
            .stdin(Stdio::null())
            .output()
            .expect("spawn legatus run");
        assert_eq!(
            out.status.code(),
            Some(1),
            "{k}={v} must fail closed: stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("lead_only_refused"),
            "{k}={v} expected lead_only_refused, got: {stdout}"
        );
    }

    // Live nested recursion: Tier-2 worker executing `legatus run` to escalate to Tier-1 writer.
    let inner_out_path = env::temp_dir().join(format!("legatus-p2-1-inner-{}.txt", id_hex(6)));
    #[cfg(windows)]
    let wrapper = {
        let p = env::temp_dir().join(format!("legatus-p2-1-wrap-{}.cmd", id_hex(6)));
        let script = format!(
            "@echo off\r\n\"{}\" run --host claude --host-bin \"{}\" --role writer --envelope readwrite --write-set README.txt --model claude-opus-4-20250514 --prompt MODE:OK --project-root \"{}\" --json > \"{}\" 2>&1\r\necho {{\"event\":\"result\",\"status\":\"ok\",\"summary\":\"nested-tested\"}}\r\n",
            legatus_bin,
            mock_bin.display(),
            repo.root.display(),
            inner_out_path.display()
        );
        fs::write(&p, script).unwrap();
        p
    };
    #[cfg(unix)]
    let wrapper = {
        use std::os::unix::fs::PermissionsExt;
        let p = env::temp_dir().join(format!("legatus-p2-1-wrap-{}.sh", id_hex(6)));
        let script = format!(
            "#!/bin/sh\n\"{}\" run --host claude --host-bin \"{}\" --role writer --envelope readwrite --write-set README.txt --model claude-opus-4-20250514 --prompt MODE:OK --project-root \"{}\" --json > \"{}\" 2>&1\nprintf '{{\"event\":\"result\",\"status\":\"ok\",\"summary\":\"nested-tested\"}}\\n'\n",
            legatus_bin,
            mock_bin.display(),
            repo.root.display(),
            inner_out_path.display()
        );
        fs::write(&p, script).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
        p
    };

    let outer = Command::new(legatus_bin)
        .args([
            "run",
            "--host",
            "agy",
            "--host-bin",
            &wrapper.display().to_string(),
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
            "--sandbox",
            "policy",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("spawn outer legatus");
    let _ = fs::remove_file(&wrapper);
    assert_eq!(
        outer.status.code(),
        Some(0),
        "outer stdout={} stderr={}",
        String::from_utf8_lossy(&outer.stdout),
        String::from_utf8_lossy(&outer.stderr)
    );
    let inner_out = fs::read_to_string(&inner_out_path).expect("read inner output");
    let _ = fs::remove_file(&inner_out_path);
    assert!(
        inner_out.contains("lead_only_refused"),
        "nested worker CLI recursion MUST be refused: {inner_out}"
    );
}

#[test]
fn l_p2_2_watchdog_kills_descendant_tree_promptly_under_cpu_load() {
    let repo = common::TempGitRepo::new("l-p2-2-load");
    let mock_bin = common::mock_worker_bin();
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    let stop_spin = Arc::new(AtomicBool::new(false));
    let mut spinners = Vec::new();
    for _ in 0..4 {
        let flag = Arc::clone(&stop_spin);
        spinners.push(thread::spawn(move || {
            let mut acc = 1u64;
            while !flag.load(Ordering::Relaxed) {
                acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
                std::hint::black_box(acc);
            }
        }));
    }

    let mut runs = Vec::new();
    for idx in 0..2 {
        let mid_f = env::temp_dir().join(format!("legatus-p2-2-mid-{idx}-{}.pid", id_hex(6)));
        let gc_f = env::temp_dir().join(format!("legatus-p2-2-gc-{idx}-{}.pid", id_hex(6)));
        let start = Instant::now();
        let child = Command::new(legatus_bin)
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
                &format!(
                    "MODE:SPAWN_GRANDCHILD_HANG:{}|{}",
                    mid_f.display(),
                    gc_f.display()
                ),
                "--timeout-secs",
                "1",
                "--project-root",
                &repo.root.display().to_string(),
                "--sandbox",
                "policy",
                "--json",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn legatus load timeout");
        runs.push((child, start, mid_f, gc_f));
    }

    for (child, start, mid_f, gc_f) in runs {
        let out = child.wait_with_output().expect("wait legatus");
        let elapsed = start.elapsed();
        assert_eq!(out.status.code(), Some(1));
        assert!(
            elapsed < Duration::from_secs(12),
            "watchdog under load took {:?} (possible orphan holding stdout)",
            elapsed
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"status\":\"timeout\""), "stdout={stdout}");
        thread::sleep(Duration::from_millis(200));
        let mid_pid: u32 = fs::read_to_string(&mid_f).unwrap().trim().parse().unwrap();
        let gc_pid: u32 = fs::read_to_string(&gc_f).unwrap().trim().parse().unwrap();
        let _ = fs::remove_file(&mid_f);
        let _ = fs::remove_file(&gc_f);
        assert!(!is_pid_alive(mid_pid), "mid process {mid_pid} leaked");
        assert!(!is_pid_alive(gc_pid), "grandchild {gc_pid} leaked");
    }

    stop_spin.store(true, Ordering::Relaxed);
    for h in spinners {
        let _ = h.join();
    }
}

#[test]
fn l_p2_3_auth_env_allowlist_blocks_sandbox_loader_and_unlisted_vars() {
    let repo = common::TempGitRepo::new("l-p2-3");
    let mock_bin = common::mock_worker_bin();
    for bad_var in [
        "USERPROFILE",
        "HOME",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "PATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "NODE_OPTIONS",
        "PYTHONPATH",
        "RUSTC_WRAPPER",
        "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUNNER",
        "GIT_SSH_COMMAND",
        "COMSPEC",
        "PATHEXT",
        "OPENAI_API_KEY",
    ] {
        assert!(
            matches!(
                SandboxedRunner::build_scrubbed_env(&repo.root, &repo.root, Some(bad_var)),
                Err(SandboxError::PolicyRefused(_))
            ),
            "--auth-env {bad_var} must be refused"
        );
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
            "--auth-env",
            bad_var,
            "--prompt",
            "MODE:OK",
            "--project-root",
            &repo.root.display().to_string(),
            "--json",
        ]);
        assert_eq!(out.exit_code, 1, "--auth-env {bad_var} CLI must exit 1");
        assert!(out.stdout.contains("policy_refused"));
    }

    for ok_var in [
        "ANTHROPIC_API_KEY",
        "ANTIGRAVITY_API_KEY",
        "GEMINI_API_KEY",
        "GOOGLE_API_KEY",
        "LOCAL_MODEL_API_KEY",
    ] {
        let vars = SandboxedRunner::build_scrubbed_env(&repo.root, &repo.root, Some(ok_var))
            .unwrap_or_else(|e| panic!("allowlisted {ok_var} failed: {e}"));
        assert!(vars.iter().any(|(k, _)| k == "USERPROFILE"));
        assert!(vars.iter().any(|(k, _)| k == "HOME"));
    }
}
