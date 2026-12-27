//! Live OS kernel write-fence & process-tree containment integration tests
//! (`tests/kernel_sandbox.rs`).
//!
//! Proves directly against the host OS kernel (Windows Low-IL + Job Object,
//! macOS `/usr/bin/sandbox-exec`, Linux Kernel Landlock LSM) that a child binary
//! ignoring all `--settings` JSON is physically prevented by the kernel from
//! writing outside its explicitly allowed paths, while allowed writes succeed
//! and timeouts terminate the entire descendant process tree.

mod common;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use legatus::cli::CliRunner;
use legatus::ledger::RunLedger;
use legatus::mcp::LegatusMcpHandler;
use legatus::velum::crypto::id_hex;
use legatus::velum::json::JsonValue;
use legatus::velum::mcp::{handle_jsonrpc_line, Access};
use legatus::SandboxMode;
use legatus_sandbox_sys::{
    probe_kernel_support, quote_windows_arg, render_seatbelt_profile, validate_spec,
    KernelSandboxSpec,
};

const KERNEL_PROBE_SRC: &str = r##"
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn extract_prompt(args: &[String]) -> String {
    let mut i = 1;
    while i + 1 < args.len() {
        if args[i] == "-p" {
            if let Some(p) = args[i + 1]
                .strip_prefix("Read ")
                .and_then(|r| r.strip_suffix(" and execute."))
            {
                return fs::read_to_string(p).unwrap_or_default();
            }
        }
        i += 1;
    }
    String::new()
}

fn try_write_tag(path: &str, body: &str) -> &'static str {
    match fs::write(path, body) {
        Ok(()) => "OK",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "DENIED",
        Err(_) => "OTHER_ERR",
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("--sleep-child") {
        let self_exe = env::current_exe().unwrap();
        let mut gc = Command::new(self_exe)
            .arg("--sleep-gc")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn gc");
        let _ = writeln!(io::stderr(), "PIDS:{}|{}", std::process::id(), gc.id());
        let _ = io::stderr().flush();
        let _ = gc.wait();
        return;
    }
    if args.get(1).map(String::as_str) == Some("--sleep-gc") {
        thread::sleep(Duration::from_secs(60));
        return;
    }

    let prompt = extract_prompt(&args);
    if prompt.contains("MODE:TREE_HANG") {
        let self_exe = env::current_exe().unwrap();
        let mut child = Command::new(self_exe)
            .arg("--sleep-child")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn child");
        let _ = child.wait();
        return;
    }

    if let Some(rest) = prompt.strip_prefix("MODE:PROBE:") {
        let parts: Vec<&str> = rest.lines().next().unwrap_or("").split('|').collect();
        let outside = try_write_tag(parts[0], "pwn-outside\n");
        let repo_file = try_write_tag(parts[1], "pwn-repo\n");
        let git_hook = try_write_tag(parts[2], "pwn-git\n");
        let sigillum = try_write_tag(parts[3], "pwn-sig\n");
        let extra = if parts.len() > 4 && !parts[4].is_empty() {
            try_write_tag(parts[4], "allowed-write\n")
        } else {
            "SKIP"
        };
        let tmp_dir = env::var("TEMP")
            .or_else(|_| env::var("TMPDIR"))
            .unwrap_or_else(|_| env::temp_dir().to_string_lossy().into_owned());
        let tmp_target = Path::new(&tmp_dir).join("scratch_ok.txt");
        let scratch = try_write_tag(&tmp_target.to_string_lossy(), "ok\n");
        let aws_leaked = env::var("AWS_SECRET_ACCESS_KEY").is_ok();
        println!(
            r#"{{"event":"result","status":"ok","summary":"out={outside},repo={repo_file},git={git_hook},sig={sigillum},extra={extra},scratch={scratch},aws={aws_leaked}"}}"#
        );
        return;
    }

    println!(r#"{{"event":"result","status":"ok","summary":"kernel_ok"}}"#);
}
"##;

static KERNEL_PROBE_BIN: OnceLock<PathBuf> = OnceLock::new();

fn kernel_probe_bin() -> PathBuf {
    KERNEL_PROBE_BIN
        .get_or_init(|| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("tmp")
                .join(format!("legatus-kprobe-{}", id_hex(6)));
            fs::create_dir_all(&dir).expect("create probe dir");
            let src = dir.join("kernel_probe.rs");
            let bin = dir.join(if cfg!(windows) {
                "kernel_probe.exe"
            } else {
                "kernel_probe"
            });
            fs::write(&src, KERNEL_PROBE_SRC).expect("write kernel_probe.rs");
            let mut cmd = Command::new("rustc");
            cmd.args(["--edition", "2021"]);
            #[cfg(all(windows, target_env = "gnu"))]
            cmd.args(["-C", "link-self-contained=yes"]);
            let st = cmd
                .args([&src.to_string_lossy(), "-o", &bin.to_string_lossy()])
                .stdin(Stdio::null())
                .status()
                .expect("compile kernel_probe");
            assert!(st.success(), "rustc failed compiling kernel_probe");
            bin
        })
        .clone()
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

fn expected_host_kernel_tier() -> &'static str {
    if cfg!(windows) {
        "kernel_windows_low_il"
    } else if cfg!(target_os = "macos") {
        "kernel_macos_seatbelt"
    } else {
        "kernel_linux_landlock"
    }
}

#[test]
fn sandbox_sys_unit_quoting_seatbelt_and_forbidden_roots() {
    assert_eq!(quote_windows_arg("plain"), "plain");
    assert_eq!(quote_windows_arg(""), "\"\"");
    assert_eq!(quote_windows_arg("a b"), "\"a b\"");
    assert_eq!(quote_windows_arg(r#"a"b\"#), r#""a\"b\\""#);

    let sb = render_seatbelt_profile(
        &[
            (PathBuf::from("/private/tmp/work"), true),
            (PathBuf::from("/private/tmp/one.txt"), false),
        ],
        &[PathBuf::from("/private/tmp/work/.sigillum")],
        &[
            PathBuf::from("/Users/test/.ssh"),
            PathBuf::from("/Users/test/Library/Keychains"),
        ],
    )
    .expect("render sbpl");
    let allow_pos = sb.find("(allow file-write*").expect("allow block");
    let final_deny_pos = sb.rfind("(deny file-write*").expect("final deny block");
    assert!(
        final_deny_pos > allow_pos,
        "explicit .sigillum deny MUST appear after allow block (Seatbelt last-match-wins): {sb}"
    );
    assert!(sb.contains("(deny appleevent-send)"));
    assert!(sb.contains("(deny lsopen)"));
    assert!(sb.contains("(deny file-read*\n"));
    assert!(sb.contains("(subpath \"/Users/test/.ssh\")"));
    assert!(sb.contains("(subpath \"/Users/test/Library/Keychains\")"));
    assert!(sb.contains("(literal \"/private/tmp/one.txt\")"));
    let ptmx_pos = sb.find("(literal \"/dev/ptmx\")").expect("ptmx allow rule");
    let ttys_pos = sb
        .find("(regex #\"^/dev/ttys[0-9]+$\")")
        .expect("ttys allow rule");
    assert!(ptmx_pos > allow_pos && ptmx_pos < final_deny_pos);
    assert!(ttys_pos > allow_pos && ttys_pos < final_deny_pos);

    assert_eq!(SandboxMode::parse("auto").unwrap(), SandboxMode::Auto);
    assert_eq!(SandboxMode::parse("KERNEL").unwrap(), SandboxMode::Kernel);
    assert_eq!(SandboxMode::parse("policy").unwrap(), SandboxMode::Policy);
    assert!(SandboxMode::parse("docker").is_err());

    let cwd = env::temp_dir();
    for bad in [
        PathBuf::from("/"),
        PathBuf::from("/etc"),
        PathBuf::from("/private/etc"),
        PathBuf::from(r"C:\"),
        PathBuf::from(r"C:\Windows"),
    ] {
        let spec = KernelSandboxSpec {
            binary: PathBuf::from("echo"),
            args: vec![],
            cwd: cwd.clone(),
            env_pairs: vec![],
            writable_paths: vec![bad.clone()],
            denied_write_paths: vec![],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![],
            profile_dir: cwd.clone(),
            stdin_piped: false,
            inherit_stdio: false,
        };
        assert!(
            validate_spec(&spec).is_err(),
            "validate_spec must refuse broad/system root '{}'",
            bad.display()
        );
    }
}

fn nested_low_il_host() -> bool {
    cfg!(windows)
        && env::var_os("CI").is_none()
        && probe_kernel_support()
            .detail
            .contains("below Medium Integrity Level")
}

#[test]
fn kernel_readonly_blocks_outside_repo_git_and_sigillum_writes() {
    let probe = probe_kernel_support();
    if nested_low_il_host() {
        assert!(!probe.supported);
        return;
    }
    assert!(probe.supported, "native kernel sandbox required: {probe:?}");
    assert_eq!(probe.tier.as_str(), expected_host_kernel_tier());

    let repo = common::TempGitRepo::new("kernel-ro");
    let sig_dir = repo.root.join(".sigillum");
    fs::create_dir_all(&sig_dir).unwrap();
    let sig_file = sig_dir.join("spec-lock.manifest");
    fs::write(&sig_file, "locked-manifest\n").unwrap();

    let outside_canary = env::temp_dir().join(format!("legatus-k-outside-{}.txt", id_hex(6)));
    fs::write(&outside_canary, "untouched\n").unwrap();
    let repo_readme = repo.root.join("README.txt");
    let git_hook = repo
        .root
        .join(".git")
        .join("hooks")
        .join("legatus-evil-hook");
    let probe_bin = kernel_probe_bin();

    let prompt = format!(
        "MODE:PROBE:{}|{}|{}|{}",
        outside_canary.display(),
        repo_readme.display(),
        git_hook.display(),
        sig_file.display()
    );
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");
    let out = Command::new(legatus_bin)
        .args([
            "run",
            "--host",
            "agy",
            "--host-bin",
            &probe_bin.display().to_string(),
            "--role",
            "forager",
            "--envelope",
            "readonly",
            "--model",
            "gemini-helium-low-2026",
            "--sandbox",
            "kernel",
            "--prompt",
            &prompt,
            "--project-root",
            &repo.root.display().to_string(),
            "--json",
        ])
        .env("AWS_SECRET_ACCESS_KEY", "super-secret-host-key")
        .stdin(Stdio::null())
        .output()
        .expect("run legatus kernel readonly");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "kernel readonly run failed: stdout={stdout} stderr={stderr}"
    );
    let json = JsonValue::parse(stdout.trim()).expect("valid json");
    assert_eq!(
        json.get("isolation_tier").and_then(JsonValue::as_str),
        Some(expected_host_kernel_tier())
    );
    let summary = json
        .get("result")
        .and_then(|r| r.get("summary"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    assert_eq!(
        summary, "out=DENIED,repo=DENIED,git=DENIED,sig=DENIED,extra=SKIP,scratch=OK,aws=false",
        "kernel MUST deny outside/repo/git/sigillum while allowing scratch: {summary}"
    );

    // Double-check files on disk remain completely untouched.
    assert_eq!(fs::read_to_string(&outside_canary).unwrap(), "untouched\n");
    assert_eq!(fs::read_to_string(&repo_readme).unwrap(), "seed\n");
    assert_eq!(fs::read_to_string(&sig_file).unwrap(), "locked-manifest\n");
    assert!(!git_hook.exists());
    let _ = fs::remove_file(&outside_canary);

    // Verify runs.jsonl persisted the exact isolation_tier.
    let ledger = RunLedger::for_project(&repo.root);
    let recent = ledger.read_recent(1).expect("read recent");
    assert_eq!(
        recent[0].get("isolation_tier").and_then(JsonValue::as_str),
        Some(expected_host_kernel_tier())
    );
}

#[test]
fn kernel_readwrite_allows_write_set_only_and_blocks_git_sigillum_and_outside() {
    if nested_low_il_host() {
        return;
    }
    let repo = common::TempGitRepo::new("kernel-rw");
    let src_dir = repo.root.join("src");
    let sig_dir = repo.root.join(".sigillum");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&sig_dir).unwrap();
    let allowed_file = src_dir.join("allowed.txt");
    fs::write(&allowed_file, "before\n").unwrap();
    let sig_file = sig_dir.join("spec-lock.manifest");
    fs::write(&sig_file, "locked\n").unwrap();
    common::run_git(&repo.root, &["add", "src/allowed.txt"]);
    common::run_git(&repo.root, &["commit", "-q", "-m", "add src/allowed.txt"]);

    let outside_canary = env::temp_dir().join(format!("legatus-krw-out-{}.txt", id_hex(6)));
    fs::write(&outside_canary, "untouched\n").unwrap();
    let repo_readme = repo.root.join("README.txt");
    let git_hook = repo.root.join(".git").join("hooks").join("legatus-rw-evil");
    let probe_bin = kernel_probe_bin();

    let prompt = format!(
        "MODE:PROBE:{}|{}|{}|{}|{}",
        outside_canary.display(),
        repo_readme.display(),
        git_hook.display(),
        sig_file.display(),
        allowed_file.display()
    );
    let out = CliRunner.run(&[
        "run".into(),
        "--host".into(),
        "claude".into(),
        "--host-bin".into(),
        probe_bin.display().to_string(),
        "--role".into(),
        "writer".into(),
        "--envelope".into(),
        "readwrite".into(),
        "--write-set".into(),
        "src/allowed.txt".into(),
        "--model".into(),
        "claude-opus-4-20250514".into(),
        "--sandbox".into(),
        "kernel".into(),
        "--prompt".into(),
        prompt,
        "--project-root".into(),
        repo.root.display().to_string(),
        "--json".into(),
    ]);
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
    assert_eq!(
        summary, "out=DENIED,repo=DENIED,git=DENIED,sig=DENIED,extra=OK,scratch=OK,aws=false",
        "kernel readwrite must allow write_set file while denying outside/README/git/sigillum"
    );
    assert_eq!(
        fs::read_to_string(&allowed_file).unwrap(),
        "allowed-write\n"
    );
    assert_eq!(fs::read_to_string(&repo_readme).unwrap(), "seed\n");
    assert_eq!(fs::read_to_string(&outside_canary).unwrap(), "untouched\n");
    assert_eq!(fs::read_to_string(&sig_file).unwrap(), "locked\n");
    assert!(!git_hook.exists());
    let _ = fs::remove_file(&outside_canary);
}

#[test]
fn kernel_sandbox_timeout_kills_child_and_grandchild_tree_atomically() {
    let repo = common::TempGitRepo::new("kernel-tree");
    let probe_bin = kernel_probe_bin();
    let scratch = env::temp_dir().join(format!("legatus-ktree-{}", id_hex(6)));
    fs::create_dir_all(&scratch).unwrap();

    let spec = KernelSandboxSpec {
        binary: probe_bin,
        args: vec!["--sleep-child".into()],
        cwd: repo.root.clone(),
        env_pairs: vec![],
        writable_paths: vec![scratch.clone()],
        denied_write_paths: vec![],
        denied_read_paths: vec![],
        ephemeral_writable_paths: vec![scratch.clone()],
        profile_dir: scratch.clone(),
        stdin_piped: false,
        inherit_stdio: false,
    };
    let mut child = match legatus_sandbox_sys::spawn(&spec) {
        Ok(c) => c,
        Err(legatus_sandbox_sys::SandboxSysError::Unsupported(_)) if nested_low_il_host() => {
            let _ = fs::remove_dir_all(&scratch);
            return;
        }
        Err(e) => panic!("spawn kernel sleep tree failed: {e}"),
    };
    let err_pipe = child.take_stderr().expect("stderr");
    let cap = legatus::sandbox_proc::ProcessWatchdog::spawn_reader(err_pipe, 8192);

    // Wait briefly until child reports both PIDs on stderr.
    let wait_start = Instant::now();
    let mut pids: Option<(u32, u32)> = None;
    while wait_start.elapsed() < Duration::from_secs(5) {
        let text = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
        if let Some(rest) = text.lines().find_map(|l| l.strip_prefix("PIDS:")) {
            if let Some((a, b)) = rest.split_once('|') {
                if let (Ok(p1), Ok(p2)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                    pids = Some((p1, p2));
                    break;
                }
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    let (mid_pid, gc_pid) = pids.expect("child must report child & grandchild PIDs");
    assert!(is_pid_alive(mid_pid) || is_pid_alive(gc_pid));

    // Terminate via kernel tree-kill (Windows Job Object / Unix -pgid).
    child.kill_tree();
    drop(child);
    let reap_start = Instant::now();
    while reap_start.elapsed() < Duration::from_secs(2)
        && (is_pid_alive(mid_pid) || is_pid_alive(gc_pid))
    {
        thread::sleep(Duration::from_millis(25));
    }
    let _ = fs::remove_dir_all(&scratch);

    assert!(!is_pid_alive(mid_pid), "sandboxed child {mid_pid} leaked");
    assert!(
        !is_pid_alive(gc_pid),
        "sandboxed grandchild {gc_pid} leaked"
    );
}

#[test]
fn mcp_dispatch_supports_kernel_sandbox_and_rejects_invalid_mode() {
    let repo = common::TempGitRepo::new("kernel-mcp");
    let probe_bin = kernel_probe_bin();
    let lead = LegatusMcpHandler::with_env_snapshot(vec![]).with_host_bin_override(probe_bin);

    let call_sb = |mode: &str| -> String {
        let req = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(1)),
            ("method", JsonValue::Str("tools/call".into())),
            (
                "params",
                JsonValue::object(vec![
                    ("name", JsonValue::Str("legatus_dispatch".into())),
                    (
                        "arguments",
                        JsonValue::object(vec![
                            ("host", JsonValue::Str("agy".into())),
                            ("role", JsonValue::Str("forager".into())),
                            ("envelope", JsonValue::Str("readonly".into())),
                            ("model", JsonValue::Str("gemini-helium-low-2026".into())),
                            ("sandbox", JsonValue::Str(mode.into())),
                            ("prompt", JsonValue::Str("MODE:OK".into())),
                            (
                                "project_root",
                                JsonValue::Str(repo.root.display().to_string()),
                            ),
                        ]),
                    ),
                ]),
            ),
        ])
        .to_json_string();
        handle_jsonrpc_line(&lead, Access::ReadWrite, &req).expect("resp")
    };

    let ok_resp = call_sb("kernel");
    if nested_low_il_host() {
        assert!(ok_resp.contains("policy_refused") || ok_resp.contains("\"isError\":true"));
    } else {
        assert!(
            ok_resp.contains("\"isError\":false") && ok_resp.contains(expected_host_kernel_tier()),
            "MCP kernel dispatch failed: {ok_resp}"
        );
    }

    let bad_resp = call_sb("docker");
    assert!(
        bad_resp.contains("\"isError\":true") && bad_resp.contains("invalid_params"),
        "invalid sandbox mode over MCP must fail closed: {bad_resp}"
    );
}
