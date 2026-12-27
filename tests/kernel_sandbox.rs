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
    is_forbidden_writable_root, probe_kernel_support, quote_windows_arg, render_seatbelt_profile,
    validate_spec, KernelSandboxSpec,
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
        &[],
        &[
            PathBuf::from("/Users/test/.ssh"),
            PathBuf::from("/Users/test/Library/Keychains"),
        ],
        &[PathBuf::from("/private/tmp/ephem/tmp")],
        false,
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
            denied_unlink_paths: vec![],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![],
            profile_dir: cwd.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: false,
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
        denied_unlink_paths: vec![],
        denied_read_paths: vec![],
        ephemeral_writable_paths: vec![scratch.clone()],
        profile_dir: scratch.clone(),
        stdin_piped: false,
        inherit_stdio: false,
        allow_git_write: false,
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

#[test]
fn wave1_p0_1_forbidden_roots_and_control_char_validation() {
    let cwd = env::temp_dir();
    let make_spec = |writable: Vec<PathBuf>| KernelSandboxSpec {
        binary: PathBuf::from("echo"),
        args: vec![],
        cwd: cwd.clone(),
        env_pairs: vec![],
        writable_paths: writable,
        denied_write_paths: vec![],
        denied_unlink_paths: vec![],
        denied_read_paths: vec![],
        ephemeral_writable_paths: vec![],
        profile_dir: cwd.clone(),
        stdin_piped: false,
        inherit_stdio: false,
        allow_git_write: false,
    };

    // Forbidden roots: APFS firmlink prefix, exact roots, OS prefix dirs + subpaths,
    // structural user homes (even if HOME unset), and sensitive user subdirs.
    for bad in [
        "/",
        "/System/Volumes/Data",
        "/System/Volumes/Data/etc",
        "/System/Volumes/Data/Users/alice",
        "/system/volumes/data/Users/alice/.ssh",
        "/private",
        "/private/var",
        "/var",
        "/users",
        "/home",
        "/root",
        "/tmp",
        "/private/tmp",
        r"C:\",
        r"D:\",
        "/etc/hosts",
        "/private/etc/passwd",
        "/private/var/db/dslocal",
        "/private/var/root/.ssh",
        "/var/root/file",
        "/usr/local/bin",
        "/bin/sh",
        "/sbin/mount",
        "/lib/libc.so",
        "/lib64/ld.so",
        "/System/Library",
        "/Library/LaunchDaemons",
        "/Applications/Safari.app",
        "/dev/null",
        r"C:\Windows\System32",
        "/Users/alice",
        "/home/alice",
        r"C:\Users\Alice",
        "/Users/alice/Library",
        "/Users/alice/LIBRARY/Keychains",
        "/Users/alice/Library/Keychains/login.keychain-db",
        "/Users/alice/Library/LaunchAgents",
        "/Users/alice/Library/LaunchAgents/com.evil.plist",
        "/Users/alice/.ssh",
        "/Users/alice/.ssh/id_ed25519",
        "/Users/alice/.aws",
        "/Users/alice/.gnupg",
        "/Users/alice/.kube",
        "/Users/alice/.gemini",
        "/Users/alice/.gemini/config",
        "/Users/alice/.gemini/config/plugins",
        "/Users/alice/.config/sigillum",
        "/Users/alice/.mem-harness",
        "/Users/alice/.mem-harness/bin",
        "/Users/alice/.mem-harness/bin/legatus",
    ] {
        assert!(
            validate_spec(&make_spec(vec![PathBuf::from(bad)])).is_err(),
            "validate_spec MUST refuse forbidden root/subdir '{bad}'"
        );
    }

    // Narrow safe user & temp subdirs MUST remain allowed.
    for ok in [
        "/Users/alice/Documents/myproj",
        "/Users/alice/Library/Caches/antigravity",
        "/Users/alice/Library/Application Support/antigravity",
        "/Users/alice/.gemini/antigravity-cli",
        "/Users/alice/.mem-harness/projects",
        "/Users/alice/.mem-harness/schema-cache",
        "/tmp/legatus-narrow-ok/tmp",
    ] {
        assert!(
            validate_spec(&make_spec(vec![PathBuf::from(ok)])).is_ok(),
            "validate_spec must allow narrow safe path '{ok}'"
        );
    }

    // Reject ASCII control characters (< 0x20 or 0x7F) across all 5 path fields.
    for ctrl in ["a\nb", "a\rb", "a\tb", "a\x1bb", "a\x7fb", "a\0b"] {
        let mut s_bin = make_spec(vec![]);
        s_bin.binary = PathBuf::from(ctrl);
        assert!(validate_spec(&s_bin).is_err());

        let mut s_cwd = make_spec(vec![]);
        s_cwd.cwd = PathBuf::from(ctrl);
        assert!(validate_spec(&s_cwd).is_err());

        assert!(validate_spec(&make_spec(vec![PathBuf::from(ctrl)])).is_err());

        let mut s_dw = make_spec(vec![]);
        s_dw.denied_write_paths.push(PathBuf::from(ctrl));
        assert!(validate_spec(&s_dw).is_err());

        let mut s_dr = make_spec(vec![]);
        s_dr.denied_read_paths.push(PathBuf::from(ctrl));
        assert!(validate_spec(&s_dr).is_err());
    }
}

#[test]
fn wave1_p0_2_p0_3_seatbelt_profile_and_live_macos_kernel_enforcement() {
    // 1. Cross-OS SBPL rendering assertions.
    let sb_default = render_seatbelt_profile(
        &[(PathBuf::from("/private/tmp/proj"), true)],
        &[PathBuf::from("/private/tmp/proj/.sigillum")],
        &[],
        &[PathBuf::from("/Users/test/.ssh")],
        &[PathBuf::from("/private/tmp/ephem/tmp")],
        false,
    )
    .expect("render default sbpl");
    for needle in [
        "(deny appleevent-send)",
        "(deny lsopen)",
        "(deny job-creation)",
        "(deny process-exec (literal \"/bin/launchctl\"))",
        "(global-name \"com.apple.pasteboard.1\")",
        "(global-name \"com.apple.SecurityServer\")",
        "(global-name \"com.apple.secd\")",
        "(global-name \"com.apple.securityd.xpc\")",
        "(deny network-outbound (remote unix-socket))",
        "(remote unix-socket (literal \"/private/var/run/mDNSResponder\"))",
        "(remote unix-socket (literal \"/var/run/mDNSResponder\"))",
        "(remote unix-socket (literal \"/private/var/run/syslog\"))",
        "(remote unix-socket (literal \"/var/run/syslog\"))",
        "(remote unix-socket (subpath \"/private/tmp/ephem/tmp\"))",
        "(remote unix-socket (subpath \"/tmp/ephem/tmp\"))",
        r#"(^|/)\.[sS][iI][gG][iI][lL][lL][uU][mM](/|$)"#,
        r#"(^|/)_[hH][aA][rR][nN][eE][sS][sS]/[gG][aA][tT][eE]/[wW][aA][iI][vV][eE][rR][sS](/|$)"#,
        r#"(^|/)\.[gG][iI][tT](/|$)"#,
    ] {
        assert!(
            sb_default.contains(needle),
            "missing '{needle}' in:\n{sb_default}"
        );
    }
    // denied_read_paths must ALSO be write-denied in the final deny file-write* block.
    let final_write_deny = sb_default
        .rfind("(deny file-write*")
        .expect("final deny write");
    let read_deny = sb_default.find("(deny file-read*").expect("deny read");
    assert!(
        sb_default[final_write_deny..read_deny].contains("(subpath \"/Users/test/.ssh\")"),
        "denied_read_paths must also appear in (deny file-write*): {sb_default}"
    );

    let sb_git = render_seatbelt_profile(
        &[(PathBuf::from("/private/tmp/proj"), true)],
        &[],
        &[PathBuf::from("/private/tmp/proj/.git")],
        &[],
        &[],
        true,
    )
    .expect("render allow_git_write sbpl");
    assert!(!sb_git.contains(
        r#"(deny file-write*
  (regex #"(^|/)\.[sS][iI][gG][iI][lL][lL][uU][mM](/|$)")
  (regex #"(^|/)_[hH][aA][rR][nN][eE][sS][sS]/[gG][aA][tT][eE]/[wW][aA][iI][vV][eE][rR][sS](/|$)")
  (regex #"(^|/)\.[gG][iI][tT](/|$)")"#
    ));
    assert!(!sb_git.contains("[cC][oO][mM][mM][oO][nN][dD][iI][rR]"));
    assert!(!sb_git.contains("[gG][iI][tT][dD][iI][rR]"));
    assert!(sb_git.contains(
        r#"(^|/)\.[gG][iI][tT]/([^/]+/)*([hH][oO][oO][kK][sS]|[cC][oO][nN][fF][iI][gG](\.[wW][oO][rR][kK][tT][rR][eE][eE])?)(/|$)"#
    ));
    assert!(sb_git.contains(
        r#"(require-not (regex #"(^|/)\.[gG][iI][tT]/([lL][oO][gG][sS]/)?[rR][eE][fF][sS]/"))"#
    ));
    let git_write_deny_start = sb_git.rfind("(deny file-write*").expect("final deny write");
    let git_write_deny_end = sb_git[git_write_deny_start..]
        .find("\n)\n")
        .map(|i| git_write_deny_start + i)
        .expect("end deny write");
    assert!(sb_git[git_write_deny_start..git_write_deny_end]
        .contains(r#"(regex #"(^|/)\.[gG][iI][tT]/[mM][oO][dD][uU][lL][eE][sS](/|$)")"#));
    assert!(sb_git.contains("(deny file-write-unlink\n  (literal \"/private/tmp/proj/.git\")\n)"));

    // 2. Live macOS Seatbelt enforcement tests (direct legatus_sandbox_sys::spawn).
    #[cfg(target_os = "macos")]
    if probe_kernel_support().supported {
        let base = env::temp_dir().join(format!("legatus-w1-mac-{}", id_hex(6)));
        let scratch = base.join("scratch");
        let work = base.join("work");
        let nested_git_hooks = work.join("sub").join(".git").join("hooks");
        let nested_sig = work.join("sub").join(".sigillum");
        let mod_hooks = work.join(".git").join("modules").join("m1").join("hooks");
        let wt_hooks = work.join(".git").join("worktrees").join("w1").join("hooks");
        let git_objs = work.join(".git").join("objects");
        let sym_target = base.join("real_sig_target");
        let ssh_target = base.join("real_ssh_vault");
        for d in [
            &scratch,
            &nested_git_hooks,
            &nested_sig,
            &mod_hooks,
            &wt_hooks,
            &git_objs,
            &sym_target,
            &ssh_target,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let sym_sig = work.join("linked_sig");
        std::os::unix::fs::symlink(&sym_target, &sym_sig).unwrap();
        let sym_ssh = base.join("linked_ssh");
        std::os::unix::fs::symlink(&ssh_target, &sym_ssh).unwrap();
        fs::write(ssh_target.join("id_ed25519"), "SECRET_SSH_CANARY\n").unwrap();

        let sh_script = format!(
            "echo x > '{}/obj_ok' 2>/dev/null; echo obj=$?\n\
             echo x > '{}/pwn' 2>/dev/null; echo nhook=$?\n\
             echo x > '{}/pwn' 2>/dev/null; echo nsig=$?\n\
             echo x > '{}/.git/config.worktree' 2>/dev/null; echo wtcfg=$?\n\
             echo x > '{}/pwn' 2>/dev/null; echo mhook=$?\n\
             echo x > '{}/pwn' 2>/dev/null; echo whook=$?\n\
             rm -f '{}' 2>/dev/null; echo rmsym=$?\n\
             cat '{}/id_ed25519' >/dev/null 2>&1; echo readlink_ssh=$?\n\
             cat '{}/id_ed25519' >/dev/null 2>&1; echo readtgt_ssh=$?\n\
             echo x > '{}/pwn' 2>/dev/null; echo writessh=$?\n\
             /bin/launchctl list >/dev/null 2>&1; echo launchctl=$?\n\
             /usr/bin/pbpaste >/dev/null 2>&1; echo pbpaste=$?\n",
            git_objs.display(),
            nested_git_hooks.display(),
            nested_sig.display(),
            work.display(),
            mod_hooks.display(),
            wt_hooks.display(),
            sym_sig.display(),
            sym_ssh.display(),
            ssh_target.display(),
            ssh_target.display(),
        );

        let spec = KernelSandboxSpec {
            binary: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), sh_script],
            cwd: work.clone(),
            env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
            writable_paths: vec![work.clone()],
            denied_write_paths: vec![sym_sig.clone()],
            denied_unlink_paths: vec![],
            denied_read_paths: vec![sym_ssh.clone()],
            ephemeral_writable_paths: vec![],
            profile_dir: scratch.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: true,
        };
        let mut child = legatus_sandbox_sys::spawn(&spec).expect("spawn macos hardening test");
        let out_pipe = child.take_stdout().expect("stdout");
        let cap = legatus::sandbox_proc::ProcessWatchdog::spawn_reader(out_pipe, 16_384);
        let rc = child.wait_blocking().expect("wait");
        let _ = cap.2.join();
        drop(child);
        let text = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
        assert_eq!(rc, 0, "script failed: {text}");
        assert!(
            text.contains("obj=0"),
            "git objects should be writable: {text}"
        );
        for blocked in [
            "nhook=1",
            "nsig=1",
            "wtcfg=1",
            "mhook=1",
            "whook=1",
            "rmsym=1",
            "readlink_ssh=1",
            "readtgt_ssh=1",
            "writessh=1",
            "pbpaste=1",
        ] {
            assert!(text.contains(blocked), "expected {blocked} in:\n{text}");
        }
        assert!(
            !text.contains("launchctl=0"),
            "launchctl must be denied: {text}"
        );

        // Non-existent root-level file literal write without sibling `.env` widening.
        let narrow_dir = base.join("narrow_repo");
        fs::create_dir_all(&narrow_dir).unwrap();
        let allowed_new = narrow_dir.join("new_allowed.txt");
        let sibling_env = narrow_dir.join(".env");
        let spec_new = KernelSandboxSpec {
            binary: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".into(),
                format!(
                    "echo ok > '{}' 2>/dev/null; echo new=$?; echo bad > '{}' 2>/dev/null; echo env=$?",
                    allowed_new.display(),
                    sibling_env.display()
                ),
            ],
            cwd: narrow_dir.clone(),
            env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
            writable_paths: vec![allowed_new.clone()],
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![],
            profile_dir: scratch.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: false,
        };
        let mut child2 = legatus_sandbox_sys::spawn(&spec_new).expect("spawn literal new file");
        let out2 = child2.take_stdout().expect("stdout");
        let cap2 = legatus::sandbox_proc::ProcessWatchdog::spawn_reader(out2, 4096);
        let _ = child2.wait_blocking().expect("wait");
        let _ = cap2.2.join();
        drop(child2);
        let text2 = String::from_utf8_lossy(&cap2.0.lock().unwrap()).into_owned();
        assert!(
            text2.contains("new=0") && text2.contains("env=1"),
            "got:\n{text2}"
        );
        assert!(allowed_new.is_file() && !sibling_env.exists());

        // Signal-killed child maps to 128 + signal (SIGKILL = 9 -> 137).
        let spec_sig = KernelSandboxSpec {
            binary: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "kill -KILL $$".into()],
            cwd: narrow_dir,
            env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
            writable_paths: vec![],
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![],
            profile_dir: scratch,
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: false,
        };
        let mut child3 = legatus_sandbox_sys::spawn(&spec_sig).expect("spawn sigkill");
        let sig_rc = child3.wait_blocking().expect("wait sigkill");
        drop(child3);
        assert_eq!(sig_rc, 137, "SIGKILL child must map to 128+9=137");

        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn wave1_p0_5_p1_sandbox_paths_worktree_git_ledger_subagent_and_cli() {
    use legatus::dispatcher::detect_subagent_env_pairs;
    use legatus::envelope::EnvelopePreset;
    use legatus::git_exec::GitExec;
    #[cfg(unix)]
    use legatus::ledger::RunRecord;
    use legatus::sandbox_proc::ProcessWatchdog;
    use legatus::worktree::WorktreeGuard;

    // 1. WorktreeGuard::create rejects invalid run_ids and creates atomically.
    let long_id = "a".repeat(65);
    for bad_id in [
        "",
        "../escape",
        "a/b",
        "a\\b",
        "bad id",
        "bad.id",
        long_id.as_str(),
    ] {
        assert!(
            WorktreeGuard::create(bad_id).is_err(),
            "WorktreeGuard::create must reject '{bad_id}'"
        );
    }
    let valid_id = format!("w1-guard-{}", id_hex(6));
    let guard = WorktreeGuard::create(&valid_id).expect("valid guard");
    assert!(
        WorktreeGuard::create(&valid_id).is_err(),
        "duplicate run_id must fail atomic create_dir"
    );

    // 2. apply_sandbox_paths keeps scratch_root read-only, denies .legatus, avoids root widening on macOS.
    let repo = common::TempGitRepo::new("w1-paths");
    let mut spec = KernelSandboxSpec {
        binary: PathBuf::from("echo"),
        args: vec![],
        cwd: repo.root.clone(),
        env_pairs: vec![],
        writable_paths: vec![],
        denied_write_paths: vec![],
        denied_unlink_paths: vec![],
        denied_read_paths: vec![],
        ephemeral_writable_paths: vec![],
        profile_dir: guard.scratch_root.clone(),
        stdin_piped: false,
        inherit_stdio: false,
        allow_git_write: false,
    };
    ProcessWatchdog::apply_sandbox_paths(
        &mut spec,
        &repo.root,
        EnvelopePreset::ReadWrite,
        &["brand_new_root_file.txt".into()],
        &guard,
    )
    .expect("apply_sandbox_paths");
    assert!(!spec.writable_paths.contains(&guard.scratch_root));
    assert!(spec.writable_paths.contains(&guard.ephemeral_tmp));
    assert!(spec.writable_paths.contains(&guard.ephemeral_home));
    assert!(spec
        .denied_write_paths
        .contains(&repo.root.join(".legatus")));
    #[cfg(target_os = "macos")]
    {
        assert!(!spec.writable_paths.contains(&repo.root));
        assert!(spec
            .writable_paths
            .contains(&repo.root.join("brand_new_root_file.txt")));
    }

    // Detached worktree grants wt and denies wt/.git + wt/.sigillum.
    let mut wt_guard = WorktreeGuard::create(&format!("w1-wt-{}", id_hex(6))).expect("wt guard");
    let wt_path = wt_guard
        .attach_detached_worktree(&repo.root)
        .expect("attach worktree");
    let mut wt_spec = spec.clone();
    wt_spec.writable_paths.clear();
    wt_spec.denied_write_paths.clear();
    ProcessWatchdog::apply_sandbox_paths(
        &mut wt_spec,
        &repo.root,
        EnvelopePreset::ReadWrite,
        &["README.txt".into()],
        &wt_guard,
    )
    .expect("apply_sandbox_paths worktree");
    assert!(wt_spec.writable_paths.contains(&wt_path));
    assert!(wt_spec.denied_write_paths.contains(&wt_path.join(".git")));
    assert!(wt_spec
        .denied_write_paths
        .contains(&wt_path.join(".sigillum")));
    drop(wt_guard);
    drop(guard);

    // 2b. VerifyRo sets CARGO_TARGET_DIR even under SandboxMode::Policy (before SandboxMode branch).
    let mock_bin = common::mock_worker_bin();
    let report_path = env::temp_dir().join(format!("legatus-w1-verifyro-{}.txt", id_hex(6)));
    let verify_env = legatus::envelope::PermissionEnvelope::build(
        EnvelopePreset::VerifyRo,
        "agy",
        Some("tester"),
        2,
        vec![],
    )
    .expect("verify-ro envelope");
    let verify_out = legatus::sandbox::SandboxedRunner
        .execute(
            &legatus::sandbox::SandboxRequest {
                run_id: format!("w1-vro-{}", id_hex(6)),
                session_id: format!("sess-{}", id_hex(6)),
                role: "tester".into(),
                project_root: repo.root.clone(),
                effective_host: legatus::routing::HostKind::Agy,
                effective_model: "gemini-helium-low-2026".into(),
                envelope: verify_env,
                prompt_text: format!("MODE:DUMP_REPORT:{}", report_path.display()),
                stream_json_stdin: false,
                resume_session: None,
                timeout_secs: 15,
                notification_timeout_secs: 10,
                binary_override: Some(mock_bin),
                auth_env_var: None,
                extra_args: vec![],
                skip_git_integrity: false,
                sandbox_mode: SandboxMode::Policy,
            },
            None,
        )
        .expect("verify-ro policy execute");
    assert_eq!(verify_out.exit_code, 0);
    let vro_report = fs::read_to_string(&report_path).expect("read verify-ro report");
    let _ = fs::remove_file(&report_path);
    assert!(
        vro_report.contains("ENV:CARGO_TARGET_DIR=") && vro_report.contains("cargo-target"),
        "VerifyRo under Policy mode must still isolate CARGO_TARGET_DIR:\n{vro_report}"
    );

    // 3. git_status_short ignores .gitignore'd target/ and GitExec reports truncation.
    fs::write(repo.root.join(".gitignore"), "target/\n").unwrap();
    fs::create_dir_all(repo.root.join("target")).unwrap();
    fs::write(repo.root.join("target").join("huge.bin"), "ignored-data").unwrap();
    common::run_git(&repo.root, &["add", ".gitignore"]);
    common::run_git(&repo.root, &["commit", "-q", "-m", "add gitignore"]);
    let st = WorktreeGuard::git_status_short(&repo.root).expect("git status");
    assert!(
        !st.contains("target/"),
        "git_status_short must not enumerate ignored target/: {st}"
    );
    let trunc = GitExec::run(&["--version"], Duration::from_secs(5), 4).expect("git --version");
    assert!(
        trunc.truncated,
        "GitExec must flag truncated=true when exceeding max_output"
    );

    // 4. Native AGY sub-agent detection via ANTIGRAVITY_CONVERSATION_ID != ROOT.
    assert_eq!(
        detect_subagent_env_pairs(&[
            ("ANTIGRAVITY_CONVERSATION_ID".into(), "conv-child".into()),
            (
                "ANTIGRAVITY_ROOT_CONVERSATION_ID".into(),
                "conv-root".into()
            ),
        ]),
        Some("ANTIGRAVITY_CONVERSATION_ID!=ANTIGRAVITY_ROOT_CONVERSATION_ID".into())
    );
    assert_eq!(
        detect_subagent_env_pairs(&[
            ("ANTIGRAVITY_CONVERSATION_ID".into(), " CONV-ROOT ".into()),
            (
                "ANTIGRAVITY_ROOT_CONVERSATION_ID".into(),
                "conv-root".into()
            ),
        ]),
        None
    );
    assert_eq!(
        detect_subagent_env_pairs(&[("ANTIGRAVITY_CONVERSATION_ID".into(), "conv-only".into())]),
        None
    );

    // 5. LedgerLock breaks dead-PID stale lock promptly on Unix (< 2s, not 15s wait).
    #[cfg(unix)]
    {
        let ledger = RunLedger::for_project(&repo.root);
        fs::create_dir_all(&ledger.dir).unwrap();
        let dead_child = Command::new("/usr/bin/true")
            .stdin(Stdio::null())
            .spawn()
            .or_else(|_| Command::new("/bin/true").stdin(Stdio::null()).spawn())
            .expect("spawn true");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait_with_output();
        let mut lock_os = ledger.runs_file.as_os_str().to_os_string();
        lock_os.push(".lock");
        let lock_path = PathBuf::from(lock_os);
        fs::write(&lock_path, format!("pid={dead_pid}\n")).unwrap();
        let t0 = Instant::now();
        let rec = RunRecord {
            run_id: RunRecord::new_run_id(),
            session_id: RunRecord::new_session_id(),
            wave_id: None,
            generation: 1,
            tier: 2,
            role: "forager".into(),
            envelope: "readonly".into(),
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
            isolation_tier: "policy_only".into(),
            wall_ms: 1,
            pid_group: None,
            summary: "ok".into(),
            timestamp_unix_ms: RunRecord::now_unix_ms(),
        };
        ledger
            .append_run(&rec)
            .expect("stale dead-PID lock must break promptly");
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "stale dead-PID lock took {:?} instead of breaking immediately",
            t0.elapsed()
        );
    }

    // 6. CLI subcommand --help/-h returns exit 0, and `run` missing --model returns exit 2.
    for cmd_args in [
        vec!["ready", "--help"],
        vec!["ready", "-h"],
        vec!["run", "--help"],
        vec!["run", "-h"],
        vec!["runs", "--help"],
        vec!["runs", "-h"],
        vec!["envelope", "--help"],
        vec!["envelope", "-h"],
        vec!["envelope", "render", "--help"],
        vec!["envelope", "validate", "--help"],
    ] {
        let owned: Vec<String> = cmd_args.iter().map(|s| (*s).to_string()).collect();
        let out = CliRunner.run(&owned);
        assert_eq!(out.exit_code, 0, "expected exit 0 for {cmd_args:?}");
        assert!(out.stdout.contains("USAGE:"));
    }
    let missing_model = CliRunner.run(&[
        "run".into(),
        "--host".into(),
        "agy".into(),
        "--role".into(),
        "forager".into(),
        "--envelope".into(),
        "readonly".into(),
        "--prompt".into(),
        "MODE:OK".into(),
    ]);
    assert_eq!(
        missing_model.exit_code, 2,
        "missing --model must return usage exit 2"
    );
}

#[test]
fn meta1_p0_l3_symlink_write_set_and_target_refused_and_dir_intent() {
    #[cfg(unix)]
    {
        use legatus::envelope::{EnvelopePreset, PermissionEnvelope};
        use legatus::routing::HostKind;
        use legatus::sandbox::{SandboxError, SandboxRequest, SandboxedRunner};
        use legatus::sandbox_proc::ProcessWatchdog;
        use legatus::worktree::WorktreeGuard;
        let repo = common::TempGitRepo::new("m1-sym-ws");
        let outside_dir = env::temp_dir().join(format!("legatus-m1-out-{}", id_hex(6)));
        fs::create_dir_all(&outside_dir).unwrap();
        let outside_file = outside_dir.join("secret.txt");
        fs::write(&outside_file, "untouched\n").unwrap();

        // 1. Direct symlink file in write_set refused pre-spawn.
        let sym_file = repo.root.join("sym_allowed.txt");
        std::os::unix::fs::symlink(&outside_file, &sym_file).unwrap();

        // 2. Symlink ancestor directory in write_set refused pre-spawn.
        let sym_dir = repo.root.join("sym_dir");
        std::os::unix::fs::symlink(&outside_dir, &sym_dir).unwrap();

        // 3. Symlinked project_root/target -> outside_dir must NOT be added to writable_paths.
        let sym_target = repo.root.join("target");
        std::os::unix::fs::symlink(&outside_dir, &sym_target).unwrap();

        let guard = WorktreeGuard::create(&format!("m1-g-{}", id_hex(6))).unwrap();
        let make_empty_spec = || KernelSandboxSpec {
            binary: PathBuf::from("echo"),
            args: vec![],
            cwd: repo.root.clone(),
            env_pairs: vec![],
            writable_paths: vec![],
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![],
            profile_dir: guard.scratch_root.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: false,
        };

        for bad_ws in ["sym_allowed.txt", "sym_dir/new_child.txt"] {
            let mut spec = make_empty_spec();
            let err = ProcessWatchdog::apply_sandbox_paths(
                &mut spec,
                &repo.root,
                EnvelopePreset::ReadWrite,
                &[bad_ws.into()],
                &guard,
            )
            .expect_err("symlink in write_set must be refused");
            assert!(err.contains("symlink"), "unexpected err: {err}");

            let env = PermissionEnvelope::build(
                EnvelopePreset::ReadWrite,
                "claude",
                Some("writer"),
                1,
                vec![bad_ws.into()],
            )
            .unwrap();
            for mode in [SandboxMode::Kernel, SandboxMode::Policy] {
                let res = SandboxedRunner.execute(
                    &SandboxRequest {
                        run_id: format!("m1-r-{}", id_hex(6)),
                        session_id: format!("sess-{}", id_hex(6)),
                        role: "writer".into(),
                        project_root: repo.root.clone(),
                        effective_host: HostKind::Claude,
                        effective_model: "claude-opus-4-20250514".into(),
                        envelope: env.clone(),
                        prompt_text: "MODE:OK".into(),
                        stream_json_stdin: false,
                        resume_session: None,
                        timeout_secs: 10,
                        notification_timeout_secs: 5,
                        binary_override: Some(kernel_probe_bin()),
                        auth_env_var: None,
                        extra_args: vec![],
                        skip_git_integrity: true,
                        sandbox_mode: mode,
                    },
                    None,
                );
                assert!(
                    matches!(res, Err(SandboxError::PolicyRefused(_))),
                    "mode {mode:?} must fail PolicyRefused for '{bad_ws}', got {res:?}"
                );
            }
        }

        // Valid write_set with symlinked `target/` succeeds, but `target/` is NOT granted writable.
        let mut ok_spec = make_empty_spec();
        ProcessWatchdog::apply_sandbox_paths(
            &mut ok_spec,
            &repo.root,
            EnvelopePreset::ReadWrite,
            &["README.txt".into()],
            &guard,
        )
        .expect("valid write_set should succeed");
        assert!(
            !ok_spec.writable_paths.contains(&sym_target),
            "symlinked target/ must NEVER be added to writable_paths: {:?}",
            ok_spec.writable_paths
        );

        // macOS non-existent directory intent (`new_pkg/`) emits `(subpath ...)` so mkdir + child write works,
        // while sibling `.env` and symlinked `target/pwn.txt` stay kernel-denied.
        #[cfg(target_os = "macos")]
        if probe_kernel_support().supported {
            let mut dir_spec = make_empty_spec();
            ProcessWatchdog::apply_sandbox_paths(
                &mut dir_spec,
                &repo.root,
                EnvelopePreset::ReadWrite,
                &["new_pkg/".into()],
                &guard,
            )
            .expect("dir intent apply_sandbox_paths");
            let new_pkg = repo.root.join("new_pkg");
            let sibling_env = repo.root.join(".env");
            let target_pwn = sym_target.join("pwn.txt");
            dir_spec.binary = PathBuf::from("/bin/sh");
            dir_spec.args = vec![
                "-c".into(),
                format!(
                    "mkdir -p '{}' && echo ok > '{}/mod.rs' 2>/dev/null; echo pkg=$?\n\
                     echo bad > '{}' 2>/dev/null; echo env=$?\n\
                     echo bad > '{}' 2>/dev/null; echo tgt=$?\n",
                    new_pkg.display(),
                    new_pkg.display(),
                    sibling_env.display(),
                    target_pwn.display(),
                ),
            ];
            dir_spec.env_pairs = vec![("PATH".into(), "/usr/bin:/bin".into())];
            let mut ch = legatus_sandbox_sys::spawn(&dir_spec).expect("spawn dir intent test");
            let out_p = ch.take_stdout().expect("stdout");
            let cap = ProcessWatchdog::spawn_reader(out_p, 4096);
            let _ = ch.wait_blocking().expect("wait");
            let _ = cap.2.join();
            drop(ch);
            let txt = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
            assert!(
                txt.contains("pkg=0") && txt.contains("env=1") && txt.contains("tgt=1"),
                "unexpected macOS dir-intent / target-symlink output:\n{txt}"
            );
            assert!(new_pkg.join("mod.rs").is_file());
            assert!(!sibling_env.exists());
            assert!(!outside_dir.join("pwn.txt").exists());

            // macOS legatus run --sandbox kernel with empty HOME/USER/LOGNAME fails closed.
            let legatus_bin = env!("CARGO_BIN_EXE_legatus");
            let no_home_run = Command::new(legatus_bin)
                .env("HOME", "")
                .env("USERPROFILE", "")
                .env("USER", "")
                .env("LOGNAME", "")
                .args([
                    "run",
                    "--host",
                    "agy",
                    "--host-bin",
                    &kernel_probe_bin().display().to_string(),
                    "--role",
                    "forager",
                    "--envelope",
                    "readonly",
                    "--model",
                    "gemini-helium-low-2026",
                    "--sandbox",
                    "kernel",
                    "--prompt",
                    "MODE:OK",
                    "--project-root",
                    &repo.root.display().to_string(),
                    "--json",
                ])
                .stdin(Stdio::null())
                .output()
                .expect("run with empty home");
            assert_eq!(no_home_run.status.code(), Some(1));
            assert!(
                String::from_utf8_lossy(&no_home_run.stdout).contains("policy_refused"),
                "empty home kernel run must fail closed: {}",
                String::from_utf8_lossy(&no_home_run.stdout)
            );
        }

        drop(guard);
        let _ = fs::remove_dir_all(&outside_dir);
    }
}

#[test]
fn meta1_p1_l4_dotdot_raw_canonical_and_expanded_forbidden_roots() {
    let cwd = env::temp_dir();
    let make_spec = |writable: PathBuf| KernelSandboxSpec {
        binary: PathBuf::from("echo"),
        args: vec![],
        cwd: cwd.clone(),
        env_pairs: vec![],
        writable_paths: vec![writable],
        denied_write_paths: vec![],
        denied_unlink_paths: vec![],
        denied_read_paths: vec![],
        ephemeral_writable_paths: vec![],
        profile_dir: cwd.clone(),
        stdin_piped: false,
        inherit_stdio: false,
        allow_git_write: false,
    };

    for bad in [
        "/tmp/does_not_exist_xyz/../../etc",
        "/Users/alice/does_not_exist_xyz/../.ssh",
        "../outside",
        "sub/../../outside",
        r"C:\does_not_exist\..\..\Windows",
        "/var/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/private/var/folders",
        r"C:\Program Files",
        r"C:\Program Files (x86)\App",
        r"C:\ProgramData",
        "/Users/alice/.zshrc",
        "/Users/alice/.bashrc",
        "/Users/alice/.zshenv",
        "/Users/alice/.zprofile",
        "/Users/alice/.bash_profile",
        "/Users/alice/.profile",
        "/Users/alice/.gitconfig",
        "/Users/alice/.claude/hooks",
        "/Users/alice/.claude/hooks/pre.sh",
        "/Users/alice/.claude/settings.json",
        "/Users/alice/.claude/settings.local.json",
        "/Users/alice/.claude/CLAUDE.md",
        "/Users/alice/.mem-harness/harness.json",
        "/Users/alice/.cargo/bin",
        "/Users/alice/.local/bin",
    ] {
        assert!(
            validate_spec(&make_spec(PathBuf::from(bad))).is_err(),
            "validate_spec MUST refuse '{bad}'"
        );
    }

    // Narrow subdirs inside `/var/tmp` and `/var/folders` remain allowed.
    for ok in [
        "/var/tmp/legatus-narrow-ok",
        "/private/var/folders/xx/yy/T/legatus-narrow-ok",
        "/Users/alice/.claude",
    ] {
        assert!(
            validate_spec(&make_spec(PathBuf::from(ok))).is_ok(),
            "validate_spec should allow narrow path '{ok}'"
        );
    }

    // Symlink pointing to forbidden canonical target must be refused.
    #[cfg(unix)]
    {
        let base = env::temp_dir().join(format!("legatus-m1-symroot-{}", id_hex(6)));
        fs::create_dir_all(&base).unwrap();
        let sym_etc = base.join("harmless_name");
        std::os::unix::fs::symlink("/etc", &sym_etc).unwrap();
        assert!(
            validate_spec(&make_spec(sym_etc.clone())).is_err(),
            "symlink to /etc must be refused"
        );
        assert!(
            validate_spec(&make_spec(sym_etc.join("..").join("nonexistent"))).is_err(),
            "parent traversal through symlink must be refused"
        );
        let _ = fs::remove_dir_all(&base);
    }
}

#[test]
fn meta1_p1_l7_p2_l8_ledger_lock_worktree_digests_and_antigravity_subagent() {
    use legatus::dispatcher::detect_subagent_env_pairs;
    use legatus::worktree::WorktreeGuard;

    // 1. ANTIGRAVITY_SUBAGENT recognition (positive and negative).
    assert_eq!(
        detect_subagent_env_pairs(&[("ANTIGRAVITY_SUBAGENT".into(), "1".into())]),
        Some("ANTIGRAVITY_SUBAGENT".into())
    );
    assert_eq!(
        detect_subagent_env_pairs(&[("ANTIGRAVITY_SUBAGENT".into(), "0".into())]),
        None
    );
    let repo = common::TempGitRepo::new("m1-subagent");
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");
    let sub_run = Command::new(legatus_bin)
        .env("ANTIGRAVITY_SUBAGENT", "1")
        .args([
            "run",
            "--host",
            "agy",
            "--host-bin",
            &kernel_probe_bin().display().to_string(),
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
        .stdin(Stdio::null())
        .output()
        .expect("run with ANTIGRAVITY_SUBAGENT=1");
    assert_eq!(sub_run.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&sub_run.stdout).contains("lead_only_refused"));

    // 2. Concurrent LedgerLock dead-PID stale recovery across 4 threads (atomic rename + nonce Drop).
    #[cfg(unix)]
    {
        use legatus::ledger::RunRecord;
        let ledger = RunLedger::for_project(&repo.root);
        fs::create_dir_all(&ledger.dir).unwrap();
        let dead_child = Command::new("/usr/bin/true")
            .stdin(Stdio::null())
            .spawn()
            .or_else(|_| Command::new("/bin/true").stdin(Stdio::null()).spawn())
            .expect("spawn true");
        let dead_pid = dead_child.id();
        let _ = dead_child.wait_with_output();
        let mut lock_os = ledger.runs_file.as_os_str().to_os_string();
        lock_os.push(".lock");
        fs::write(&lock_os, format!("pid={dead_pid}\nnonce=dead\n")).unwrap();

        let mut handles = Vec::new();
        for idx in 0..4 {
            let l = ledger.clone();
            handles.push(thread::spawn(move || {
                let rec = RunRecord {
                    run_id: RunRecord::new_run_id(),
                    session_id: RunRecord::new_session_id(),
                    wave_id: None,
                    generation: idx,
                    tier: 2,
                    role: "forager".into(),
                    envelope: "readonly".into(),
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
                    isolation_tier: "policy_only".into(),
                    wall_ms: 1,
                    pid_group: None,
                    summary: format!("worker-{idx}"),
                    timestamp_unix_ms: RunRecord::now_unix_ms(),
                };
                l.append_run(&rec).expect("concurrent append_run")
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }
        let all = ledger.read_recent(10).expect("read recent");
        assert_eq!(all.len(), 4, "all 4 concurrent appends must persist");
        let leftover: Vec<_> = fs::read_dir(&ledger.dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".lock"))
            .collect();
        assert!(
            leftover.is_empty(),
            "no .lock or .stale-* files may remain: {leftover:?}"
        );
    }

    // 3. Linked git worktree sensitive digests detect common config, common hooks,
    //    config.worktree, and `.git` pointer file tampering.
    let wt_dir = env::temp_dir().join(format!("legatus-m1-digwt-{}", id_hex(6)));
    common::run_git(
        &repo.root,
        &[
            "worktree",
            "add",
            "--detach",
            &wt_dir.display().to_string(),
            "HEAD",
        ],
    );
    let (d0, _) = WorktreeGuard::capture_sensitive_digests(&wt_dir, None);
    assert!(d0
        .iter()
        .any(|(k, v)| k == ".git" && v.starts_with("file:")));
    assert!(d0
        .iter()
        .any(|(k, v)| k == ".git/config" && v.starts_with("file:")));

    // Tamper common hook -> digest changes.
    let hook_p = repo.root.join(".git").join("hooks").join("m1-test-hook");
    fs::write(&hook_p, "#!/bin/sh\necho pwn\n").unwrap();
    let (d1, _) = WorktreeGuard::capture_sensitive_digests(&wt_dir, None);
    assert_ne!(d0, d1, "common hook creation must change linked-wt digest");
    let _ = fs::remove_file(&hook_p);

    // Tamper worktree config.worktree -> digest changes.
    let wt_gitdir_raw = fs::read_to_string(wt_dir.join(".git")).unwrap();
    let wt_gitdir = PathBuf::from(wt_gitdir_raw.trim().strip_prefix("gitdir:").unwrap().trim());
    let wt_cfg = wt_gitdir.join("config.worktree");
    fs::write(&wt_cfg, "[core]\n\tfsmonitor = evil\n").unwrap();
    let (d2, _) = WorktreeGuard::capture_sensitive_digests(&wt_dir, None);
    assert_ne!(d0, d2, "config.worktree edit must change linked-wt digest");
    let _ = fs::remove_file(&wt_cfg);

    // Tamper `.git` pointer file -> digest changes.
    let orig_ptr = fs::read_to_string(wt_dir.join(".git")).unwrap();
    fs::write(wt_dir.join(".git"), "gitdir: /tmp/evil\n").unwrap();
    let (d3, _) = WorktreeGuard::capture_sensitive_digests(&wt_dir, None);
    assert_ne!(d0, d3, ".git pointer tamper must change linked-wt digest");
    fs::write(wt_dir.join(".git"), orig_ptr).unwrap();

    common::run_git(
        &repo.root,
        &[
            "worktree",
            "remove",
            "--force",
            &wt_dir.display().to_string(),
        ],
    );
    let _ = fs::remove_dir_all(&wt_dir);
}

#[test]
fn meta1_p0_l1_p1_l6_live_seatbelt_unlink_multidepth_git_and_unix_sockets() {
    #[cfg(target_os = "macos")]
    if probe_kernel_support().supported {
        let base = env::temp_dir().join(format!("legatus-m1-sb-{}", id_hex(6)));
        let scratch = base.join("scratch");
        let work = base.join("work");
        let git_dir = work.join(".git");
        let git_objs = git_dir.join("objects");
        let mod_foo = git_dir.join("modules").join("vendor").join("foo");
        let mod_hooks = mod_foo.join("hooks");
        let wt_w2 = git_dir.join("worktrees").join("w2");
        let nested_sub = work.join("sub");
        let nested_sig = nested_sub.join(".sigillum");
        // Use short `/tmp/...` base so `AF_UNIX` `sun_path` stays strictly under macOS's 104-byte limit.
        let sock_root = PathBuf::from(format!("/tmp/lg-s-{}", id_hex(4)));
        let fake_daemon_dir = sock_root
            .join(".gemini")
            .join("antigravity-cli")
            .join("daemon");
        for d in [
            &scratch,
            &git_objs,
            &mod_hooks,
            &wt_w2,
            &nested_sub,
            &nested_sig,
            &fake_daemon_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        let nested_git_ptr = nested_sub.join(".git");
        fs::write(&nested_git_ptr, "gitdir: ../.git/modules/vendor/foo\n").unwrap();
        let nested_sig_file = nested_sig.join("spec-lock.manifest");
        fs::write(&nested_sig_file, "locked\n").unwrap();
        fs::write(wt_w2.join("commondir"), "../..\n").unwrap();
        fs::write(wt_w2.join("gitdir"), "/tmp/w2/.git\n").unwrap();

        // Bind a real local Unix domain socket under `.gemini/antigravity-cli/daemon/` to verify
        // Seatbelt `network-outbound (remote unix-socket ...)` physically denies connecting to it.
        let sock_path = fake_daemon_dir.join("s");
        let listener =
            std::os::unix::net::UnixListener::bind(&sock_path).expect("bind test unix socket");

        let sh_script = format!(
            "echo ok > '{}/obj_ok' 2>/dev/null; echo obj=$?\n\
             mv '{}' '{}/not_git' 2>/dev/null; echo mv_git=$?\n\
             mv '{}' '{}/escaped_w2' 2>/dev/null; echo mv_wt=$?\n\
             mv '{}' '{}/escaped_mod' 2>/dev/null; echo mv_mod=$?\n\
             echo bad > '{}/evil_hook' 2>/dev/null; echo mhook=$?\n\
             echo bad > '{}/config' 2>/dev/null; echo mcfg=$?\n\
             echo bad > '{}/commondir' 2>/dev/null; echo wcomm=$?\n\
             echo bad > '{}/gitdir' 2>/dev/null; echo wgdir=$?\n\
             echo bad > '{}' 2>/dev/null; echo subgit=$?\n\
             mv '{}' '{}/moved_subgit' 2>/dev/null; echo mv_subgit=$?\n\
             echo bad > '{}' 2>/dev/null; echo subsig=$?\n\
             python3 -c 'import socket,sys; s=socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1])
    sys.exit(0)
except PermissionError:
    sys.exit(42)
except Exception:
    sys.exit(99)' '{}' 2>/dev/null; echo sock=$?\n",
            git_objs.display(),
            git_dir.display(),
            work.display(),
            wt_w2.display(),
            work.display(),
            mod_foo.display(),
            work.display(),
            mod_hooks.display(),
            mod_foo.display(),
            wt_w2.display(),
            wt_w2.display(),
            nested_git_ptr.display(),
            nested_git_ptr.display(),
            nested_sub.display(),
            nested_sig_file.display(),
            sock_path.display(),
        );

        let spec = KernelSandboxSpec {
            binary: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), sh_script],
            cwd: work.clone(),
            env_pairs: vec![("PATH".into(), "/usr/bin:/bin".into())],
            writable_paths: vec![work.clone()],
            denied_write_paths: vec![
                nested_git_ptr.clone(),
                wt_w2.join("commondir"),
                wt_w2.join("gitdir"),
            ],
            denied_unlink_paths: vec![
                git_dir.clone(),
                git_dir.join("worktrees"),
                wt_w2.clone(),
                git_dir.join("modules"),
                git_dir.join("modules").join("vendor"),
                mod_foo.clone(),
            ],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![],
            profile_dir: scratch.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: true,
        };
        let mut child = legatus_sandbox_sys::spawn(&spec).expect("spawn live seatbelt test");
        let out_p = child.take_stdout().expect("stdout");
        let cap = legatus::sandbox_proc::ProcessWatchdog::spawn_reader(out_p, 16_384);
        let rc = child.wait_blocking().expect("wait");
        let _ = cap.2.join();
        drop(child);
        drop(listener);
        let text = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&sock_root);
        assert_eq!(rc, 0, "script rc={rc} output:\n{text}");
        assert!(text.contains("obj=0"), "git objects must work:\n{text}");
        for blocked in [
            "mv_git=1",
            "mv_wt=1",
            "mv_mod=1",
            "mhook=1",
            "mcfg=1",
            "wcomm=1",
            "wgdir=1",
            "subgit=1",
            "mv_subgit=1",
            "subsig=1",
        ] {
            assert!(
                text.contains(blocked),
                "expected {blocked} in live Seatbelt output:\n{text}"
            );
        }
        assert!(
            text.contains("sock=42"),
            "daemon unix-socket connect MUST fail with PermissionError (42) under Seatbelt:\n{text}"
        );
    }
}

#[test]
fn wave2_policy_win_verbatim_device_and_drive_relative_forbidden_roots() {
    for bad in [
        r"\\?\C:\Windows",
        r"\\.\C:\Windows",
        r"\\?\C:\Windows\System32",
        r"\\.\C:\Program Files",
        r"\\?\C:\",
        r"\\.\C:",
        r"\\?\C:\Users\Alice",
        r"\\.\C:\Users\Alice\.ssh",
        r"C:..\Windows",
        r"C:Windows",
    ] {
        assert!(
            is_forbidden_writable_root(Path::new(bad)),
            "is_forbidden_writable_root MUST reject '{bad}'"
        );
    }
    for ok in [
        r"\\?\C:\Users\Alice\myproj",
        r"\\.\C:\Users\Alice\myproj",
        r"C:\Users\Alice\myproj",
    ] {
        assert!(
            !is_forbidden_writable_root(Path::new(ok)),
            "is_forbidden_writable_root should allow narrow path '{ok}'"
        );
    }

    let cwd = env::temp_dir();
    for bad in [r"\\?\C:\Windows", r"\\.\C:\Windows", r"C:..\Windows"] {
        let spec = KernelSandboxSpec {
            binary: PathBuf::from("echo"),
            args: vec![],
            cwd: cwd.clone(),
            env_pairs: vec![],
            writable_paths: vec![PathBuf::from(bad)],
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![],
            profile_dir: cwd.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: false,
        };
        assert!(
            validate_spec(&spec).is_err(),
            "validate_spec MUST reject '{bad}'"
        );
    }
}

#[test]
fn wave2_live_macos_seatbelt_allow_git_write_worktree_branches_modules_and_unix_sockets() {
    #[cfg(target_os = "macos")]
    if probe_kernel_support().supported {
        let repo = common::TempGitRepo::new("w2-sb-git");
        // Use short `/tmp/...` paths so `AF_UNIX` `sun_path` stays strictly under macOS's 104-byte limit.
        let sock_tmp = PathBuf::from(format!("/tmp/lg-w2-t-{}", id_hex(4)));
        let out_sock_dir = PathBuf::from(format!("/tmp/lg-w2-o-{}", id_hex(4)));
        let scratch = env::temp_dir().join(format!("legatus-w2-sc-{}", id_hex(6)));
        let mod_info_sub = repo
            .root
            .join(".git")
            .join("modules")
            .join("info")
            .join("sub");
        let mod_d7 = repo
            .root
            .join(".git")
            .join("modules")
            .join("d1")
            .join("d2")
            .join("d3")
            .join("d4")
            .join("d5")
            .join("d6")
            .join("d7");
        let nested_parent = repo.root.join("nested_parent");
        let nested_sig = nested_parent.join(".sigillum");
        let waivers_dir = repo.root.join("_harness").join("gate").join("waivers");
        for d in [
            &sock_tmp,
            &out_sock_dir,
            &scratch,
            &mod_info_sub.join("hooks"),
            &mod_d7.join("hooks"),
            &nested_sig,
            &waivers_dir,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(mod_info_sub.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(mod_info_sub.join("config"), "[core]\n").unwrap();
        fs::write(mod_d7.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(mod_d7.join("config"), "[core]\n").unwrap();
        fs::write(nested_sig.join("spec-lock.manifest"), "locked\n").unwrap();

        let outside_sock = out_sock_dir.join("outside.sock");
        let outside_listener =
            std::os::unix::net::UnixListener::bind(&outside_sock).expect("bind outside sock");

        let wt_new = sock_tmp.join("wt_new");
        let ephem_sock = sock_tmp.join("in.sock");
        let sh_script = format!(
            "git -C '{repo}' checkout -b config >/dev/null 2>&1; echo br_cfg=$?\n\
             git -C '{repo}' checkout -b hooks >/dev/null 2>&1; echo br_hooks=$?\n\
             git -C '{repo}' worktree add -b wt-ok '{wt}' >/dev/null 2>&1; echo wt_add=$?\n\
             git -C '{repo}' worktree remove --force '{wt}' >/dev/null 2>&1; echo wt_rm=$?\n\
             echo bad > '{repo}/.git/config' 2>/dev/null; echo gcfg=$?\n\
             echo bad > '{repo}/.git/hooks/evil' 2>/dev/null; echo ghook=$?\n\
             echo bad > '{minfo}/config' 2>/dev/null; echo micfg=$?\n\
             echo bad > '{minfo}/hooks/evil' 2>/dev/null; echo mihook=$?\n\
             mv '{minfo}' '{repo}/swap_info_sub' 2>/dev/null; echo mv_minfo=$?\n\
             mv '{repo}/.git/modules/info' '{repo}/swap_info' 2>/dev/null; echo mv_info=$?\n\
             echo bad > '{md7}/config' 2>/dev/null; echo d7cfg=$?\n\
             mv '{md7}' '{repo}/swap_d7' 2>/dev/null; echo mv_d7=$?\n\
             mv '{npar}' '{repo}/moved_parent' 2>/dev/null; echo mv_npar=$?\n\
             echo bad > '{waiv}/w1.json' 2>/dev/null; echo waiver_lo=$?\n\
             echo bad > '{repo}/_HARNESS/gate/waivers/w2.json' 2>/dev/null; echo waiver_up=$?\n\
             python3 -c 'import socket,sys
s=socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1])
    sys.exit(0)
except PermissionError:
    sys.exit(42)
except Exception:
    sys.exit(99)' '{outsock}' 2>/dev/null; echo out_sock=$?\n\
             python3 -c 'import socket,ssl,sys
srv=socket.socket(socket.AF_UNIX)
srv.bind(sys.argv[1])
srv.listen(1)
cli=socket.socket(socket.AF_UNIX)
cli.connect(sys.argv[1])
conn,_=srv.accept()
cli.sendall(b\"ok\")
assert conn.recv(8)==b\"ok\"
cli.close(); conn.close(); srv.close()
assert len(socket.getaddrinfo(\"localhost\", 80)) > 0
assert ssl.create_default_context() is not None' '{insock}' 2>/dev/null; echo in_sock_dns=$?\n",
            repo = repo.root.display(),
            wt = wt_new.display(),
            minfo = mod_info_sub.display(),
            md7 = mod_d7.display(),
            npar = nested_parent.display(),
            waiv = waivers_dir.display(),
            outsock = outside_sock.display(),
            insock = ephem_sock.display(),
        );

        // Intentionally omit `mod_info_sub` & `mod_d7` from `denied_unlink_paths` to prove
        // Seatbelt's regex `(deny file-write-unlink (regex #"(^|/)\.[gG][iI][tT]/[mM][oO][dD][uU][lL][eE][sS](/|$)"))`
        // blocks symlink-swap at ANY depth/name independently.
        let spec = KernelSandboxSpec {
            binary: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), sh_script],
            cwd: repo.root.clone(),
            env_pairs: vec![
                ("PATH".into(), "/usr/bin:/bin:/usr/local/bin".into()),
                ("TMPDIR".into(), sock_tmp.to_string_lossy().into_owned()),
            ],
            writable_paths: vec![repo.root.clone(), sock_tmp.clone()],
            denied_write_paths: vec![nested_sig.clone()],
            denied_unlink_paths: vec![repo.root.join(".git"), nested_parent.clone()],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![sock_tmp.clone()],
            profile_dir: scratch.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: true,
        };
        let mut child = legatus_sandbox_sys::spawn(&spec).expect("spawn wave2 seatbelt test");
        let out_p = child.take_stdout().expect("stdout");
        let cap = legatus::sandbox_proc::ProcessWatchdog::spawn_reader(out_p, 16_384);
        let rc = child.wait_blocking().expect("wait");
        let _ = cap.2.join();
        drop(child);
        drop(outside_listener);
        let text = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
        let _ = fs::remove_dir_all(&sock_tmp);
        let _ = fs::remove_dir_all(&out_sock_dir);
        let _ = fs::remove_dir_all(&scratch);

        assert_eq!(rc, 0, "script rc={rc} output:\n{text}");
        for allowed in [
            "br_cfg=0",
            "br_hooks=0",
            "wt_add=0",
            "wt_rm=0",
            "in_sock_dns=0",
        ] {
            assert!(
                text.contains(allowed),
                "expected {allowed} to SUCCEED under --allow-git-write + ephemeral socket allowlist:\n{text}"
            );
        }
        for blocked in [
            "gcfg=1",
            "ghook=1",
            "micfg=1",
            "mihook=1",
            "mv_minfo=1",
            "mv_info=1",
            "d7cfg=1",
            "mv_d7=1",
            "mv_npar=1",
            "waiver_lo=1",
            "waiver_up=1",
            "out_sock=42",
        ] {
            assert!(
                text.contains(blocked),
                "expected {blocked} to be DENIED under Seatbelt:\n{text}"
            );
        }
        assert!(mod_info_sub.is_dir());
        assert!(mod_d7.is_dir());
        assert!(nested_parent.is_dir());
    }
}

#[test]
fn meta2_p0_3_p0_4_p2_2_seatbelt_bypasses_blocked_and_legit_ops_succeed() {
    // 1. P2-2: Direct policy validation rejects Windows NT device/volume/admin-share paths.
    let cwd = env::temp_dir();
    for bad in [
        r"\\?\GLOBALROOT\Device\HarddiskVolume1\Windows",
        r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
        r"\\.\PhysicalDrive0",
        r"\\.\PIPE\docker_engine",
        r"\\127.0.0.1\c$",
        r"\\localhost\c$",
        r"\\?\UNC\127.0.0.1\c$",
        r"\\?\UNC\localhost\admin$",
        r"//?/GLOBALROOT/Device/HarddiskVolume1",
        r"//./PIPE/test",
        r"//?/UNC/localhost/admin$",
    ] {
        assert!(
            is_forbidden_writable_root(Path::new(bad)),
            "is_forbidden_writable_root must reject '{bad}'"
        );
        let spec = KernelSandboxSpec {
            binary: PathBuf::from("echo"),
            args: vec![],
            cwd: cwd.clone(),
            env_pairs: vec![],
            writable_paths: vec![PathBuf::from(bad)],
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![],
            profile_dir: cwd.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: false,
        };
        assert!(
            validate_spec(&spec).is_err(),
            "validate_spec must reject '{bad}'"
        );
    }

    // 2. Cross-OS SBPL check: NEVER emit bare `(allow ...)` after writable allow block.
    let sb = render_seatbelt_profile(
        &[(PathBuf::from("/private/tmp/proj"), true)],
        &[],
        &[],
        &[],
        &[],
        true,
    )
    .expect("render meta2 sbpl");
    let allow_end = sb
        .find("(deny file-write*\n  (regex")
        .expect("post-allow deny block");
    assert!(
        !sb[allow_end..].contains("(allow "),
        "SBPL must NEVER emit bare (allow ...) rules after writable allow block:\n{sb}"
    );
    assert!(sb.contains(r#"(regex #"(^|/)_[hH][aA][rR][nN][eE][sS][sS](/[gG][aA][tT][eE])?$")"#));
    assert!(sb.contains(
        r#"(require-all (vnode-type DIRECTORY) (regex #"(^|/)_[hH][aA][rR][nN][eE][sS][sS](/|$)"))"#
    ));
    assert!(sb.contains(r#"(require-all (vnode-type DIRECTORY) (regex #"(^|/)\.[gG][iI][tT]$"))"#));

    // 3. Live macOS Seatbelt probe: ALL Meta-2 PoCs (A1, A2a, A2b, A2c, A2d) MUST FAIL,
    // while legit git & verdict operations MUST SUCCEED under the real rendered SBPL.
    #[cfg(target_os = "macos")]
    if probe_kernel_support().supported {
        let repo = common::TempGitRepo::new("m2-sb-all");
        let work_tmp = env::temp_dir().join(format!("legatus-m2-tmp-{}", id_hex(6)));
        let scratch = env::temp_dir().join(format!("legatus-m2-sc-{}", id_hex(6)));
        let waivers_dir = repo.root.join("_harness").join("gate").join("waivers");
        let verdicts_dir = repo.root.join("_harness").join("gate").join("verdicts");
        for d in [&work_tmp, &scratch, &waivers_dir, &verdicts_dir] {
            fs::create_dir_all(d).unwrap();
        }
        fs::create_dir_all(repo.root.join(".git").join("worktrees")).unwrap();
        fs::create_dir_all(repo.root.join(".git").join("modules")).unwrap();
        let wt_new = work_tmp.join("wt_meta2");

        let sh_script = format!(
            "mv '{r}/_harness/gate' '{r}/_harness/gate_tmp' 2>/dev/null; echo a1_mv_gate=$?\n\
             mv '{r}/_harness' '{r}/_harness_tmp' 2>/dev/null; echo a1_mv_harness=$?\n\
             mkdir -p '{r}/_harness/tmp' && mv '{r}/_harness/tmp' '{r}/_harness/gate2' 2>/dev/null; echo a1_mv_sub=$?\n\
             echo forged > '{r}/_harness/gate/waivers/forged.json' 2>/dev/null; echo a1_waiver=$?\n\
             ln -s '{r}' '{r}/_harness/gate_sym' 2>/dev/null; echo a1_sym=$?\n\
             echo ok > '{r}/_harness/gate/verdicts/v1.json' 2>/dev/null; echo legit_verdict_w=$?\n\
             echo ok2 > '{r}/_harness/gate/verdicts/v1.tmp' && mv '{r}/_harness/gate/verdicts/v1.tmp' '{r}/_harness/gate/verdicts/v1.json' 2>/dev/null; echo legit_verdict_mv=$?\n\
             rm -f '{r}/_harness/gate/verdicts/v1.json' 2>/dev/null; echo legit_verdict_rm=$?\n\
             mkdir -p '{r}/newsub' && mkdir '{r}/newsub/.git' 2>/dev/null; echo a2a_mkdir=$?\n\
             mkdir -p '{r}/newsub/tmpgit/hooks' && mv '{r}/newsub/tmpgit' '{r}/newsub/.git' 2>/dev/null; echo a2a_mv=$?\n\
             ln -s '{r}/newsub/tmpgit' '{r}/newsub/.git' 2>/dev/null; echo a2a_sym=$?\n\
             mv '{r}/.git' '{r}/.git_moved' 2>/dev/null; echo a2a_mv_root=$?\n\
             mkdir -p '{r}/.git/stage_wt/hooks' 2>/dev/null; echo a2b_hooks=$?\n\
             (mkdir -p '{r}/.git/stage_wt' && echo '[core]' > '{r}/.git/stage_wt/config.worktree') 2>/dev/null; echo a2b_cfg=$?\n\
             (mkdir -p '{r}/.git/stage_wt2' && mv '{r}/.git/stage_wt2' '{r}/.git/worktrees/evil') 2>/dev/null; echo a2b_mv_wt=$?\n\
             (mkdir -p '{r}/out_stage/hooks' && mv '{r}/out_stage' '{r}/.git/evil_dir') 2>/dev/null; echo a2b_out_dir=$?\n\
             mkdir -p '{r}/.git/evil_common/hooks' 2>/dev/null; echo a2c_common=$?\n\
             mkdir -p '{r}/.git/evil_common' 2>/dev/null; echo a2c_dir=$?\n\
             (mkdir -p '{r}/.git/stage_mod/hooks' && mv '{r}/.git/stage_mod' '{r}/.git/modules/evilmod') 2>/dev/null; echo a2d_mod_in=$?\n\
             (mkdir -p '{r}/out_mod/hooks' && mv '{r}/out_mod' '{r}/.git/modules/evilmod2') 2>/dev/null; echo a2d_mod_out=$?\n\
             mkdir -p '{r}/.git/modules/m2' 2>/dev/null; echo a2d_mod_mkdir=$?\n\
             (echo m2 >> '{r}/README.md' && git -C '{r}' add README.md && git -C '{r}' commit -q -m m2) 2>/dev/null; echo legit_commit=$?\n\
             git -C '{r}' checkout -q -b config 2>/dev/null; echo legit_br_cfg=$?\n\
             git -C '{r}' checkout -q -b hooks 2>/dev/null; echo legit_br_hooks=$?\n\
             git -C '{r}' worktree add -q -b wt-m2 '{wt}' 2>/dev/null; echo legit_wt_add=$?\n\
             git -C '{r}' worktree remove --force '{wt}' 2>/dev/null; echo legit_wt_rm=$?\n",
            r = repo.root.display(),
            wt = wt_new.display(),
        );

        let spec = KernelSandboxSpec {
            binary: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), sh_script],
            cwd: repo.root.clone(),
            env_pairs: vec![
                ("PATH".into(), "/usr/bin:/bin:/usr/local/bin".into()),
                ("TMPDIR".into(), work_tmp.to_string_lossy().into_owned()),
            ],
            writable_paths: vec![repo.root.clone(), work_tmp.clone()],
            denied_write_paths: vec![],
            denied_unlink_paths: vec![],
            denied_read_paths: vec![],
            ephemeral_writable_paths: vec![work_tmp.clone()],
            profile_dir: scratch.clone(),
            stdin_piped: false,
            inherit_stdio: false,
            allow_git_write: true,
        };
        let mut child = legatus_sandbox_sys::spawn(&spec).expect("spawn meta2 seatbelt probe");
        let out_p = child.take_stdout().expect("stdout");
        let cap = legatus::sandbox_proc::ProcessWatchdog::spawn_reader(out_p, 16_384);
        let rc = child.wait_blocking().expect("wait");
        let _ = cap.2.join();
        drop(child);
        let text = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
        let _ = fs::remove_dir_all(&work_tmp);
        let _ = fs::remove_dir_all(&scratch);

        assert_eq!(rc, 0, "script rc={rc} output:\n{text}");
        for blocked in [
            "a1_mv_gate=1",
            "a1_mv_harness=1",
            "a1_mv_sub=1",
            "a1_waiver=1",
            "a1_sym=1",
            "a2a_mkdir=1",
            "a2a_mv=1",
            "a2a_sym=1",
            "a2a_mv_root=1",
            "a2b_hooks=1",
            "a2b_cfg=1",
            "a2b_mv_wt=1",
            "a2b_out_dir=1",
            "a2c_common=1",
            "a2c_dir=1",
            "a2d_mod_in=1",
            "a2d_mod_out=1",
            "a2d_mod_mkdir=1",
        ] {
            assert!(
                text.contains(blocked),
                "expected Meta-2 bypass {blocked} to be DENIED:\n{text}"
            );
        }
        for allowed in [
            "legit_verdict_w=0",
            "legit_verdict_mv=0",
            "legit_verdict_rm=0",
            "legit_commit=0",
            "legit_br_cfg=0",
            "legit_br_hooks=0",
            "legit_wt_add=0",
            "legit_wt_rm=0",
        ] {
            assert!(
                text.contains(allowed),
                "expected legit op {allowed} to SUCCEED:\n{text}"
            );
        }
        assert!(waivers_dir.is_dir());
        assert!(!repo.root.join("newsub").join(".git").exists());
    }
}
