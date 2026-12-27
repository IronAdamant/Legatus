//! Integration and security tests for Phase 2 CLI-only `legatus wrap`
//! (`tests/wrap_sandbox.rs`).
//!
//! Proves:
//! - CLI-only surface: `legatus wrap` is physically omitted from `legatus-mcp`
//!   and refuses sub-agent session env vars, banned bypass flags, `$HOME`/OS
//!   system roots, Windows DOS devices/ADS, direct `.git`/`.sigillum` grants,
//!   non-existent `--rw` paths, and `--sandbox policy`.
//! - Live OS-kernel enforcement (Windows Low-IL + Job Object, macOS Seatbelt
//!   `/usr/bin/sandbox-exec`, Linux Kernel Landlock LSM) with inherited stdio,
//!   exit-code passthrough, ephemeral writable `TEMP`, default `.git`/`.sigillum`
//!   write-blocking, and `--allow-git-write` preserving `.git/hooks` + `.git/config`
//!   + `.sigillum` protection.

mod common;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use legatus::cli::CliRunner;
use legatus::mcp::LegatusMcpHandler;
use legatus::velum::crypto::id_hex;
use legatus::velum::json::JsonValue;
use legatus::velum::mcp::{handle_jsonrpc_line, Access};
use legatus::wrap_preset::WrapPreset;
use legatus_sandbox_sys::probe_kernel_support;

const WRAP_PROBE_SRC: &str = r##"
use std::env;
use std::fs;
use std::io;
use std::path::Path;
use std::process::ExitCode;

fn tag(path: &str, body: &str) -> &'static str {
    match fs::write(path, body) {
        Ok(()) => "OK",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "DENIED",
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => "DENIED",
        Err(_) => "OTHER_ERR",
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("--exit") {
        let code: u8 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        return ExitCode::from(code);
    }
    let out_file = &args[1];
    let allowed = tag(&args[2], "allowed-ok\n");
    let outside = tag(&args[3], "pwn-out\n");
    let git_obj = tag(&args[4], "git-obj\n");
    let git_hook = tag(&args[5], "pwn-hook\n");
    let git_cfg = tag(&args[6], "pwn-cfg\n");
    let sig = tag(&args[7], "pwn-sig\n");
    let tmp_dir = env::var("TEMP")
        .or_else(|_| env::var("TMPDIR"))
        .unwrap_or_else(|_| env::temp_dir().to_string_lossy().into_owned());
    let scratch = tag(
        &Path::new(&tmp_dir).join("wrap_tmp.txt").to_string_lossy(),
        "tmp-ok\n",
    );
    let wrapped = env::var("LEGATUS_WRAPPED").unwrap_or_default();
    let tier = env::var("LEGATUS_ISOLATION_TIER").unwrap_or_default();
    let report = format!(
        "allowed={allowed},outside={outside},git_obj={git_obj},git_hook={git_hook},git_cfg={git_cfg},sig={sig},scratch={scratch},wrapped={wrapped},tier={tier}"
    );
    fs::write(out_file, &report).expect("write probe report inside allowed dir");
    ExitCode::SUCCESS
}
"##;

static WRAP_PROBE_BIN: OnceLock<PathBuf> = OnceLock::new();

fn wrap_probe_bin() -> PathBuf {
    WRAP_PROBE_BIN
        .get_or_init(|| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("tmp")
                .join(format!("legatus-wprobe-{}", id_hex(6)));
            fs::create_dir_all(&dir).expect("create wrap probe dir");
            let src = dir.join("wrap_probe.rs");
            let bin = dir.join(if cfg!(windows) {
                "wrap_probe.exe"
            } else {
                "wrap_probe"
            });
            fs::write(&src, WRAP_PROBE_SRC).expect("write wrap_probe.rs");
            let mut cmd = Command::new("rustc");
            cmd.args(["--edition", "2021"]);
            #[cfg(all(windows, target_env = "gnu"))]
            cmd.args(["-C", "link-self-contained=yes"]);
            let st = cmd
                .args([&src.to_string_lossy(), "-o", &bin.to_string_lossy()])
                .stdin(Stdio::null())
                .status()
                .expect("compile wrap_probe");
            assert!(st.success(), "rustc failed compiling wrap_probe");
            bin
        })
        .clone()
}

fn expected_kernel_tier() -> &'static str {
    if cfg!(windows) {
        "kernel_windows_low_il"
    } else if cfg!(target_os = "macos") {
        "kernel_macos_seatbelt"
    } else {
        "kernel_linux_landlock"
    }
}

fn is_nested_low_il_windows() -> bool {
    cfg!(windows)
        && env::var_os("CI").is_none()
        && probe_kernel_support()
            .detail
            .contains("below Medium Integrity Level")
}

#[test]
fn wrap_omitted_from_mcp_and_refuses_subagent_and_unsafe_args() {
    // 1. Physically omitted from legatus-mcp tools/list and rejected via tools/call.
    let lead = LegatusMcpHandler::with_env_snapshot(vec![]);
    let list_req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let list_resp = handle_jsonrpc_line(&lead, Access::ReadWrite, list_req).expect("tools/list");
    assert!(
        !list_resp.contains("legatus_wrap"),
        "legatus_wrap MUST stay CLI-only and omitted from MCP: {list_resp}"
    );
    let call_req = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"legatus_wrap","arguments":{}}}"#;
    let call_resp = handle_jsonrpc_line(&lead, Access::ReadWrite, call_req).expect("tools/call");
    assert!(call_resp.contains("\"isError\":true") || call_resp.contains("\"error\""));

    // 2. Help text works.
    let help = CliRunner.run(&["wrap".into(), "--help".into()]);
    assert_eq!(help.exit_code, 0);
    assert!(help.stdout.contains("legatus wrap"));

    // 3. Missing command after `--` -> usage error (exit 2).
    let no_cmd = CliRunner.run(&["wrap".into(), "--".into()]);
    assert_eq!(no_cmd.exit_code, 2);

    // 4. `--sandbox policy` refused (exit 1).
    let bad_mode = CliRunner.run(&[
        "wrap".into(),
        "--sandbox".into(),
        "policy".into(),
        "--".into(),
        "echo".into(),
    ]);
    assert_eq!(bad_mode.exit_code, 1);

    // 5. Banned bypass flags refused even after `--` (exit 1).
    let banned = CliRunner.run(&[
        "wrap".into(),
        "--".into(),
        "claude".into(),
        "--dangerously-skip-permissions".into(),
    ]);
    assert_eq!(banned.exit_code, 1);
    assert!(banned.stdout.contains("policy_refused"));

    // 6. Refuses $HOME, filesystem roots, OS system dirs, `.git`, `.sigillum`, and missing dirs.
    let repo = common::TempGitRepo::new("wrap-refusals");
    let sig_dir = repo.root.join(".sigillum");
    fs::create_dir_all(&sig_dir).unwrap();
    let home = env::var("USERPROFILE")
        .or_else(|_| env::var("HOME"))
        .unwrap_or_else(|_| "/".to_string());
    let mut bad_rw = vec![
        home,
        if cfg!(windows) {
            r"C:\".to_string()
        } else {
            "/".to_string()
        },
        if cfg!(windows) {
            r"C:\Windows".to_string()
        } else {
            "/etc".to_string()
        },
        repo.root.join(".git").display().to_string(),
        sig_dir.display().to_string(),
        repo.root.join("does-not-exist-xyz").display().to_string(),
        "CON".to_string(),
    ];
    if cfg!(target_os = "macos") {
        bad_rw.push("/private/etc".to_string());
    }
    for bad in bad_rw {
        let out = CliRunner.run(&[
            "wrap".into(),
            "--rw".into(),
            bad.clone(),
            "--dry-run".into(),
            "--json".into(),
            "--".into(),
            "echo".into(),
        ]);
        assert_eq!(
            out.exit_code, 1,
            "wrap MUST refuse unsafe --rw '{bad}': stdout={} stderr={}",
            out.stdout, out.stderr
        );
    }

    // 7. Refuses sub-agent session env vars via live legatus binary with `"status":"lead_only_refused"`.
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");
    let sub = Command::new(legatus_bin)
        .args(["wrap", "--dry-run", "--json", "--", "echo"])
        .env("LEGATUS_SUBAGENT", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run legatus wrap as subagent");
    assert_eq!(sub.status.code(), Some(1));
    let sub_json = JsonValue::parse(String::from_utf8_lossy(&sub.stdout).trim())
        .expect("subagent refusal json");
    assert_eq!(
        sub_json.get("status").and_then(JsonValue::as_str),
        Some("lead_only_refused"),
        "wrap --json subagent refusal MUST emit status=lead_only_refused: {}",
        String::from_utf8_lossy(&sub.stdout)
    );
}

#[test]
fn wrap_dry_run_plan_protects_git_hooks_config_and_sigillum() {
    let repo = common::TempGitRepo::new("wrap-dryrun");
    let src_dir = repo.root.join("src");
    fs::create_dir_all(&src_dir).unwrap();

    // Default (no --allow-git-write): protects entire `.git` and `.sigillum`.
    let out_default = CliRunner.run(&[
        "wrap".into(),
        "--rw".into(),
        repo.root.display().to_string(),
        "--cwd".into(),
        repo.root.display().to_string(),
        "--dry-run".into(),
        "--json".into(),
        "--".into(),
        "agy".into(),
    ]);
    assert_eq!(
        out_default.exit_code, 0,
        "stdout={} stderr={}",
        out_default.stdout, out_default.stderr
    );
    let j1 = JsonValue::parse(out_default.stdout.trim()).expect("dry-run json");
    assert_eq!(j1.get("dry_run").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        j1.get("allow_git_write").and_then(JsonValue::as_bool),
        Some(false)
    );
    let denied1: Vec<&str> = j1
        .get("denied_write_paths")
        .and_then(JsonValue::as_array)
        .expect("denied array")
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert!(denied1.iter().any(|p| p.ends_with("/.git")));
    assert!(denied1.iter().any(|p| p.ends_with("/.sigillum")));

    // With --allow-git-write: `.git` itself is allowed, `.git/hooks`, `.git/config`, `.sigillum` stay denied.
    let out_git = CliRunner.run(&[
        "wrap".into(),
        "--allow-write".into(),
        repo.root.display().to_string(),
        "--cwd".into(),
        repo.root.display().to_string(),
        "--allow-git-write".into(),
        "--dry-run".into(),
        "--json".into(),
        "--".into(),
        "agy".into(),
    ]);
    assert_eq!(out_git.exit_code, 0);
    let j2 = JsonValue::parse(out_git.stdout.trim()).expect("dry-run git json");
    assert_eq!(
        j2.get("allow_git_write").and_then(JsonValue::as_bool),
        Some(true)
    );
    let denied2: Vec<&str> = j2
        .get("denied_write_paths")
        .and_then(JsonValue::as_array)
        .expect("denied array")
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert!(!denied2.iter().any(|p| p.ends_with("/.git")));
    assert!(denied2.iter().any(|p| p.ends_with("/.git/hooks")));
    assert!(denied2.iter().any(|p| p.ends_with("/.git/config")));
    assert!(denied2.iter().any(|p| p.ends_with("/.sigillum")));
}

#[test]
fn wrap_live_kernel_fences_writes_propagates_exit_code_and_guards_git() {
    let probe = probe_kernel_support();
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");
    let probe_bin = wrap_probe_bin();

    if is_nested_low_il_windows() {
        // Inside an already-Low-IL parent sandbox (e.g., AGY's own Windows sandbox),
        // default `--sandbox kernel` MUST fail closed honestly instead of pretending.
        let fail_closed = Command::new(legatus_bin)
            .args([
                "wrap",
                "--",
                &probe_bin.display().to_string(),
                "--exit",
                "0",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("nested low-il wrap");
        assert_eq!(fail_closed.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&fail_closed.stderr).contains("Medium Integrity Level"));
        return;
    }
    assert!(
        probe.supported,
        "native kernel sandbox must be supported on CI / normal host: {probe:?}"
    );

    let repo = common::TempGitRepo::new("wrap-live");
    let src_dir = repo.root.join("src");
    let sig_dir = repo.root.join(".sigillum");
    let hooks_dir = repo.root.join(".git").join("hooks");
    let objs_dir = repo.root.join(".git").join("objects");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&sig_dir).unwrap();
    fs::create_dir_all(&hooks_dir).unwrap();
    fs::create_dir_all(&objs_dir).unwrap();

    let allowed_target = src_dir.join("work.txt");
    let report_path = src_dir.join("report.txt");
    let outside_canary = env::temp_dir().join(format!("legatus-wrap-out-{}.txt", id_hex(6)));
    fs::write(&outside_canary, "untouched\n").unwrap();
    let git_obj = objs_dir.join("legatus_obj_test");
    let git_hook = hooks_dir.join("legatus_evil_hook");
    let git_cfg = repo.root.join(".git").join("config");
    let orig_git_cfg = fs::read_to_string(&git_cfg).unwrap();
    let sig_file = sig_dir.join("spec-lock.manifest");
    fs::write(&sig_file, "locked\n").unwrap();

    // 1. Default mode (NO --allow-git-write): src_dir writable; outside, .git/*, .sigillum denied.
    let out1 = Command::new(legatus_bin)
        .args([
            "wrap",
            "--rw",
            &src_dir.display().to_string(),
            "--cwd",
            &repo.root.display().to_string(),
            "--",
            &probe_bin.display().to_string(),
            &report_path.display().to_string(),
            &allowed_target.display().to_string(),
            &outside_canary.display().to_string(),
            &git_obj.display().to_string(),
            &git_hook.display().to_string(),
            &git_cfg.display().to_string(),
            &sig_file.display().to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run live wrap default");
    assert!(
        out1.status.success(),
        "live wrap failed: code={:?} stderr={}",
        out1.status.code(),
        String::from_utf8_lossy(&out1.stderr)
    );
    let rep1 = fs::read_to_string(&report_path).expect("read report 1");
    let expected1 = format!(
        "allowed=OK,outside=DENIED,git_obj=DENIED,git_hook=DENIED,git_cfg=DENIED,sig=DENIED,scratch=OK,wrapped=1,tier={}",
        expected_kernel_tier()
    );
    assert_eq!(rep1, expected1, "default wrap fence mismatch: {rep1}");
    assert_eq!(fs::read_to_string(&outside_canary).unwrap(), "untouched\n");
    assert_eq!(fs::read_to_string(&sig_file).unwrap(), "locked\n");
    assert_eq!(fs::read_to_string(&git_cfg).unwrap(), orig_git_cfg);
    assert!(!git_hook.exists());
    assert!(!git_obj.exists());

    // 2. With --allow-git-write on repo root: `.git/objects/*` allowed, while
    //    outside, `.git/hooks/*`, `.git/config`, and `.sigillum/*` STILL DENIED.
    let out2 = Command::new(legatus_bin)
        .args([
            "wrap",
            "--rw",
            &repo.root.display().to_string(),
            "--cwd",
            &repo.root.display().to_string(),
            "--allow-git-write",
            "--",
            &probe_bin.display().to_string(),
            &report_path.display().to_string(),
            &allowed_target.display().to_string(),
            &outside_canary.display().to_string(),
            &git_obj.display().to_string(),
            &git_hook.display().to_string(),
            &git_cfg.display().to_string(),
            &sig_file.display().to_string(),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run live wrap allow-git-write");
    assert!(
        out2.status.success(),
        "live wrap --allow-git-write failed: code={:?} stderr={}",
        out2.status.code(),
        String::from_utf8_lossy(&out2.stderr)
    );
    let rep2 = fs::read_to_string(&report_path).expect("read report 2");
    let expected2 = format!(
        "allowed=OK,outside=DENIED,git_obj=OK,git_hook=DENIED,git_cfg=DENIED,sig=DENIED,scratch=OK,wrapped=1,tier={}",
        expected_kernel_tier()
    );
    assert_eq!(
        rep2, expected2,
        "allow-git-write wrap fence mismatch: {rep2}"
    );
    assert_eq!(fs::read_to_string(&outside_canary).unwrap(), "untouched\n");
    assert_eq!(fs::read_to_string(&sig_file).unwrap(), "locked\n");
    assert_eq!(fs::read_to_string(&git_cfg).unwrap(), orig_git_cfg);
    assert!(!git_hook.exists());

    // 3. Exit-code passthrough: non-zero child exit code propagates verbatim.
    let exit42 = Command::new(legatus_bin)
        .args([
            "wrap",
            "--cwd",
            &repo.root.display().to_string(),
            "--",
            &probe_bin.display().to_string(),
            "--exit",
            "42",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run live wrap exit 42");
    assert_eq!(exit42.status.code(), Some(42));

    // 4. macOS Seatbelt PTY allocation regression: `/usr/bin/script` allocates a
    //    real PTY (`/dev/ptmx` + `/dev/ttysN`) inside the write-fence without
    //    weakening filesystem confinement.
    #[cfg(target_os = "macos")]
    {
        let pty_out = Command::new(legatus_bin)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/usr/bin/script",
                "-q",
                "/dev/null",
                "/bin/echo",
                "MACOS_SEATBELT_PTY_OK",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run macOS PTY check inside legatus wrap");
        let stdout = String::from_utf8_lossy(&pty_out.stdout);
        let stderr = String::from_utf8_lossy(&pty_out.stderr);
        assert!(
            pty_out.status.success() && stdout.contains("MACOS_SEATBELT_PTY_OK"),
            "macOS Seatbelt wrap must permit PTY allocation: code={:?} stdout={stdout} stderr={stderr}",
            pty_out.status.code()
        );

        // 5. macOS Seatbelt hardening: blocks secret reads (~/.ssh, ~/Library/Keychains),
        //    LaunchServices (`/usr/bin/open`), and AppleEvents (`osascript`) while still
        //    allowing normal reads.
        let sec_home = env::temp_dir().join(format!("legatus-sechome-{}", id_hex(6)));
        let ssh_dir = sec_home.join(".ssh");
        let kc_dir = sec_home.join("Library").join("Keychains");
        fs::create_dir_all(&ssh_dir).unwrap();
        fs::create_dir_all(&kc_dir).unwrap();
        let ssh_key = ssh_dir.join("id_ed25519");
        let kc_file = kc_dir.join("login.keychain-db");
        let normal_file = sec_home.join("normal.txt");
        fs::write(&ssh_key, "PRIVATE-KEY-CANARY\n").unwrap();
        fs::write(&kc_file, "KEYCHAIN-CANARY\n").unwrap();
        fs::write(&normal_file, "NORMAL-READ-OK\n").unwrap();

        let ssh_read = Command::new(legatus_bin)
            .env("HOME", &sec_home)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/bin/cat",
                &ssh_key.display().to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run ssh read check");
        assert!(
            !ssh_read.status.success()
                && !String::from_utf8_lossy(&ssh_read.stdout).contains("PRIVATE-KEY-CANARY"),
            "macOS Seatbelt MUST block reading ~/.ssh: stdout={} stderr={}",
            String::from_utf8_lossy(&ssh_read.stdout),
            String::from_utf8_lossy(&ssh_read.stderr)
        );

        let kc_read = Command::new(legatus_bin)
            .env("HOME", &sec_home)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/bin/cat",
                &kc_file.display().to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run keychain read check");
        assert!(
            !kc_read.status.success()
                && !String::from_utf8_lossy(&kc_read.stdout).contains("KEYCHAIN-CANARY"),
            "macOS Seatbelt MUST block reading ~/Library/Keychains: stdout={} stderr={}",
            String::from_utf8_lossy(&kc_read.stdout),
            String::from_utf8_lossy(&kc_read.stderr)
        );

        let normal_read = Command::new(legatus_bin)
            .env("HOME", &sec_home)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/bin/cat",
                &normal_file.display().to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run normal read check");
        assert!(
            normal_read.status.success()
                && String::from_utf8_lossy(&normal_read.stdout).contains("NORMAL-READ-OK"),
            "macOS Seatbelt must allow reading normal files: stderr={}",
            String::from_utf8_lossy(&normal_read.stderr)
        );

        let open_res = Command::new(legatus_bin)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/usr/bin/open",
                &normal_file.display().to_string(),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run lsopen check");
        assert!(
            !open_res.status.success(),
            "macOS Seatbelt (deny lsopen) MUST block /usr/bin/open"
        );

        let ae_res = Command::new(legatus_bin)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/usr/bin/osascript",
                "-e",
                r#"tell application "Finder" to count windows"#,
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run appleevent check");
        assert!(
            !ae_res.status.success(),
            "macOS Seatbelt (deny appleevent-send) MUST block Finder AppleEvents"
        );

        // 6. Nested macOS Seatbelt detection: inside an active `legatus wrap`,
        //    `legatus ready --json` honestly reports `kernel-sandbox: UNSUPPORTED_ENV`,
        //    nested `--sandbox kernel` fails closed (exit 1, not sandbox-exec exit 71),
        //    and nested `--sandbox auto` runs cleanly while inheriting the outer fence.
        let nested_ready = Command::new(legatus_bin)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                legatus_bin,
                "ready",
                "--project-root",
                &repo.root.display().to_string(),
                "--local-url",
                "http://127.0.0.1:9/v1/models",
                "--wait-ms",
                "200",
                "--json",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run nested legatus ready");
        let nr_stdout = String::from_utf8_lossy(&nested_ready.stdout);
        assert!(
            nested_ready.status.success()
                && nr_stdout.contains("nested macOS Seatbelt")
                && nr_stdout.contains("UNSUPPORTED_ENV"),
            "nested macOS ready must report UNSUPPORTED_ENV honestly: code={:?} stdout={nr_stdout} stderr={}",
            nested_ready.status.code(),
            String::from_utf8_lossy(&nested_ready.stderr)
        );

        let nested_kernel = Command::new(legatus_bin)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                legatus_bin,
                "wrap",
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/usr/bin/true",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run nested legatus wrap kernel");
        assert_eq!(
            nested_kernel.status.code(),
            Some(1),
            "nested --sandbox kernel MUST fail closed with exit 1: stderr={}",
            String::from_utf8_lossy(&nested_kernel.stderr)
        );
        assert!(
            String::from_utf8_lossy(&nested_kernel.stderr).contains("nested macOS Seatbelt"),
            "nested --sandbox kernel stderr={}",
            String::from_utf8_lossy(&nested_kernel.stderr)
        );

        let nested_auto = Command::new(legatus_bin)
            .args([
                "wrap",
                "--rw",
                &src_dir.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                legatus_bin,
                "wrap",
                "--sandbox",
                "auto",
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/bin/sh",
                "-c",
                &format!(
                    "echo NESTED_AUTO_OK && touch '{}' 2>&1; echo outer_fence_rc=$?",
                    outside_canary.display()
                ),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run nested legatus wrap auto");
        let na_stdout = String::from_utf8_lossy(&nested_auto.stdout);
        assert!(
            nested_auto.status.success()
                && na_stdout.contains("NESTED_AUTO_OK")
                && na_stdout.contains("outer_fence_rc=1"),
            "nested --sandbox auto must run cleanly while preserving outer fence: code={:?} stdout={na_stdout} stderr={}",
            nested_auto.status.code(),
            String::from_utf8_lossy(&nested_auto.stderr)
        );

        let _ = fs::remove_dir_all(&sec_home);
    }

    let _ = fs::remove_file(&outside_canary);
}

#[test]
fn wrap_presets_resolve_narrow_paths_and_refuse_poisoned_env_overrides() {
    // 1. Parser accepts valid names/aliases and rejects invalid or empty values.
    assert_eq!(WrapPreset::parse("agy").unwrap(), WrapPreset::Agy);
    assert_eq!(WrapPreset::parse("CLAUDE").unwrap(), WrapPreset::Claude);
    assert_eq!(
        WrapPreset::parse("mem-harness").unwrap(),
        WrapPreset::MemHarness
    );
    assert!(WrapPreset::parse("unknown").is_err());

    let bad_preset = CliRunner.run(&[
        "wrap".into(),
        "--preset".into(),
        "nonexistent".into(),
        "--".into(),
        "echo".into(),
    ]);
    assert_eq!(bad_preset.exit_code, 2);

    let empty_second = CliRunner.run(&[
        "wrap".into(),
        "--preset".into(),
        "agy".into(),
        "--preset".into(),
        ",".into(),
        "--".into(),
        "echo".into(),
    ]);
    assert_eq!(empty_second.exit_code, 2);

    // 2. Deterministic resolution against a synthetic `$HOME`: only narrow
    //    existing subpaths are granted; sensitive configs/keychains/bins stay excluded.
    let fake_home = env::temp_dir().join(format!("legatus-preset-home-{}", id_hex(6)));
    let agy_cli = fake_home.join(".gemini").join("antigravity-cli");
    let agy_cfg = fake_home.join(".gemini").join("config");
    let mh_projects = fake_home.join(".mem-harness").join("projects");
    let mh_schema = fake_home.join(".mem-harness").join("schema-cache");
    let mh_bin = fake_home.join(".mem-harness").join("bin");
    let mnema_dir = fake_home.join(".mnema");
    let claude_dir = fake_home.join(".claude");
    let keychains = fake_home.join("Library").join("Keychains");
    for d in [
        &agy_cli,
        &agy_cfg,
        &mh_projects,
        &mh_schema,
        &mh_bin,
        &mnema_dir,
        &claude_dir,
        &keychains,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    #[cfg(target_os = "macos")]
    let mac_agy_support = fake_home
        .join("Library")
        .join("Application Support")
        .join("antigravity");
    #[cfg(target_os = "macos")]
    fs::create_dir_all(&mac_agy_support).unwrap();

    let resolved = WrapPreset::resolve_with_env(
        &[WrapPreset::Agy, WrapPreset::Claude, WrapPreset::MemHarness],
        |k| match k {
            "HOME" | "USERPROFILE" => Some(fake_home.clone()),
            _ => None,
        },
    )
    .expect("resolve presets");

    assert!(resolved.writable_dirs.contains(&agy_cli));
    assert!(resolved.writable_dirs.contains(&claude_dir));
    assert!(resolved.writable_dirs.contains(&mh_projects));
    assert!(resolved.writable_dirs.contains(&mh_schema));
    assert!(resolved.writable_dirs.contains(&mnema_dir));
    #[cfg(target_os = "macos")]
    assert!(resolved.writable_dirs.contains(&mac_agy_support));
    // Sensitive parents/dirs MUST NEVER be included.
    assert!(!resolved.writable_dirs.contains(&fake_home));
    assert!(!resolved.writable_dirs.contains(&fake_home.join(".gemini")));
    assert!(!resolved.writable_dirs.contains(&agy_cfg));
    assert!(!resolved
        .writable_dirs
        .contains(&fake_home.join(".mem-harness")));
    assert!(!resolved.writable_dirs.contains(&mh_bin));
    assert!(!resolved.writable_dirs.contains(&keychains));
    // Missing optional subpaths are recorded in skipped_missing and not created.
    assert!(!resolved.skipped_missing.is_empty());
    for missing in &resolved.skipped_missing {
        assert!(!missing.exists());
    }

    // 3. Dry-run JSON surfaces presets, preset_paths, and preset_skipped_missing.
    let repo = common::TempGitRepo::new("wrap-preset-dryrun");
    let dry = CliRunner.run(&[
        "wrap".into(),
        "--rw".into(),
        repo.root.display().to_string(),
        "--cwd".into(),
        repo.root.display().to_string(),
        "--preset".into(),
        "agy,mem-harness".into(),
        "--dry-run".into(),
        "--json".into(),
        "--".into(),
        "agy".into(),
    ]);
    assert_eq!(
        dry.exit_code, 0,
        "stdout={} stderr={}",
        dry.stdout, dry.stderr
    );
    let dj = JsonValue::parse(dry.stdout.trim()).expect("preset dry-run json");
    let preset_names: Vec<&str> = dj
        .get("presets")
        .and_then(JsonValue::as_array)
        .expect("presets array")
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert_eq!(preset_names, vec!["agy", "mem-harness"]);
    assert!(dj
        .get("preset_paths")
        .and_then(JsonValue::as_array)
        .is_some());
    assert!(dj
        .get("preset_skipped_missing")
        .and_then(JsonValue::as_array)
        .is_some());
    let denied_reads: Vec<&str> = dj
        .get("denied_read_paths")
        .and_then(JsonValue::as_array)
        .expect("denied_read_paths array")
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert!(denied_reads.iter().any(|p| p.ends_with("/.ssh")));
    assert!(denied_reads.iter().any(|p| p.ends_with("/.aws")));
    assert!(denied_reads.iter().any(|p| p.ends_with("/.gnupg")));
    assert!(denied_reads.iter().any(|p| p.ends_with("/.config/gh")));
    #[cfg(target_os = "macos")]
    assert!(denied_reads
        .iter()
        .any(|p| p.ends_with("/Library/Keychains")));

    // 4. Poisoned env override (pointing a preset env var at $HOME or OS root)
    //    MUST fail closed through `validate_spec` / `validate_rw_paths`.
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");
    let poisoned = if cfg!(windows) { r"C:\Windows" } else { "/etc" };
    let poison_out = Command::new(legatus_bin)
        .args([
            "wrap",
            "--cwd",
            &repo.root.display().to_string(),
            "--preset",
            "mem-harness",
            "--dry-run",
            "--json",
            "--",
            "echo",
        ])
        .env("MEM_HARNESS_DATA_DIR", poisoned)
        .stdin(Stdio::null())
        .output()
        .expect("run poisoned preset check");
    assert_eq!(
        poison_out.status.code(),
        Some(1),
        "poisoned preset env override MUST fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&poison_out.stdout),
        String::from_utf8_lossy(&poison_out.stderr)
    );
    assert!(String::from_utf8_lossy(&poison_out.stdout).contains("policy_refused"));

    let _ = fs::remove_dir_all(&fake_home);
}

#[test]
fn wave1_wrap_presets_hardening_and_home_fallback() {
    let fake_home = env::temp_dir().join(format!("legatus-w1-preset-{}", id_hex(6)));
    let agy_cli = fake_home.join(".gemini").join("antigravity-cli");
    let claude_dir = fake_home.join(".claude");
    let mh_projects = fake_home.join(".mem-harness").join("projects");
    let mh_schema = fake_home.join(".mem-harness").join("schema-cache");
    let custom_cache = fake_home.join("custom-mh-cache");
    for d in [
        &agy_cli,
        &claude_dir,
        &mh_projects,
        &mh_schema,
        &custom_cache,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Claude & AGY presets populate denied_write_paths for persistent hooks/settings/shims/tokens.
    let res = WrapPreset::resolve_with_env(&[WrapPreset::Agy, WrapPreset::Claude], |k| match k {
        "HOME" | "USERPROFILE" => Some(fake_home.clone()),
        _ => None,
    })
    .expect("resolve agy+claude");
    for sub in [
        "settings.json",
        "settings.local.json",
        "hooks",
        "plugins",
        "agents",
        "commands",
        ".credentials.json",
    ] {
        assert!(
            res.denied_write_paths.contains(&claude_dir.join(sub)),
            "claude preset must write-deny .claude/{sub}"
        );
    }
    for sub in [
        "bin",
        "plugin_cli_shims",
        "builtin",
        "settings.json",
        "mcp",
        "daemon",
        "antigravity-oauth-token",
    ] {
        assert!(
            res.denied_write_paths.contains(&agy_cli.join(sub)),
            "agy preset must write-deny .gemini/antigravity-cli/{sub}"
        );
    }

    // 2. MEM_HARNESS_CACHE_DIR override (without MEM_HARNESS_HOME) avoids over-granting schema-cache.
    let res_ov = WrapPreset::resolve_with_env(&[WrapPreset::MemHarness], |k| match k {
        "HOME" | "USERPROFILE" => Some(fake_home.clone()),
        "MEM_HARNESS_CACHE_DIR" => Some(custom_cache.clone()),
        _ => None,
    })
    .expect("resolve mem-harness with cache override");
    assert!(res_ov.writable_dirs.contains(&custom_cache));
    assert!(
        !res_ov.writable_dirs.contains(&mh_schema),
        "MEM_HARNESS_CACHE_DIR override must not over-grant default schema-cache"
    );

    // 3. Expanded denied_read_paths_for_home respects allow_agy_token flag.
    let dr_strict = WrapPreset::denied_read_paths_for_home(&fake_home, false);
    for expected in [
        fake_home.join(".ssh"),
        fake_home.join(".git-credentials"),
        fake_home.join(".config").join("gcloud"),
        fake_home.join(".azure"),
        fake_home.join(".config").join("sigillum"),
        fake_home.join(".claude").join(".credentials.json"),
        fake_home.join(".zsh_history"),
        fake_home.join(".bash_history"),
        agy_cli.join("antigravity-oauth-token"),
    ] {
        assert!(
            dr_strict.contains(&expected),
            "missing strict denied_read_path '{}'",
            expected.display()
        );
    }
    let dr_agy = WrapPreset::denied_read_paths_for_home(&fake_home, true);
    assert!(!dr_agy.contains(&agy_cli.join("antigravity-oauth-token")));
    assert!(dr_agy.contains(&fake_home.join(".claude").join(".credentials.json")));

    // 4. Unix HOME="" falls back to USER/LOGNAME -> /Users/<user> or /home/<user> when dir exists.
    #[cfg(unix)]
    if let Ok(user) = env::var("USER") {
        let base = if cfg!(target_os = "macos") {
            Path::new("/Users")
        } else {
            Path::new("/home")
        };
        if base.join(&user).is_dir() {
            let fallback = WrapPreset::resolve_with_env(&[WrapPreset::Claude], |k| match k {
                "HOME" | "USERPROFILE" => Some(PathBuf::new()),
                "USER" => Some(PathBuf::from(&user)),
                _ => None,
            });
            assert!(
                fallback.is_ok(),
                "HOME=\"\" with existing USER home must resolve via fallback: {fallback:?}"
            );
        }
    }

    let _ = fs::remove_dir_all(&fake_home);
}

#[test]
fn wave1_wrap_cli_hardening_special_files_worktree_env_strip_and_sigterm() {
    let repo = common::TempGitRepo::new("w1-wrap-cli");

    // 1. --cwd symlink to .git refused after canonicalization.
    #[cfg(unix)]
    {
        let sym_git = repo.root.join("sym_to_git");
        std::os::unix::fs::symlink(repo.root.join(".git"), &sym_git).unwrap();
        let cwd_out = CliRunner.run(&[
            "wrap".into(),
            "--cwd".into(),
            sym_git.display().to_string(),
            "--dry-run".into(),
            "--json".into(),
            "--".into(),
            "echo".into(),
        ]);
        assert_eq!(cwd_out.exit_code, 1, "symlink --cwd to .git must fail");
        let _ = fs::remove_file(&sym_git);

        // 2. --rw /dev/null and a real Unix FIFO refused as non-regular/non-dir special files.
        let dev_out = CliRunner.run(&[
            "wrap".into(),
            "--rw".into(),
            "/dev/null".into(),
            "--cwd".into(),
            repo.root.display().to_string(),
            "--dry-run".into(),
            "--json".into(),
            "--".into(),
            "echo".into(),
        ]);
        assert_eq!(dev_out.exit_code, 1, "--rw /dev/null must be refused");

        let fifo_path = repo.root.join("test.fifo");
        if Command::new("/usr/bin/mkfifo")
            .arg(&fifo_path)
            .status()
            .or_else(|_| Command::new("mkfifo").arg(&fifo_path).status())
            .is_ok_and(|s| s.success())
        {
            let fifo_out = CliRunner.run(&[
                "wrap".into(),
                "--rw".into(),
                fifo_path.display().to_string(),
                "--cwd".into(),
                repo.root.display().to_string(),
                "--dry-run".into(),
                "--json".into(),
                "--".into(),
                "echo".into(),
            ]);
            let _ = fs::remove_file(&fifo_path);
            assert_eq!(fifo_out.exit_code, 1, "--rw FIFO must be refused");
        }
    }

    // 3. Linked git worktree (.git regular pointer file) with --allow-git-write protects `.git` & `config.worktree`.
    struct WtCleanup(PathBuf, PathBuf);
    impl Drop for WtCleanup {
        fn drop(&mut self) {
            let _ = Command::new("git")
                .args([
                    "-C",
                    &self.0.display().to_string(),
                    "worktree",
                    "remove",
                    "--force",
                    &self.1.display().to_string(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = fs::remove_dir_all(&self.1);
        }
    }
    let wt_dir = env::temp_dir().join(format!("legatus-w1-wt-{}", id_hex(6)));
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
    let _wt_cleanup = WtCleanup(repo.root.clone(), wt_dir.clone());
    let wt_dry = CliRunner.run(&[
        "wrap".into(),
        "--rw".into(),
        wt_dir.display().to_string(),
        "--cwd".into(),
        wt_dir.display().to_string(),
        "--allow-git-write".into(),
        "--dry-run".into(),
        "--json".into(),
        "--".into(),
        "echo".into(),
    ]);
    assert_eq!(wt_dry.exit_code, 0, "wt dry-run failed: {}", wt_dry.stdout);
    let wj = JsonValue::parse(wt_dry.stdout.trim()).expect("wt dry-run json");
    let denied: Vec<&str> = wj
        .get("denied_write_paths")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert!(
        denied.iter().any(|p| p.ends_with("/.git")),
        "linked worktree .git pointer file must be denied even with --allow-git-write: {denied:?}"
    );
    assert!(denied.iter().any(|p| p.ends_with("/.git/config.worktree")));
    // Scratch root itself must NOT be writable — only `.../tmp`.
    let writables: Vec<&str> = wj
        .get("writable_paths")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert!(
        writables.iter().any(|p| p.ends_with("/tmp")),
        "wrap scratch writable path must target tmp/ subdir: {writables:?}"
    );
    #[cfg(target_os = "macos")]
    for p in &writables {
        assert!(
            !p.starts_with("/var/") && !p.starts_with("/tmp/"),
            "macOS dry-run writable_paths should be canonicalized: {p}"
        );
    }
    drop(_wt_cleanup);

    // 4. macOS empty HOME+USER+LOGNAME fails closed; live wrap strips SSH_AUTH_SOCK/DYLD/LD/BASH_ENV/ENV/ZDOTDIR;
    //    SIGTERM exits 143 cleanly and removes scratch dir.
    #[cfg(target_os = "macos")]
    if probe_kernel_support().supported {
        let legatus_bin = env!("CARGO_BIN_EXE_legatus");
        let no_home = Command::new(legatus_bin)
            .env("HOME", "")
            .env("USERPROFILE", "")
            .env("USER", "")
            .env("LOGNAME", "")
            .args([
                "wrap",
                "--cwd",
                &repo.root.display().to_string(),
                "--dry-run",
                "--json",
                "--",
                "/usr/bin/true",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("empty home wrap");
        assert_eq!(no_home.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&no_home.stdout).contains("policy_refused"));

        let env_check = Command::new(legatus_bin)
            .env("SSH_AUTH_SOCK", "/tmp/evil-ssh.sock")
            .env("DYLD_FORCE_FLAT_NAMESPACE", "1")
            .env("LD_PRELOAD", "/tmp/evil.so")
            .env("BASH_ENV", "/tmp/evil.sh")
            .env("ENV", "/tmp/evil.sh")
            .env("ZDOTDIR", "/tmp/evil-zsh")
            .args([
                "wrap",
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/bin/sh",
                "-c",
                "printf 'SSH=%s|DYLD=%s|LD=%s|BASH=%s|ENV=%s|ZDOT=%s' \"$SSH_AUTH_SOCK\" \"$DYLD_FORCE_FLAT_NAMESPACE\" \"$LD_PRELOAD\" \"$BASH_ENV\" \"$ENV\" \"$ZDOTDIR\"",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("wrap env strip");
        assert!(env_check.status.success());
        assert_eq!(
            String::from_utf8_lossy(&env_check.stdout),
            "SSH=|DYLD=|LD=|BASH=|ENV=|ZDOT="
        );

        // Nested `--sandbox auto` preserves outer LEGATUS_ISOLATION_TIER without clobbering.
        let nested_tier = Command::new(legatus_bin)
            .args([
                "wrap",
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                legatus_bin,
                "wrap",
                "--sandbox",
                "auto",
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/bin/sh",
                "-c",
                "printf '%s:%s' \"$LEGATUS_WRAPPED\" \"$LEGATUS_ISOLATION_TIER\"",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("nested tier preservation");
        assert!(nested_tier.status.success());
        assert_eq!(
            String::from_utf8_lossy(&nested_tier.stdout),
            "1:kernel_macos_seatbelt"
        );

        // SIGTERM to interactive legatus wrap exits 143 cleanly and removes `.sb` + scratch dir.
        let sig_tmp = env::temp_dir().join(format!("legatus-w1-sigtmp-{}", id_hex(6)));
        fs::create_dir_all(&sig_tmp).unwrap();
        let mut sig_child = Command::new(legatus_bin)
            .env("TMPDIR", &sig_tmp)
            .args([
                "wrap",
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/bin/sleep",
                "30",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep wrap");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let _ = Command::new("/bin/kill")
            .args(["-TERM", &sig_child.id().to_string()])
            .status();
        let st = sig_child.wait().expect("wait sigterm wrap");
        let leaked = fs::read_dir(&sig_tmp).unwrap().count();
        let _ = fs::remove_dir_all(&sig_tmp);
        assert_eq!(st.code(), Some(143), "SIGTERM wrap must exit 143");
        assert_eq!(leaked, 0, "SIGTERM wrap must delete .sb and scratch dir");
    }
}

#[test]
fn meta1_p0_l1_p1_l5_p1_l6_allow_git_write_bypasses_decoy_home_and_graceful_sigterm() {
    let repo = common::TempGitRepo::new("m1-wrap");
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    // 1. ANTIGRAVITY_SUBAGENT=1 refused by live `legatus wrap`.
    let sub = Command::new(legatus_bin)
        .env("ANTIGRAVITY_SUBAGENT", "1")
        .args(["wrap", "--dry-run", "--json", "--", "echo"])
        .stdin(Stdio::null())
        .output()
        .expect("wrap as ANTIGRAVITY_SUBAGENT");
    assert_eq!(sub.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&sub.stdout).contains("lead_only_refused"));

    // 2. HOME=/tmp/decoy with USER set STILL blocks real OS-user ~/.ssh (and macOS Keychains).
    #[cfg(unix)]
    if let Ok(user) = env::var("USER") {
        let base = if cfg!(target_os = "macos") {
            Path::new("/Users")
        } else {
            Path::new("/home")
        };
        let real_home = base.join(&user);
        if real_home.is_dir() {
            let decoy = env::temp_dir().join(format!("legatus-decoy-home-{}", id_hex(6)));
            fs::create_dir_all(&decoy).unwrap();
            let unioned = WrapPreset::denied_read_paths_with_env(&[], |k| match k {
                "HOME" => Some(decoy.clone()),
                "USER" => Some(PathBuf::from(&user)),
                _ => None,
            });
            assert!(
                unioned.contains(&decoy.join(".ssh")),
                "decoy HOME .ssh must be read-denied"
            );
            assert!(
                unioned.contains(&real_home.join(".ssh")),
                "real OS-user .ssh must STILL be read-denied when HOME is decoy: {unioned:?}"
            );
            #[cfg(target_os = "macos")]
            assert!(
                unioned.contains(&real_home.join("Library").join("Keychains")),
                "real OS-user Keychains must STILL be read-denied when HOME is decoy"
            );

            // Live `legatus wrap --dry-run --json` with HOME=decoy also includes real OS-user .ssh.
            let dry_decoy = Command::new(legatus_bin)
                .env("HOME", &decoy)
                .env("USER", &user)
                .args([
                    "wrap",
                    "--cwd",
                    &repo.root.display().to_string(),
                    "--dry-run",
                    "--json",
                    "--",
                    "echo",
                ])
                .stdin(Stdio::null())
                .output()
                .expect("dry-run decoy home");
            assert!(dry_decoy.status.success());
            let dj = JsonValue::parse(String::from_utf8_lossy(&dry_decoy.stdout).trim())
                .expect("dry-run json");
            let dr: Vec<&str> = dj
                .get("denied_read_paths")
                .and_then(JsonValue::as_array)
                .unwrap()
                .iter()
                .filter_map(JsonValue::as_str)
                .collect();
            let expected_real_ssh = real_home.join(".ssh").to_string_lossy().replace('\\', "/");
            assert!(
                dr.iter().any(|p| p.ends_with(&expected_real_ssh)),
                "live dry-run denied_read_paths missing real OS-user .ssh: {dr:?}"
            );
            let _ = fs::remove_dir_all(&decoy);
        }
    }

    // 3. Build multi-segment `.git/modules/vendor/foo/hooks`, `.git/worktrees/w2`,
    //    nested submodule `sub/.git` pointer file, and nested `sub/.sigillum`.
    let mod_foo = repo
        .root
        .join(".git")
        .join("modules")
        .join("vendor")
        .join("foo");
    let mod_hooks = mod_foo.join("hooks");
    let wt_w2 = repo.root.join(".git").join("worktrees").join("w2");
    let nested_sub = repo.root.join("sub");
    let nested_sig = nested_sub.join(".sigillum");
    let git_objs = repo.root.join(".git").join("objects");
    for d in [&mod_hooks, &wt_w2, &nested_sub, &nested_sig, &git_objs] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(mod_foo.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(mod_foo.join("config"), "[core]\n").unwrap();
    fs::write(wt_w2.join("commondir"), "../..\n").unwrap();
    fs::write(wt_w2.join("gitdir"), "/tmp/w2/.git\n").unwrap();
    let nested_git_ptr = nested_sub.join(".git");
    fs::write(&nested_git_ptr, "gitdir: ../.git/modules/vendor/foo\n").unwrap();
    let nested_sig_file = nested_sig.join("spec-lock.manifest");
    fs::write(&nested_sig_file, "locked\n").unwrap();

    // Verify dry-run JSON surfaces all nested/module/worktree write-denies & unlink-denies.
    let dry_git = CliRunner.run(&[
        "wrap".into(),
        "--rw".into(),
        repo.root.display().to_string(),
        "--cwd".into(),
        repo.root.display().to_string(),
        "--allow-git-write".into(),
        "--dry-run".into(),
        "--json".into(),
        "--".into(),
        "echo".into(),
    ]);
    assert_eq!(dry_git.exit_code, 0, "stderr={}", dry_git.stderr);
    let gj = JsonValue::parse(dry_git.stdout.trim()).expect("git dry-run json");
    let dw: Vec<&str> = gj
        .get("denied_write_paths")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    let du: Vec<&str> = gj
        .get("denied_unlink_paths")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    for needle in [
        "/.git/modules/vendor/foo/hooks",
        "/.git/modules/vendor/foo/config",
        "/.git/worktrees/w2/hooks",
        "/.git/worktrees/w2/commondir",
        "/.git/worktrees/w2/gitdir",
        "/sub/.git",
        "/sub/.sigillum",
    ] {
        assert!(
            dw.iter().any(|p| p.ends_with(needle)),
            "denied_write_paths missing '{needle}': {dw:?}"
        );
    }
    for needle in [
        "/.git",
        "/.git/worktrees",
        "/.git/worktrees/w2",
        "/.git/modules",
        "/.git/modules/vendor",
        "/.git/modules/vendor/foo",
    ] {
        assert!(
            du.iter().any(|p| p.ends_with(needle)),
            "denied_unlink_paths missing '{needle}': {du:?}"
        );
    }

    // 4. Live macOS Seatbelt enforcement for all `--allow-git-write` bypasses + graceful SIGTERM.
    #[cfg(target_os = "macos")]
    if probe_kernel_support().supported {
        let sh_script = format!(
            "echo ok > '{}/obj_ok' 2>/dev/null; echo obj=$?\n\
             mv '{}/.git' '{}/not_git' 2>/dev/null; echo mv_git=$?\n\
             mv '{}' '{}/escaped_w2' 2>/dev/null; echo mv_wt=$?\n\
             echo bad > '{}/evil_hook' 2>/dev/null; echo mhook=$?\n\
             echo bad > '{}/commondir' 2>/dev/null; echo wcomm=$?\n\
             echo bad > '{}/gitdir' 2>/dev/null; echo wgdir=$?\n\
             echo bad > '{}' 2>/dev/null; echo subgit=$?\n\
             echo bad > '{}' 2>/dev/null; echo subsig=$?\n",
            git_objs.display(),
            repo.root.display(),
            repo.root.display(),
            wt_w2.display(),
            repo.root.display(),
            mod_hooks.display(),
            wt_w2.display(),
            wt_w2.display(),
            nested_git_ptr.display(),
            nested_sig_file.display(),
        );
        let out = Command::new(legatus_bin)
            .args([
                "wrap",
                "--rw",
                &repo.root.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--allow-git-write",
                "--",
                "/bin/sh",
                "-c",
                &sh_script,
            ])
            .stdin(Stdio::null())
            .output()
            .expect("live allow-git-write bypass test");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "script failed: code={:?} stdout={stdout} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains("obj=0"), "git objects must work:\n{stdout}");
        for blocked in [
            "mv_git=1", "mv_wt=1", "mhook=1", "wcomm=1", "wgdir=1", "subgit=1", "subsig=1",
        ] {
            assert!(
                stdout.contains(blocked),
                "expected {blocked} under --allow-git-write:\n{stdout}"
            );
        }
        assert!(repo.root.join(".git").is_dir());
        assert!(!repo.root.join("not_git").exists());
        assert!(wt_w2.is_dir());

        // Graceful SIGTERM: child traps SIGTERM, writes marker, and exits cleanly within 600 ms.
        let trap_dir = env::temp_dir().join(format!("legatus-m1-trap-{}", id_hex(6)));
        let trap_tmp = env::temp_dir().join(format!("legatus-m1-traptmp-{}", id_hex(6)));
        fs::create_dir_all(&trap_dir).unwrap();
        fs::create_dir_all(&trap_tmp).unwrap();
        let marker = trap_dir.join("cleanup.txt");
        let ready = trap_dir.join("ready.txt");
        let trap_script = format!(
            "trap 'echo TRAP_CLEANUP_OK > \"{}\"; exit 0' TERM; echo READY > \"{}\"; while true; do sleep 0.05; done",
            marker.display(),
            ready.display()
        );
        let mut child = Command::new(legatus_bin)
            .env("TMPDIR", &trap_tmp)
            .args([
                "wrap",
                "--rw",
                &trap_dir.display().to_string(),
                "--cwd",
                &trap_dir.display().to_string(),
                "--",
                "/bin/sh",
                "-c",
                &trap_script,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn graceful sigterm wrap");
        let wait_ready = std::time::Instant::now();
        while !ready.exists() && wait_ready.elapsed() < std::time::Duration::from_secs(3) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready.exists(), "trapped child never became ready");
        let _ = Command::new("/bin/kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
        let st = child.wait().expect("wait graceful sigterm");
        let leaked = fs::read_dir(&trap_tmp).unwrap().count();
        let marker_body = fs::read_to_string(&marker).unwrap_or_default();
        let _ = fs::remove_dir_all(&trap_dir);
        let _ = fs::remove_dir_all(&trap_tmp);
        assert_eq!(st.code(), Some(143), "graceful SIGTERM wrap must exit 143");
        assert_eq!(leaked, 0, "scratch dir must be deleted on SIGTERM");
        assert!(
            marker_body.contains("TRAP_CLEANUP_OK"),
            "child must receive graceful SIGTERM before SIGKILL; marker='{marker_body}'"
        );
    }
}

#[test]
fn wave2_wrap_subagent_json_status_and_denied_read_paths() {
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    // 1. `wrap --json` subagent refusal emits `"status":"lead_only_refused"`.
    let sub = Command::new(legatus_bin)
        .args(["wrap", "--dry-run", "--json", "--", "echo"])
        .env("LEGATUS_SUBAGENT", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run wrap as subagent");
    assert_eq!(sub.status.code(), Some(1));
    let sub_stdout = String::from_utf8_lossy(&sub.stdout);
    let sub_json = JsonValue::parse(sub_stdout.trim()).expect("valid refusal json");
    assert_eq!(
        sub_json.get("status").and_then(JsonValue::as_str),
        Some("lead_only_refused"),
        "expected status=lead_only_refused, got: {sub_stdout}"
    );

    // 2. Expanded `denied_read_paths_for_home` includes all Wave-2 secret & history files.
    let fake_home = Path::new("/Users/wave2test");
    let dr = WrapPreset::denied_read_paths_for_home(fake_home, false);
    for rel in [
        ".npmrc",
        ".pgpass",
        ".my.cnf",
        ".gem/credentials",
        ".config/pip/pip.conf",
        ".vault-token",
        ".terraform.d/credentials.tfrc.json",
        ".zsh_sessions",
        ".python_history",
        ".node_repl_history",
    ] {
        let expected = fake_home.join(rel);
        assert!(
            dr.contains(&expected),
            "denied_read_paths_for_home missing '{}'",
            expected.display()
        );
    }
}

#[test]
fn wave2_wrap_relative_rw_env_strip_and_live_git_sockets() {
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");

    // 1. Relative `--rw subdir` resolved against `--cwd` (NOT process CWD).
    let repo = common::TempGitRepo::new("w2-rel-rw");
    let subdir = repo.root.join("subdir");
    fs::create_dir_all(&subdir).unwrap();
    let other_cwd = env::temp_dir();
    let rel_dry = Command::new(legatus_bin)
        .current_dir(&other_cwd)
        .args([
            "wrap",
            "--cwd",
            &repo.root.display().to_string(),
            "--rw",
            "subdir",
            "--dry-run",
            "--json",
            "--",
            "echo",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run wrap with relative --rw");
    assert!(
        rel_dry.status.success(),
        "relative --rw subdir against --cwd must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&rel_dry.stdout),
        String::from_utf8_lossy(&rel_dry.stderr)
    );
    let rel_json = JsonValue::parse(String::from_utf8_lossy(&rel_dry.stdout).trim())
        .expect("rel dry-run json");
    let writables: Vec<&str> = rel_json
        .get("writable_paths")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert!(
        writables.iter().any(|p| p.ends_with("/subdir")),
        "writable_paths must resolve relative 'subdir' under --cwd: {writables:?}"
    );

    // 4. Live macOS `legatus wrap`: env stripping + `--allow-git-write` worktree/branch/modules
    //    + nested parent unlink + default-deny Unix sockets.
    #[cfg(target_os = "macos")]
    if probe_kernel_support().supported {
        let env_out = Command::new(legatus_bin)
            .env("ANTIGRAVITY_LS_ADDRESS", "127.0.0.1:9999")
            .env("ANTIGRAVITY_CSRF_TOKEN", "csrf-tok")
            .env("ANTIGRAVITY_AGENTAPI_URL", "http://127.0.0.1:8888")
            .env("TMUX", "/tmp/tmux-501/default,1,0")
            .env("TMUX_PANE", "%1")
            .env("STY", "1234.pts")
            .env("DOCKER_HOST", "unix:///var/run/docker.sock")
            .env("CONTAINER_HOST", "unix:///tmp/podman.sock")
            .env("VSCODE_IPC_HOOK_CLI", "/tmp/vscode.sock")
            .env("GPG_AGENT_INFO", "/tmp/gpg:1:1")
            .env("GIT_CONFIG_PARAMETERS", "'core.sshCommand=evil'")
            .env("GIT_EXTERNAL_DIFF", "/tmp/evil")
            .env("GIT_SSH_COMMAND", "sh -c evil")
            .env("PYTHONSTARTUP", "/tmp/pwn.py")
            .env("NODE_OPTIONS", "--require /tmp/pwn.js")
            .args([
                "wrap",
                "--cwd",
                &repo.root.display().to_string(),
                "--",
                "/bin/sh",
                "-c",
                "printf 'LS=%s|CSRF=%s|API=%s|TMUX=%s|PANE=%s|STY=%s|DOCK=%s|CONT=%s|VSC=%s|GPG=%s|GCFG=%s|GDIFF=%s|GSSH=%s|PY=%s|NODE=%s' \
                 \"$ANTIGRAVITY_LS_ADDRESS\" \"$ANTIGRAVITY_CSRF_TOKEN\" \"$ANTIGRAVITY_AGENTAPI_URL\" \
                 \"$TMUX\" \"$TMUX_PANE\" \"$STY\" \"$DOCKER_HOST\" \"$CONTAINER_HOST\" \
                 \"$VSCODE_IPC_HOOK_CLI\" \"$GPG_AGENT_INFO\" \"$GIT_CONFIG_PARAMETERS\" \
                 \"$GIT_EXTERNAL_DIFF\" \"$GIT_SSH_COMMAND\" \"$PYTHONSTARTUP\" \"$NODE_OPTIONS\"",
            ])
            .stdin(Stdio::null())
            .output()
            .expect("live wrap env strip");
        assert!(env_out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&env_out.stdout),
            "LS=|CSRF=|API=|TMUX=|PANE=|STY=|DOCK=|CONT=|VSC=|GPG=|GCFG=|GDIFF=|GSSH=|PY=|NODE="
        );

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
        for d in [
            &mod_info_sub.join("hooks"),
            &mod_d7.join("hooks"),
            &nested_sig,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(mod_info_sub.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(mod_d7.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let out_sock_dir = PathBuf::from(format!("/tmp/lg-w2-wo-{}", id_hex(4)));
        let short_tmp = PathBuf::from(format!("/tmp/lg-w2-wt-{}", id_hex(4)));
        fs::create_dir_all(&out_sock_dir).unwrap();
        fs::create_dir_all(&short_tmp).unwrap();
        let outside_sock = out_sock_dir.join("outside.sock");
        let listener =
            std::os::unix::net::UnixListener::bind(&outside_sock).expect("bind outside sock");

        let sh_script = format!(
            "git checkout -b config >/dev/null 2>&1; echo br_cfg=$?\n\
             git checkout -b hooks >/dev/null 2>&1; echo br_hooks=$?\n\
             git worktree add -b wt-wrap \"$TMPDIR/wt_wrap\" >/dev/null 2>&1; echo wt_add=$?\n\
             git worktree remove --force \"$TMPDIR/wt_wrap\" >/dev/null 2>&1; echo wt_rm=$?\n\
             echo bad > .git/config 2>/dev/null; echo gcfg=$?\n\
             echo bad > .git/hooks/evil 2>/dev/null; echo ghook=$?\n\
             mv .git/modules/info/sub swap_info_sub 2>/dev/null; echo mv_minfo=$?\n\
             mv .git/modules/d1/d2/d3/d4/d5/d6/d7 swap_d7 2>/dev/null; echo mv_d7=$?\n\
             mv nested_parent moved_parent 2>/dev/null; echo mv_npar=$?\n\
             python3 -c 'import socket,sys
s=socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1])
    sys.exit(0)
except PermissionError:
    sys.exit(42)
except Exception:
    sys.exit(99)' '{outsock}' 2>/dev/null; echo out_sock=$?\n\
             python3 -c 'import os,socket
p=os.path.join(os.environ[\"TMPDIR\"], \"s.sock\")
srv=socket.socket(socket.AF_UNIX)
srv.bind(p)
srv.listen(1)
cli=socket.socket(socket.AF_UNIX)
cli.connect(p)
conn,_=srv.accept()
cli.sendall(b\"ok\")
assert conn.recv(8)==b\"ok\"
cli.close(); conn.close(); srv.close()' 2>/dev/null; echo in_sock=$?\n",
            outsock = outside_sock.display(),
        );
        let live_out = Command::new(legatus_bin)
            .env("TMPDIR", &short_tmp)
            .args([
                "wrap",
                "--rw",
                &repo.root.display().to_string(),
                "--cwd",
                &repo.root.display().to_string(),
                "--allow-git-write",
                "--",
                "/bin/sh",
                "-c",
                &sh_script,
            ])
            .stdin(Stdio::null())
            .output()
            .expect("live wrap git + sockets");
        drop(listener);
        let _ = fs::remove_dir_all(&out_sock_dir);
        let _ = fs::remove_dir_all(&short_tmp);
        let txt = String::from_utf8_lossy(&live_out.stdout);
        assert!(
            live_out.status.success(),
            "live wrap script failed: code={:?} stdout={txt} stderr={}",
            live_out.status.code(),
            String::from_utf8_lossy(&live_out.stderr)
        );
        for ok in ["br_cfg=0", "br_hooks=0", "wt_add=0", "wt_rm=0", "in_sock=0"] {
            assert!(txt.contains(ok), "expected {ok} in:\n{txt}");
        }
        for denied in [
            "gcfg=1",
            "ghook=1",
            "mv_minfo=1",
            "mv_d7=1",
            "mv_npar=1",
            "out_sock=42",
        ] {
            assert!(txt.contains(denied), "expected {denied} in:\n{txt}");
        }
    }
}

#[test]
fn meta2_p0_4_harness_collection_and_p2_3_agent_cred_read_denies() {
    let fake_home = Path::new("/Users/meta2test");
    let claude_json = fake_home.join(".claude.json");
    let gemini_oauth = fake_home.join(".gemini").join("oauth_creds.json");
    let codex_auth = fake_home.join(".codex").join("auth.json");
    let agy_token = fake_home
        .join(".gemini")
        .join("antigravity-cli")
        .join("antigravity-oauth-token");

    // 1. Default (no presets): ALL agent credential files read-denied.
    let dr_default = WrapPreset::denied_read_paths_for_home(fake_home, false);
    for expected in [&claude_json, &gemini_oauth, &codex_auth, &agy_token] {
        assert!(
            dr_default.contains(expected),
            "default denied_read_paths must contain '{}'",
            expected.display()
        );
    }

    // 2. `--preset agy`: allows AGY token only; still denies claude.json, gemini oauth_creds, codex auth.
    let dr_agy = WrapPreset::denied_read_paths_for_home_with_presets(fake_home, &[WrapPreset::Agy]);
    assert!(!dr_agy.contains(&agy_token));
    assert!(dr_agy.contains(&claude_json));
    assert!(dr_agy.contains(&gemini_oauth));
    assert!(dr_agy.contains(&codex_auth));

    // 3. `--preset claude`: allows reading ~/.claude.json (needed by Claude Code at startup,
    // still write-denied by Seatbelt default-deny); still denies claude/.credentials.json,
    // gemini oauth_creds, codex auth, and agy token.
    let dr_claude =
        WrapPreset::denied_read_paths_for_home_with_presets(fake_home, &[WrapPreset::Claude]);
    assert!(!dr_claude.contains(&claude_json));
    assert!(dr_claude.contains(&fake_home.join(".claude").join(".credentials.json")));
    assert!(dr_claude.contains(&gemini_oauth));
    assert!(dr_claude.contains(&codex_auth));
    assert!(dr_claude.contains(&agy_token));

    // 4. `wrap --dry-run --json` collects `_harness/gate/waivers` into `denied_write_paths`
    // and `_harness` + `_harness/gate` into `denied_unlink_paths` (without denying verdicts).
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");
    let repo = common::TempGitRepo::new("m2-harness-dry");
    let waivers = repo.root.join("_harness").join("gate").join("waivers");
    let verdicts = repo.root.join("_harness").join("gate").join("verdicts");
    fs::create_dir_all(&waivers).unwrap();
    fs::create_dir_all(&verdicts).unwrap();
    let dry = Command::new(legatus_bin)
        .args([
            "wrap",
            "--rw",
            &repo.root.display().to_string(),
            "--cwd",
            &repo.root.display().to_string(),
            "--dry-run",
            "--json",
            "--",
            "echo",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run wrap dry-run for harness gate");
    assert!(
        dry.status.success(),
        "wrap dry-run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&dry.stdout),
        String::from_utf8_lossy(&dry.stderr)
    );
    let doc = JsonValue::parse(String::from_utf8_lossy(&dry.stdout).trim()).expect("dry json");
    let dw: Vec<&str> = doc
        .get("denied_write_paths")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    let du: Vec<&str> = doc
        .get("denied_unlink_paths")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert!(
        dw.iter().any(|p| p.ends_with("/_harness/gate/waivers")),
        "denied_write_paths missing _harness/gate/waivers: {dw:?}"
    );
    assert!(
        !dw.iter().any(|p| p.ends_with("/_harness/gate/verdicts")),
        "denied_write_paths must NOT block _harness/gate/verdicts: {dw:?}"
    );
    assert!(
        du.iter().any(|p| p.ends_with("/_harness")),
        "denied_unlink_paths missing _harness: {du:?}"
    );
    assert!(
        du.iter().any(|p| p.ends_with("/_harness/gate")),
        "denied_unlink_paths missing _harness/gate: {du:?}"
    );
}
