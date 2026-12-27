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

    // 7. Refuses sub-agent session env vars via live legatus binary.
    let legatus_bin = env!("CARGO_BIN_EXE_legatus");
    let sub = Command::new(legatus_bin)
        .args(["wrap", "--dry-run", "--json", "--", "echo"])
        .env("LEGATUS_SUBAGENT", "1")
        .stdin(Stdio::null())
        .output()
        .expect("run legatus wrap as subagent");
    assert_eq!(sub.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&sub.stdout).contains("lead_only_refused"));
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
