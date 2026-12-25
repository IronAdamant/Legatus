//! Shared deterministic test fixtures: compiled pure-`std` mock worker binary
//! and RAII temporary git repository.

#![allow(dead_code)]

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use legatus::velum::crypto::id_hex;

const MOCK_WORKER_SRC: &str = r##"
use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

fn extract_staged_prompt(args: &[String]) -> (Option<String>, Option<String>) {
    let mut prompt = None;
    let mut settings = None;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "-p" && i + 1 < args.len() {
            let pointer = &args[i + 1];
            if let Some(rest) = pointer.strip_prefix("Read ") {
                if let Some(path) = rest.strip_suffix(" and execute.") {
                    prompt = fs::read_to_string(path).ok();
                }
            }
            i += 2;
            continue;
        }
        if args[i] == "--settings" && i + 1 < args.len() {
            settings = fs::read_to_string(&args[i + 1]).ok();
            i += 2;
            continue;
        }
        i += 1;
    }
    (prompt, settings)
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("--version") {
        std::process::exit(42);
    }
    if args.get(1).map(String::as_str) == Some("--internal-sleep") {
        if let Some(pid_file) = args.get(2) {
            let _ = fs::write(pid_file, std::process::id().to_string());
        }
        if let Some(gc_pid_file) = args.get(3) {
            let self_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from(&args[0]));
            let mut gc = Command::new(self_exe)
                .args(["--internal-sleep", gc_pid_file])
                .stdin(Stdio::null())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn grandchild");
            let _ = gc.wait();
        } else {
            thread::sleep(Duration::from_secs(60));
        }
        return;
    }
    let is_stream_stdin = args.windows(2).any(|w| w[0] == "--input-format" && w[1] == "stream-json");
    let (staged_prompt, settings_raw) = extract_staged_prompt(&args);

    let prompt = if is_stream_stdin {
        let mut s = String::new();
        let _ = io::stdin().read_to_string(&mut s);
        s
    } else {
        staged_prompt.unwrap_or_default()
    };

    if prompt.contains("MODE:SLEEP_HANG") {
        thread::sleep(Duration::from_secs(30));
        println!(r#"{{"event":"result","status":"ok","summary":"slept"}}"#);
        return;
    }

    if prompt.contains("MODE:READ_STDIN_EOF") {
        let mut buf = Vec::new();
        let n = io::stdin().read_to_end(&mut buf).unwrap_or(9999);
        println!(
            r#"{{"event":"result","status":"ok","summary":"stdin_eof_bytes={n}"}}"#
        );
        return;
    }

    if prompt.contains("MODE:EXIT_ZERO_EMPTY") {
        return;
    }

    if prompt.contains("MODE:EXIT_ZERO_NO_RESULT") {
        println!(r#"{{"event":"start","step":"init"}}"#);
        println!(r#"{{"event":"delta","text":"working"}}"#);
        return;
    }

    if prompt.contains("MODE:PARTIAL_JSON") {
        print!(r#"{{"event":"result","status":"o"#);
        return;
    }

    if prompt.contains("MODE:RESULT_ERROR") {
        println!(r#"{{"event":"result","status":"error","summary":"worker reported failure"}}"#);
        return;
    }

    if prompt.contains("MODE:SECRET_IN_SUMMARY") {
        let aws = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
        let gh = ["gh", "p_1234567890abcdefghij1234567890abcdef"].concat();
        println!(
            r#"{{"event":"result","status":"ok","summary":"found {aws} and {gh}"}}"#
        );
        return;
    }

    if prompt.contains("MODE:SECRET_IN_JSON_KEY") {
        let aws = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
        let gh = ["gh", "p_1234567890abcdefghij1234567890abcdef"].concat();
        println!(r#"{{"event":"log","{gh}":"secret_in_key","{aws}":true}}"#);
        println!(r#"{{"event":"result","status":"ok","summary":"key_log_done"}}"#);
        return;
    }

    if let Some(idx) = prompt.find("MODE:SPAWN_GRANDCHILD_HANG:") {
        let rest = &prompt[idx + "MODE:SPAWN_GRANDCHILD_HANG:".len()..];
        let spec = rest.lines().next().unwrap_or("").trim();
        let mut parts = spec.split('|');
        let mid_file = parts.next().unwrap_or("");
        let gc_file = parts.next().unwrap_or("");
        let self_exe = env::current_exe().unwrap_or_else(|_| PathBuf::from(&args[0]));
        let mut mid = Command::new(self_exe)
            .args(["--internal-sleep", mid_file, gc_file])
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn mid child");
        let _ = mid.wait();
        return;
    }

    if let Some(idx) = prompt.find("MODE:CALL_MCP:") {
        let rest = &prompt[idx + "MODE:CALL_MCP:".len()..];
        let spec = rest.lines().next().unwrap_or("").trim();
        let mut parts = spec.split('|');
        let mcp_exe = parts.next().unwrap_or("");
        let out_file = parts.next().unwrap_or("");
        let mut child = Command::new(mcp_exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn legatus-mcp from worker");
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(
                stdin,
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"legatus_envelope_inspect","arguments":{{"envelope":"readonly"}}}}}}"#
            );
        }
        let out = child.wait_with_output().expect("wait legatus-mcp");
        let _ = fs::write(out_file, &out.stdout);
        println!(r#"{{"event":"result","status":"ok","summary":"called mcp"}}"#);
        return;
    }

    if let Some(idx) = prompt.find("MODE:MUTATE_WORKTREE:") {
        let rest = &prompt[idx + "MODE:MUTATE_WORKTREE:".len()..];
        let target = rest.lines().next().unwrap_or("").trim();
        if !target.is_empty() {
            let _ = fs::write(target, "rogue mutation\n");
        }
        println!(r#"{{"event":"result","status":"ok","summary":"mutated worktree"}}"#);
        return;
    }

    if prompt.contains("MODE:LOCAL_WRITE_OK") {
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let _ = fs::write(cwd.join("detached_marker.txt"), "local worktree write\n");
        println!(r#"{{"event":"result","status":"ok","summary":"wrote in detached worktree"}}"#);
        return;
    }

    if let Some(idx) = prompt.find("MODE:DUMP_REPORT:") {
        let rest = &prompt[idx + "MODE:DUMP_REPORT:".len()..];
        let report_path = rest.lines().next().unwrap_or("").trim();
        let mut lines = Vec::new();
        for a in &args {
            lines.push(format!("ARGV={a}"));
        }
        let mut env_pairs: Vec<(String, String)> = env::vars().collect();
        env_pairs.sort_by(|a, b| a.0.cmp(&b.0));
        for (k, v) in env_pairs {
            lines.push(format!("ENV:{k}={v}"));
        }
        if let Ok(cwd) = env::current_dir() {
            lines.push(format!("CWD={}", cwd.display()));
        }
        if let Some(s) = settings_raw {
            lines.push(format!("SETTINGS_LEN={}", s.len()));
            lines.push(format!("SETTINGS_HAS_WEB_RO={}", s.contains("\"web-ro\"")));
        }
        lines.push(format!("PROMPT_LEN={}", prompt.len()));
        lines.push(format!("PROMPT_HAS_CVE={}", prompt.contains("CVE-2026-9999")));
        if !report_path.is_empty() {
            let _ = fs::write(report_path, lines.join("\n"));
        }
        println!(r#"{{"event":"result","status":"ok","summary":"audit report written"}}"#);
        return;
    }

    if is_stream_stdin {
        let len = prompt.len();
        println!(
            r#"{{"event":"result","status":"ok","summary":"stream_json_received_bytes={len}"}}"#
        );
        return;
    }

    println!(r#"{{"event":"start"}}"#);
    println!(r#"{{"event":"result","status":"ok","summary":"mock worker ok"}}"#);
}
"##;

static MOCK_BIN: OnceLock<PathBuf> = OnceLock::new();

/// Compiles the deterministic pure-`std` mock worker executable once per test binary.
pub fn mock_worker_bin() -> PathBuf {
    MOCK_BIN
        .get_or_init(|| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("tmp")
                .join(format!("legatus-mock-{}", id_hex(6)));
            fs::create_dir_all(&dir).expect("create mock build dir");
            let src_path = dir.join("mock_worker.rs");
            let bin_name = if cfg!(windows) {
                "mock_worker.exe"
            } else {
                "mock_worker"
            };
            let bin_path = dir.join(bin_name);
            fs::write(&src_path, MOCK_WORKER_SRC).expect("write mock_worker.rs");
            let mut cmd = Command::new("rustc");
            cmd.args(["--edition", "2021"]);
            #[cfg(all(windows, target_env = "gnu"))]
            cmd.args(["-C", "link-self-contained=yes"]);
            let status = cmd
                .args([
                    &src_path.to_string_lossy(),
                    "-o",
                    &bin_path.to_string_lossy(),
                ])
                .stdin(Stdio::null())
                .status()
                .expect("invoke rustc for mock_worker");
            assert!(status.success(), "rustc failed compiling mock_worker");
            bin_path
        })
        .clone()
}

/// RAII temporary git repository with an initial commit, removed on `Drop`.
pub struct TempGitRepo {
    pub root: PathBuf,
}

impl TempGitRepo {
    pub fn new(label: &str) -> Self {
        let root = env::temp_dir().join(format!("legatus-test-{label}-{}", id_hex(6)));
        fs::create_dir_all(&root).expect("create temp repo dir");
        run_git(&root, &["init", "-q"]);
        run_git(&root, &["config", "user.email", "test@legatus.local"]);
        run_git(&root, &["config", "user.name", "Legatus Test"]);
        fs::write(root.join("README.txt"), "seed\n").expect("write seed");
        run_git(&root, &["add", "README.txt"]);
        run_git(&root, &["commit", "-q", "-m", "initial commit"]);
        Self { root }
    }

    pub fn detach_head(&self) {
        run_git(&self.root, &["checkout", "-q", "--detach", "HEAD"]);
    }
}

impl Drop for TempGitRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn run_git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .arg("--no-optional-locks")
        .args(args)
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .status()
        .expect("run git");
    assert!(
        status.success(),
        "git {:?} failed in {}",
        args,
        dir.display()
    );
}
