//! Regression tests for `legatus wrap --rw` project-root create/rename/delete.
//!
//! Landlock previously split a Git project root around denied `.git`/`.sigillum`
//! children, which blocked creating or renaming entries directly in the root.

mod common;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use legatus::velum::crypto::id_hex;
use legatus_sandbox_sys::{linux_deny_mounts_available, probe_kernel_support};

const ROOT_PROBE_SRC: &str = r##"
use std::env;
use std::fs;
use std::io;
use std::path::Path;
use std::process::ExitCode;

fn tag_write(path: &Path, body: &str) -> &'static str {
    match fs::write(path, body) {
        Ok(()) => "OK",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "DENIED",
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => "DENIED",
        Err(_) => "OTHER_ERR",
    }
}

fn tag_mkdir(path: &Path) -> &'static str {
    match fs::create_dir(path) {
        Ok(()) => "OK",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "DENIED",
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => "DENIED",
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => "EXISTS",
        Err(_) => "OTHER_ERR",
    }
}

fn tag_rename(from: &Path, to: &Path) -> &'static str {
    match fs::rename(from, to) {
        Ok(()) => "OK",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "DENIED",
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => "DENIED",
        Err(_) => "OTHER_ERR",
    }
}

fn tag_remove(path: &Path) -> &'static str {
    match fs::remove_file(path) {
        Ok(()) => "OK",
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => "DENIED",
        Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => "DENIED",
        Err(_) => "OTHER_ERR",
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let root = Path::new(&args[1]);
    let report = Path::new(&args[2]);
    let mode = args.get(3).map(String::as_str).unwrap_or("git");
    let body = if mode == "nongit" {
        format!(
            "mkdir_git={},write_hook={},mkdir_sig={}",
            tag_mkdir(&root.join(".git")),
            tag_write(&root.join(".git").join("hooks").join("pre-commit"), "evil\n"),
            tag_mkdir(&root.join(".sigillum")),
        )
    } else {
        format!(
            "create={},mkdir={},rename={},delete={},git={}",
            tag_write(&root.join("new_root.txt"), "created\n"),
            tag_mkdir(&root.join("new_root_dir")),
            tag_rename(&root.join("rename_src.txt"), &root.join("rename_dst.txt")),
            tag_remove(&root.join("delete_me.txt")),
            tag_write(&root.join(".git").join("config"), "pwn\n"),
        )
    };
    fs::write(report, body).expect("write root probe report");
    ExitCode::SUCCESS
}
"##;

static ROOT_PROBE_BIN: OnceLock<PathBuf> = OnceLock::new();

fn root_probe_bin() -> PathBuf {
    ROOT_PROBE_BIN
        .get_or_init(|| {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join("tmp")
                .join(format!("legatus-rprobe-{}", id_hex(6)));
            fs::create_dir_all(&dir).expect("create root probe dir");
            let src = dir.join("root_probe.rs");
            let bin = dir.join(if cfg!(windows) {
                "root_probe.exe"
            } else {
                "root_probe"
            });
            fs::write(&src, ROOT_PROBE_SRC).expect("write root_probe.rs");
            let mut cmd = Command::new("rustc");
            cmd.args(["--edition", "2021"]);
            #[cfg(all(windows, target_env = "gnu"))]
            cmd.args(["-C", "link-self-contained=yes"]);
            let st = cmd
                .args([&src.to_string_lossy(), "-o", &bin.to_string_lossy()])
                .stdin(Stdio::null())
                .status()
                .expect("compile root_probe");
            assert!(st.success(), "rustc failed compiling root_probe");
            bin
        })
        .clone()
}

fn skip_nested_low_il() -> bool {
    cfg!(windows)
        && env::var_os("CI").is_none()
        && probe_kernel_support()
            .detail
            .contains("below Medium Integrity Level")
}

fn linux_root_writes_required() -> bool {
    if !cfg!(target_os = "linux") {
        return true;
    }
    if env::var_os("LEGATUS_REQUIRE_LINUX_ROOT_WRITE").is_some() {
        assert!(
            linux_deny_mounts_available(),
            "LEGATUS_REQUIRE_LINUX_ROOT_WRITE needs unprivileged user-namespace mounts"
        );
        return true;
    }
    linux_deny_mounts_available()
}

#[test]
fn wrap_rw_git_root_allows_create_rename_delete_and_blocks_git() {
    if skip_nested_low_il() {
        return;
    }
    let probe = probe_kernel_support();
    assert!(
        probe.supported,
        "native kernel sandbox must be supported on CI / normal host: {probe:?}"
    );

    let repo = common::TempGitRepo::new("wrap-root");
    fs::write(repo.root.join("rename_src.txt"), "rename-me\n").unwrap();
    fs::write(repo.root.join("delete_me.txt"), "delete-me\n").unwrap();
    let orig_cfg = fs::read_to_string(repo.root.join(".git").join("config")).unwrap();
    fs::create_dir_all(repo.root.join("src")).unwrap();
    let report = repo.root.join("src").join("report.txt");

    let out = Command::new(env!("CARGO_BIN_EXE_legatus"))
        .args([
            "wrap",
            "--rw",
            &repo.root.display().to_string(),
            "--cwd",
            &repo.root.display().to_string(),
            "--",
            &root_probe_bin().display().to_string(),
            &repo.root.display().to_string(),
            &report.display().to_string(),
            "git",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run wrap root probe");
    assert!(
        out.status.success(),
        "wrap root probe failed: code={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let body = fs::read_to_string(&report).expect("read root report");
    let stderr = String::from_utf8_lossy(&out.stderr);
    if linux_root_writes_required() {
        assert_eq!(
            body, "create=OK,mkdir=OK,rename=OK,delete=OK,git=DENIED",
            "root write fence mismatch: {body}"
        );
        assert_eq!(
            fs::read_to_string(repo.root.join("new_root.txt")).unwrap(),
            "created\n"
        );
        assert!(repo.root.join("new_root_dir").is_dir());
        assert!(repo.root.join("rename_dst.txt").is_file());
        assert!(!repo.root.join("rename_src.txt").exists());
        assert!(!repo.root.join("delete_me.txt").exists());
    } else {
        assert!(
            body.contains("git=DENIED"),
            "Landlock fallback must keep .git unwritable: {body}"
        );
        assert!(
            stderr.contains("Landlock-only fallback"),
            "stock Ubuntu fallback must warn instead of failing wrap: {stderr}"
        );
    }
    assert_eq!(
        fs::read_to_string(repo.root.join(".git").join("config")).unwrap(),
        orig_cfg
    );
}

#[cfg(target_os = "linux")]
#[test]
fn wrap_rw_linux_landlock_fallback_keeps_git_denied() {
    if skip_nested_low_il() {
        return;
    }
    let repo = common::TempGitRepo::new("wrap-root-fallback");
    fs::write(repo.root.join("rename_src.txt"), "rename-me\n").unwrap();
    fs::write(repo.root.join("delete_me.txt"), "delete-me\n").unwrap();
    let orig_cfg = fs::read_to_string(repo.root.join(".git").join("config")).unwrap();
    fs::create_dir_all(repo.root.join("src")).unwrap();
    let report = repo.root.join("src").join("report.txt");

    let out = Command::new(env!("CARGO_BIN_EXE_legatus"))
        .env("LEGATUS_LINUX_LANDLOCK_FALLBACK", "1")
        .args([
            "wrap",
            "--rw",
            &repo.root.display().to_string(),
            "--cwd",
            &repo.root.display().to_string(),
            "--",
            &root_probe_bin().display().to_string(),
            &repo.root.display().to_string(),
            &report.display().to_string(),
            "git",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run wrap fallback probe");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "fallback wrap failed: code={:?} stderr={stderr}",
        out.status.code()
    );
    let body = fs::read_to_string(&report).expect("read fallback report");
    assert!(
        body.contains("git=DENIED"),
        "fallback must keep .git unwritable: {body}"
    );
    assert!(
        stderr.contains("Landlock-only fallback"),
        "fallback must emit the one-line warning: {stderr}"
    );
    assert_eq!(
        fs::read_to_string(repo.root.join(".git").join("config")).unwrap(),
        orig_cfg
    );
}

#[test]
fn wrap_rw_nongit_root_cannot_create_git_or_sigillum() {
    if skip_nested_low_il() {
        return;
    }
    let probe = probe_kernel_support();
    assert!(
        probe.supported,
        "native kernel sandbox must be supported on CI / normal host: {probe:?}"
    );

    let root = env::temp_dir().join(format!("legatus-nongit-{}", id_hex(6)));
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("file.txt"), "plain\n").unwrap();
    let report = root.join("src").join("report.txt");

    let out = Command::new(env!("CARGO_BIN_EXE_legatus"))
        .args([
            "wrap",
            "--rw",
            &root.display().to_string(),
            "--cwd",
            &root.display().to_string(),
            "--",
            &root_probe_bin().display().to_string(),
            &root.display().to_string(),
            &report.display().to_string(),
            "nongit",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run wrap nongit probe");
    let body = fs::read_to_string(&report).unwrap_or_default();
    let leftover_git = root.join(".git").exists();
    let leftover_sig = root.join(".sigillum").exists();
    let _ = fs::remove_dir_all(&root);
    assert!(
        out.status.success(),
        "wrap nongit probe failed: code={:?} stderr={} report={body}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        body.contains("mkdir_git=DENIED") || body.contains("mkdir_git=EXISTS"),
        "non-git wrap must not create a writable .git: {body}"
    );
    assert!(
        body.contains("write_hook=DENIED") || body.contains("write_hook=OTHER_ERR"),
        "non-git wrap must not write .git/hooks: {body}"
    );
    assert!(
        body.contains("mkdir_sig=DENIED") || body.contains("mkdir_sig=EXISTS"),
        "non-git wrap must not create a writable .sigillum: {body}"
    );
    assert!(
        !leftover_git,
        "placeholder .git must be removed after wrap exits"
    );
    assert!(
        !leftover_sig,
        "placeholder .sigillum must be removed after wrap exits"
    );
}
