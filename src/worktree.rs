//! RAII scratch-directory, staged-prompt, ephemeral-`HOME`, detached local
//! worktree cleanup guard, and read-only `git status --short` integrity verifier.
//!
//! First-principles model:
//! Ephemeral temp artifacts (`HOME`/`USERPROFILE`, rendered `--settings` JSON,
//! EDR-staged `prompt.md`, and detached write-mode local-model git worktrees)
//! MUST be cleaned up unconditionally on normal exit, error, timeout, or panic.
//! Putting all lifecycle ownership inside `WorktreeGuard`'s `Drop` guarantees
//! zero leaked temp files or dangling worktrees.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::git_exec::GitExec;
use crate::path_guard::validate_input_file_path;
use crate::velum::root::strip_verbatim_prefix;

/// RAII owner of per-run ephemeral sandbox directories, staged files, and
/// optional detached git worktree.
#[derive(Debug)]
pub struct WorktreeGuard {
    pub scratch_root: PathBuf,
    pub ephemeral_home: PathBuf,
    pub ephemeral_tmp: PathBuf,
    pub settings_path: PathBuf,
    pub staged_prompt_path: PathBuf,
    temp_worktree: Option<(PathBuf, PathBuf)>,
}

impl WorktreeGuard {
    /// Creates an isolated run scratch root under OS temp containing clean
    /// `home/{config,appdata,localappdata}` and `tmp/` directories.
    pub fn create(run_id: &str) -> Result<Self, String> {
        if run_id.is_empty()
            || run_id.len() > 64
            || !run_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(format!(
                "invalid run_id '{run_id}' (expected 1..=64 ASCII [A-Za-z0-9_-] chars)"
            ));
        }
        let scratch_root = env::temp_dir().join(format!("legatus-run-{run_id}"));
        fs::create_dir(&scratch_root).map_err(|e| {
            format!(
                "failed atomically creating scratch root '{}': {e}",
                scratch_root.display()
            )
        })?;
        let ephemeral_home = scratch_root.join("home");
        let ephemeral_tmp = scratch_root.join("tmp");
        for dir in [
            ephemeral_home.clone(),
            ephemeral_home.join("config"),
            ephemeral_home.join("appdata"),
            ephemeral_home.join("localappdata"),
            ephemeral_tmp.clone(),
        ] {
            if let Err(e) = fs::create_dir_all(&dir) {
                let _ = fs::remove_dir_all(&scratch_root);
                return Err(format!("failed creating scratch dir: {e}"));
            }
        }
        Ok(Self {
            settings_path: scratch_root.join("settings.json"),
            staged_prompt_path: scratch_root.join("prompt.md"),
            scratch_root,
            ephemeral_home,
            ephemeral_tmp,
            temp_worktree: None,
        })
    }

    /// Writes the rendered `--settings` JSON file and EDR-staged prompt file inside scratch.
    pub fn write_staged_files(&self, settings_json: &str, prompt_text: &str) -> Result<(), String> {
        fs::write(&self.settings_path, settings_json)
            .map_err(|e| format!("failed writing settings envelope: {e}"))?;
        fs::write(&self.staged_prompt_path, prompt_text)
            .map_err(|e| format!("failed staging prompt file: {e}"))?;
        Ok(())
    }

    /// Creates a detached temporary git worktree under `scratch_root/worktree`
    /// and registers it for unconditional removal in `Drop`.
    pub fn attach_detached_worktree(&mut self, repo_root: &Path) -> Result<PathBuf, String> {
        let wt_path = self.scratch_root.join("worktree");
        let wt_s = wt_path.to_string_lossy();
        let out = GitExec::run_repo(
            repo_root,
            &["worktree", "add", "--detach", &wt_s, "HEAD"],
            Duration::from_secs(15),
            64 * 1024,
        )?;
        if out.timed_out || out.exit_code != 0 {
            return Err(format!(
                "failed creating detached worktree: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        self.temp_worktree = Some((repo_root.to_path_buf(), wt_path.clone()));
        Ok(wt_path)
    }

    /// Returns the attached temporary worktree path if one was created.
    pub fn worktree_path(&self) -> Option<PathBuf> {
        self.temp_worktree.as_ref().map(|(_, p)| p.clone())
    }

    /// Captures deterministic `git --no-optional-locks status --short --untracked-files=all`
    /// and fails closed if output is truncated.
    pub fn git_status_short(project_root: &Path) -> Result<String, String> {
        let out = GitExec::run_repo(
            project_root,
            &["status", "--short", "--untracked-files=all"],
            Duration::from_secs(10),
            1024 * 1024,
        )?;
        if out.timed_out || out.exit_code != 0 {
            return Err(format!(
                "git status failed (exit={}, timed_out={}): {}",
                out.exit_code,
                out.timed_out,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        if out.truncated {
            return Err(
                "git status output exceeded 1 MiB cap and was truncated (failing closed)".into(),
            );
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        let filtered: Vec<&str> = raw
            .lines()
            .filter(|line| {
                let path = line.get(3..).unwrap_or("").trim().trim_matches('"');
                !matches!(
                    path,
                    ".legatus/"
                        | ".legatus/vigil-groups.jsonl"
                        | ".legatus/vigil-groups.jsonl.lock"
                        | ".legatus/runs.jsonl"
                        | ".legatus/runs.jsonl.lock"
                )
            })
            .collect();
        Ok(filtered.join("\n"))
    }

    /// Captures cryptographic digests of `.git` pointer file, resolved common/per-worktree
    /// `config`, `config.worktree`, `commondir`, `gitdir`, and `hooks/*` plus the raw byte
    /// prefix of `runs_file` so workers (including in linked worktrees) cannot tamper with
    /// git hooks, config, or the Zero-Reuse ledger while concurrent Legatus runs remain safe.
    pub fn capture_sensitive_digests(
        project_root: &Path,
        runs_file: Option<&Path>,
    ) -> (Vec<(String, String)>, Vec<u8>) {
        use crate::velum::crypto::sha256_hex;
        let mut out = Vec::new();
        let hash_file = |p: &Path| -> String {
            match fs::symlink_metadata(p) {
                Ok(m) if m.file_type().is_symlink() => {
                    let tgt = fs::read_link(p)
                        .map(|t| t.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    format!("symlink:{tgt}")
                }
                Ok(m) if m.file_type().is_file() => {
                    let bytes = fs::read(p).unwrap_or_default();
                    format!("file:{}", sha256_hex(&bytes))
                }
                Ok(_) => "nonfile".to_string(),
                Err(_) => "absent".to_string(),
            }
        };
        let (git_dir, common_dir) = resolve_git_dirs(project_root);
        let top_git = project_root.join(".git");
        out.push((".git".to_string(), hash_file(&top_git)));
        out.push((
            ".git/config".to_string(),
            hash_file(&common_dir.join("config")),
        ));
        out.push((
            ".git/config.worktree".to_string(),
            hash_file(&common_dir.join("config.worktree")),
        ));
        if git_dir != common_dir {
            out.push((
                ".git-dir/config".to_string(),
                hash_file(&git_dir.join("config")),
            ));
            out.push((
                ".git-dir/config.worktree".to_string(),
                hash_file(&git_dir.join("config.worktree")),
            ));
            out.push((
                ".git-dir/commondir".to_string(),
                hash_file(&git_dir.join("commondir")),
            ));
            out.push((
                ".git-dir/gitdir".to_string(),
                hash_file(&git_dir.join("gitdir")),
            ));
        }
        let mut push_hooks = |prefix: &str, hooks_dir: &Path| {
            if let Ok(rd) = fs::read_dir(hooks_dir) {
                let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                entries.sort();
                for hp in entries {
                    if let Some(name) = hp.file_name().and_then(|s| s.to_str()) {
                        out.push((format!("{prefix}/{name}"), hash_file(&hp)));
                    }
                }
            }
        };
        push_hooks(".git/hooks", &common_dir.join("hooks"));
        if git_dir != common_dir {
            push_hooks(".git-dir/hooks", &git_dir.join("hooks"));
        }
        let runs_bytes = runs_file
            .and_then(|rf| {
                let m = fs::symlink_metadata(rf).ok()?;
                (m.file_type().is_file() && !m.file_type().is_symlink())
                    .then(|| fs::read(rf).ok())
                    .flatten()
            })
            .unwrap_or_default();
        (out, runs_bytes)
    }

    /// Verifies that `runs_file` was never overwritten, truncated, symlinked, or
    /// appended with forged entries (allowing only strict Legatus `RunRecord` appends
    /// from concurrent Legatus processes).
    pub fn verify_runs_file_untampered(before_bytes: &[u8], runs_file: Option<&Path>) -> bool {
        let Some(rf) = runs_file else {
            return true;
        };
        let after_bytes = match fs::symlink_metadata(rf) {
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => return false,
            Ok(_) => match fs::read(rf) {
                Ok(b) => b,
                Err(_) => return false,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return false,
        };
        if !after_bytes.starts_with(before_bytes) {
            return false;
        }
        let suffix = &after_bytes[before_bytes.len()..];
        if suffix.is_empty() {
            return true;
        }
        let Ok(text) = std::str::from_utf8(suffix) else {
            return false;
        };
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let Ok(v) = crate::velum::json::JsonValue::parse(line) else {
                return false;
            };
            let run_id_ok = v
                .get("run_id")
                .and_then(crate::velum::json::JsonValue::as_str)
                .is_some_and(|id| {
                    id.starts_with("leg-")
                        && id.len() == 20
                        && id[4..].bytes().all(|b| b.is_ascii_hexdigit())
                });
            let fields_ok = v.get("session_id").is_some()
                && v.get("envelope").is_some()
                && v.get("effective_host").is_some()
                && v.get("tier").is_some()
                && v.get("timestamp_unix_ms").is_some()
                && v.get("stream_result_verified").is_some()
                && v.get("worktree_clean_verified").is_some()
                && v.get("argv_edr_clean").is_some()
                && v.get("env_scrubbed").is_some();
            if !(run_id_ok && fields_ok) {
                return false;
            }
        }
        true
    }

    /// Verifies that a `readwrite` worker only modified paths inside `write_set` and
    /// introduced zero symlinks or out-of-set mutations.
    pub fn verify_write_set_confined(
        project_root: &Path,
        before_status: &str,
        after_status: &str,
        write_set: &[String],
    ) -> bool {
        use std::collections::BTreeSet;
        let norm = |p: &str| -> String {
            let s = p.trim().trim_matches('"').replace('\\', "/");
            let s = s.strip_prefix("./").unwrap_or(&s).trim_end_matches('/');
            if cfg!(any(windows, target_os = "macos")) {
                s.to_ascii_lowercase()
            } else {
                s.to_string()
            }
        };
        let allowed: BTreeSet<String> = write_set.iter().map(|s| norm(s)).collect();
        let before_lines: BTreeSet<&str> = before_status.lines().collect();
        let after_lines: BTreeSet<&str> = after_status.lines().collect();
        let mut changed_paths: BTreeSet<String> = BTreeSet::new();
        for line in before_lines.symmetric_difference(&after_lines) {
            let body = line.get(3..).unwrap_or("").trim();
            if body.is_empty() {
                continue;
            }
            if let Some((a, b)) = body.split_once(" -> ") {
                changed_paths.insert(a.trim().trim_matches('"').to_string());
                changed_paths.insert(b.trim().trim_matches('"').to_string());
            } else {
                changed_paths.insert(body.trim_matches('"').to_string());
            }
        }
        for raw_p in &changed_paths {
            let np = norm(raw_p);
            let permitted = allowed
                .iter()
                .any(|a| np == *a || np.starts_with(&format!("{a}/")));
            if !permitted {
                return false;
            }
            let full = project_root.join(raw_p);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.file_type().is_symlink() {
                    return false;
                }
            }
        }
        // Also ensure no write_set entry itself was replaced with a symlink.
        for ws in write_set {
            let full = project_root.join(ws);
            if let Ok(meta) = fs::symlink_metadata(&full) {
                if meta.file_type().is_symlink() {
                    return false;
                }
            }
        }
        true
    }

    /// Returns `true` when `HEAD` is detached in `project_root`.
    pub fn is_detached_head(project_root: &Path) -> bool {
        GitExec::run_repo(
            project_root,
            &["symbolic-ref", "-q", "HEAD"],
            Duration::from_secs(5),
            4096,
        )
        .is_ok_and(|o| o.exit_code != 0)
    }

    /// Returns `true` when `project_root` has uncommitted tracked or untracked changes.
    pub fn has_uncommitted_diff(project_root: &Path) -> bool {
        Self::git_status_short(project_root).is_ok_and(|s| !s.trim().is_empty())
    }

    /// Enforces symlink-safe repository containment for caller-supplied file paths
    /// (rejecting NTFS ADS, `..` traversal, and files outside `project_root`).
    pub fn ensure_within_root(project_root: &Path, candidate: &Path) -> Result<PathBuf, String> {
        validate_input_file_path(candidate, "prompt")?;
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            project_root.join(candidate)
        };
        if let Ok(meta) = fs::symlink_metadata(&joined) {
            if meta.file_type().is_symlink() || crate::path_guard::is_reparse_point(&meta) {
                return Err(format!(
                    "refusing symlink prompt file '{}'",
                    candidate.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing non-regular prompt file '{}'",
                    candidate.display()
                ));
            }
        }
        let canon_root = fs::canonicalize(project_root)
            .map(|p| strip_verbatim_prefix(&p))
            .map_err(|e| format!("failed canonicalizing project_root: {e}"))?;
        let canon_file = fs::canonicalize(&joined)
            .map(|p| strip_verbatim_prefix(&p))
            .map_err(|e| format!("failed resolving file '{}': {e}", candidate.display()))?;
        let within = if cfg!(windows) {
            let r = canon_root.to_string_lossy().to_ascii_lowercase();
            let f = canon_file.to_string_lossy().to_ascii_lowercase();
            f == r || f.starts_with(&format!("{r}\\")) || f.starts_with(&format!("{r}/"))
        } else {
            canon_file.starts_with(&canon_root)
        };
        if !within {
            return Err(format!(
                "path '{}' escapes project_root '{}'",
                candidate.display(),
                canon_root.display()
            ));
        }
        Ok(canon_file)
    }
}

impl Drop for WorktreeGuard {
    fn drop(&mut self) {
        if let Some((ref repo_root, ref wt_path)) = self.temp_worktree {
            let wt_s = wt_path.to_string_lossy();
            let _ = GitExec::run_repo(
                repo_root,
                &["worktree", "remove", "--force", &wt_s],
                Duration::from_secs(10),
                16 * 1024,
            );
            let _ = fs::remove_dir_all(wt_path);
        }
        let _ = fs::remove_dir_all(&self.scratch_root);
    }
}

fn resolve_git_dirs(project_root: &Path) -> (PathBuf, PathBuf) {
    let fallback = project_root.join(".git");
    let Ok(out) = GitExec::run_repo(
        project_root,
        &["rev-parse", "--git-dir", "--git-common-dir"],
        Duration::from_secs(5),
        8192,
    ) else {
        return (fallback.clone(), fallback);
    };
    if out.timed_out || out.exit_code != 0 {
        return (fallback.clone(), fallback);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let resolve = |raw: Option<&str>| -> PathBuf {
        match raw {
            Some(s) => {
                let p = PathBuf::from(s);
                if p.is_absolute() {
                    p
                } else {
                    project_root.join(p)
                }
            }
            None => fallback.clone(),
        }
    };
    let git_dir = resolve(lines.next());
    let common_dir = resolve(lines.next());
    (git_dir, common_dir)
}
