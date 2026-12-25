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
        let scratch_root = env::temp_dir().join(format!("legatus-run-{run_id}"));
        let ephemeral_home = scratch_root.join("home");
        let ephemeral_tmp = scratch_root.join("tmp");
        for dir in [
            ephemeral_home.clone(),
            ephemeral_home.join("config"),
            ephemeral_home.join("appdata"),
            ephemeral_home.join("localappdata"),
            ephemeral_tmp.clone(),
        ] {
            fs::create_dir_all(&dir).map_err(|e| format!("failed creating scratch dir: {e}"))?;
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

    /// Captures deterministic `git --no-optional-locks status --short --untracked-files=all`.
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
        let raw = String::from_utf8_lossy(&out.stdout);
        let filtered: Vec<&str> = raw
            .lines()
            .filter(|line| {
                let path = line.get(3..).unwrap_or("").trim().trim_matches('"');
                !matches!(
                    path,
                    ".legatus/vigil-groups.jsonl"
                        | ".legatus/vigil-groups.jsonl.lock"
                        | ".legatus/runs.jsonl"
                        | ".legatus/runs.jsonl.lock"
                )
            })
            .collect();
        Ok(filtered.join("\n"))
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
