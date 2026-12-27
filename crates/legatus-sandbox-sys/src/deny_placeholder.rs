//! RAII placeholders for denied paths that do not exist yet (`.git`, `.sigillum`).
//!
//! Creating an empty directory or file before spawn lets the kernel fence bind or
//! label that path, so a wrapped command cannot create `.git` and then write hooks.

use std::fs;
use std::path::{Path, PathBuf};

/// Creates missing denied paths that sit beneath a writable directory.
///
/// Returns the paths that were created so the caller can delete them after the
/// sandboxed child exits. Existing denied paths are left untouched.
pub(crate) fn materialize_missing_denied(
    denied_write_paths: &[PathBuf],
    writable_paths: &[PathBuf],
) -> Vec<PathBuf> {
    materialize_missing_denied_filtered(denied_write_paths, writable_paths, None)
}

/// Fallback-only placeholder creation for hosts that cannot remount denied paths.
///
/// Materializing `src/.git` under `--rw src` would make Landlock ancestor splitting
/// withhold write rights from `src` itself. On that fallback, only the wrap cwd
/// boundary gets placeholders for missing `.git`/`.sigillum`.
#[cfg(target_os = "linux")]
pub(crate) fn materialize_cwd_boundary_denied(
    denied_write_paths: &[PathBuf],
    writable_paths: &[PathBuf],
    cwd: &Path,
) -> Vec<PathBuf> {
    materialize_missing_denied_filtered(
        denied_write_paths,
        writable_paths,
        Some(canonicalize_best_effort(cwd)),
    )
}

fn materialize_missing_denied_filtered(
    denied_write_paths: &[PathBuf],
    writable_paths: &[PathBuf],
    cwd_boundary: Option<PathBuf>,
) -> Vec<PathBuf> {
    let writable: Vec<PathBuf> = writable_paths
        .iter()
        .map(|p| canonicalize_best_effort(p))
        .collect();
    let mut created = Vec::new();
    for raw in denied_write_paths {
        let path = canonicalize_best_effort(raw);
        if path.exists() {
            continue;
        }
        let Some(parent) = path.parent() else {
            continue;
        };
        if !parent.is_dir() {
            continue;
        }
        if !is_beneath_any(&path, &writable) {
            continue;
        }
        if let Some(cwd) = &cwd_boundary {
            let parent = canonicalize_best_effort(parent);
            if parent != *cwd && !parent.join(".git").exists() && !parent.join(".sigillum").exists()
            {
                continue;
            }
        }
        let ok = if placeholder_is_file(&path) {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .is_ok()
        } else {
            fs::create_dir(&path).is_ok()
        };
        if ok {
            created.push(path);
        }
    }
    created
}

/// Removes placeholders created by [`materialize_missing_denied`] when they are still empty.
pub(crate) fn remove_placeholders(paths: &[PathBuf]) {
    for path in paths.iter().rev() {
        if path.is_dir() {
            let empty = fs::read_dir(path)
                .map(|mut rd| rd.next().is_none())
                .unwrap_or(false);
            if empty {
                let _ = fs::remove_dir(path);
            }
        } else if path.is_file() {
            let empty = fs::metadata(path).map(|m| m.len() == 0).unwrap_or(false);
            if empty {
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn placeholder_is_file(path: &Path) -> bool {
    matches!(
        path.file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.to_ascii_lowercase()),
        Some(name) if matches!(
            name.as_str(),
            "config" | "config.worktree" | "commondir" | "gitdir" | "head"
        )
    )
}

fn is_beneath_any(path: &Path, roots: &[PathBuf]) -> bool {
    roots
        .iter()
        .any(|root| path.starts_with(root) && path != root)
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(cp) = fs::canonicalize(parent) {
            return cp.join(name);
        }
    }
    path.to_path_buf()
}
