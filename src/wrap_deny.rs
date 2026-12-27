//! Depth-bounded protected-path collector (`.git`, `.sigillum`, `_harness/gate/waivers`,
//! nested repos, submodules, and worktrees) shared by `legatus wrap` across macOS, Linux,
//! and Windows.

use std::fs;
use std::path::{Path, PathBuf};

pub(crate) use crate::wrap_env::{
    build_wrap_env, canonicalize_best_effort, canonicalize_parent_preserve_leaf,
    validate_no_protected_segments, validate_safe_host_path,
};

const MAX_NESTED_WALK_DEPTH: usize = 4;
const MAX_MODULES_WALK_DEPTH: usize = 12;

/// Collects `(denied_write_paths, denied_unlink_paths)` for all `--rw` roots and `cwd`.
///
/// Walks depth-bounded (`<= 4`, skipping `target`, `node_modules`, `.git/objects`,
/// `.git/logs`, `.git/refs`) to find pre-existing nested `.git` files/dirs and nested
/// `.sigillum` dirs. Regular `.git` pointer files (linked worktrees / submodules) are
/// always write-denied even under `allow_git_write`. Under `allow_git_write`, existing
/// `.git`, `.git/modules`, `.git/worktrees`, `.git/worktrees/*`, and `.git/modules/**`
/// dirs are unlink-denied while their `hooks`, `config`, `config.worktree`, `commondir`,
/// and `gitdir` entries are write-denied for cross-OS parity.
pub(crate) fn collect_denied_paths(
    rw_paths: &[PathBuf],
    cwd: &Path,
    allow_git_write: bool,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut denied_write = Vec::new();
    let mut denied_unlink = Vec::new();
    for root in rw_paths
        .iter()
        .map(PathBuf::as_path)
        .chain(core::iter::once(cwd))
    {
        let base = if root.is_dir() {
            root
        } else {
            root.parent().unwrap_or(root)
        };
        push_unique(&mut denied_write, base.join(".sigillum"));
        let top_git = base.join(".git");
        if allow_git_write {
            match fs::symlink_metadata(&top_git) {
                Ok(m) if m.file_type().is_symlink() || m.is_file() => {
                    push_unique(&mut denied_write, top_git.clone());
                }
                Ok(m) if m.is_dir() => {
                    collect_git_dir_guards(&top_git, &mut denied_write, &mut denied_unlink);
                }
                _ => {}
            }
            push_unique(&mut denied_write, top_git.join("hooks"));
            push_unique(&mut denied_write, top_git.join("config"));
            push_unique(&mut denied_write, top_git.join("config.worktree"));
        } else {
            push_unique(&mut denied_write, top_git);
        }
        collect_harness_root_guards(base, &mut denied_write, &mut denied_unlink);
        walk_nested_protected(
            base,
            base,
            0,
            allow_git_write,
            &mut denied_write,
            &mut denied_unlink,
        );
    }
    (denied_write, denied_unlink)
}

fn walk_nested_protected(
    root: &Path,
    dir: &Path,
    depth: usize,
    allow_git_write: bool,
    denied_write: &mut Vec<PathBuf>,
    denied_unlink: &mut Vec<PathBuf>,
) {
    if depth > MAX_NESTED_WALK_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        let ns = name.to_string_lossy();
        if ns.eq_ignore_ascii_case("target") || ns.eq_ignore_ascii_case("node_modules") {
            continue;
        }
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        let p = ent.path();
        if ns.eq_ignore_ascii_case(".sigillum") {
            push_unique(denied_write, p);
            push_ancestor_unlinks(dir, root, denied_unlink);
            continue;
        }
        if ns.eq_ignore_ascii_case("_harness") {
            collect_harness_dir_guards(&p, ft.is_symlink(), dir, root, denied_write, denied_unlink);
            continue;
        }
        if ns.eq_ignore_ascii_case(".git") {
            if depth > 0 || ns != ".git" {
                if !allow_git_write || ft.is_symlink() || ft.is_file() {
                    push_unique(denied_write, p);
                } else if ft.is_dir() {
                    collect_git_dir_guards(&p, denied_write, denied_unlink);
                }
                push_ancestor_unlinks(dir, root, denied_unlink);
            }
            continue;
        }
        if ft.is_dir() && depth < MAX_NESTED_WALK_DEPTH {
            walk_nested_protected(
                root,
                &p,
                depth + 1,
                allow_git_write,
                denied_write,
                denied_unlink,
            );
        }
    }
}

fn push_ancestor_unlinks(dir: &Path, root: &Path, denied_unlink: &mut Vec<PathBuf>) {
    let mut cur = dir;
    while cur != root && cur.starts_with(root) {
        push_unique(denied_unlink, cur.to_path_buf());
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
}

fn collect_harness_root_guards(
    base: &Path,
    denied_write: &mut Vec<PathBuf>,
    denied_unlink: &mut Vec<PathBuf>,
) {
    let Some(name) = base.file_name().map(|n| n.to_string_lossy()) else {
        return;
    };
    if name.eq_ignore_ascii_case("_harness") {
        collect_harness_gate_children(base, denied_write, denied_unlink);
    } else if name.eq_ignore_ascii_case("gate")
        && base
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|p| p.to_string_lossy().eq_ignore_ascii_case("_harness"))
    {
        collect_gate_waivers_entries(base, denied_write);
    } else if name.eq_ignore_ascii_case("waivers")
        && base
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|p| p.to_string_lossy().eq_ignore_ascii_case("gate"))
        && base
            .parent()
            .and_then(Path::parent)
            .and_then(Path::file_name)
            .is_some_and(|p| p.to_string_lossy().eq_ignore_ascii_case("_harness"))
    {
        push_unique(denied_write, base.to_path_buf());
    }
}

fn collect_harness_dir_guards(
    harness_dir: &Path,
    is_symlink: bool,
    parent_dir: &Path,
    root: &Path,
    denied_write: &mut Vec<PathBuf>,
    denied_unlink: &mut Vec<PathBuf>,
) {
    push_ancestor_unlinks(parent_dir, root, denied_unlink);
    if is_symlink {
        push_unique(denied_write, harness_dir.to_path_buf());
        return;
    }
    if fs::symlink_metadata(harness_dir).is_ok_and(|m| m.is_dir()) {
        push_unique(denied_unlink, harness_dir.to_path_buf());
        collect_harness_gate_children(harness_dir, denied_write, denied_unlink);
    }
}

fn collect_harness_gate_children(
    harness_dir: &Path,
    denied_write: &mut Vec<PathBuf>,
    denied_unlink: &mut Vec<PathBuf>,
) {
    let Ok(rd) = fs::read_dir(harness_dir) else {
        return;
    };
    for ent in rd.flatten() {
        if !ent
            .file_name()
            .to_string_lossy()
            .eq_ignore_ascii_case("gate")
        {
            continue;
        }
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        let gate_p = ent.path();
        if ft.is_symlink() {
            push_unique(denied_write, gate_p);
        } else if ft.is_dir() {
            push_unique(denied_unlink, gate_p.clone());
            collect_gate_waivers_entries(&gate_p, denied_write);
        }
    }
}

fn collect_gate_waivers_entries(gate_dir: &Path, denied_write: &mut Vec<PathBuf>) {
    let mut found_existing = false;
    if let Ok(rd) = fs::read_dir(gate_dir) {
        for ent in rd.flatten() {
            if ent
                .file_name()
                .to_string_lossy()
                .eq_ignore_ascii_case("waivers")
            {
                push_unique(denied_write, ent.path());
                found_existing = true;
            }
        }
    }
    if !found_existing {
        push_unique(denied_write, gate_dir.join("waivers"));
    }
}

fn collect_git_dir_guards(
    git_dir: &Path,
    denied_write: &mut Vec<PathBuf>,
    denied_unlink: &mut Vec<PathBuf>,
) {
    push_unique(denied_unlink, git_dir.to_path_buf());
    push_git_sensitive_children(git_dir, true, denied_write);

    let worktrees = git_dir.join("worktrees");
    if let Ok(m) = fs::symlink_metadata(&worktrees) {
        if m.file_type().is_symlink() {
            push_unique(denied_write, worktrees);
        } else if m.is_dir() {
            push_unique(denied_unlink, worktrees.clone());
            if let Ok(rd) = fs::read_dir(&worktrees) {
                for ent in rd.flatten() {
                    let Ok(ft) = ent.file_type() else {
                        continue;
                    };
                    let wp = ent.path();
                    if ft.is_symlink() {
                        push_unique(denied_write, wp);
                    } else if ft.is_dir() {
                        push_unique(denied_unlink, wp.clone());
                        push_git_sensitive_children(&wp, true, denied_write);
                    }
                }
            }
        }
    }

    let modules = git_dir.join("modules");
    if let Ok(m) = fs::symlink_metadata(&modules) {
        if m.file_type().is_symlink() {
            push_unique(denied_write, modules);
        } else if m.is_dir() {
            push_unique(denied_unlink, modules.clone());
            walk_git_modules(&modules, 0, denied_write, denied_unlink);
        }
    }
}

fn walk_git_modules(
    dir: &Path,
    depth: usize,
    denied_write: &mut Vec<PathBuf>,
    denied_unlink: &mut Vec<PathBuf>,
) {
    if depth >= MAX_MODULES_WALK_DEPTH {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let parent_is_git_dir = dir.join("HEAD").exists();
    for ent in rd.flatten() {
        let name = ent.file_name();
        let ns = name.to_string_lossy();
        if parent_is_git_dir
            && matches!(
                ns.to_ascii_lowercase().as_str(),
                "objects" | "logs" | "refs" | "info" | "branches" | "rr-cache" | "hooks"
            )
        {
            continue;
        }
        let Ok(ft) = ent.file_type() else {
            continue;
        };
        let p = ent.path();
        if ft.is_symlink() {
            push_unique(denied_write, p);
        } else if ft.is_dir() {
            push_unique(denied_unlink, p.clone());
            let looks_like_git_dir =
                p.join("HEAD").exists() || p.join("config").exists() || p.join("hooks").exists();
            push_git_sensitive_children(&p, looks_like_git_dir, denied_write);
            walk_git_modules(&p, depth + 1, denied_write, denied_unlink);
        }
    }
}

fn push_git_sensitive_children(
    dir: &Path,
    include_absent_core: bool,
    denied_write: &mut Vec<PathBuf>,
) {
    for sub in ["hooks", "config", "config.worktree"] {
        let cand = dir.join(sub);
        if include_absent_core || fs::symlink_metadata(&cand).is_ok() {
            push_unique(denied_write, cand);
        }
    }
    for sub in ["commondir", "gitdir"] {
        let cand = dir.join(sub);
        if fs::symlink_metadata(&cand).is_ok() {
            push_unique(denied_write, cand);
        }
    }
}

fn push_unique(out: &mut Vec<PathBuf>, path: PathBuf) {
    if !out.contains(&path) {
        out.push(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;
    use std::env;

    #[test]
    fn collect_denied_paths_finds_nested_modules_worktrees_and_pointers() {
        let root = env::temp_dir().join(format!("legatus-wd-test-{}", id_hex(6)));
        let mod_foo = root.join(".git").join("modules").join("vendor").join("foo");
        let wt_w2 = root.join(".git").join("worktrees").join("w2");
        let sub_dir = root.join("sub");
        let sub_sig = sub_dir.join(".sigillum");
        let target_sig = root.join("target").join(".sigillum");
        let waivers = root.join("_harness").join("gate").join("waivers");
        let verdicts = root.join("_harness").join("gate").join("verdicts");
        let preset_proj = root.join("proj_hash");
        let preset_waivers = preset_proj.join("_harness").join("gate").join("waivers");
        for d in [
            &mod_foo.join("hooks"),
            &wt_w2,
            &sub_sig,
            &target_sig,
            &waivers,
            &verdicts,
            &preset_waivers,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(mod_foo.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(wt_w2.join("commondir"), "../..\n").unwrap();
        fs::write(wt_w2.join("gitdir"), "/tmp/w2/.git\n").unwrap();
        let sub_git = sub_dir.join(".git");
        fs::write(&sub_git, "gitdir: ../.git/modules/vendor/foo\n").unwrap();

        let (dw, du) = collect_denied_paths(std::slice::from_ref(&root), &root, true);
        assert!(dw.contains(&mod_foo.join("hooks")));
        assert!(dw.contains(&mod_foo.join("config")));
        assert!(dw.contains(&mod_foo.join("config.worktree")));
        assert!(dw.contains(&wt_w2.join("hooks")));
        assert!(dw.contains(&wt_w2.join("commondir")));
        assert!(dw.contains(&wt_w2.join("gitdir")));
        assert!(dw.contains(&sub_git));
        assert!(dw.contains(&sub_sig));
        assert!(dw.contains(&waivers));
        assert!(dw.contains(&preset_waivers));
        assert!(!dw.contains(&verdicts), "verdicts must stay writable");
        assert!(!dw.contains(&target_sig), "target/ must be skipped");

        assert!(du.contains(&root.join(".git")));
        assert!(du.contains(&root.join(".git").join("worktrees")));
        assert!(du.contains(&wt_w2));
        assert!(du.contains(&root.join(".git").join("modules")));
        assert!(du.contains(&root.join(".git").join("modules").join("vendor")));
        assert!(du.contains(&mod_foo));
        assert!(du.contains(&root.join("_harness")));
        assert!(du.contains(&root.join("_harness").join("gate")));
        assert!(du.contains(&preset_proj));
        assert!(du.contains(&preset_proj.join("_harness")));
        assert!(du.contains(&preset_proj.join("_harness").join("gate")));
        assert!(
            du.contains(&sub_dir),
            "ancestor dir of nested .sigillum/.git must be unlink-denied"
        );
        assert!(
            !du.contains(&root),
            "--rw root itself must NOT be pushed into denied_unlink"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wave2_modules_info_depth7_nested_ancestors_and_relative_rw() {
        let root = env::temp_dir().join(format!("legatus-w2-wd-{}", id_hex(6)));
        let mod_info_sub = root.join(".git").join("modules").join("info").join("sub");
        let mod_d7 = root
            .join(".git")
            .join("modules")
            .join("d1")
            .join("d2")
            .join("d3")
            .join("d4")
            .join("d5")
            .join("d6")
            .join("d7");
        let nested_anc = root.join("nested_parent").join("inner");
        let nested_sig = nested_anc.join(".sigillum");
        let rel_sub = root.join("subdir");
        for d in [
            &mod_info_sub.join("hooks"),
            &mod_d7.join("hooks"),
            &nested_sig,
            &rel_sub,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(mod_info_sub.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(mod_d7.join("HEAD"), "ref: refs/heads/main\n").unwrap();

        let (dw, du) = collect_denied_paths(std::slice::from_ref(&root), &root, true);
        assert!(dw.contains(&mod_info_sub.join("hooks")));
        assert!(dw.contains(&mod_info_sub.join("config")));
        assert!(dw.contains(&mod_d7.join("hooks")));
        assert!(dw.contains(&mod_d7.join("config")));
        assert!(du.contains(&root.join(".git").join("modules").join("info")));
        assert!(du.contains(&mod_info_sub));
        assert!(du.contains(&mod_d7));
        assert!(du.contains(&root.join("nested_parent")));
        assert!(du.contains(&nested_anc));
        assert!(!du.contains(&root));

        let canon_root = canonicalize_best_effort(&root);
        let validated =
            crate::wrap::validate_rw_paths(&[PathBuf::from("subdir")], &canon_root).expect("rw");
        assert_eq!(validated, vec![canonicalize_best_effort(&rel_sub)]);

        let _ = fs::remove_dir_all(&root);
    }
}
