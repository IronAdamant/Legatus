//! Enforces Legatus's pure-`std`, zero-external-dependency, `#![forbid(unsafe_code)]` invariant.

use std::fs;
use std::path::Path;

#[test]
fn cargo_toml_has_zero_dependencies() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let toml = fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");

    let mut current_section = String::new();
    for raw in toml.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current_section = line.to_string();
            continue;
        }
        if matches!(
            current_section.as_str(),
            "[dependencies]" | "[dev-dependencies]" | "[build-dependencies]"
        ) {
            panic!("forbidden external dependency in {current_section}: {line}");
        }
    }
}

#[test]
fn cargo_lock_contains_strictly_one_package_legatus() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = fs::read_to_string(manifest_dir.join("Cargo.lock")).expect("read Cargo.lock");

    let pkg_count = lock.lines().filter(|l| l.trim() == "[[package]]").count();
    assert_eq!(
        pkg_count, 1,
        "Cargo.lock must contain strictly 1 package (legatus), found {pkg_count}"
    );
    assert!(
        lock.contains("name = \"legatus\""),
        "Cargo.lock must contain package 'legatus'"
    );
}

#[test]
fn forbid_unsafe_code_enforced_across_crate_roots() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in ["src/lib.rs", "src/main.rs", "src/bin/legatus-mcp.rs"] {
        let src = fs::read_to_string(manifest_dir.join(rel))
            .unwrap_or_else(|e| panic!("failed reading {rel}: {e}"));
        assert!(
            src.contains("#![forbid(unsafe_code)]"),
            "{rel} must declare #![forbid(unsafe_code)]"
        );
    }
}
