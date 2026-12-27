//! Enforces Legatus's pure-`std`, zero-external-dependency invariant across
//! the 2-crate local workspace (`legatus` + `crates/legatus-sandbox-sys`) and
//! `#![forbid(unsafe_code)]` across 100% of `legatus` core roots.

use std::fs;
use std::path::Path;

#[test]
fn cargo_tomls_have_zero_external_dependencies() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in ["Cargo.toml", "crates/legatus-sandbox-sys/Cargo.toml"] {
        let toml = fs::read_to_string(manifest_dir.join(rel))
            .unwrap_or_else(|e| panic!("read {rel}: {e}"));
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
                let is_local_sys = rel == "Cargo.toml"
                    && current_section == "[dependencies]"
                    && line.starts_with("legatus-sandbox-sys")
                    && line.contains("path = \"crates/legatus-sandbox-sys\"");
                assert!(
                    is_local_sys,
                    "forbidden external dependency in {rel} {current_section}: {line}"
                );
            }
        }
    }
}

#[test]
fn cargo_lock_contains_zero_external_packages() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let lock = fs::read_to_string(manifest_dir.join("Cargo.lock")).expect("read Cargo.lock");

    let pkg_count = lock.lines().filter(|l| l.trim() == "[[package]]").count();
    assert_eq!(
        pkg_count, 2,
        "Cargo.lock must contain strictly the 2 local workspace crates, found {pkg_count}"
    );
    assert!(lock.contains("name = \"legatus\""));
    assert!(lock.contains("name = \"legatus-sandbox-sys\""));
    assert!(
        !lock.lines().any(|l| l.trim().starts_with("source =")),
        "Cargo.lock must contain ZERO external registry/git packages"
    );
}

#[test]
fn forbid_unsafe_code_enforced_across_legatus_core_and_tcb_is_isolated() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in ["src/lib.rs", "src/main.rs", "src/bin/legatus-mcp.rs"] {
        let src = fs::read_to_string(manifest_dir.join(rel))
            .unwrap_or_else(|e| panic!("failed reading {rel}: {e}"));
        assert!(
            src.contains("#![forbid(unsafe_code)]"),
            "{rel} must declare #![forbid(unsafe_code)]"
        );
    }
    let sys_lib = fs::read_to_string(manifest_dir.join("crates/legatus-sandbox-sys/src/lib.rs"))
        .expect("read legatus-sandbox-sys/src/lib.rs");
    assert!(sys_lib.contains("#![deny(unsafe_op_in_unsafe_fn)]"));

    // Verify macOS Seatbelt backend, policy engine, SBPL renderer, and crate root stay 100% safe (zero `unsafe` code).
    for safe_rel in [
        "crates/legatus-sandbox-sys/src/macos.rs",
        "crates/legatus-sandbox-sys/src/policy.rs",
        "crates/legatus-sandbox-sys/src/policy_win.rs",
        "crates/legatus-sandbox-sys/src/seatbelt.rs",
        "crates/legatus-sandbox-sys/src/lib.rs",
    ] {
        let safe_src = fs::read_to_string(manifest_dir.join(safe_rel))
            .unwrap_or_else(|e| panic!("read {safe_rel}: {e}"));
        let has_unsafe_code = safe_src.lines().any(|line| {
            let code = line.split("//").next().unwrap_or("");
            code.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|tok| tok == "unsafe")
        });
        assert!(!has_unsafe_code, "{safe_rel} must contain zero unsafe code");
    }

    // Enforce <500 exec LOC and zero `// TODO` across all `crates/legatus-sandbox-sys/src/*.rs`.
    for ent in fs::read_dir(manifest_dir.join("crates/legatus-sandbox-sys/src"))
        .expect("read sandbox-sys src")
        .flatten()
    {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let s = fs::read_to_string(&p).expect("read file");
        let exec = s
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with("//")
            })
            .count();
        assert!(
            exec < 500,
            "{} has {exec} exec LOC (must be < 500)",
            p.display()
        );
        assert!(!s.contains("// TODO"), "{} contains TODO", p.display());
    }
}
