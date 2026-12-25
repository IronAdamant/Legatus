//! Verifies verbatim cryptographic parity of the embedded `Velum v0.3.6` subset
//! in `src/velum/` against `Velum/conformance/core-stamps.txt` (0.3.6).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use legatus::velum::crypto::sha256_hex;

/// Pinned `Velum v0.3.6` per-file SHA-256 digests (CRLF normalized to LF).
const VELUM_0_3_6_FILES: &[(&str, &str)] = &[
    (
        "compact.rs",
        "f921bdfe8708f3e95f95b5a8bdba7826728ecf39a0a60de7ac1661aedf40e82e",
    ),
    (
        "crypto.rs",
        "2a776531d786a0f01cc657cc6020f3a1a9c5aa1c97a8e419c0086e1bf50cebfd",
    ),
    (
        "fence.rs",
        "9e4c2ab32c2667f655f986a4ed04cc69516010ecded46063db5dc40496082715",
    ),
    (
        "git_config.rs",
        "d89ff66a293a9e75d1485fb6e32b1f891cdcfdd15b2ac82d3b8eff980af3d832",
    ),
    (
        "health.rs",
        "77e2f54b859266d7f2dec6a0576b89588ba65de3236a8052f1c736e8336158cf",
    ),
    (
        "http.rs",
        "76f7859171ed49a56bde45be4866b53b00a288ea94c61da89fe0586de1779cd0",
    ),
    (
        "http_parse.rs",
        "d34a13dace7cd0eeed06b5d49ffd0e7957073fabb10c52d1074110e92e88a665",
    ),
    (
        "json.rs",
        "4e130db194726393f9d8ff383b94ba596b7052b6535a1e75c4088bc22fd7c0be",
    ),
    (
        "json_parse.rs",
        "c514d82dc0007cb31761d68683a041f3c139bb2e2612b581a46e8d6a56d3e989",
    ),
    (
        "mcp.rs",
        "edf27dc8792d28e65390a7d0ae106caa66c6399cc6b53d558cece5b8628d77b0",
    ),
    (
        "mcp_dispatch.rs",
        "3c1a7d92ba5d5a87b291ce5d864b64ffc54f0732cd52f0295089310b2dfa0df6",
    ),
    (
        "os_tools.rs",
        "2c36b5c2de4167ea50912b65154d74ec8eb0e1c90dda782388fb7800e29f9da4",
    ),
    (
        "os_tools_resolve.rs",
        "12e28d3522c061fa0d64aa8473f1a86494cfb031bbb03a140e097baab824aa77",
    ),
    (
        "privacy.rs",
        "f74a4a935ce0b8c4323aef665367b9f484d0fcd881e9dc3d8e1f707e846a1f4a",
    ),
    (
        "privacy_context.rs",
        "8984b6569b115b6ece717f676c94d3f6552e44baa0fe06b4a6d0e368a2db7a92",
    ),
    (
        "privacy_context_eval.rs",
        "4339fac4c540c4626454aa00493bf0096ec6e2a02c95dd1e846b964f043d40d4",
    ),
    (
        "privacy_pem.rs",
        "4f705e8cd59996fc8a575a57914d3180c54c568c6c33d0edd575aee0fa709705",
    ),
    (
        "privacy_placeholders.rs",
        "79c887a0b68efc44f570cbc81e1d00a9cb6f3b6750a938a505790a7961d0c63f",
    ),
    (
        "privacy_tokens.rs",
        "6ff86326d56a101319cd83c0bec92bb6b3bf2470d78234d474dd693ac82b1116",
    ),
    (
        "privacy_tokens_helpers.rs",
        "a819574b18a9690805a565c610a71550a2c1ce4625ceaa664590c24fe25a63b5",
    ),
    (
        "privacy_tokens_more.rs",
        "541072057235a86fc7d69de46820470738b3fbef1b4efbea05fdee55c45bb610",
    ),
    (
        "privacy_tokens_prefixes.rs",
        "1e6718ec3f1fab4b9a6f572fdf2bb16d9ac520855957727dd3c79cc0a3d30bff",
    ),
    (
        "privacy_tokens_urls.rs",
        "6bf90c58be038fde0e964df4b403a140110f548b4fcde0f1c1861a6d3f4cc0e3",
    ),
    (
        "root.rs",
        "dfdad08d597fc9a9f80e6bab7831c61f90e4560ecbc3dee182372dff03dd8a7e",
    ),
    (
        "ssrf.rs",
        "3758177ba6387e13785070979992fdef79a468d080bc95e576d4f7f9670c39f9",
    ),
    (
        "stamp.rs",
        "ba9ebcf492419381b73f6507bf029915f8c47984eaaf0e8bc5d28bfcd9b5ec65",
    ),
    (
        "unicode.rs",
        "d1898f8403b8d3fa9f1ea9cc049f61f86ee99dd29e8d52d1f62d1c5c5049e815",
    ),
    (
        "unicode_nfkc.rs",
        "bbbab19ecbabc908fa1a14d63a732968b9b41740872dec8015cdf70bf0330060",
    ),
    (
        "unicode_tables.rs",
        "77d6c0e0b3ec48f219a4e5c9398e09ee5c5d21e24052bc5adeafb2e722f3738e",
    ),
];

fn normalize_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

#[test]
fn embedded_velum_v0_3_6_matches_pinned_hashes() {
    let velum_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/velum");
    let mut on_disk = BTreeSet::new();
    for entry in fs::read_dir(&velum_dir).expect("read src/velum") {
        let name = entry
            .expect("entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        if name.ends_with(".rs") {
            on_disk.insert(name);
        }
    }

    let mut expected: BTreeSet<String> = VELUM_0_3_6_FILES
        .iter()
        .map(|(f, _)| (*f).to_string())
        .collect();
    expected.insert("mod.rs".to_string());
    assert_eq!(
        on_disk, expected,
        "unexpected or missing files in src/velum/"
    );

    let mod_src = fs::read_to_string(velum_dir.join("mod.rs")).expect("read src/velum/mod.rs");
    for (file, expected_hash) in VELUM_0_3_6_FILES {
        let raw = fs::read(velum_dir.join(file))
            .unwrap_or_else(|e| panic!("failed reading src/velum/{file}: {e}"));
        let actual = sha256_hex(&normalize_crlf(&raw));
        assert_eq!(
            actual, *expected_hash,
            "Velum v0.3.6 hash mismatch for src/velum/{file}"
        );
        let stem = file.strip_suffix(".rs").unwrap();
        assert!(
            mod_src.contains(&format!("pub mod {stem};")),
            "src/velum/mod.rs missing declaration for {stem}"
        );
    }
}
