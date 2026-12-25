//! Embedded verbatim subset of Velum v0.3.6 (velum_core).
//!
//! Verified cryptographically via `velum embed-check src/velum` and
//! `tests/velum_copy.rs`. Zero edits are permitted to copied leaf modules.

#![allow(dead_code)]

pub mod compact;
pub mod crypto;
pub mod fence;
pub mod git_config;
pub mod health;
pub mod http;
pub mod http_parse;
pub mod json;
pub mod json_parse;
pub mod mcp;
pub mod mcp_dispatch;
pub mod os_tools;
pub mod os_tools_resolve;
pub mod privacy;
pub mod privacy_context;
pub mod privacy_context_eval;
pub mod privacy_pem;
pub mod privacy_placeholders;
pub mod privacy_tokens;
pub mod privacy_tokens_helpers;
pub mod privacy_tokens_more;
pub mod privacy_tokens_prefixes;
pub mod privacy_tokens_urls;
pub mod root;
pub mod ssrf;
pub mod stamp;
pub mod unicode;
pub mod unicode_nfkc;
pub mod unicode_tables;
