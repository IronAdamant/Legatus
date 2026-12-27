//! Legatus: standalone pure-`std` Rust stratified 3-tier cross-model headless
//! dispatcher and Lethal-Trifecta sandbox runner (Backend `#19`, lead-only).
//!
//! Zero external crate dependencies (`Cargo.lock` = 1 package) and
//! `#![forbid(unsafe_code)]` across the entire crate.

#![forbid(unsafe_code)]

pub use legatus_sandbox_sys::{IsolationTier, KernelProbe, SandboxMode};

pub mod cli;
pub mod dispatcher;
pub mod envelope;
pub mod envelope_audit;
pub mod git_exec;
pub mod ledger;
mod ledger_lock;
pub mod local_probe;
pub mod mcp;
pub mod path_guard;
pub mod ready;
pub mod routing;
pub mod sandbox;
pub mod sandbox_proc;
pub mod stream;
pub mod velum;
pub mod worktree;
pub mod wrap;
mod wrap_deny;
mod wrap_env;
pub mod wrap_preset;
