//! Thin stdio JSON-RPC 2.0 MCP server entrypoint for the lead-only `legatus-mcp` binary.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use legatus::mcp::LegatusMcpHandler;
use legatus::velum::mcp::{serve_stdio, Access};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [] => {}
        [a] if a == "-h" || a == "--help" => {
            println!(
                "legatus-mcp {} - lead-only stdio JSON-RPC 2.0 MCP server\n\
                 USAGE: legatus-mcp",
                env!("CARGO_PKG_VERSION")
            );
            return ExitCode::SUCCESS;
        }
        [a] if a == "-V" || a == "--version" => {
            println!("legatus-mcp {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        other => {
            eprintln!(
                "legatus-mcp error: unexpected argument(s): {} (try --help)",
                other.join(" ")
            );
            return ExitCode::from(2);
        }
    }
    let handler = LegatusMcpHandler::new();
    match serve_stdio(&handler, Access::ReadWrite) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("legatus-mcp transport error: {e}");
            ExitCode::from(2)
        }
    }
}
