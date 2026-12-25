//! Thin CLI entrypoint for the `legatus` binary.

#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use legatus::cli::CliRunner;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let outcome = CliRunner.run(&args);
    if !outcome.stdout.is_empty() {
        print!("{}", outcome.stdout);
    }
    if !outcome.stderr.is_empty() {
        eprint!("{}", outcome.stderr);
    }
    ExitCode::from(outcome.exit_code)
}
