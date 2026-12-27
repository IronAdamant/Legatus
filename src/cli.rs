//! CLI flag parser and subcommand runner for the `legatus` binary.
//!
//! First-principles design:
//! - Banned bypass flags (`--dangerously-skip-permissions`, `--mode auto`,
//!   `--print-timeout`) are checked BEFORE subcommand parsing so they always
//!   fail closed with exit code `1` (`policy_refused`).
//! - Delegates worker dispatch to [`DispatchCoordinator::dispatch`] and applies
//!   compact-by-default output shaping via `velum::compact`.

use std::path::PathBuf;

use crate::dispatcher::{refusal_json, DispatchCoordinator, DispatchParams};
use crate::envelope::{EnvelopeError, EnvelopePreset, PermissionEnvelope};
use crate::ledger::RunLedger;
use crate::path_guard::validate_input_file_path;
use crate::ready::{ReadyProbe, LEGATUS_VERSION};
use crate::routing::DEFAULT_WAIT_MS;
use crate::velum::compact::{
    shape_json_items, shape_json_object, CompactConfig, DEFAULT_MAX_BYTES,
};
use crate::velum::json::JsonValue;
use legatus_sandbox_sys::SandboxMode;

/// Captured stdout/stderr and exit code returned by [`CliRunner::run`].
#[derive(Debug, Clone)]
pub struct CliOutcome {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

/// Top-level `legatus` CLI dispatcher.
#[derive(Debug, Default, Clone, Copy)]
pub struct CliRunner;

impl CliRunner {
    /// Parses CLI arguments (excluding `argv[0]`) and executes the chosen subcommand.
    pub fn run(&self, args: &[String]) -> CliOutcome {
        if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
            return ok_out(help_text());
        }
        if matches!(args[0].as_str(), "-V" | "--version") {
            return ok_out(format!("legatus {LEGATUS_VERSION}\n"));
        }

        if let Err(e) = PermissionEnvelope::check_argv_banned(args) {
            return policy_out(&e.to_string());
        }

        match args[0].as_str() {
            "ready" => run_ready_cmd(&args[1..]),
            "run" => run_dispatch_cmd(&args[1..]),
            "wrap" => crate::wrap::InteractiveWrapper::run_cli(&args[1..]),
            "envelope" => run_envelope_cmd(&args[1..]),
            "runs" => run_runs_cmd(&args[1..]),
            other => usage_err(&format!(
                "unknown subcommand '{other}' (expected ready|run|wrap|envelope|runs)"
            )),
        }
    }
}

fn run_ready_cmd(args: &[String]) -> CliOutcome {
    let mut project_root: Option<PathBuf> = None;
    let mut allow_home_root = false;
    let mut local_url: Option<String> = None;
    let mut wait_ms = DEFAULT_WAIT_MS;
    let mut verbose = false;
    let mut json_mode = false;
    let mut i = 0;

    while i < args.len() {
        let f = args[i].as_str();
        if matches!(f, "-h" | "--help") {
            return ok_out(help_text());
        }
        let res = match f {
            "--project-root" => {
                next_arg(args, &mut i, f).map(|v| project_root = Some(PathBuf::from(v)))
            }
            "--allow-home-root" => {
                allow_home_root = true;
                Ok(())
            }
            "--local-url" => next_arg(args, &mut i, f).map(|v| local_url = Some(v)),
            "--wait-ms" => next_u64(args, &mut i, f).map(|v| wait_ms = v),
            "--verbose" => {
                verbose = true;
                Ok(())
            }
            "--json" => {
                json_mode = true;
                Ok(())
            }
            other => Err(format!("unknown flag for 'ready': {other}")),
        };
        if let Err(e) = res {
            return usage_err(&e);
        }
        i += 1;
    }

    let mut probe = ReadyProbe::default();
    if let Some(url) = local_url {
        probe.local_url = url;
    }
    probe.wait_ms = wait_ms;

    match probe.check(project_root.as_deref(), allow_home_root) {
        Ok(report) => {
            let exit_code = u8::from(report.envelope.health.is_error());
            let stdout = if json_mode {
                let shaped = shape_json_object(report.to_json(), &compact_cfg(verbose));
                format!("{}\n", shaped.serialized)
            } else {
                format!("{}\n", report.envelope.to_compact_line())
            };
            CliOutcome {
                exit_code,
                stdout,
                stderr: String::new(),
            }
        }
        Err(e) => {
            if json_mode {
                let detail = RunLedger::scrub_text(&e.to_string());
                let mut env = crate::velum::health::ReadyEnvelope::new(
                    "legatus",
                    LEGATUS_VERSION,
                    crate::velum::health::HealthState::Error,
                    detail.clone(),
                )
                .with_state("error")
                .to_json();
                env.set_key("schema_version", JsonValue::Int(1));
                env.set_key("status", JsonValue::Str("policy_refused".to_string()));
                env.set_key("resumable", JsonValue::Bool(false));
                env.set_key("detail", JsonValue::Str(detail.clone()));
                env.set_key("error", JsonValue::Str(detail));
                CliOutcome {
                    exit_code: 1,
                    stdout: format!("{}\n", env.to_json_string()),
                    stderr: String::new(),
                }
            } else {
                policy_out(&e.to_string())
            }
        }
    }
}

fn run_dispatch_cmd(args: &[String]) -> CliOutcome {
    let mut p = default_dispatch_params();
    let mut i = 0;
    while i < args.len() {
        let f = args[i].as_str();
        if matches!(f, "-h" | "--help") {
            return ok_out(help_text());
        }
        let res = apply_run_flag(&mut p, args, &mut i, f);
        if let Err(e) = res {
            return usage_err(&e);
        }
        i += 1;
    }
    if p.host.is_empty() || p.role.is_empty() || p.envelope.is_empty() || p.model.is_empty() {
        return usage_err("'run' requires --host, --role, --envelope, and --model");
    }
    let (code, val) = DispatchCoordinator::dispatch(&p);
    CliOutcome {
        exit_code: code,
        stdout: format!("{}\n", val.to_json_string()),
        stderr: String::new(),
    }
}

fn default_dispatch_params() -> DispatchParams {
    DispatchParams {
        host: String::new(),
        fallback_host: None,
        fallback_model: None,
        role: String::new(),
        envelope: String::new(),
        model: String::new(),
        producer_tier: None,
        write_set: Vec::new(),
        prompt_file: None,
        prompt_text: None,
        resume_session: None,
        wave_id: None,
        generation: 1,
        timeout_secs: 120,
        notification_timeout_secs: 60,
        wait_ms: DEFAULT_WAIT_MS,
        local_url: None,
        host_bin: None,
        fallback_bin: None,
        auth_env_var: None,
        stream_json_stdin: false,
        stage4_preflight: false,
        caller_tier: 0,
        project_root: None,
        allow_home_root: false,
        sandbox_mode: SandboxMode::Auto,
        verbose: false,
    }
}

fn apply_run_flag(
    p: &mut DispatchParams,
    args: &[String],
    i: &mut usize,
    f: &str,
) -> Result<(), String> {
    match f {
        "--host" => p.host = next_arg(args, i, f)?,
        "--fallback-host" => p.fallback_host = Some(next_arg(args, i, f)?),
        "--fallback-model" => p.fallback_model = Some(next_arg(args, i, f)?),
        "--role" => p.role = next_arg(args, i, f)?,
        "--envelope" => p.envelope = next_arg(args, i, f)?,
        "--model" => p.model = next_arg(args, i, f)?,
        "--producer-tier" => p.producer_tier = Some(next_arg(args, i, f)?),
        "--write-set" => {
            for item in next_arg(args, i, f)?
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                p.write_set.push(item.to_string());
            }
        }
        "--prompt-file" => p.prompt_file = Some(PathBuf::from(next_arg(args, i, f)?)),
        "--prompt" => p.prompt_text = Some(next_arg(args, i, f)?),
        "--resume" | "-r" => p.resume_session = Some(next_arg(args, i, f)?),
        "--wave-id" => p.wave_id = Some(next_arg(args, i, f)?),
        "--generation" => {
            let raw = next_u64(args, i, f)?;
            p.generation =
                u32::try_from(raw).map_err(|_| format!("--generation '{raw}' exceeds u32::MAX"))?;
        }
        "--timeout-secs" => p.timeout_secs = next_u64(args, i, f)?,
        "--notification-timeout-secs" => p.notification_timeout_secs = next_u64(args, i, f)?,
        "--wait-ms" => p.wait_ms = next_u64(args, i, f)?,
        "--local-url" => p.local_url = Some(next_arg(args, i, f)?),
        "--host-bin" => p.host_bin = Some(PathBuf::from(next_arg(args, i, f)?)),
        "--fallback-bin" => p.fallback_bin = Some(PathBuf::from(next_arg(args, i, f)?)),
        "--auth-env" => p.auth_env_var = Some(next_arg(args, i, f)?),
        "--caller-tier" => {
            let raw = next_u64(args, i, f)?;
            if raw > 2 {
                return Err(format!(
                    "invalid --caller-tier '{raw}' (expected 0, 1, or 2)"
                ));
            }
            p.caller_tier = raw as u8;
        }
        "--project-root" => p.project_root = Some(PathBuf::from(next_arg(args, i, f)?)),
        "--sandbox" => {
            let raw = next_arg(args, i, f)?;
            p.sandbox_mode = SandboxMode::parse(&raw)?;
        }
        "--stream-json" => p.stream_json_stdin = true,
        "--stage4-preflight" => p.stage4_preflight = true,
        "--allow-home-root" => p.allow_home_root = true,
        "--verbose" => p.verbose = true,
        "--json" => {}
        other => return Err(format!("unknown flag for 'run': {other}")),
    }
    Ok(())
}

fn run_envelope_cmd(args: &[String]) -> CliOutcome {
    match args.first().map(String::as_str) {
        Some("-h" | "--help" | "help") => ok_out(help_text()),
        Some("render") => run_envelope_render(&args[1..]),
        Some("validate") => run_envelope_validate(&args[1..]),
        Some(other) => usage_err(&format!("unknown 'envelope' subcommand '{other}'")),
        None => usage_err("'envelope' requires subcommand 'render' or 'validate'"),
    }
}

fn run_envelope_render(args: &[String]) -> CliOutcome {
    let mut envelope = String::new();
    let mut host = "agy".to_string();
    let mut role: Option<String> = None;
    let mut tier: u8 = 2;
    let mut write_set: Vec<String> = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let f = args[i].as_str();
        if matches!(f, "-h" | "--help") {
            return ok_out(help_text());
        }
        let res = match f {
            "--envelope" => next_arg(args, &mut i, f).map(|v| envelope = v),
            "--host" => next_arg(args, &mut i, f).map(|v| host = v),
            "--role" => next_arg(args, &mut i, f).map(|v| role = Some(v)),
            "--tier" => next_u64(args, &mut i, f).and_then(|v| {
                if v > 2 {
                    Err(format!("invalid --tier '{v}' (expected 0, 1, or 2)"))
                } else {
                    tier = v as u8;
                    Ok(())
                }
            }),
            "--write-set" => next_arg(args, &mut i, f).map(|v| {
                write_set.extend(
                    v.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                );
            }),
            "--json" => Ok(()),
            other => Err(format!("unknown flag for 'envelope render': {other}")),
        };
        if let Err(e) = res {
            return usage_err(&e);
        }
        i += 1;
    }

    if envelope.is_empty() {
        return usage_err("'envelope render' requires --envelope");
    }
    let preset = match EnvelopePreset::parse(&envelope) {
        Ok(p) => p,
        Err(e) => return policy_out(&e.to_string()),
    };
    match PermissionEnvelope::build(preset, &host, role.as_deref(), tier, write_set) {
        Ok(env) => ok_out(format!("{}\n", env.to_settings_json().to_json_pretty())),
        Err(e) => policy_out(&e.to_string()),
    }
}

fn run_envelope_validate(args: &[String]) -> CliOutcome {
    let mut file: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => return ok_out(help_text()),
            "--file" => match next_arg(args, &mut i, "--file") {
                Ok(v) => file = Some(PathBuf::from(v)),
                Err(e) => return usage_err(&e),
            },
            "--json" => {}
            other => return usage_err(&format!("unknown flag for 'envelope validate': {other}")),
        }
        i += 1;
    }
    let Some(path) = file else {
        return usage_err("'envelope validate' requires --file <path>");
    };
    if let Err(msg) = validate_input_file_path(&path, "--file") {
        return policy_out(&msg);
    }
    let raw = match crate::path_guard::read_regular_file_bounded(&path, "--file", 1024 * 1024) {
        Ok(s) => s,
        Err(e) => return policy_out(&e),
    };
    match PermissionEnvelope::validate_json(&raw) {
        Ok(v) => ok_out(format!("{}\n", v.to_json().to_json_string())),
        Err(e) => {
            let detail = RunLedger::scrub_text(&e.to_string());
            let trifecta_safe = !matches!(
                e,
                EnvelopeError::LethalTrifectaViolation(_) | EnvelopeError::InvalidJson(_)
            );
            let flags_clean = !matches!(
                e,
                EnvelopeError::BannedFlag(_) | EnvelopeError::InvalidJson(_)
            );
            let payload = JsonValue::object(vec![
                ("schema_version", JsonValue::Int(1)),
                ("tool", JsonValue::Str("legatus".to_string())),
                ("status", JsonValue::Str("policy_refused".to_string())),
                ("valid", JsonValue::Bool(false)),
                ("lethal_trifecta_safe", JsonValue::Bool(trifecta_safe)),
                ("banned_flags_clean", JsonValue::Bool(flags_clean)),
                ("resumable", JsonValue::Bool(false)),
                ("detail", JsonValue::Str(detail.clone())),
                ("error", JsonValue::Str(detail)),
            ]);
            CliOutcome {
                exit_code: 1,
                stdout: format!("{}\n", payload.to_json_string()),
                stderr: String::new(),
            }
        }
    }
}

fn run_runs_cmd(args: &[String]) -> CliOutcome {
    let mut limit: usize = 20;
    let mut project_root: Option<PathBuf> = None;
    let mut allow_home_root = false;
    let mut verbose = false;
    let mut i = 0;

    while i < args.len() {
        let f = args[i].as_str();
        if matches!(f, "-h" | "--help") {
            return ok_out(help_text());
        }
        let res = match f {
            "--limit" => next_u64(args, &mut i, f).map(|v| limit = v as usize),
            "--project-root" => {
                next_arg(args, &mut i, f).map(|v| project_root = Some(PathBuf::from(v)))
            }
            "--allow-home-root" => {
                allow_home_root = true;
                Ok(())
            }
            "--verbose" => {
                verbose = true;
                Ok(())
            }
            "--json" => Ok(()),
            other => Err(format!("unknown flag for 'runs': {other}")),
        };
        if let Err(e) = res {
            return usage_err(&e);
        }
        i += 1;
    }

    let root = match ReadyProbe::resolve_project_root(project_root.as_deref(), allow_home_root) {
        Ok(r) => r,
        Err(e) => return policy_out(&e.to_string()),
    };
    let ledger = RunLedger::for_project(&root);
    if let Err(e) = ledger.validate_paths() {
        return policy_out(&e.to_string());
    }
    let (health, total, detail) = ledger.inspect_health();
    if health == crate::velum::health::HealthState::Error {
        return policy_out(&detail);
    }
    let runs = match ledger.read_recent(limit) {
        Ok(r) => r,
        Err(e) => return policy_out(&e.to_string()),
    };
    let shaped = shape_json_items(
        vec![
            ("schema_version", JsonValue::Int(1)),
            ("tool", JsonValue::Str("legatus".to_string())),
            ("health", JsonValue::Str(health.as_str().to_string())),
            ("total_runs", JsonValue::Int(total as i64)),
        ],
        "runs",
        runs,
        &compact_cfg(verbose),
    );
    ok_out(format!("{}\n", shaped.serialized))
}

fn compact_cfg(verbose: bool) -> CompactConfig {
    if verbose {
        CompactConfig::verbose()
    } else {
        CompactConfig::compact(DEFAULT_MAX_BYTES)
    }
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn next_u64(args: &[String], idx: &mut usize, flag: &str) -> Result<u64, String> {
    let s = next_arg(args, idx, flag)?;
    s.parse::<u64>()
        .map_err(|_| format!("invalid unsigned integer for {flag}: '{s}'"))
}

fn ok_out(stdout: String) -> CliOutcome {
    CliOutcome {
        exit_code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn policy_out(detail: &str) -> CliOutcome {
    CliOutcome {
        exit_code: 1,
        stdout: format!(
            "{}\n",
            refusal_json("policy_refused", detail).to_json_string()
        ),
        stderr: String::new(),
    }
}

fn usage_err(msg: &str) -> CliOutcome {
    CliOutcome {
        exit_code: 2,
        stdout: String::new(),
        stderr: format!("legatus usage error: {msg}\n"),
    }
}

fn help_text() -> String {
    format!(
        "legatus {LEGATUS_VERSION} - Stratified Cross-Model Headless Dispatcher & Lethal-Trifecta Sandbox Runner\n\n\
USAGE:\n\
  legatus ready [--project-root <dir>] [--allow-home-root] [--local-url <url>] [--wait-ms <ms>] [--verbose] [--json]\n\
  legatus run --host <agy|claude|local> --role <role> --envelope <preset> --model <explicit-id> --prompt-file <path> [--sandbox <auto|kernel|policy>] [OPTIONS]\n\
  legatus wrap [--rw <dir>...] [--preset <agy|claude|mem-harness>...] [--cwd <dir>] [--allow-git-write] [--sandbox <kernel|auto>] [--dry-run] [--json] -- <CMD> [ARGS...]\n\
  legatus envelope render --envelope <web-ro|readonly|verify-ro|readwrite> --host <agy|claude|local> [--write-set <paths>] [--json]\n\
  legatus envelope validate --file <path> [--json]\n\
  legatus runs [--limit <n>] [--project-root <dir>] [--allow-home-root] [--verbose] [--json]\n"
    )
}
