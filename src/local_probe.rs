//! Loopback-pinned SSRF-validated HTTP/1.1 health probe for local model servers
//! (Nemotron / Ollama / OpenAI-compatible endpoints).
//!
//! First-principles defense:
//! Local model inference runs strictly on loopback (`127.0.0.1` or `::1`).
//! `LocalModelProbe` validates every endpoint URL with `velum::ssrf::validate_and_resolve`
//! (blocking private LAN, cloud metadata `169.254.169.254`, embedded credentials,
//! non-ASCII hosts, and non-HTTP schemes), requires `addr.ip().is_loopback()`,
//! verifies the `Host` header via `velum::http::check_host_header`, and completes
//! within the caller's bounded `wait_ms` deadline.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use crate::velum::http::check_host_header;
use crate::velum::ssrf::{validate_and_resolve, ResolvedTarget};

/// Outcome of probing a loopback local-model health endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalProbeOutcome {
    Available(String),
    Unavailable(String),
    SsrfBlocked(String),
}

/// Bounded loopback HTTP health prober for local inference endpoints.
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalModelProbe;

impl LocalModelProbe {
    /// Validates `url` via `velum::ssrf` (strict loopback pin) and `velum::http::check_host_header`.
    pub fn validate_url(url: &str) -> Result<ResolvedTarget, String> {
        let target = validate_and_resolve(url, true).map_err(|e| e.to_string())?;
        if !target.addr.ip().is_loopback() {
            return Err(format!(
                "endpoint '{}' resolved to non-loopback IP '{}'",
                target.host,
                target.addr.ip()
            ));
        }
        let host_hdr = format_host_header(&target.host, target.port);
        if !check_host_header(&host_hdr) {
            return Err(format!(
                "Host header '{host_hdr}' failed loopback HostGuard check"
            ));
        }
        Ok(target)
    }

    /// Probes `url` over loopback TCP/HTTP within `wait_ms`, returning
    /// `Available`, `Unavailable` (`NEMOTRON_UNAVAILABLE`), or `SsrfBlocked`.
    pub fn probe(url: &str, wait_ms: u64) -> LocalProbeOutcome {
        let target = match Self::validate_url(url) {
            Ok(t) => t,
            Err(msg) => return LocalProbeOutcome::SsrfBlocked(msg),
        };
        let timeout = Duration::from_millis(wait_ms.clamp(50, 30_000));
        let deadline = Instant::now() + timeout;
        let mut stream = match TcpStream::connect_timeout(&target.addr, timeout) {
            Ok(s) => s,
            Err(e) => {
                return LocalProbeOutcome::Unavailable(format!(
                    "NEMOTRON_UNAVAILABLE (connect failed: {e})"
                ));
            }
        };
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return LocalProbeOutcome::Unavailable("NEMOTRON_UNAVAILABLE (timeout)".into());
        }
        let _ = stream.set_read_timeout(Some(rem));
        let _ = stream.set_write_timeout(Some(rem));

        let host_hdr = format_host_header(&target.host, target.port);
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            target.path_and_query
        );
        if let Err(e) = stream
            .write_all(req.as_bytes())
            .and_then(|_| stream.flush())
        {
            return LocalProbeOutcome::Unavailable(format!("NEMOTRON_UNAVAILABLE ({e})"));
        }
        let mut buf = Vec::new();
        if let Err(e) = stream.take(64 * 1024).read_to_end(&mut buf) {
            return LocalProbeOutcome::Unavailable(format!("NEMOTRON_UNAVAILABLE ({e})"));
        }
        let text = String::from_utf8_lossy(&buf);
        let code = parse_http_status_code(&text);
        let upper = text.to_ascii_uppercase();
        if code.is_some_and(|c| (200..300).contains(&c))
            && !upper.contains("NEMOTRON_UNAVAILABLE")
            && !upper.contains("\"UNAVAILABLE\"")
        {
            return LocalProbeOutcome::Available(format!("HTTP {}", code.unwrap_or(200)));
        }
        LocalProbeOutcome::Unavailable(format!(
            "NEMOTRON_UNAVAILABLE (status={})",
            code.map_or_else(|| "malformed".into(), |c| c.to_string())
        ))
    }
}

fn format_host_header(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_http_status_code(resp: &str) -> Option<u16> {
    let mut parts = resp.lines().next()?.split_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}
