//! Strict RFC 8259 NDJSON `stream-json` result parser.
//!
//! First-principles model:
//! Headless worker CLIs can exit `0` after an instant crash, empty output, or
//! truncated JSON stream. `StreamResultParser` never trusts exit code `0` alone:
//! every non-empty stdout line must parse as a valid RFC 8259 JSON object and
//! the stream must contain a valid terminal `{"event":"result","status":"ok"|"error",...}`
//! envelope.

use std::error::Error;
use std::fmt;

use crate::velum::json::JsonValue;

/// Maximum number of NDJSON lines accepted from a single worker stdout stream.
const MAX_STREAM_LINES: usize = 65_536;

/// Validated outcome extracted from a headless worker's NDJSON stdout stream.
#[derive(Debug, Clone, PartialEq)]
pub struct StreamOutcome {
    pub status_ok: bool,
    pub status_label: String,
    pub summary: String,
    pub result_event: JsonValue,
    pub event_count: usize,
    pub events: Vec<JsonValue>,
}

/// Fail-closed stream verification failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    InvalidUtf8,
    EmptyStdout,
    TooManyLines(usize),
    MalformedLine { line_no: usize, detail: String },
    MissingResultEvent,
    InvalidResultStatus(String),
}

impl fmt::Display for StreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StreamError::InvalidUtf8 => write!(f, "worker stdout is not valid UTF-8"),
            StreamError::EmptyStdout => {
                write!(
                    f,
                    "worker emitted empty stdout without a terminal stream-json result event"
                )
            }
            StreamError::TooManyLines(n) => {
                write!(f, "worker stdout exceeded maximum line cap ({n})")
            }
            StreamError::MalformedLine { line_no, detail } => {
                write!(f, "malformed NDJSON at line {line_no}: {detail}")
            }
            StreamError::MissingResultEvent => {
                write!(
                    f,
                    "missing required terminal {{\"event\":\"result\",...}} envelope in stdout"
                )
            }
            StreamError::InvalidResultStatus(s) => {
                write!(
                    f,
                    "invalid result event status '{s}' (expected \"ok\" or \"error\")"
                )
            }
        }
    }
}

impl Error for StreamError {}

/// Strict NDJSON verifier for headless `stream-json` worker output.
#[derive(Debug, Default, Clone, Copy)]
pub struct StreamResultParser;

impl StreamResultParser {
    /// Parses `stdout` line-by-line as strict RFC 8259 JSON objects and requires a
    /// valid terminal `{"event":"result","status":"ok"|"error",...}` record.
    pub fn parse(stdout: &[u8]) -> Result<StreamOutcome, StreamError> {
        let text = std::str::from_utf8(stdout).map_err(|_| StreamError::InvalidUtf8)?;
        if text.trim().is_empty() {
            return Err(StreamError::EmptyStdout);
        }

        let mut events: Vec<JsonValue> = Vec::new();
        let mut result_event: Option<(usize, JsonValue)> = None;
        let mut saw_error_event = false;

        for (idx, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if events.len() >= MAX_STREAM_LINES {
                return Err(StreamError::TooManyLines(MAX_STREAM_LINES));
            }
            let val = JsonValue::parse(line).map_err(|e| StreamError::MalformedLine {
                line_no: idx + 1,
                detail: e.to_string(),
            })?;
            if val.as_object().is_none() {
                return Err(StreamError::MalformedLine {
                    line_no: idx + 1,
                    detail: "NDJSON line must be a JSON object".to_string(),
                });
            }
            if result_event.is_some() {
                return Err(StreamError::MalformedLine {
                    line_no: idx + 1,
                    detail: "unexpected event after terminal result frame".to_string(),
                });
            }
            let ev_name = val.get("event").and_then(JsonValue::as_str);
            if ev_name == Some("result") {
                result_event = Some((idx + 1, val.clone()));
            } else if ev_name == Some("error")
                || val
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("error"))
            {
                saw_error_event = true;
            }
            events.push(val);
        }

        let (result_line_no, result_event) = result_event.ok_or(StreamError::MissingResultEvent)?;
        let status_label = result_event
            .get("status")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| StreamError::InvalidResultStatus("<missing>".to_string()))?
            .trim()
            .to_ascii_lowercase();

        let status_ok = match status_label.as_str() {
            "ok" if saw_error_event => {
                return Err(StreamError::MalformedLine {
                    line_no: result_line_no,
                    detail: "stream reported an error event prior to ok result frame".to_string(),
                });
            }
            "ok" => true,
            "error" => false,
            other => return Err(StreamError::InvalidResultStatus(other.to_string())),
        };

        let summary = result_event
            .get("summary")
            .and_then(JsonValue::as_str)
            .or_else(|| result_event.get("output").and_then(JsonValue::as_str))
            .or_else(|| result_event.get("message").and_then(JsonValue::as_str))
            .unwrap_or("")
            .to_string();

        Ok(StreamOutcome {
            status_ok,
            status_label,
            summary,
            result_event,
            event_count: events.len(),
            events,
        })
    }
}
