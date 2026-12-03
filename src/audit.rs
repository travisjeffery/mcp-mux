use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::fsutil::{ensure_private_dir, parent_dir, private_options};
use crate::security::sanitize_message;

/// Append-only JSONL audit log of request metadata. Never records request params, bodies,
/// headers, or tokens.
#[derive(Debug)]
pub struct AuditLogger {
    file: Option<Mutex<File>>,
}

/// One proxied request.
#[derive(Debug, Default, Clone)]
pub struct AuditRecord<'a> {
    pub upstream: &'a str,
    pub http_method: &'a str,
    /// JSON-RPC method name(s) only (e.g. `tools/call`); never params.
    pub rpc_method: Option<&'a str>,
    pub status: u16,
    pub retried: bool,
    pub duration_ms: u64,
    pub err: Option<&'a str>,
}

#[derive(Serialize)]
struct Entry<'a> {
    timestamp: String,
    upstream: &'a str,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rpc_method: Option<String>,
    status: u16,
    ok: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    retried: bool,
    duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    err: Option<String>,
}

impl AuditLogger {
    pub fn disabled() -> Self {
        Self { file: None }
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        ensure_private_dir(parent_dir(path), false)?;
        let file = private_options().create(true).append(true).open(path)?;
        Ok(Self {
            file: Some(Mutex::new(file)),
        })
    }

    pub fn enabled(&self) -> bool {
        self.file.is_some()
    }

    pub fn log(&self, rec: &AuditRecord<'_>) {
        let Some(mutex) = &self.file else {
            return;
        };
        let entry = Entry {
            timestamp: format_utc_rfc3339(SystemTime::now()),
            upstream: rec.upstream,
            method: rec.http_method,
            rpc_method: rec.rpc_method.map(|m| sanitize_message(m, 100)),
            status: rec.status,
            ok: (200..400).contains(&rec.status) && rec.err.is_none(),
            retried: rec.retried,
            duration_ms: rec.duration_ms,
            err: rec.err.map(|e| sanitize_message(e, 200)),
        };
        if let Ok(mut line) = serde_json::to_string(&entry) {
            line.push('\n');
            if let Ok(mut file) = mutex.lock() {
                let _ = file.write_all(line.as_bytes());
                let _ = file.flush();
            }
        }
    }
}

/// Extract JSON-RPC method name(s) from a request body without retaining anything else.
pub fn rpc_method_names(body: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Msg {
        method: Option<String>,
    }
    #[derive(serde::Deserialize)]
    #[serde(untagged)]
    enum Batch {
        One(Msg),
        Many(Vec<Msg>),
    }
    let parsed: Batch = serde_json::from_slice(body).ok()?;
    let names: Vec<String> = match parsed {
        Batch::One(m) => m.method.into_iter().collect(),
        Batch::Many(v) => v.into_iter().filter_map(|m| m.method).collect(),
    };
    if names.is_empty() {
        None
    } else {
        Some(names.join(","))
    }
}

/// Format a `SystemTime` as UTC RFC 3339 with millisecond precision.
pub fn format_utc_rfc3339(time: SystemTime) -> String {
    let dur = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (total_secs / 86_400) as i64;
    let secs_of_day = total_secs % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        secs_of_day / 3_600,
        (secs_of_day % 3_600) / 60,
        secs_of_day % 60
    )
}

/// Howard Hinnant's days-since-epoch to civil date conversion.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn formats_timestamps() {
        assert_eq!(format_utc_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        let t = UNIX_EPOCH + Duration::from_millis(1_709_210_096_789);
        assert_eq!(format_utc_rfc3339(t), "2024-02-29T12:34:56.789Z");
    }

    #[test]
    fn extracts_only_method_names() {
        assert_eq!(
            rpc_method_names(
                br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"secret":"x"}}"#
            )
            .as_deref(),
            Some("tools/call")
        );
        assert_eq!(
            rpc_method_names(br#"[{"method":"a"},{"id":2,"result":{}},{"method":"b"}]"#).as_deref(),
            Some("a,b")
        );
        assert_eq!(rpc_method_names(b"not json"), None);
    }

    #[test]
    fn writes_metadata_only_jsonl() {
        let dir = std::env::temp_dir().join(format!(
            "mcp-mux-audit-{}",
            crate::security::generate_token().unwrap()
        ));
        let path = dir.join("audit.jsonl");
        let logger = AuditLogger::open(&path).unwrap();
        logger.log(&AuditRecord {
            upstream: "notion",
            http_method: "POST",
            rpc_method: Some("tools/call"),
            status: 200,
            retried: true,
            duration_ms: 12,
            err: None,
        });
        let content = std::fs::read_to_string(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(content.lines().next().unwrap()).unwrap();
        assert_eq!(v["upstream"], "notion");
        assert_eq!(v["rpc_method"], "tools/call");
        assert_eq!(v["ok"], true);
        assert_eq!(v["retried"], true);
        assert!(v.get("params").is_none());
        #[cfg(unix)]
        assert_eq!(crate::fsutil::mode_of(&path).unwrap(), 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
