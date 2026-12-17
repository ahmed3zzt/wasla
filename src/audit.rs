//! Audit log: one JSON line per action, appended to
//! `<project root>/.wasla/audit.log`.
//!
//! What is logged: timestamp, tool, target (path or program name), ok/error,
//! whether it touched a secret file, and approval events.
//! What is NEVER logged: file contents, shell command lines, tokens.

use std::fs;
use std::io::Write as _;
use std::path::Path;

use serde_json::json;

use crate::util::{now_iso8601, truncate_bytes};

pub fn append(
    audit_file: &Path,
    tool: &str,
    target: &str,
    ok: bool,
    secret_access: bool,
    error: Option<&str>,
) {
    let record = json!({
        "ts": now_iso8601(),
        "tool": tool,
        "target": target,
        "ok": ok,
        "secret_access": secret_access,
        "error": error.map(|e| truncate_bytes(e, 300).0),
    });
    if let Some(parent) = audit_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_file)
    {
        let _ = writeln!(file, "{record}");
    }
}

/// Count records whose UTC timestamp falls on `date` ("YYYY-MM-DD").
/// Timestamps are ISO-8601 UTC, so a prefix match on the JSON line is
/// exact. Used for the dashboard "audit entries today" stat.
pub fn count_on_date(audit_file: &Path, date: &str) -> usize {
    let Ok(text) = fs::read_to_string(audit_file) else {
        return 0;
    };
    let needle = format!("\"ts\":\"{date}T");
    text.lines().filter(|line| line.contains(&needle)).count()
}

/// Read the last `limit` audit records (newest last) for the UI viewer.
pub fn read_tail(audit_file: &Path, limit: usize) -> Vec<serde_json::Value> {
    let Ok(text) = fs::read_to_string(audit_file) else {
        return Vec::new();
    };
    let records: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    let start = records.len().saturating_sub(limit);
    records[start..].to_vec()
}
