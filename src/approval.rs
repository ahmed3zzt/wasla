//! Server-side approval gate.
//!
//! Ahmed's permission model, enforced by the server (not just promised in
//! instructions):
//! - FREE: reading, searching, ordinary writes/patches, git status/diff/log/add,
//!   ordinary dev commands (bun run/test, cargo build/test/run, ...).
//! - ASK FIRST (this module): deletions, any shell command, package
//!   installs, git commit/push/pull/checkout/switch/reset/rebase/merge/stash,
//!   and writes to sensitive config files. The call does NOT execute; a
//!   pending request is printed in the bridge console, Ahmed types
//!   `approve <id>` or `deny <id>` there, and Muse retries the identical
//!   call with `approval_id`. The approval is single-use, expires in
//!   10 minutes, and is bound to the exact arguments by hash.
//! - FORBIDDEN: secret files and anything outside the roots (sandbox.rs);
//!   no approval can unlock those in normal mode.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::util::sha256_hex;

pub const APPROVAL_TTL_SECS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    Pending,
    Approved,
    Denied,
    Consumed,
}

#[derive(Debug, Clone)]
pub struct Pending {
    pub id: String,
    pub tool: String,
    pub summary: String,
    pub project_id: Option<String>,
    pub args_hash: String,
    pub created: Instant,
    pub ttl: Duration,
    pub status: Status,
}

impl Pending {
    pub fn expired(&self) -> bool {
        self.created.elapsed() > self.ttl
    }
    pub fn expires_in_secs(&self) -> u64 {
        self.ttl
            .checked_sub(self.created.elapsed())
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

#[derive(Default)]
pub struct ApprovalStore {
    inner: Mutex<StoreInner>,
}

#[derive(Default)]
struct StoreInner {
    next_id: u64,
    requests: HashMap<String, Pending>,
}

impl ApprovalStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create(
        &self,
        tool: &str,
        summary: String,
        args_hash: String,
        project_id: Option<String>,
    ) -> Pending {
        self.create_with_ttl(
            tool,
            summary,
            args_hash,
            project_id,
            Duration::from_secs(APPROVAL_TTL_SECS),
        )
    }

    pub fn create_with_ttl(
        &self,
        tool: &str,
        summary: String,
        args_hash: String,
        project_id: Option<String>,
        ttl: Duration,
    ) -> Pending {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        // Drop long-dead records so the map cannot grow forever.
        inner
            .requests
            .retain(|_, r| r.created.elapsed() < Duration::from_secs(APPROVAL_TTL_SECS * 6));
        inner.next_id += 1;
        let id = format!("a{}", inner.next_id);
        let pending = Pending {
            id: id.clone(),
            tool: tool.to_string(),
            summary,
            project_id,
            args_hash,
            created: Instant::now(),
            ttl,
            status: Status::Pending,
        };
        inner.requests.insert(id, pending.clone());
        pending
    }

    fn set_status(&self, id: &str, status: Status) -> Result<Pending, String> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let req = inner
            .requests
            .get_mut(id)
            .ok_or_else(|| format!("no approval request '{id}' (it may have expired)"))?;
        if req.expired() {
            return Err(format!("approval request '{id}' has expired"));
        }
        match req.status {
            Status::Pending => {
                req.status = status;
                Ok(req.clone())
            }
            Status::Approved => Err(format!("'{id}' is already approved")),
            Status::Denied => Err(format!("'{id}' was already denied")),
            Status::Consumed => Err(format!("'{id}' was already used")),
        }
    }

    pub fn approve(&self, id: &str) -> Result<Pending, String> {
        self.set_status(id, Status::Approved)
    }

    pub fn deny(&self, id: &str) -> Result<Pending, String> {
        self.set_status(id, Status::Denied)
    }

    pub fn list_pending(&self) -> Vec<Pending> {
        let inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut list: Vec<Pending> = inner
            .requests
            .values()
            .filter(|r| r.status == Status::Pending && !r.expired())
            .cloned()
            .collect();
        list.sort_by_key(|r| r.created);
        list
    }

    pub fn pending_count(&self) -> usize {
        self.list_pending().len()
    }

    /// Verify and consume an approval for exactly this tool + arguments.
    /// A hash mismatch does not consume it, so the correct retry still works.
    pub fn consume(&self, id: &str, tool: &str, args_hash: &str) -> Result<Pending, String> {
        let mut inner = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let req = inner.requests.get_mut(id).ok_or_else(|| {
            format!("approval '{id}' not found (unknown or expired); request approval again")
        })?;
        if req.expired() {
            return Err(format!(
                "approval '{id}' has expired (10 minute limit); request approval again"
            ));
        }
        match req.status {
            Status::Pending => Err(format!(
                "approval '{id}' is still pending: Ahmed has not approved it in the bridge console yet"
            )),
            Status::Denied => Err(format!(
                "approval '{id}' was DENIED by Ahmed in the bridge console; do not retry this action"
            )),
            Status::Consumed => Err(format!(
                "approval '{id}' was already used; approvals are single-use, request a new one"
            )),
            Status::Approved => {
                if req.tool != tool || req.args_hash != args_hash {
                    return Err(format!(
                        "approval '{id}' does not match these exact arguments; \
                         retry the identical call that was approved, or request approval again"
                    ));
                }
                req.status = Status::Consumed;
                Ok(req.clone())
            }
        }
    }
}

/// Hash of the exact tool + arguments (approval_id excluded by caller).
/// serde_json's default Map is key-sorted, so this serialization is canonical.
pub fn args_hash(tool: &str, args: &Value) -> String {
    let canonical = serde_json::json!({"tool": tool, "arguments": args}).to_string();
    sha256_hex(canonical.as_bytes())
}

fn arg_str<'a>(args: &'a Value, key: &str) -> &'a str {
    args.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn truncate(s: &str, max: usize) -> String {
    let (t, truncated) = crate::util::truncate_bytes(s, max);
    if truncated {
        format!("{t}...")
    } else {
        t
    }
}

/// Sensitive config files: writing these always needs approval.
pub fn is_sensitive_config(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let parts: Vec<&str> = normalized.split('/').filter(|p| !p.is_empty()).collect();
    // .github/workflows/*
    if parts
        .windows(2)
        .any(|w| w[0] == ".github" && w[1] == "workflows")
    {
        return true;
    }
    let file = parts.last().copied().unwrap_or("");
    matches!(
        file,
        "package.json" | "bun.lock" | "bun.lockb" | "cargo.toml" | "cargo.lock"
    ) || (file.starts_with("tsconfig") && file.ends_with(".json"))
        || file.starts_with("next.config.")
        || file.starts_with("vite.config.")
}

/// Does this run_command need approval? Returns a human summary if so.
fn classify_command(program: &str, args: &[String]) -> Option<String> {
    let prog = program
        .trim()
        .to_ascii_lowercase()
        .trim_end_matches(".exe")
        .trim_end_matches(".cmd")
        .to_string();
    let first = args.first().map(|s| s.to_ascii_lowercase());
    let joined = format!("{prog} {}", args.join(" "));

    match prog.as_str() {
        // Fetching/running a package from the registry: always ask.
        "npx" | "bunx" => Some(format!("run a fetched package: {}", truncate(&joined, 140))),
        "bun" | "npm" => match first.as_deref() {
            Some("install" | "i" | "add" | "remove" | "uninstall" | "update" | "upgrade") => {
                Some(format!("package change: {}", truncate(&joined, 140)))
            }
            _ => None, // bun run/test/build/dev, npm run/test: free
        },
        "cargo" => match first.as_deref() {
            Some("add" | "install" | "publish" | "remove" | "update") => {
                Some(format!("package change: {}", truncate(&joined, 140)))
            }
            _ => None, // cargo build/test/run/check/clippy/fmt: free
        },
        "pip" | "pip3" => match first.as_deref() {
            Some("install" | "uninstall") => {
                Some(format!("package change: {}", truncate(&joined, 140)))
            }
            _ => None,
        },
        "python" | "python3" | "py" => {
            // python -m pip install ...
            let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
            if lower
                .windows(3)
                .any(|w| w[0] == "-m" && w[1] == "pip" && w[2] == "install")
            {
                Some(format!("package change: {}", truncate(&joined, 140)))
            } else {
                None
            }
        }
        "git" => {
            // First positional token is the subcommand (skip simple flags).
            let sub = args
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(|s| s.to_ascii_lowercase());
            match sub.as_deref() {
                Some(
                    "commit" | "push" | "pull" | "checkout" | "switch" | "reset" | "rebase"
                    | "merge" | "stash" | "clean" | "rm" | "mv" | "restore",
                ) => Some(format!("git action: {}", truncate(&joined, 140))),
                // status, diff, log, add, branch, show, ...: free
                _ => None,
            }
        }
        _ => None,
    }
}

/// Returns Some(human summary) when this tool call needs Ahmed's approval
/// before it may execute; None when it is free to run immediately.
pub fn approval_required(tool: &str, args: &Value) -> Option<String> {
    match tool {
        "delete_file" => Some(format!("delete file: {}", arg_str(args, "path"))),
        "run_shell" => Some(format!(
            "shell command: {}",
            truncate(arg_str(args, "command"), 200)
        )),
        "write_file" | "patch_file" => {
            let path = arg_str(args, "path");
            if is_sensitive_config(path) {
                Some(format!("write sensitive config: {path}"))
            } else {
                None
            }
        }
        "run_command" => {
            let cmd_args: Vec<String> = args
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|a| a.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            classify_command(arg_str(args, "program"), &cmd_args)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn approve_then_consume_once() {
        let store = ApprovalStore::new();
        let hash = args_hash("delete_file", &json!({"path": "old.txt"}));
        let req = store.create(
            "delete_file",
            "delete file: old.txt".into(),
            hash.clone(),
            None,
        );
        // Not yet approved: consume must fail.
        assert!(store.consume(&req.id, "delete_file", &hash).is_err());
        store.approve(&req.id).unwrap();
        // Wrong arguments: rejected, approval not consumed.
        let wrong = args_hash("delete_file", &json!({"path": "other.txt"}));
        assert!(store.consume(&req.id, "delete_file", &wrong).is_err());
        // Exact retry works once, then it is spent.
        assert!(store.consume(&req.id, "delete_file", &hash).is_ok());
        assert!(store.consume(&req.id, "delete_file", &hash).is_err());
    }

    #[test]
    fn denied_and_expired_are_rejected() {
        let store = ApprovalStore::new();
        let hash = args_hash("delete_file", &json!({"path": "x.txt"}));
        let req = store.create("delete_file", "delete".into(), hash.clone(), None);
        store.deny(&req.id).unwrap();
        let err = store.consume(&req.id, "delete_file", &hash).unwrap_err();
        assert!(err.contains("DENIED"), "{err}");

        let old = store.create_with_ttl(
            "delete_file",
            "delete".into(),
            hash.clone(),
            None,
            Duration::from_millis(0),
        );
        std::thread::sleep(Duration::from_millis(5));
        assert!(store.approve(&old.id).is_err());
        assert!(store.consume(&old.id, "delete_file", &hash).is_err());
    }

    #[test]
    fn classification_free_vs_approval() {
        // Free dev work.
        assert!(approval_required("write_file", &json!({"path": "src/App.tsx"})).is_none());
        assert!(approval_required("read_file", &json!({"path": ".env"})).is_none());
        assert!(approval_required(
            "run_command",
            &json!({"program": "bun", "args": ["run", "dev"]})
        )
        .is_none());
        assert!(approval_required(
            "run_command",
            &json!({"program": "cargo", "args": ["test"]})
        )
        .is_none());
        assert!(approval_required(
            "run_command",
            &json!({"program": "git", "args": ["add", "."]})
        )
        .is_none());
        assert!(approval_required(
            "run_command",
            &json!({"program": "git", "args": ["status"]})
        )
        .is_none());

        // Ask first.
        assert!(approval_required("delete_file", &json!({"path": "x.txt"})).is_some());
        assert!(approval_required("run_shell", &json!({"command": "ls"})).is_some());
        assert!(approval_required(
            "run_command",
            &json!({"program": "bun", "args": ["add", "react"]})
        )
        .is_some());
        assert!(approval_required(
            "run_command",
            &json!({"program": "npm", "args": ["install"]})
        )
        .is_some());
        assert!(approval_required(
            "run_command",
            &json!({"program": "npx", "args": ["create-next-app"]})
        )
        .is_some());
        assert!(approval_required(
            "run_command",
            &json!({"program": "cargo", "args": ["add", "serde"]})
        )
        .is_some());
        for sub in ["commit", "push", "pull", "checkout", "reset", "stash"] {
            assert!(
                approval_required("run_command", &json!({"program": "git", "args": [sub]}))
                    .is_some(),
                "git {sub} must need approval"
            );
        }
        // Sensitive config writes.
        for path in [
            "package.json",
            "app/tsconfig.json",
            "tsconfig.app.json",
            "next.config.ts",
            "vite.config.js",
            "Cargo.toml",
            ".github/workflows/build.yml",
            "bun.lockb",
        ] {
            assert!(
                approval_required("write_file", &json!({"path": path})).is_some(),
                "{path} must need approval"
            );
            assert!(
                approval_required("patch_file", &json!({"path": path})).is_some(),
                "patch {path} must need approval"
            );
        }
    }
}
