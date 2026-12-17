//! MCP tool definitions and implementations.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::runner;
use crate::sandbox::{is_secret_file, is_secret_rel, is_skip_dir, Access, Resolved, Sandbox};
use crate::server::AppState;
use crate::util::{diff_summary, glob_match, now_slug, truncate_bytes, unique_suffix};

const READ_CAP_BYTES: usize = 200 * 1024;
const WRITE_CAP_BYTES: usize = 5 * 1024 * 1024;
const SEARCH_MAX_RESULTS: usize = 200;
const SEARCH_MAX_FILE_BYTES: u64 = 1024 * 1024;
const LIST_MAX_ENTRIES: usize = 1000;

fn schema(props: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": false
    })
}

fn tool(
    name: &str,
    title: &str,
    desc: &str,
    input: Value,
    read_only: bool,
    destructive: bool,
) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": desc,
        "inputSchema": input,
        "annotations": {
            "title": title,
            "readOnlyHint": read_only,
            "destructiveHint": destructive,
            "idempotentHint": read_only,
            "openWorldHint": false
        }
    })
}

pub fn tool_definitions(state: &AppState) -> Value {
    let path_prop = json!({"type": "string", "description": "Path relative to an allowed root folder. With multiple roots, prefix with root0/, root1/, ... or use the 'root' argument. Absolute paths and '..' are rejected."});
    let approval_prop = json!({"type": "string", "description": "Only for approval-gated actions: after Ahmed approves in the bridge console, retry the identical call with the approval_id from the approval_required result."});
    let project_prop = json!({"type": "string", "description": "Project id or name (from bridge_info). Default: the only/first enabled project. Paths stay inside that project's root."});
    let root_prop = json!({"type": ["integer", "string"], "description": "Which root folder (only needed with multiple roots): index like 1 or name like 'root1'. Default root0. A rootN/ path prefix also works."});
    let mut tools = json!([
        tool(
            "list_dir", "List directory",
            "List files and folders inside the allowed root. Contents of node_modules, .next, .git, .wasla and target are not recursed into.",
            schema(json!({
                "path": {"type": "string", "description": "Relative folder path (default: root '.')"},
                "root": root_prop,
                "project": project_prop,
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 5, "description": "Recursion depth (default 1, max 5)"}
            }), &[]),
            true, false
        ),
        tool(
            "read_file", "Read file",
            "Read a UTF-8 text file. offset is the first line (1-based), limit is the max number of lines. Output is capped at 200KB per call. Binary and secret files are rejected.",
            schema(json!({
                "path": path_prop,
                "root": root_prop,
                "project": project_prop,
                "offset": {"type": "integer", "minimum": 1, "description": "First line to return, 1-based (default 1)"},
                "limit": {"type": "integer", "minimum": 1, "description": "Max lines to return (default 2000)"}
            }), &["path"]),
            true, false
        ),
        tool(
            "search_text", "Search text",
            "Literal text search across files under a folder. Skips node_modules, .next, .git, .wasla, target, binary and secret files. Max 200 matches.",
            schema(json!({
                "query": {"type": "string", "description": "Literal text to search for"},
                "path": {"type": "string", "description": "Relative folder to search under (default: root)"},
                "root": root_prop,
                "project": project_prop,
                "glob": {"type": "string", "description": "Optional filename/path glob, e.g. '*.tsx' or 'src/*.rs'"},
                "case_insensitive": {"type": "boolean", "description": "Default false"}
            }), &["query"]),
            true, false
        ),
        tool(
            "write_file", "Write file",
            "Create or overwrite a text file atomically (temp file + rename). Writing sensitive config (package.json, tsconfig, next/vite config, Cargo.toml, .github/workflows) needs Ahmed approval first. The previous version, if any, is backed up under .wasla/backups/. Returns byte count, backup path and a diff summary.",
            schema(json!({
                "path": path_prop,
                "root": root_prop,
                "project": project_prop,
                "approval_id": approval_prop,
                "content": {"type": "string", "description": "Full new file content (max 5MB)"},
                "create_dirs": {"type": "boolean", "description": "Create parent folders if missing (default true)"}
            }), &["path", "content"]),
            false, true
        ),
        tool(
            "patch_file", "Patch file",
            "Replace an exact text fragment. old_text must occur exactly once; 0 or multiple matches are an error and nothing is written. Same backup/diff behavior as write_file.",
            schema(json!({
                "path": path_prop,
                "root": root_prop,
                "project": project_prop,
                "approval_id": approval_prop,
                "old_text": {"type": "string"},
                "new_text": {"type": "string"}
            }), &["path", "old_text", "new_text"]),
            false, true
        ),
        tool(
            "delete_file", "Delete file (to trash)",
            "Move a file into .wasla/trash/ instead of deleting it permanently. Always needs Ahmed approval in the bridge console first. Directories cannot be deleted in Phase 1.",
            schema(json!({"path": path_prop, "root": root_prop, "project": project_prop, "approval_id": approval_prop}), &["path"]),
            false, true
        ),
        tool(
            "run_command", "Run dev command",
            "Run an allowlisted dev program directly (no shell): bun, bunx, git, cargo, rustc, node, npm, npx, plus any --allow-programs extras. cwd must be inside a root. Default timeout 120s, max 600s. Output capped at ~100KB.",
            schema(json!({
                "program": {"type": "string", "description": "Bare program name from the allowlist (no paths)"},
                "args": {"type": "array", "items": {"type": "string"}, "description": "Argument list (default [])"},
                "cwd": {"type": "string", "description": "Relative working folder inside a root (default: root)"},
                "root": root_prop,
                "project": project_prop,
                "approval_id": approval_prop,
                "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 600}
            }), &["program"]),
            false, true
        ),
        tool(
            "git_status", "Git status",
            "git status --porcelain=v1 -b in a folder inside the root (read-only).",
            schema(json!({
                "cwd": {"type": "string", "description": "Relative folder inside a root (default: root)"},
                "root": root_prop
            }), &[]),
            true, false
        ),
        tool(
            "git_diff", "Git diff",
            "git diff in a folder inside the root, optionally limited to one path (read-only).",
            schema(json!({
                "cwd": {"type": "string", "description": "Relative folder inside a root (default: root)"},
                "root": root_prop,
                "project": project_prop,
                "path": {"type": "string", "description": "Optional relative file path to limit the diff"}
            }), &[]),
            true, false
        ),
        tool(
            "list_tasks", "List project tasks",
            "Read Ahmed's messages/tasks from a project's thread in the Wasla UI. Optionally only messages after 'since' (message id or ISO timestamp).",
            schema(json!({
                "project": project_prop,
                "since": {"type": ["integer", "string"], "description": "Only messages with id greater than this, or timestamp after this ISO time"}
            }), &[]),
            true, false
        ),
        tool(
            "post_update", "Post project update",
            "Write a progress/result update into a project's thread in the Wasla UI, so Ahmed can follow the work inside the tool.",
            schema(json!({
                "project": project_prop,
                "message": {"type": "string"},
                "status": {"type": "string", "description": "Optional: in_progress, completed, blocked, question, ..."}
            }), &["message"]),
            false, false
        ),
        tool(
            "bridge_info", "Bridge info",
            "Root folders (with rootN prefixes), bridge version, permission flags, allowlisted programs and uptime (read-only).",
            schema(json!({}), &[]),
            true, false
        ),
    ]);
    if state.allow_shell {
        // Only advertised when --allow-shell was given at startup.
        tools.as_array_mut().unwrap().push(tool(
            "run_shell", "Run shell command",
            "Run a shell command line (PowerShell on Windows, sh on Unix). Enabled only because the bridge was started with --allow-shell, and every command needs Ahmed approval in the bridge console first. cwd must be inside a root. Default timeout 120s, max 600s. Output capped at ~100KB.",
            schema(json!({
                "command": {"type": "string", "description": "Shell command line to execute"},
                "cwd": {"type": "string", "description": "Relative working folder inside a root (default: root)"},
                "root": root_prop,
                "project": project_prop,
                "approval_id": approval_prop,
                "timeout_secs": {"type": "integer", "minimum": 1, "maximum": 600}
            }), &["command"]),
            false, true
        ));
    }
    tools
}

fn get_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}
fn get_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| v.as_u64())
}
fn get_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(|v| v.as_bool())
}
fn require_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    get_str(args, key).ok_or_else(|| format!("missing required string argument '{key}'"))
}

fn resolve_path(
    state: &AppState,
    args: &Value,
    rel: &str,
    access: Access,
) -> Result<Resolved, String> {
    let sandbox = state.sandbox()?;
    sandbox.resolve(rel, access, state.selector_for_args(args)?)
}

/// Dispatch one tools/call. Ok(value) = structured result; Err(msg) = tool error.
pub async fn call_tool(state: &AppState, name: &str, args: &Value) -> Result<Value, String> {
    match name {
        "list_dir" => list_dir(state, args),
        "read_file" => read_file(state, args),
        "search_text" => search_text(state, args),
        "write_file" => write_file(state, args),
        "patch_file" => patch_file(state, args),
        "delete_file" => delete_file(state, args),
        "run_command" => run_command_tool(state, args).await,
        "run_shell" => run_shell_tool(state, args).await,
        "git_status" => git_tool(state, args, false).await,
        "git_diff" => git_tool(state, args, true).await,
        "list_tasks" => list_tasks(state, args),
        "post_update" => post_update(state, args),
        "bridge_info" => Ok(bridge_info(state)),
        other => Err(format!("unknown tool '{other}'")),
    }
}

pub fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "list_dir"
            | "read_file"
            | "search_text"
            | "write_file"
            | "patch_file"
            | "delete_file"
            | "run_command"
            | "run_shell"
            | "git_status"
            | "git_diff"
            | "list_tasks"
            | "post_update"
            | "bridge_info"
    )
}

/// Short target string for the audit log (never file contents or tokens).
pub fn audit_target(name: &str, args: &Value) -> String {
    match name {
        "run_command" => get_str(args, "program").unwrap_or("?").to_string(),
        // Never log the shell command line itself (it may contain secrets).
        "run_shell" => "shell".to_string(),
        "git_status" | "git_diff" => get_str(args, "cwd").unwrap_or(".").to_string(),
        "bridge_info" => "-".to_string(),
        "list_tasks" | "post_update" => get_str(args, "project")
            .unwrap_or("(default project)")
            .to_string(),
        _ => get_str(args, "path").unwrap_or(".").to_string(),
    }
}

/// True when this call touches a secret file (for audit logging when
/// --allow-secrets is on; contents are never logged either way).
pub fn is_secret_target(name: &str, args: &Value) -> bool {
    match name {
        "read_file" | "write_file" | "patch_file" | "delete_file" => {
            get_str(args, "path").map(is_secret_rel).unwrap_or(false)
        }
        _ => false,
    }
}

// ---------------------------------------------------------------- list_dir

fn list_dir(state: &AppState, args: &Value) -> Result<Value, String> {
    let rel = get_str(args, "path").unwrap_or(".");
    let max_depth = get_u64(args, "max_depth").unwrap_or(1).clamp(1, 5) as usize;
    let resolved = resolve_path(state, args, rel, Access::Read)?;
    let abs = &resolved.abs;
    if !abs.is_dir() {
        return Err(format!("'{rel}' is not a folder"));
    }
    let mut entries: Vec<Value> = Vec::new();
    let mut truncated = false;
    walk_list(
        &state.sandbox()?,
        abs,
        1,
        max_depth,
        &mut entries,
        &mut truncated,
    );
    Ok(json!({
        "path": resolved.display,
        "entries": entries,
        "truncated": truncated,
    }))
}

fn walk_list(
    sandbox: &Sandbox,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<Value>,
    truncated: &mut bool,
) {
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut items: Vec<(String, PathBuf, bool, u64)> = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let ft = match e.file_type() {
            Ok(f) => f,
            Err(_) => continue,
        };
        // Do not follow symlinks/junctions when listing.
        let is_dir = ft.is_dir();
        let size = if ft.is_file() {
            e.metadata().map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };
        items.push((name, e.path(), is_dir, size));
    }
    items.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });

    for (name, path, is_dir, size) in items {
        if out.len() >= LIST_MAX_ENTRIES {
            *truncated = true;
            return;
        }
        let skip = is_dir && is_skip_dir(&name);
        out.push(json!({
            "name": name,
            "path": sandbox.rel_display(&path),
            "type": if is_dir { "dir" } else { "file" },
            "size": size,
            "contents_skipped": skip,
        }));
        if is_dir && !skip && depth < max_depth {
            walk_list(sandbox, &path, depth + 1, max_depth, out, truncated);
        }
    }
}

// ---------------------------------------------------------------- read_file

fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|b| *b == 0)
}

fn read_file(state: &AppState, args: &Value) -> Result<Value, String> {
    let rel = require_str(args, "path")?;
    let offset = get_u64(args, "offset").unwrap_or(1).max(1) as usize;
    let limit = get_u64(args, "limit").unwrap_or(2000).max(1) as usize;
    let resolved = resolve_path(state, args, rel, Access::Read)?;
    let abs = &resolved.abs;
    let meta = fs::metadata(abs).map_err(|e| format!("cannot read '{rel}': {e}"))?;
    if !meta.is_file() {
        return Err(format!("'{rel}' is not a file"));
    }

    let file = fs::File::open(abs).map_err(|e| format!("cannot open '{rel}': {e}"))?;
    let mut reader = BufReader::new(file);
    let mut total_lines = 0usize;
    let mut content = String::new();
    let mut start_line: Option<usize> = None;
    let mut end_line = 0usize;
    let mut truncated = false;
    let mut buf: Vec<u8> = Vec::new();

    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("read error in '{rel}': {e}"))?;
        if n == 0 {
            break;
        }
        total_lines += 1;
        if looks_binary(&buf) {
            return Err(format!(
                "'{rel}' looks like a binary file; refusing to read it as text"
            ));
        }
        let line = std::str::from_utf8(&buf)
            .map_err(|_| format!("'{rel}' is not valid UTF-8 text; refusing to read it"))?;
        if total_lines >= offset && total_lines < offset + limit {
            if content.len() + line.len() > READ_CAP_BYTES {
                truncated = true;
                // Keep counting total lines, but stop collecting.
            } else if !truncated {
                if start_line.is_none() {
                    start_line = Some(total_lines);
                }
                content.push_str(line);
                end_line = total_lines;
            }
        }
    }
    if offset > total_lines && total_lines > 0 {
        truncated = true;
    }

    Ok(json!({
        "path": resolved.display,
        "content": content,
        "total_lines": total_lines,
        "total_bytes": meta.len(),
        "start_line": start_line.unwrap_or(0),
        "end_line": end_line,
        "truncated": truncated,
    }))
}

/// Read a whole text file for write/patch diffing, with binary protection.
fn read_existing_text(abs: &Path, rel: &str) -> Result<Option<String>, String> {
    if !abs.exists() {
        return Ok(None);
    }
    if !abs.is_file() {
        return Err(format!("'{rel}' exists and is not a file"));
    }
    let mut bytes = Vec::new();
    fs::File::open(abs)
        .and_then(|mut f| f.read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read existing '{rel}': {e}"))?;
    if looks_binary(&bytes) {
        return Err(format!(
            "'{rel}' is a binary file; refusing to overwrite it with text"
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| format!("'{rel}' is not valid UTF-8; refusing to overwrite it"))
}

// ---------------------------------------------------------------- search

fn search_text(state: &AppState, args: &Value) -> Result<Value, String> {
    let query = require_str(args, "query")?;
    if query.is_empty() {
        return Err("query must not be empty".to_string());
    }
    let rel = get_str(args, "path").unwrap_or(".");
    let glob = get_str(args, "glob");
    let ci = get_bool(args, "case_insensitive").unwrap_or(false);
    let resolved = resolve_path(state, args, rel, Access::Read)?;
    let abs = &resolved.abs;
    if !abs.is_dir() {
        return Err(format!("'{rel}' is not a folder"));
    }
    let needle = if ci {
        query.to_lowercase()
    } else {
        query.to_string()
    };
    let mut matches: Vec<Value> = Vec::new();
    let mut files_scanned = 0usize;
    let mut truncated = false;
    search_walk(
        &state.sandbox()?,
        state.allow_secrets,
        abs,
        &needle,
        ci,
        glob,
        &mut matches,
        &mut files_scanned,
        &mut truncated,
    );
    Ok(json!({
        "query": query,
        "matches": matches,
        "files_scanned": files_scanned,
        "truncated": truncated,
    }))
}

#[allow(clippy::too_many_arguments)]
fn search_walk(
    sandbox: &Sandbox,
    allow_secrets: bool,
    dir: &Path,
    needle: &str,
    ci: bool,
    glob: Option<&str>,
    matches: &mut Vec<Value>,
    files_scanned: &mut usize,
    truncated: &mut bool,
) {
    if *truncated {
        return;
    }
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return,
    };
    let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    items.sort();
    for path in items {
        if *truncated {
            return;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let ft = match fs::symlink_metadata(&path) {
            Ok(m) => m.file_type(),
            Err(_) => continue,
        };
        if ft.is_symlink() {
            continue; // never follow links while searching
        }
        if ft.is_dir() {
            if !is_skip_dir(&name) {
                search_walk(
                    sandbox,
                    allow_secrets,
                    &path,
                    needle,
                    ci,
                    glob,
                    matches,
                    files_scanned,
                    truncated,
                );
            }
            continue;
        }
        if !ft.is_file() || (!allow_secrets && is_secret_file(&name.to_ascii_lowercase())) {
            continue;
        }
        if let Some(g) = glob {
            let rel = sandbox.rel_display(&path);
            let target = if g.contains('/') {
                rel.as_str()
            } else {
                name.as_str()
            };
            if !glob_match(g, target) {
                continue;
            }
        }
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.len() > SEARCH_MAX_FILE_BYTES {
            continue;
        }
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if looks_binary(&bytes) {
            continue;
        }
        let text = match std::str::from_utf8(&bytes) {
            Ok(t) => t,
            Err(_) => continue,
        };
        *files_scanned += 1;
        for (idx, line) in text.lines().enumerate() {
            let hay = if ci {
                line.to_lowercase()
            } else {
                line.to_string()
            };
            if hay.contains(needle) {
                if matches.len() >= SEARCH_MAX_RESULTS {
                    *truncated = true;
                    return;
                }
                let (text_line, _) = truncate_bytes(line.trim(), 300);
                matches.push(json!({
                    "path": sandbox.rel_display(&path),
                    "line": idx + 1,
                    "text": text_line,
                }));
            }
        }
    }
}

// ------------------------------------------------------- write/patch/delete

/// Copy the current file into .wasla/backups/<slug>/... ; returns the
/// backup path relative to the root.
fn backup_file(sandbox: &Sandbox, abs: &Path, root_index: usize) -> Result<String, String> {
    let rel = sandbox.rel_display(abs);
    let dest_dir = sandbox
        .bridge_dir_for(root_index)
        .join("backups")
        .join(format!("{}-{}", now_slug(), unique_suffix()));
    let dest = dest_dir.join(&rel);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("backup failed: {e}"))?;
    }
    fs::copy(abs, &dest).map_err(|e| format!("backup failed: {e}"))?;
    Ok(sandbox.rel_display(&dest))
}

/// Atomic write: temp file in the same folder, fsync, rename over target.
fn atomic_write(abs: &Path, content: &str) -> Result<(), String> {
    let parent = abs
        .parent()
        .ok_or_else(|| "target has no parent folder".to_string())?;
    let tmp = parent.join(format!(".wasla-tmp-{}", unique_suffix()));
    let result = (|| -> Result<(), String> {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("write failed: {e}"))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write failed: {e}"))?;
        f.sync_all().map_err(|e| format!("write failed: {e}"))?;
        drop(f);
        fs::rename(&tmp, abs).map_err(|e| format!("rename into place failed: {e}"))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn write_result(
    sandbox: &Sandbox,
    abs: &Path,
    old: Option<&str>,
    new: &str,
    backup: Option<String>,
) -> Value {
    let rel = sandbox.rel_display(abs);
    let diff = diff_summary(&rel, old.unwrap_or(""), new);
    json!({
        "path": rel,
        "bytes_written": new.len(),
        "created": old.is_none(),
        "backup_path": backup,
        "diff": {
            "added_lines": diff.added,
            "removed_lines": diff.removed,
            "diff_text": diff.diff_text,
        }
    })
}

fn write_file(state: &AppState, args: &Value) -> Result<Value, String> {
    let rel = require_str(args, "path")?;
    let content = require_str(args, "content")?;
    if content.len() > WRITE_CAP_BYTES {
        return Err(format!(
            "content is {} bytes; the per-call limit is {} bytes",
            content.len(),
            WRITE_CAP_BYTES
        ));
    }
    let create_dirs = get_bool(args, "create_dirs").unwrap_or(true);
    let resolved = resolve_path(state, args, rel, Access::Write)?;
    let abs = &resolved.abs;
    if abs.is_dir() {
        return Err(format!("'{rel}' is a folder"));
    }
    if let Some(parent) = abs.parent() {
        if !parent.exists() {
            if create_dirs {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create parent folders for '{rel}': {e}"))?;
                // Re-resolve now that parents exist, to re-check containment
                // against any junction that appeared along the way.
                let _ = resolve_path(state, args, rel, Access::Write)?;
            } else {
                return Err(format!(
                    "parent folder of '{rel}' does not exist (pass create_dirs=true to create it)"
                ));
            }
        }
    }
    let old = read_existing_text(abs, rel)?;
    let backup = if old.is_some() {
        Some(backup_file(&state.sandbox()?, abs, resolved.root_index)?)
    } else {
        None
    };
    atomic_write(abs, content)?;
    Ok(write_result(
        &state.sandbox()?,
        abs,
        old.as_deref(),
        content,
        backup,
    ))
}

fn patch_file(state: &AppState, args: &Value) -> Result<Value, String> {
    let rel = require_str(args, "path")?;
    let old_text = require_str(args, "old_text")?;
    let new_text = require_str(args, "new_text")?;
    if old_text.is_empty() {
        return Err("old_text must not be empty".to_string());
    }
    let resolved = resolve_path(state, args, rel, Access::Write)?;
    let abs = &resolved.abs;
    let old = read_existing_text(abs, rel)?.ok_or_else(|| format!("'{rel}' does not exist"))?;
    let count = old.matches(old_text).count();
    if count == 0 {
        return Err(format!(
            "old_text was not found in '{rel}' (0 matches); nothing was written"
        ));
    }
    if count > 1 {
        return Err(format!(
            "old_text occurs {count} times in '{rel}'; patch requires exactly 1 match. Add more surrounding context. Nothing was written"
        ));
    }
    let new = old.replacen(old_text, new_text, 1);
    if new.len() > WRITE_CAP_BYTES {
        return Err("patched file would exceed the 5MB limit".to_string());
    }
    let backup = Some(backup_file(&state.sandbox()?, abs, resolved.root_index)?);
    atomic_write(abs, &new)?;
    Ok(write_result(
        &state.sandbox()?,
        abs,
        Some(&old),
        &new,
        backup,
    ))
}

fn delete_file(state: &AppState, args: &Value) -> Result<Value, String> {
    let rel = require_str(args, "path")?;
    let resolved = resolve_path(state, args, rel, Access::Write)?;
    let abs = &resolved.abs;
    let meta = fs::symlink_metadata(abs).map_err(|e| format!("cannot delete '{rel}': {e}"))?;
    if meta.is_dir() {
        return Err(format!(
            "'{rel}' is a folder; directory deletion is not supported in Phase 1"
        ));
    }
    let rel_display = resolved.display.clone();
    let sandbox = state.sandbox()?;
    let dest = sandbox
        .bridge_dir_for(resolved.root_index)
        .join("trash")
        .join(format!("{}-{}", now_slug(), unique_suffix()))
        .join(&rel_display);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("trash move failed: {e}"))?;
    }
    fs::rename(abs, &dest).map_err(|e| format!("trash move failed: {e}"))?;
    Ok(json!({
        "path": rel_display,
        "trash_path": sandbox.rel_display(&dest),
    }))
}

// ---------------------------------------------------------------- commands

async fn run_command_tool(state: &AppState, args: &Value) -> Result<Value, String> {
    let program = require_str(args, "program")?;
    let mut cmd_args: Vec<String> = Vec::new();
    if let Some(arr) = args.get("args") {
        let arr = arr
            .as_array()
            .ok_or_else(|| "'args' must be an array of strings".to_string())?;
        for a in arr {
            cmd_args.push(
                a.as_str()
                    .ok_or_else(|| "'args' must be an array of strings".to_string())?
                    .to_string(),
            );
        }
    }
    let cwd = resolve_path(
        state,
        args,
        get_str(args, "cwd").unwrap_or("."),
        Access::Read,
    )?;
    let result = runner::run_command(
        &state.sandbox()?,
        program,
        &cmd_args,
        &cwd.abs,
        get_u64(args, "timeout_secs"),
        &state.extra_programs,
    )
    .await?;
    Ok(result.to_json())
}

async fn run_shell_tool(state: &AppState, args: &Value) -> Result<Value, String> {
    if !state.allow_shell {
        return Err(
            "run_shell is disabled: the bridge was not started with --allow-shell".to_string(),
        );
    }
    let command = require_str(args, "command")?;
    let cwd = resolve_path(
        state,
        args,
        get_str(args, "cwd").unwrap_or("."),
        Access::Read,
    )?;
    let result = runner::run_shell(
        &state.sandbox()?,
        command,
        &cwd.abs,
        get_u64(args, "timeout_secs"),
    )
    .await?;
    // Do not echo the command line back in args (may contain secrets).
    let mut value = result.to_json();
    value["args"] = json!(["<shell command>"]);
    Ok(value)
}

async fn git_tool(state: &AppState, args: &Value, is_diff: bool) -> Result<Value, String> {
    let (name, exe) = runner::resolve_program("git", &[])?;
    let cwd = resolve_path(
        state,
        args,
        get_str(args, "cwd").unwrap_or("."),
        Access::Read,
    )?;
    let mut cmd_args: Vec<String> = vec!["--no-pager".to_string()];
    if is_diff {
        cmd_args.push("diff".to_string());
        if let Some(p) = get_str(args, "path") {
            // Validate inside the sandbox, then pass the in-root relative form.
            let resolved = resolve_path(state, args, p, Access::Read)?;
            if resolved.root_index != cwd.root_index {
                return Err("git_diff path and cwd must be in the same root".to_string());
            }
            cmd_args.push("--".to_string());
            cmd_args.push(resolved.rel_in_root.clone());
        }
    } else {
        cmd_args.push("status".to_string());
        cmd_args.push("--porcelain=v1".to_string());
        cmd_args.push("-b".to_string());
    }
    let result = runner::run_resolved(
        &state.sandbox()?,
        &name,
        &exe,
        &cmd_args,
        &cwd.abs,
        get_u64(args, "timeout_secs"),
    )
    .await?;
    Ok(result.to_json())
}

fn bridge_info(state: &AppState) -> Value {
    let enabled = state.enabled_projects();
    let roots: Vec<Value> = enabled
        .iter()
        .enumerate()
        .map(|(i, p)| {
            json!({
                "index": i,
                "prefix": format!("root{i}"),
                "project_id": p.id,
                "project_name": p.name,
                "path": p.root,
            })
        })
        .collect();
    let mut tool_names = vec![
        "list_dir",
        "read_file",
        "search_text",
        "write_file",
        "patch_file",
        "delete_file",
        "run_command",
        "git_status",
        "git_diff",
        "list_tasks",
        "post_update",
        "bridge_info",
    ];
    if state.allow_shell {
        tool_names.push("run_shell");
    }
    json!({
        "name": "wasla",
        "version": env!("CARGO_PKG_VERSION"),
        "root": enabled.first().map(|p| p.root.clone()),
        "roots": roots,
        "projects": state.projects_json(),
        "multi_root": enabled.len() > 1,
        "port": state.port,
        "allow_shell": state.allow_shell,
        "allow_secrets": state.allow_secrets,
        "approval_gate": !state.no_approval,
        "pending_approvals": state.approvals.pending_count(),
        "allowed_programs": runner::effective_allowlist(&state.extra_programs),
        "uptime_secs": state.started.elapsed().as_secs(),
        "os": std::env::consts::OS,
        "tools": tool_names,
    })
}

fn list_tasks(state: &AppState, args: &Value) -> Result<Value, String> {
    let project = state.project_for_args(args)?;
    let mut messages = state.config.read_thread(&project.id);
    if let Some(since) = args.get("since") {
        if let Some(id) = since.as_u64() {
            messages.retain(|m| m.get("id").and_then(|v| v.as_u64()).unwrap_or(0) > id);
        } else if let Some(ts) = since.as_str() {
            messages.retain(|m| m.get("ts").and_then(|v| v.as_str()).unwrap_or("") > ts);
        }
    }
    Ok(json!({
        "project": project.id,
        "project_name": project.name,
        "messages": messages,
    }))
}

fn post_update(state: &AppState, args: &Value) -> Result<Value, String> {
    let project = state.project_for_args(args)?;
    let message = require_str(args, "message")?;
    if message.trim().is_empty() {
        return Err("message must not be empty".to_string());
    }
    let entry = state.config.append_thread(
        &project.id,
        "assistant",
        "Muse",
        message,
        get_str(args, "status"),
    )?;
    Ok(json!({"project": project.id, "posted": entry}))
}
