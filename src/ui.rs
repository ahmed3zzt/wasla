//! Local web UI "Wasla", served by the bridge itself on the same
//! port as /mcp. English LTR, graphite + amber, flat solid colors
//! only, no external fonts or CDN. Works offline.
//!
//! The UI is deliberately small: a project sidebar and four tabs
//! (Files / Changes / Approvals / Activity). There is no chat or messaging in
//! the UI — Wasla cannot summon Muse, so conversation stays in
//! Muse and this page is for control and review only.
//!
//! UI security: every UI/admin route requires an admin session cookie,
//! obtained by logging in with the ADMIN token (config dir, printed once
//! in the console on first run). The MCP bearer token does NOT grant UI
//! access, and the admin cookie does NOT grant MCP access. This matters
//! because Tailscale Serve exposes this port to the whole tailnet.

use std::collections::HashMap;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use serde_json::{json, Value};

use crate::sandbox::{clean_path_str, display_path, is_secret_rel, is_skip_dir, Access, Sandbox};
use crate::server::AppState;
use crate::util::constant_time_eq;

pub const SESSION_COOKIE: &str = "wasla_admin";

pub fn session_from_headers(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix(&format!("{SESSION_COOKIE}=")) {
            return Some(value.to_string());
        }
    }
    None
}

pub fn is_admin(state: &AppState, headers: &HeaderMap) -> bool {
    match session_from_headers(headers) {
        Some(session) => state
            .admin_sessions
            .lock()
            .map(|sessions| sessions.contains(&session))
            .unwrap_or(false),
        None => false,
    }
}

fn api_unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": "admin login required"})),
    )
        .into_response()
}

macro_rules! require_admin {
    ($state:expr, $headers:expr) => {
        if !is_admin($state, $headers) {
            return api_unauthorized();
        }
    };
}

// ------------------------------------------------------------------ pages

pub async fn index(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if is_admin(&state, &headers) {
        Html(APP_HTML).into_response()
    } else {
        Redirect::to("/ui/login").into_response()
    }
}

pub async fn login_page(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if is_admin(&state, &headers) {
        return Redirect::to("/").into_response();
    }
    Html(LOGIN_HTML).into_response()
}

pub async fn login(State(state): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let presented = body.get("token").and_then(|v| v.as_str()).unwrap_or("");
    if !constant_time_eq(presented.trim().as_bytes(), state.admin_token.as_bytes()) {
        state.audit_global("ui_login", "/ui/login", false, Some("wrong admin token"));
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "Wrong admin token"})),
        )
            .into_response();
    }
    let session = match crate::util::generate_token() {
        Ok(s) => s,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response()
        }
    };
    if let Ok(mut sessions) = state.admin_sessions.lock() {
        sessions.insert(session.clone());
    }
    state.audit_global("ui_login", "/ui/login", true, None);
    (
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            format!("{SESSION_COOKIE}={session}; HttpOnly; SameSite=Strict; Path=/"),
        )],
        Json(json!({"ok": true})),
    )
        .into_response()
}

/// Desktop auto-login. The Tauri app generates a fresh secret per
/// launch, keeps it in process memory, and injects it into its own
/// webview via an initialization script; the page exchanges it here
/// for a normal admin session cookie, so Ahmed never pastes the
/// admin token into his own app.
///
/// Why this does not weaken the network surface: the endpoint only
/// exists when the server was started by the desktop app
/// (`desktop_bootstrap` set); in CLI mode it always 404s. The secret
/// is a full-strength random token, never printed, never stored on
/// disk, and dies with the process — a tailnet attacker would have
/// to guess it, exactly like the admin token. /mcp bearer auth and
/// admin-cookie auth stay fully separate.
pub async fn bootstrap(State(state): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    let Some(expected) = &state.desktop_bootstrap else {
        return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))).into_response();
    };
    let presented = body.get("secret").and_then(|v| v.as_str()).unwrap_or("");
    if !constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
        state.audit_global("ui_bootstrap", "/ui/bootstrap", false, Some("wrong secret"));
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "wrong bootstrap secret"})),
        )
            .into_response();
    }
    let session = match crate::util::generate_token() {
        Ok(s) => s,
        Err(e) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))).into_response()
        }
    };
    if let Ok(mut sessions) = state.admin_sessions.lock() {
        sessions.insert(session.clone());
    }
    state.audit_global("ui_bootstrap", "/ui/bootstrap", true, None);
    (
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            format!("{SESSION_COOKIE}={session}; HttpOnly; SameSite=Strict; Path=/"),
        )],
        Json(json!({"ok": true})),
    )
        .into_response()
}

pub async fn logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(session) = session_from_headers(&headers) {
        if let Ok(mut sessions) = state.admin_sessions.lock() {
            sessions.remove(&session);
        }
    }
    (
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
        )],
        Json(json!({"ok": true})),
    )
        .into_response()
}

// -------------------------------------------------------------------- API

pub async fn api_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    require_admin!(&state, &headers);
    Json(state.status_json()).into_response()
}

pub async fn api_projects(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    require_admin!(&state, &headers);
    Json(json!({"projects": state.projects_json()})).into_response()
}

pub async fn api_add_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    require_admin!(&state, &headers);
    let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let root = body.get("root").and_then(|v| v.as_str()).unwrap_or("");
    match state.add_project(name, root) {
        Ok(project) => {
            state.audit_global("ui_add_project", &project.id, true, None);
            Json(json!({"ok": true, "project": project.to_json(None)})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

pub async fn api_remove_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    require_admin!(&state, &headers);
    match state.remove_project(&id) {
        Ok(()) => {
            state.audit_global("ui_remove_project", &id, true, None);
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

pub async fn api_toggle_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    require_admin!(&state, &headers);
    let enabled = body
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    match state.set_project_enabled(&id, enabled) {
        Ok(()) => Json(json!({"ok": true, "enabled": enabled})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

pub async fn api_approvals(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    require_admin!(&state, &headers);
    let pending: Vec<Value> = state
        .approvals
        .list_pending()
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "tool": r.tool,
                "summary": r.summary,
                "project": r.project_id,
                "expires_in_secs": r.expires_in_secs(),
            })
        })
        .collect();
    Json(json!({"pending": pending, "history": approval_history(&state)})).into_response()
}

/// Tools that only look at things. The Activity tab hides these in its
/// default "Changes only" view so real work is not buried in reads.
const READ_ONLY_TOOLS: &[&str] = &[
    "read_file",
    "list_dir",
    "search_text",
    "git_status",
    "git_diff",
    "bridge_info",
    "list_tasks",
];

/// Recent audit entries for one project, newest first. This is what
/// Muse actually did in the project: writes, patches, commands and
/// approval events, not just git changes. Admin cookie only. Audit
/// records never contain file contents, shell command lines or tokens
/// (see audit.rs), and only the safe fields are passed through here.
/// `?filter=changes` (default) hides read-only tools, `?filter=all`
/// shows everything.
pub async fn api_activity(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    require_admin!(&state, &headers);
    let project = match project_or_404(&state, &id) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let show_all = params.get("filter").map(|f| f.as_str()) == Some("all");
    let file = FsPath::new(&project.root).join(".wasla").join("audit.log");
    let mut entries: Vec<Value> = crate::audit::read_tail(&file, 400)
        .into_iter()
        .filter(|r| {
            show_all
                || !READ_ONLY_TOOLS.contains(&r.get("tool").and_then(|v| v.as_str()).unwrap_or(""))
        })
        .map(|r| {
            json!({
                "ts": r.get("ts"),
                "tool": r.get("tool"),
                "target": r.get("target").and_then(|v| v.as_str()).map(clean_path_str),
                "ok": r.get("ok"),
                "error": r.get("error"),
            })
        })
        .collect();
    entries.reverse();
    entries.truncate(200);
    Json(json!({
        "project": project.id,
        "filter": if show_all { "all" } else { "changes" },
        "entries": entries,
    }))
    .into_response()
}

/// Recent approve/deny decisions, read back from the audit logs (global
/// config-dir log plus every project's own log). Newest first, max 10.
fn approval_history(state: &AppState) -> Vec<Value> {
    let mut files = vec![state.config.dir.join("audit.log")];
    for project in state.all_projects() {
        files.push(FsPath::new(&project.root).join(".wasla").join("audit.log"));
    }
    let mut decisions: Vec<Value> = Vec::new();
    for file in files {
        for record in crate::audit::read_tail(&file, 200) {
            let tool = record.get("tool").and_then(|v| v.as_str()).unwrap_or("");
            if tool == "approval_approved" || tool == "approval_denied" {
                decisions.push(json!({
                    "ts": record.get("ts"),
                    "decision": if tool == "approval_approved" { "approved" } else { "denied" },
                    "target": record.get("target"),
                }));
            }
        }
    }
    decisions.sort_by(|a, b| {
        b.get("ts")
            .and_then(|v| v.as_str())
            .cmp(&a.get("ts").and_then(|v| v.as_str()))
    });
    decisions.truncate(10);
    decisions
}

// ---------------------------------------------------------- folder picker
//
// Read-only directory listing for the "Add project" folder picker, so
// Ahmed never has to type a path by hand. Admin cookie only, same as
// every other UI API: the MCP bearer token cannot browse. Browsing
// grants Muse nothing — only adding a project does. Directory names
// only; file contents are never listed or read here.

pub async fn api_browse(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    require_admin!(&state, &headers);
    let path = params.get("path").map(|s| s.trim()).unwrap_or("");
    let show_hidden = matches!(
        params.get("hidden").map(|s| s.as_str()),
        Some("1") | Some("true")
    );
    let result = if path.is_empty() {
        Ok(browse_roots())
    } else {
        browse_dir(path, show_hidden)
    };
    match result {
        Ok(value) => Json(value).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

/// Top level of the picker: drive letters on Windows, `/` + home on Unix.
fn browse_roots() -> Value {
    let mut entries: Vec<Value> = Vec::new();
    #[cfg(windows)]
    {
        for letter in b'A'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            if FsPath::new(&root).is_dir() {
                entries.push(json!({
                    "name": format!("{}:", letter as char),
                    "path": root,
                    "kind": "drive",
                    "hidden": false,
                }));
            }
        }
    }
    #[cfg(not(windows))]
    {
        entries.push(json!({
            "name": "/",
            "path": "/",
            "kind": "drive",
            "hidden": false,
        }));
        if let Some(home) = std::env::var_os("HOME") {
            let home = PathBuf::from(home);
            if home.is_dir() {
                entries.push(json!({
                    "name": "Home",
                    "path": display_path(&home),
                    "kind": "home",
                    "hidden": false,
                }));
            }
        }
    }
    json!({
        "path": "",
        "parent": null,
        "breadcrumbs": [],
        "entries": entries,
    })
}

fn browse_dir(raw_path: &str, show_hidden: bool) -> Result<Value, String> {
    // A bare drive letter ("E:") means the drive root, not the
    // per-drive current directory Windows would otherwise resolve.
    let normalized = if raw_path.len() == 2 && raw_path.ends_with(':') {
        format!("{raw_path}\\")
    } else {
        raw_path.to_string()
    };
    let path = PathBuf::from(&normalized);
    if !path.is_absolute() {
        return Err("path must be absolute".to_string());
    }
    let canonical = path
        .canonicalize()
        .map_err(|_| format!("folder does not exist: {raw_path}"))?;
    if !canonical.is_dir() {
        return Err(format!("not a folder: {raw_path}"));
    }
    let mut entries: Vec<Value> = Vec::new();
    let read = std::fs::read_dir(&canonical).map_err(|e| format!("cannot open folder: {e}"))?;
    for entry in read.flatten() {
        let entry_path = entry.path();
        // metadata() follows symlinks/junctions, so linked folders show.
        let Ok(meta) = entry.metadata() else { continue };
        if !meta.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let hidden = is_hidden(&name, &meta);
        if hidden && !show_hidden {
            continue;
        }
        entries.push(json!({
            "name": name,
            "path": display_path(&entry_path),
            "kind": "folder",
            "hidden": hidden,
        }));
    }
    entries.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .to_lowercase()
            .cmp(&b["name"].as_str().unwrap_or("").to_lowercase())
    });
    Ok(json!({
        "path": display_path(&canonical),
        "parent": canonical.parent().map(display_path),
        "breadcrumbs": breadcrumbs(&canonical),
        "entries": entries,
    }))
}

fn is_hidden(name: &str, meta: &std::fs::Metadata) -> bool {
    if name.starts_with('.') && name.len() > 1 {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
        const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
        let attrs = meta.file_attributes();
        if attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) != 0 {
            return true;
        }
        // Well-known system folders that are not always flagged.
        if matches!(
            name,
            "$Recycle.Bin" | "System Volume Information" | "Recovery"
        ) {
            return true;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
    }
    false
}

/// Breadcrumb parts from the root down to `path`, each with the full
/// path it navigates to. Handles Windows drive roots (`E:\play\kadr`
/// -> `E:\`, `E:\play`, `E:\play\kadr`) and Unix roots.
fn breadcrumbs(path: &FsPath) -> Vec<Value> {
    // Work from the cleaned display string: canonical Windows paths
    // carry a `\\?\` verbatim prefix whose Prefix component used to
    // leak into the first crumb (`\\?\E:\`). Cleaned first, the walk
    // is plain: `E:\play\kadr` -> `E:\`, `E:\play`, `E:\play\kadr`;
    // `\\server\share\kadr` -> `\\server\share`, ...; Unix unchanged.
    let clean = display_path(path);
    let sep = if clean.contains('\\') { '\\' } else { '/' };
    let mut parts: Vec<Value> = Vec::new();
    let mut current = String::new();
    for (i, part) in clean.split(sep).enumerate() {
        if part.is_empty() {
            // Leading separator (Unix root, or UNC `\\`): the root
            // crumb is emitted with the first real component below,
            // except Unix where "/" is a crumb of its own.
            if i == 0 && sep == '/' {
                current = "/".to_string();
                parts.push(json!({"name": "/", "path": "/"}));
            }
            continue;
        }
        if current.is_empty() {
            current = if clean.starts_with(r"\\") {
                format!(r"\\{part}")
            } else {
                part.to_string()
            };
        } else if current.ends_with(sep) {
            current.push_str(part);
        } else {
            current.push(sep);
            current.push_str(part);
        }
        // Drive root crumb shows `E:\`, navigates to `E:\`.
        let (name, nav) = if part.ends_with(':') {
            (format!("{part}\\"), format!("{part}\\"))
        } else {
            (part.to_string(), current.clone())
        };
        if part.ends_with(':') {
            current = nav.clone();
        }
        parts.push(json!({"name": name, "path": nav}));
    }
    parts
}

pub async fn api_approve(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    require_admin!(&state, &headers);
    decide(&state, &id, true)
}

pub async fn api_deny(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    require_admin!(&state, &headers);
    decide(&state, &id, false)
}

fn decide(state: &AppState, id: &str, approve: bool) -> Response {
    let result = if approve {
        state.approvals.approve(id)
    } else {
        state.approvals.deny(id)
    };
    match result {
        Ok(req) => {
            state.audit_for(
                req.project_id.as_deref(),
                if approve {
                    "approval_approved"
                } else {
                    "approval_denied"
                },
                &format!("{}:{}", req.tool, req.id),
                true,
                false,
                None,
            );
            println!(
                "  [{}] {} via UI: {}",
                req.id,
                if approve { "APPROVED" } else { "DENIED" },
                req.summary
            );
            Json(json!({"ok": true})).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

// ------------------------------------------------- workspace: files + git
//
// Read-only views into one project's root for the workspace right panel.
// Same sandbox as the MCP tools, with one deliberate tightening: secrets
// are NEVER served through the UI, even if --allow-secrets is on for MCP.
// Admin cookie only; the MCP bearer token is rejected like everywhere
// else in the UI API.

/// Sandbox for UI file access: single project root, secrets always denied.
fn project_sandbox(project: &crate::config::Project) -> Result<Sandbox, String> {
    Sandbox::new(&[PathBuf::from(&project.root)], false)
}

fn project_or_404(state: &AppState, id: &str) -> Result<crate::config::Project, Response> {
    state.project_by_id(id).ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "project not found"})),
        )
            .into_response()
    })
}

/// One level of the file tree at `rel` inside `root`.
/// Skip-dirs (node_modules, .next, .git, .wasla, target) are listed but
/// flagged `skipped` so the UI never expands into them. Secret files are
/// listed but flagged `locked` and can never be read.
fn tree_listing(root: &FsPath, rel: &str) -> Result<Value, String> {
    let sandbox = Sandbox::new(&[root.to_path_buf()], false)?;
    let resolved = sandbox.resolve(rel, Access::Read, None)?;
    if !resolved.abs.is_dir() {
        return Err(format!("not a folder: {rel}"));
    }
    let mut entries: Vec<Value> = Vec::new();
    for entry in std::fs::read_dir(&resolved.abs)
        .map_err(|e| format!("cannot open folder: {e}"))?
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(meta) = entry.metadata() else { continue };
        let child_rel = if resolved.rel_in_root == "." {
            name.clone()
        } else {
            format!("{}/{name}", resolved.rel_in_root)
        };
        let is_dir = meta.is_dir();
        entries.push(json!({
            "name": name,
            "path": child_rel,
            "type": if is_dir { "dir" } else { "file" },
            "size": if is_dir { 0 } else { meta.len() },
            "locked": is_secret_rel(&child_rel),
            "skipped": is_dir && (is_skip_dir(&name) || is_secret_rel(&child_rel)),
        }));
    }
    entries.sort_by(|a, b| {
        let dir_rank = |v: &Value| if v["type"] == "dir" { 0 } else { 1 };
        dir_rank(a).cmp(&dir_rank(b)).then_with(|| {
            a["name"]
                .as_str()
                .unwrap_or("")
                .to_lowercase()
                .cmp(&b["name"].as_str().unwrap_or("").to_lowercase())
        })
    });
    Ok(json!({
        "path": resolved.rel_in_root,
        "entries": entries,
    }))
}

pub async fn api_tree(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    require_admin!(&state, &headers);
    let project = match project_or_404(&state, &id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let rel = params.get("path").map(|s| s.as_str()).unwrap_or(".");
    match tree_listing(FsPath::new(&project.root), rel) {
        Ok(value) => Json(value).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

const UI_FILE_CAP_BYTES: usize = 256 * 1024;

/// Read one text file inside `root` for the viewer. Secret files are
/// refused by the sandbox (allow_secrets=false), binaries are refused,
/// and content is capped with a `truncated` flag.
fn read_project_file(root: &FsPath, rel: &str) -> Result<Value, (StatusCode, Value)> {
    let bad = |status: StatusCode, msg: String| (status, json!({"error": msg}));
    let sandbox =
        Sandbox::new(&[root.to_path_buf()], false).map_err(|e| bad(StatusCode::BAD_REQUEST, e))?;
    let resolved = sandbox.resolve(rel, Access::Read, None).map_err(|e| {
        if is_secret_rel(rel) {
            (
                StatusCode::FORBIDDEN,
                json!({"error": "secret files are never shown in the UI", "locked": true}),
            )
        } else {
            bad(StatusCode::BAD_REQUEST, e)
        }
    })?;
    if !resolved.abs.is_file() {
        return Err(bad(StatusCode::BAD_REQUEST, format!("not a file: {rel}")));
    }
    let bytes = std::fs::read(&resolved.abs)
        .map_err(|e| bad(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let total = bytes.len();
    let probe = &bytes[..total.min(8192)];
    if probe.contains(&0) {
        return Err((
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({"error": "binary file, not shown", "binary": true, "size": total}),
        ));
    }
    let truncated = total > UI_FILE_CAP_BYTES;
    let slice = &bytes[..total.min(UI_FILE_CAP_BYTES)];
    let content = String::from_utf8_lossy(slice).to_string();
    let lines = content.lines().count();
    Ok(json!({
        "path": resolved.rel_in_root,
        "content": content,
        "size": total,
        "lines": lines,
        "truncated": truncated,
    }))
}

pub async fn api_file(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    require_admin!(&state, &headers);
    let project = match project_or_404(&state, &id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let rel = params.get("path").map(|s| s.as_str()).unwrap_or("");
    if rel.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "path is required"})),
        )
            .into_response();
    }
    match read_project_file(FsPath::new(&project.root), rel) {
        Ok(value) => Json(value).into_response(),
        Err((status, value)) => (status, Json(value)).into_response(),
    }
}

async fn run_git(
    project: &crate::config::Project,
    args: Vec<String>,
) -> Result<crate::runner::RunResult, String> {
    let sandbox = project_sandbox(project)?;
    let (name, exe) = crate::runner::resolve_program("git", &[])?;
    let root = sandbox.roots()[0].clone();
    crate::runner::run_resolved(&sandbox, &name, &exe, &args, &root, Some(30)).await
}

pub async fn api_git_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    require_admin!(&state, &headers);
    let project = match project_or_404(&state, &id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let args = vec![
        "--no-pager".to_string(),
        "status".to_string(),
        "--porcelain=v1".to_string(),
        "-b".to_string(),
    ];
    match run_git(&project, args).await {
        Ok(result) if result.exit_code == Some(0) => {
            let mut branch = String::new();
            let mut files: Vec<Value> = Vec::new();
            for line in result.stdout.lines() {
                if let Some(rest) = line.strip_prefix("## ") {
                    branch = rest.to_string();
                } else if line.len() > 3 {
                    files.push(json!({
                        "status": line[..2].trim(),
                        "path": line[3..].trim(),
                    }));
                }
            }
            Json(json!({
                "is_repo": true,
                "branch": branch,
                "files": files,
                "raw": result.stdout,
            }))
            .into_response()
        }
        Ok(result) => Json(json!({
            "is_repo": false,
            "branch": "",
            "files": [],
            "error": result.stderr.trim(),
        }))
        .into_response(),
        Err(e) => Json(json!({
            "is_repo": false,
            "branch": "",
            "files": [],
            "error": e,
        }))
        .into_response(),
    }
}

pub async fn api_git_diff(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    require_admin!(&state, &headers);
    let project = match project_or_404(&state, &id) {
        Ok(p) => p,
        Err(r) => return r,
    };
    let mut args = vec!["--no-pager".to_string(), "diff".to_string()];
    if let Some(path) = params.get("path").filter(|p| !p.trim().is_empty()) {
        // Validate inside the sandbox before handing the path to git.
        let sandbox = match project_sandbox(&project) {
            Ok(s) => s,
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
        };
        match sandbox.resolve(path, Access::Read, None) {
            Ok(resolved) => {
                args.push("--".to_string());
                args.push(resolved.rel_in_root);
            }
            Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
        }
    }
    match run_git(&project, args).await {
        Ok(result) => Json(json!({
            "is_repo": result.exit_code == Some(0),
            "diff": result.stdout,
            "truncated": result.stdout_truncated,
            "error": if result.exit_code == Some(0) { Value::Null } else { json!(result.stderr.trim()) },
        }))
        .into_response(),
        Err(e) => Json(json!({"is_repo": false, "diff": "", "error": e})).into_response(),
    }
}

/// Return the current MCP token so the owner can copy it from
/// Settings / the setup guide. Admin cookie only — the MCP bearer
/// token itself must never be able to fetch this (that would let a
/// leaked token confirm/refresh itself). The copy event is
/// audit-logged without the value.
pub async fn api_copy_token(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    require_admin!(&state, &headers);
    let token = state
        .mcp_token
        .lock()
        .map(|t| t.clone())
        .unwrap_or_default();
    state.audit_global("ui_copy_token", "mcp", true, None);
    Json(json!({"ok": true, "token": token})).into_response()
}

pub async fn api_regenerate_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    require_admin!(&state, &headers);
    match state.regenerate_mcp_token() {
        Ok(token) => {
            state.audit_global("ui_regenerate_token", "mcp", true, None);
            Json(json!({
                "ok": true,
                "token": token,
                "warning": "The old token stopped working immediately. Update Muse's settings with the new token."
            }))
            .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    }
}

// ------------------------------------------------------------------- HTML
// Graphite + amber, flat solid colors only.
// System font stack, no external requests: the page works fully offline.

const LOGIN_HTML: &str = r#"<!DOCTYPE html>
<html lang="en" dir="ltr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wasla</title><style>
*{box-sizing:border-box}
body{margin:0;background:#17181c;color:#e8e6e1;min-height:100vh;
  display:flex;align-items:center;justify-content:center;padding:20px;
  font-family:system-ui,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.card{width:100%;max-width:420px;background:#1e2026;border:1px solid #2c2f38;
  border-radius:16px;padding:34px 30px;box-shadow:0 24px 60px rgba(0,0,0,.55)}
.mark{width:46px;height:46px;border-radius:12px;background:#e8b34b;color:#17181c;
  display:flex;align-items:center;justify-content:center;font-weight:800;
  font-size:25px;margin-bottom:16px}
h1{margin:0;font-size:34px;letter-spacing:-.02em}
.sub{color:#9a978f;margin:6px 0 24px}
label{font-weight:650;display:block;margin-bottom:8px;font-size:14px}
input{width:100%;padding:12px;border:1px solid #2c2f38;border-radius:9px;
  background:#17181c;color:#e8e6e1;font-size:15px;font-family:inherit}
input:focus{outline:none;border-color:#e8b34b}
.hint{color:#9a978f;font-size:13px;line-height:1.7}
code{background:#17181c;border:1px solid #2c2f38;padding:1px 6px;border-radius:5px}
button{width:100%;padding:12px;background:#e8b34b;color:#17181c;border:none;
  border-radius:9px;font-size:16px;font-weight:800;cursor:pointer;font-family:inherit}
button:hover{filter:brightness(1.07)}
#err{color:#e8b34b;font-weight:650;min-height:20px}
</style></head><body>
<div class="card">
  <div class="mark">W</div>
  <h1>Wasla</h1>
  <p class="sub">Your projects and approvals — on this PC.</p>
  <label for="token">Admin token</label>
  <input id="token" type="password" placeholder="Paste the admin token here"
    autocomplete="off" autofocus>
  <p class="hint">Printed once in the bridge console on first run and stored in
    <code>admin.token</code> inside the Wasla config folder.
    It is not the MCP token you give Muse.</p>
  <button id="login">Sign in</button>
  <p id="err"></p>
</div>
<script>
/* Desktop app: auto-login with the per-launch injected secret. */
(async () => {
  const secret = window.__WASLA_BOOTSTRAP__;
  if (!secret) return;
  const r = await fetch('/ui/bootstrap', {method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({secret})}).catch(() => null);
  if (r && r.ok) location.href = '/';
})();
document.getElementById('login').onclick = async () => {
  const token = document.getElementById('token').value;
  const r = await fetch('/ui/login', {method:'POST',
    headers:{'Content-Type':'application/json'},
    body: JSON.stringify({token})});
  if (r.ok) location.href = '/';
  else document.getElementById('err').textContent = 'Wrong token, try again.';
};
document.getElementById('token').addEventListener('keydown', e => {
  if (e.key === 'Enter') document.getElementById('login').click();
});
</script></body></html>"#;

const APP_HTML: &str = include_str!("ui_app.html");

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_tree() -> PathBuf {
        let base = std::env::temp_dir().join(format!(
            "wasla-browse-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(base.join("Alpha")).unwrap();
        std::fs::create_dir_all(base.join("beta")).unwrap();
        std::fs::create_dir_all(base.join(".hidden-dir")).unwrap();
        std::fs::write(base.join("file.txt"), "not a folder").unwrap();
        base
    }

    #[test]
    fn browse_roots_lists_something() {
        let roots = browse_roots();
        assert_eq!(roots["path"], "");
        assert!(roots["parent"].is_null());
        assert!(
            !roots["entries"].as_array().unwrap().is_empty(),
            "at least one drive/root must be listed"
        );
    }

    #[test]
    fn browse_dir_lists_folders_only_sorted() {
        let base = temp_tree();
        let value = browse_dir(&base.display().to_string(), false).unwrap();
        let names: Vec<&str> = value["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        // Folders only (file.txt excluded), hidden excluded, sorted.
        assert_eq!(names, vec!["Alpha", "beta"]);
        assert!(value["parent"].as_str().is_some());
        let crumbs = value["breadcrumbs"].as_array().unwrap();
        assert_eq!(
            crumbs.last().unwrap()["path"].as_str().unwrap(),
            value["path"].as_str().unwrap()
        );
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn browse_dir_hidden_toggle() {
        let base = temp_tree();
        let value = browse_dir(&base.display().to_string(), true).unwrap();
        let names: Vec<&str> = value["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&".hidden-dir"), "{names:?}");
        let hidden = value["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == ".hidden-dir")
            .unwrap();
        assert_eq!(hidden["hidden"], true);
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn browse_dir_rejects_bad_paths() {
        assert!(browse_dir("relative/path", false).is_err());
        assert!(browse_dir("/definitely/not/here/wasla-test", false).is_err());
        let base = temp_tree();
        let file = base.join("file.txt");
        assert!(browse_dir(&file.display().to_string(), false).is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn tree_listing_flags_locked_and_skipped() {
        let base = temp_tree();
        std::fs::create_dir_all(base.join("node_modules/pkg")).unwrap();
        std::fs::write(base.join(".env"), "SECRET=x").unwrap();
        let value = tree_listing(&base, ".").unwrap();
        let entries = value["entries"].as_array().unwrap();
        let env = entries.iter().find(|e| e["name"] == ".env").unwrap();
        assert_eq!(env["locked"], true);
        let nm = entries
            .iter()
            .find(|e| e["name"] == "node_modules")
            .unwrap();
        assert_eq!(nm["skipped"], true);
        // Traversal out of the project root is rejected.
        assert!(tree_listing(&base, "../").is_err());
        assert!(tree_listing(&base, "Alpha/../../etc").is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn read_project_file_refuses_secrets_binary_and_traversal() {
        let base = temp_tree();
        std::fs::write(base.join(".env"), "SECRET=x").unwrap();
        std::fs::write(base.join("bin.dat"), [0u8, 1, 2, 3]).unwrap();
        let ok = read_project_file(&base, "file.txt").unwrap();
        assert_eq!(ok["content"], "not a folder");
        let (status, value) = read_project_file(&base, ".env").unwrap_err();
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(value["locked"], true);
        let (status, value) = read_project_file(&base, "bin.dat").unwrap_err();
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(value["binary"], true);
        assert!(read_project_file(&base, "../outside.txt").is_err());
        assert!(read_project_file(&base, "/etc/passwd").is_err());
        std::fs::remove_dir_all(&base).ok();
    }

    #[test]
    fn breadcrumbs_never_show_windows_verbatim_prefix() {
        // Ahmed's screenshot: canonicalize() gave `\\?\E:\play\New folder`
        // and the first crumb rendered as `\\?\E:\`.
        let crumbs = breadcrumbs(FsPath::new(r"\\?\E:\play\New folder"));
        let names: Vec<&str> = crumbs.iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec![r"E:\", "play", "New folder"]);
        assert_eq!(crumbs[0]["path"], r"E:\");
        assert_eq!(crumbs[2]["path"], r"E:\play\New folder");
        for crumb in &crumbs {
            assert!(!crumb["path"].as_str().unwrap().contains('?'));
        }
        // UNC verbatim form cleans to a normal UNC breadcrumb trail.
        let crumbs = breadcrumbs(FsPath::new(r"\\?\UNC\server\share\kadr"));
        let names: Vec<&str> = crumbs.iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["server", "share", "kadr"]);
        assert_eq!(crumbs[2]["path"], r"\\server\share\kadr");
    }

    #[test]
    fn breadcrumbs_walk_down_from_root() {
        let crumbs = breadcrumbs(FsPath::new("/play/kadr/src"));
        let names: Vec<&str> = crumbs.iter().map(|c| c["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["/", "play", "kadr", "src"]);
        assert_eq!(crumbs[1]["path"], "/play");
        assert_eq!(crumbs[3]["path"], "/play/kadr/src");
    }
}
