//! wasla: a local MCP (Streamable HTTP) server that lets Muse work
//! inside one or more allowed root folders on this machine — read, write,
//! patch, search, and run allowlisted dev commands — instead of shipping
//! zip files back and forth.
//!
//! Security model in one paragraph: binds 127.0.0.1 only, no TLS of its
//! own. Tailscale Serve fronts it with HTTPS inside the tailnet, and every
//! /mcp request must carry `Authorization: Bearer <token>`. Paths are
//! sandboxed to the --root folders, secret files are denied, commands are
//! allowlisted and shell-free — unless the owner explicitly opts into
//! broader permissions at startup (--allow-programs / --allow-shell /
//! --allow-secrets), which the banner announces loudly.

use crate::{approval, audit, config, runner, sandbox, tools, ui, util};

use std::collections::HashSet;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::{
    extract::{DefaultBodyLimit, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};

use config::{ConfigStore, Project};
use sandbox::Sandbox;
use util::{constant_time_eq, generate_token};

const SUPPORTED_PROTOCOLS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
const DEFAULT_PROTOCOL: &str = "2025-06-18";
const DEFAULT_PORT: u16 = 8765;

pub struct AppState {
    pub config: ConfigStore,
    pub projects: Mutex<Vec<Project>>,
    pub allow_secrets: bool,
    /// MCP bearer token (rotatable from the UI). Never grants UI access.
    pub mcp_token: Mutex<String>,
    pub token_file: Option<PathBuf>,
    /// UI admin token. Never grants MCP access.
    pub admin_token: String,
    pub admin_sessions: Mutex<HashSet<String>>,
    /// Desktop-app auto-login secret, generated fresh per launch and
    /// known only to this process and its own webview (injected via an
    /// initialization script). `None` in CLI mode, where the bootstrap
    /// endpoint does not exist. See ui::bootstrap.
    pub desktop_bootstrap: Option<String>,
    pub port: u16,
    pub started: Instant,
    pub allow_shell: bool,
    pub no_approval: bool,
    pub approvals: approval::ApprovalStore,
    pub extra_programs: Vec<String>,
    audit_lock: Mutex<()>,
}

impl AppState {
    pub fn enabled_projects(&self) -> Vec<Project> {
        self.projects
            .lock()
            .map(|ps| ps.iter().filter(|p| p.enabled).cloned().collect())
            .unwrap_or_default()
    }

    pub fn all_projects(&self) -> Vec<Project> {
        self.projects
            .lock()
            .map(|ps| ps.clone())
            .unwrap_or_default()
    }

    pub fn project_by_id(&self, id: &str) -> Option<Project> {
        self.all_projects().into_iter().find(|p| p.id == id)
    }

    pub fn projects_json(&self) -> Vec<Value> {
        let enabled = self.enabled_projects();
        self.all_projects()
            .iter()
            .map(|p| {
                let prefix = enabled
                    .iter()
                    .position(|e| e.id == p.id)
                    .map(|i| format!("root{i}"));
                p.to_json(prefix)
            })
            .collect()
    }

    /// Sandbox over the currently enabled projects (root0, root1, ...).
    pub fn sandbox(&self) -> Result<Sandbox, String> {
        let enabled = self.enabled_projects();
        if enabled.is_empty() {
            return Err(
                "no enabled project: add/enable a project in the Wasla UI                  (http://127.0.0.1) or start with --root <folder>"
                    .to_string(),
            );
        }
        let roots: Vec<PathBuf> = enabled.iter().map(|p| PathBuf::from(&p.root)).collect();
        Sandbox::new(&roots, self.allow_secrets)
    }

    /// Resolve the `project` / `root` tool arguments to an enabled-project
    /// index. A `rootN/` path prefix is handled inside the sandbox; if both
    /// are given they must agree (sandbox enforces that).
    pub fn selector_for_args(&self, args: &Value) -> Result<Option<usize>, String> {
        let enabled = self.enabled_projects();
        let mut selector: Option<usize> = None;
        if let Some(name) = args.get("project").and_then(|v| v.as_str()) {
            let name = name.trim();
            if !name.is_empty() {
                let pos = enabled.iter().position(|p| {
                    p.id.eq_ignore_ascii_case(name) || p.name.eq_ignore_ascii_case(name)
                });
                match pos {
                    Some(i) => selector = Some(i),
                    None => {
                        // Distinguish disabled from unknown for a clear error.
                        if self.all_projects().iter().any(|p| {
                            p.id.eq_ignore_ascii_case(name) || p.name.eq_ignore_ascii_case(name)
                        }) {
                            return Err(format!("project '{name}' is disabled in the Wasla UI"));
                        }
                        return Err(format!(
                            "unknown project '{name}'. Enabled projects: {}",
                            enabled
                                .iter()
                                .map(|p| p.id.clone())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    }
                }
            }
        }
        if let Some(root) = args.get("root") {
            let parsed = if let Some(n) = root.as_u64() {
                Some(n as usize)
            } else if let Some(text) = root.as_str() {
                let text = text.trim();
                text.parse::<usize>()
                    .ok()
                    .or_else(|| sandbox::parse_root_prefix(text))
            } else {
                None
            };
            match parsed {
                Some(n) => {
                    if let Some(existing) = selector {
                        if existing != n {
                            return Err("conflicting 'project' and 'root' arguments".to_string());
                        }
                    }
                    selector = Some(n);
                }
                None => {
                    return Err("'root' must be an index like 1 or a name like 'root1'".to_string())
                }
            }
        }
        Ok(selector)
    }

    /// The project a tool call belongs to (for audit + approvals + threads).
    pub fn project_for_args(&self, args: &Value) -> Result<Project, String> {
        let enabled = self.enabled_projects();
        if enabled.is_empty() {
            return Err("no enabled project: add/enable one in the Wasla UI".to_string());
        }
        if let Some(idx) = self.selector_for_args(args)? {
            return enabled
                .get(idx)
                .cloned()
                .ok_or_else(|| format!("root{idx} does not exist"));
        }
        // rootN/ prefix on path/cwd also selects the project.
        for key in ["path", "cwd"] {
            if let Some(text) = args.get(key).and_then(|v| v.as_str()) {
                let first = text.replace('\\', "/");
                if let Some(first) = first.split('/').next() {
                    if let Some(idx) = sandbox::parse_root_prefix(first) {
                        if enabled.len() > 1 {
                            if let Some(p) = enabled.get(idx) {
                                return Ok(p.clone());
                            }
                        }
                    }
                }
            }
        }
        Ok(enabled[0].clone())
    }

    pub fn add_project(&self, name: &str, root: &str) -> Result<Project, String> {
        let name = name.trim();
        let root = root.trim();
        if name.is_empty() {
            return Err("project name is empty".to_string());
        }
        let root_path = PathBuf::from(root);
        let canonical = root_path
            .canonicalize()
            .map_err(|e| format!("folder '{root}' cannot be opened: {e}"))?;
        if !canonical.is_dir() {
            return Err(format!("'{root}' is not a folder"));
        }
        let mut projects = self.projects.lock().unwrap_or_else(|p| p.into_inner());
        let clean_root = sandbox::display_path(&canonical);
        if projects
            .iter()
            .any(|p| sandbox::clean_path_str(&p.root) == clean_root && !p.adhoc)
        {
            return Err("a project with this folder already exists".to_string());
        }
        let project = Project {
            id: self.config.new_project_id(name, &projects),
            name: name.to_string(),
            root: clean_root,
            created: util::now_iso8601(),
            enabled: true,
            adhoc: false,
        };
        projects.push(project.clone());
        self.config.save_projects(&projects)?;
        Ok(project)
    }

    pub fn remove_project(&self, id: &str) -> Result<(), String> {
        let mut projects = self.projects.lock().unwrap_or_else(|p| p.into_inner());
        let before = projects.len();
        projects.retain(|p| p.id != id);
        if projects.len() == before {
            return Err(format!("project '{id}' not found"));
        }
        // Files and the thread are kept; only the registry entry goes.
        self.config.save_projects(&projects)
    }

    pub fn set_project_enabled(&self, id: &str, enabled: bool) -> Result<(), String> {
        let mut projects = self.projects.lock().unwrap_or_else(|p| p.into_inner());
        let project = projects
            .iter_mut()
            .find(|p| p.id == id)
            .ok_or_else(|| format!("project '{id}' not found"))?;
        project.enabled = enabled;
        self.config.save_projects(&projects)
    }

    pub fn status_json(&self) -> Value {
        let all = self.all_projects();
        let today = util::now_iso8601();
        let today = &today[..10];
        let mut audit_today = audit::count_on_date(&self.config.dir.join("audit.log"), today);
        for project in &all {
            audit_today += audit::count_on_date(
                &PathBuf::from(&project.root)
                    .join(".wasla")
                    .join("audit.log"),
                today,
            );
        }
        json!({
            "name": "wasla",
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "port": self.port,
            "uptime_secs": self.started.elapsed().as_secs(),
            "projects_total": all.len(),
            "projects_enabled": all.iter().filter(|p| p.enabled).count(),
            "pending_approvals": self.approvals.pending_count(),
            "audit_today": audit_today,
            "approval_gate": !self.no_approval,
            "allow_shell": self.allow_shell,
            "allow_secrets": self.allow_secrets,
            "allowed_programs": runner::effective_allowlist(&self.extra_programs),
            "tailscale_serve_command": format!(
                "tailscale serve --bg --https=443 http://127.0.0.1:{}", self.port
            ),
            "config_dir": sandbox::display_path(&self.config.dir),
        })
    }

    /// Rotate the MCP bearer token. The old one stops working immediately.
    pub fn regenerate_mcp_token(&self) -> Result<String, String> {
        let Some(path) = &self.token_file else {
            return Err(
                "the MCP token comes from WASLA_TOKEN; change it there and restart".to_string(),
            );
        };
        let token = generate_token()?;
        fs::write(path, format!("{token}\n"))
            .map_err(|e| format!("cannot write token file: {e}"))?;
        if let Ok(mut current) = self.mcp_token.lock() {
            *current = token.clone();
        }
        Ok(token)
    }

    /// Audit into the project's own `<root>/.wasla/audit.log`
    /// (or the config dir when no project is involved). Never logs file
    /// contents, shell command lines, or tokens.
    pub fn audit_for(
        &self,
        project_id: Option<&str>,
        tool: &str,
        target: &str,
        ok: bool,
        secret_access: bool,
        error: Option<&str>,
    ) {
        let file = match project_id.and_then(|id| self.project_by_id(id)) {
            Some(project) => PathBuf::from(&project.root)
                .join(".wasla")
                .join("audit.log"),
            None => self.config.dir.join("audit.log"),
        };
        let _guard = self.audit_lock.lock().unwrap_or_else(|p| p.into_inner());
        audit::append(&file, tool, target, ok, secret_access, error);
    }

    pub fn audit_global(&self, tool: &str, target: &str, ok: bool, error: Option<&str>) {
        self.audit_for(None, tool, target, ok, false, error);
    }
}

/// Everything needed to start the bridge server. The CLI fills this
/// from flags; the desktop app fills it with defaults plus a per-launch
/// bootstrap secret for auto-login.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub roots: Vec<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub port: u16,
    pub token_file: Option<PathBuf>,
    pub allow_shell: bool,
    pub allow_secrets: bool,
    pub no_approval: bool,
    pub extra_programs: Vec<String>,
    /// Per-launch desktop auto-login secret (see AppState). CLI: None.
    pub desktop_bootstrap: Option<String>,
    /// Read approve/deny/pending from stdin (CLI console). Desktop: false,
    /// approvals happen in the app window.
    pub console_approvals: bool,
    /// Print the startup banner (CLI). Desktop has no console: false.
    pub banner: bool,
    /// If the port is busy, try the next few ports (desktop, so a second
    /// copy or a running CLI does not stop the app opening). CLI: false,
    /// a busy port is an error the user should see.
    pub port_fallback: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            config_dir: None,
            port: DEFAULT_PORT,
            token_file: None,
            allow_shell: false,
            allow_secrets: false,
            no_approval: false,
            extra_programs: Vec::new(),
            desktop_bootstrap: None,
            console_approvals: true,
            banner: true,
            port_fallback: false,
        }
    }
}

fn print_help() {
    println!(
        r#"Wasla {version} — local MCP bridge for Muse

USAGE:
    wasla --root <folder> [--root <folder> ...] [options]

OPTIONS:
    --root <folder>        Allowed project folder. Repeat for multiple
                           projects (paths then use root0/, root1/, ...
                           prefixes, or the 'project' argument). Optional
                           if projects already exist in the Wasla UI.
                           Or set WASLA_ROOT (';'-separated).
    --config-dir <folder>  Where projects/threads/admin token live.
                           Default: %APPDATA%\wasla (Windows) or
                           ~/.config/wasla (Unix).
    --port <port>          Local port to listen on (default {DEFAULT_PORT}).
                           Always binds 127.0.0.1 only.
    --token-file <file>    Read the bearer token from this file (created with
                           a fresh random token if it does not exist).
                           Default: WASLA_TOKEN env var, else
                           wasla.token next to the executable.
    --allow-programs <a,b> Extend the run_command allowlist with extra bare
                           program names, e.g. --allow-programs python,code
    --allow-shell          ALSO enable the run_shell tool (PowerShell on
                           Windows, sh on Unix). Full command execution for
                           anyone holding the token. Off by default.
    --allow-secrets        Allow reading/writing secret files (.env, *.pem,
                           keys, .ssh/). Off by default (secrets are
                           off-limits); every secret access is audit-logged.
    --no-approval          Disable the approval gate for important actions
                           (deletes, shell, installs, git commit/push,
                           sensitive config). Off by default: those actions
                           wait for `approve <id>` in this console.
    -h, --help             Show this help.
    -V, --version          Show version.

EXAMPLE (Windows PowerShell):
    .\wasla.exe --root E:\play --port {DEFAULT_PORT}
    tailscale serve --bg --https=443 http://127.0.0.1:{DEFAULT_PORT}

Then give Muse the https://<machine>.<tailnet>.ts.net/mcp URL and the token.
"#,
        version = env!("CARGO_PKG_VERSION")
    );
}

fn parse_args() -> Result<Option<ServerConfig>, String> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut config_dir: Option<PathBuf> = None;
    let mut port: u16 = std::env::var("WASLA_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let mut token_file: Option<PathBuf> = None;
    let mut allow_shell = false;
    let mut allow_secrets = false;
    let mut no_approval = false;
    let mut extra_programs: Vec<String> = Vec::new();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let mut take_value = |name: &str| -> Result<String, String> {
            // Support --flag value and --flag=value.
            if let Some(eq) = arg.find('=') {
                return Ok(arg[eq + 1..].to_string());
            }
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        let flag = arg.split('=').next().unwrap_or(arg);
        match flag {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("wasla {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--root" => roots.push(PathBuf::from(take_value("--root")?)),
            "--config-dir" => config_dir = Some(PathBuf::from(take_value("--config-dir")?)),
            "--port" => {
                let v = take_value("--port")?;
                port = v
                    .parse()
                    .map_err(|_| format!("--port must be a number, got '{v}'"))?;
            }
            "--token-file" => token_file = Some(PathBuf::from(take_value("--token-file")?)),
            "--allow-programs" => {
                let v = take_value("--allow-programs")?;
                for name in v.split(',') {
                    if !name.trim().is_empty() {
                        extra_programs.push(runner::validate_program_name(name)?);
                    }
                }
            }
            "--allow-shell" => allow_shell = true,
            "--allow-secrets" => allow_secrets = true,
            "--no-approval" => no_approval = true,
            other => {
                return Err(format!(
                    "unknown argument '{other}'. Run with --help for usage."
                ))
            }
        }
        i += 1;
    }

    if roots.is_empty() {
        if let Ok(env_root) = std::env::var("WASLA_ROOT") {
            for part in env_root.split(';') {
                let part = part.trim();
                if !part.is_empty() {
                    roots.push(PathBuf::from(part));
                }
            }
        }
    }
    // No --root is fine: projects may already exist in the config dir,
    // or Ahmed adds the first one in the Wasla UI.

    Ok(Some(ServerConfig {
        roots,
        config_dir,
        port,
        token_file,
        allow_shell,
        allow_secrets,
        no_approval,
        extra_programs,
        ..ServerConfig::default()
    }))
}

enum TokenSource {
    Env,
    File(PathBuf),
    Generated(PathBuf),
}

/// Resolve the bearer token: env var > --token-file > wasla.token in
/// the config folder > legacy wasla.token next to the exe. New tokens
/// are created in the config folder so the desktop app (installed in
/// Program Files, not writable) and the CLI share one stable token —
/// Muse's saved credential keeps working whichever front-end runs.
fn resolve_token(
    token_file: Option<PathBuf>,
    config_dir: &std::path::Path,
) -> Result<(String, TokenSource, Option<PathBuf>), String> {
    if let Ok(t) = std::env::var("WASLA_TOKEN") {
        let t = t.trim().to_string();
        if t.len() < 16 {
            return Err("WASLA_TOKEN is too short (use at least 16 characters)".to_string());
        }
        return Ok((t, TokenSource::Env, None));
    }
    let path = match token_file {
        Some(p) => p,
        None => {
            let in_config = config_dir.join("wasla.token");
            let legacy = std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(|d| d.join("wasla.token")));
            if in_config.exists() {
                in_config
            } else if let Some(legacy) = legacy.filter(|p| p.exists()) {
                legacy
            } else {
                in_config
            }
        }
    };
    if path.exists() {
        let t = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read token file '{}': {e}", path.display()))?
            .trim()
            .to_string();
        if t.len() < 16 {
            return Err(format!(
                "token in '{}' is too short (use at least 16 characters)",
                path.display()
            ));
        }
        return Ok((t, TokenSource::File(path.clone()), Some(path)));
    }
    let token = generate_token()?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    fs::write(&path, format!("{token}\n"))
        .map_err(|e| format!("cannot write token file '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    Ok((token, TokenSource::Generated(path.clone()), Some(path)))
}

fn check_auth(state: &AppState, headers: &HeaderMap) -> bool {
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            if scheme.eq_ignore_ascii_case("bearer") {
                Some(rest.trim())
            } else {
                None
            }
        });
    match presented {
        Some(t) => {
            let current = state
                .mcp_token
                .lock()
                .map(|token| token.clone())
                .unwrap_or_default();
            constant_time_eq(t.as_bytes(), current.as_bytes())
        }
        None => false,
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        "unauthorized: missing or wrong bearer token",
    )
        .into_response()
}

fn json_rpc_result(id: Value, result: Value) -> Response {
    axum::Json(json!({"jsonrpc": "2.0", "id": id, "result": result})).into_response()
}

fn json_rpc_error(id: Value, code: i64, message: &str) -> Response {
    axum::Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message}
    }))
    .into_response()
}

async fn healthz() -> Response {
    (StatusCode::OK, "ok").into_response()
}

async fn mcp_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if !check_auth(&state, &headers) {
        return unauthorized();
    }
    // Stateless server: no server-initiated SSE stream.
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        "this MCP server is stateless; use POST",
    )
        .into_response()
}

async fn mcp_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if !check_auth(&state, &headers) {
        state.audit_global("auth", "/mcp", false, Some("missing or wrong bearer token"));
        return unauthorized();
    }

    let msg: Value = match serde_json::from_str(&body) {
        Ok(v) => v,
        Err(e) => return json_rpc_error(Value::Null, -32700, &format!("parse error: {e}")),
    };
    if msg.is_array() {
        return json_rpc_error(
            Value::Null,
            -32600,
            "batch requests are not supported (MCP 2025-06-18 removed batching)",
        );
    }
    let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let id = msg.get("id").cloned();

    // Notifications and client responses have no id -> 202, empty body.
    let Some(id) = id else {
        return StatusCode::ACCEPTED.into_response();
    };

    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_PROTOCOL);
            let negotiated = if SUPPORTED_PROTOCOLS.contains(&requested) {
                requested
            } else {
                DEFAULT_PROTOCOL
            };
            state.audit_global("initialize", negotiated, true, None);
            json_rpc_result(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {"tools": {"listChanged": false}},
                    "serverInfo": {
                        "name": "wasla",
                        "title": "Wasla",
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "instructions": "Paths are relative to the allowed root folder(s); call bridge_info to see them. With multiple roots, prefix paths with root0/, root1/, ... or pass the 'root' argument. Secret files are denied unless the owner started the bridge with --allow-secrets. Commands are allowlisted and shell-free unless --allow-shell was given."
                }),
            )
        }
        "ping" => json_rpc_result(id, json!({})),
        "tools/list" => json_rpc_result(id, json!({"tools": tools::tool_definitions(&state)})),
        "tools/call" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !tools::is_known_tool(name) {
                state.audit_global(name, "?", false, Some("unknown tool"));
                return json_rpc_error(id, -32602, &format!("unknown tool '{name}'"));
            }
            let target = tools::audit_target(name, &arguments);
            let secret = tools::is_secret_target(name, &arguments);
            let project_id = state.project_for_args(&arguments).ok().map(|p| p.id);

            // run_shell does not exist unless --allow-shell was given;
            // reject before the approval gate so no pending request is made.
            if name == "run_shell" && !state.allow_shell {
                let e = "run_shell is disabled: the bridge was not started with --allow-shell";
                state.audit_for(project_id.as_deref(), name, &target, false, secret, Some(e));
                return json_rpc_result(
                    id,
                    json!({
                        "content": [{"type": "text", "text": e}],
                        "isError": true
                    }),
                );
            }

            // Approval gate: important actions do not execute until Ahmed
            // approves them in this console (see approval.rs).
            let mut arguments = arguments;
            let approval_id = arguments
                .as_object_mut()
                .and_then(|o| o.remove("approval_id"))
                .and_then(|v| v.as_str().map(|s| s.to_string()));
            if !state.no_approval {
                if let Some(summary) = approval::approval_required(name, &arguments) {
                    let hash = approval::args_hash(name, &arguments);
                    match approval_id {
                        None => {
                            let req = state.approvals.create(
                                name,
                                summary.clone(),
                                hash,
                                project_id.clone(),
                            );
                            state.audit_for(
                                project_id.as_deref(),
                                "approval_request",
                                &format!("{name}:{}", req.id),
                                true,
                                secret,
                                None,
                            );
                            println!();
                            println!(
                                "  ============================================================"
                            );
                            println!("  APPROVAL NEEDED  [{}]", req.id);
                            println!("  Muse wants to: {summary}");
                            println!("  This has NOT run yet. To allow it, type:");
                            println!("      approve {}", req.id);
                            println!("  To refuse, type:");
                            println!("      deny {}", req.id);
                            println!("  (expires in 10 minutes; 'pending' lists requests)");
                            println!(
                                "  ============================================================"
                            );
                            let _ = std::io::stdout().flush();
                            let value = json!({
                                "status": "approval_required",
                                "executed": false,
                                "approval_id": req.id,
                                "tool": name,
                                "summary": summary,
                                "expires_in_secs": req.expires_in_secs(),
                                "instructions": "This action did NOT execute. Ask Ahmed to type 'approve <id>' in the wasla console window (or 'deny <id>'). Then retry the IDENTICAL call with approval_id set to this id."
                            });
                            return json_rpc_result(
                                id,
                                json!({
                                    "content": [{"type": "text", "text": serde_json::to_string_pretty(&value).unwrap()}],
                                    "structuredContent": value,
                                    "isError": false
                                }),
                            );
                        }
                        Some(aid) => match state.approvals.consume(&aid, name, &hash) {
                            Ok(_) => {
                                state.audit_for(
                                    project_id.as_deref(),
                                    "approval_execute",
                                    &format!("{name}:{aid}"),
                                    true,
                                    secret,
                                    None,
                                );
                                println!("  [{}] approved action executing: {summary}", aid);
                                let _ = std::io::stdout().flush();
                            }
                            Err(e) => {
                                state.audit_for(
                                    project_id.as_deref(),
                                    "approval_rejected",
                                    &format!("{name}:{aid}"),
                                    false,
                                    secret,
                                    Some(&e),
                                );
                                return json_rpc_result(
                                    id,
                                    json!({
                                        "content": [{"type": "text", "text": e}],
                                        "structuredContent": {"status": "approval_rejected", "executed": false},
                                        "isError": true
                                    }),
                                );
                            }
                        },
                    }
                }
            }

            match tools::call_tool(&state, name, &arguments).await {
                Ok(value) => {
                    state.audit_for(project_id.as_deref(), name, &target, true, secret, None);
                    let text =
                        serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                    json_rpc_result(
                        id,
                        json!({
                            "content": [{"type": "text", "text": text}],
                            "structuredContent": value,
                            "isError": false
                        }),
                    )
                }
                Err(e) => {
                    state.audit_for(
                        project_id.as_deref(),
                        name,
                        &target,
                        false,
                        secret,
                        Some(&e),
                    );
                    json_rpc_result(
                        id,
                        json!({
                            "content": [{"type": "text", "text": e}],
                            "isError": true
                        }),
                    )
                }
            }
        }
        _ => json_rpc_error(id, -32601, &format!("method not found: {method}")),
    }
}

fn print_banner(state: &AppState, token_source: &TokenSource, admin_generated: bool) {
    println!();
    println!("  Wasla {}", env!("CARGO_PKG_VERSION"));
    println!("  ----------------------------------------");
    let projects = state.all_projects();
    if projects.is_empty() {
        println!("  Projects: none yet — add your first project in the UI.");
    } else {
        for project in &projects {
            println!(
                "  Project [{}] {} — {}{}",
                project.id,
                project.name,
                project.root,
                if project.enabled { "" } else { " (disabled)" }
            );
        }
    }
    println!(
        "  UI:    http://127.0.0.1:{}/   <- open this in your browser",
        state.port
    );
    println!(
        "  MCP:   http://127.0.0.1:{}/mcp  (localhost only)",
        state.port
    );
    println!(
        "  Programs: {}",
        runner::effective_allowlist(&state.extra_programs).join(", ")
    );
    match token_source {
        TokenSource::Env => println!("  MCP token: from WASLA_TOKEN environment variable"),
        TokenSource::File(p) => println!("  MCP token: from {}", p.display()),
        TokenSource::Generated(p) => {
            println!();
            println!("  *** A NEW MCP TOKEN WAS GENERATED (shown only this once) ***");
            println!(
                "  MCP token: {}",
                state
                    .mcp_token
                    .lock()
                    .map(|t| t.clone())
                    .unwrap_or_default()
            );
            println!("  Saved to: {}", p.display());
            println!("  Give this token to Muse; keep it secret like a password.");
        }
    }
    if admin_generated {
        println!();
        println!("  *** A NEW ADMIN TOKEN WAS GENERATED (shown only this once) ***");
        println!(
            "  Admin token (for the Wasla UI login): {}",
            state.admin_token
        );
        println!(
            "  Saved to: {}",
            state.config.dir.join("admin.token").display()
        );
        println!("  This is NOT the MCP token; neither one grants the other's access.");
    }
    if state.no_approval {
        println!();
        println!("  ============================================================");
        println!("  WARNING: --no-approval is ON. Important actions (deletes,");
        println!("  shell, installs, git commit/push, sensitive config) will");
        println!("  run WITHOUT asking you first.");
        println!("  ============================================================");
    } else {
        println!("  Approval: ON — deletes, shell, installs, git commit/push");
        println!("            and sensitive config wait for your approval");
        println!("            in the Wasla UI or by typing 'approve <id>' here.");
    }
    if state.allow_shell {
        println!();
        println!("  ============================================================");
        println!("  WARNING: --allow-shell is ON. The run_shell tool gives");
        println!("  anyone holding the MCP token FULL shell access as your");
        println!("  user (PowerShell / sh), far beyond the project folders.");
        println!("  Every shell command still needs your approval first.");
        println!("  ============================================================");
    }
    if state.allow_secrets {
        println!();
        println!("  ============================================================");
        println!("  WARNING: --allow-secrets is ON. Secret files (.env, keys,");
        println!("  .ssh/) inside the projects CAN be read and written by the");
        println!("  token holder. Every such access is audit-logged.");
        println!("  ============================================================");
    }
    println!();
    println!("  Next step — expose the MCP endpoint to your tailnet over HTTPS:");
    println!();
    println!(
        "      tailscale serve --bg --https=443 http://127.0.0.1:{}",
        state.port
    );
    println!();
    println!("  Then give Muse this MCP URL (your machine/tailnet names):");
    println!("      https://<machine>.<tailnet>.ts.net/mcp");
    println!("  with header:  Authorization: Bearer <MCP token>");
    println!();
    println!("  Stop: Ctrl+C here, and:  tailscale serve --https=443 off");
    println!();
}

/// A running bridge server. Dropping or shutting down stops it.
pub struct RunningServer {
    pub port: u16,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RunningServer {
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// CLI entry point: parse flags, run until Ctrl+C.
pub fn cli_main() {
    let config = match parse_args() {
        Ok(Some(c)) => c,
        Ok(None) => return,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    runtime.block_on(async move {
        let server = match start_server(config).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        };
        let _ = tokio::signal::ctrl_c().await;
        println!("\nShutting down wasla. (Tailscale Serve config is unchanged; run 'tailscale serve --https=443 off' to remove it.)");
        server.shutdown().await;
    });
}

/// Start the bridge server in-process. Used by the CLI and by the
/// Tauri desktop app, which shows the UI in its own window.
pub async fn start_server(mut config: ServerConfig) -> Result<RunningServer, String> {
    let config_store = ConfigStore::new(config::config_dir(config.config_dir.take()))?;
    // Registry projects first, then ad-hoc CLI --root projects.
    let mut projects = config_store.load_projects();
    for root in &config.roots {
        let canonical = match root.canonicalize() {
            Ok(c) if c.is_dir() => c,
            _ => {
                return Err(format!(
                    "root folder '{}' cannot be opened",
                    sandbox::display_path(root)
                ))
            }
        };
        let display = sandbox::display_path(&canonical);
        if projects
            .iter()
            .any(|p| sandbox::clean_path_str(&p.root) == display)
        {
            continue;
        }
        let name = canonical
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| display.clone());
        let id = config_store.new_project_id(&name, &projects);
        projects.push(Project {
            id,
            name,
            root: display,
            created: util::now_iso8601(),
            enabled: true,
            adhoc: true,
        });
    }
    let (admin_token, admin_generated) = config_store.admin_token()?;
    let (token, token_source, token_file) =
        resolve_token(config.token_file.take(), &config_store.dir)?;

    // Bind first so the actual port is known before state is built
    // (desktop port fallback may move it).
    let mut listener = None;
    let mut last_err = None;
    let attempts: u16 = if config.port_fallback { 11 } else { 1 };
    for offset in 0..attempts {
        let port = config.port.saturating_add(offset);
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => {
                config.port = port;
                listener = Some(l);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let listener = listener.ok_or_else(|| {
        format!(
            "cannot listen on 127.0.0.1:{}: {}\nIs another wasla already running? Try --port {}",
            config.port,
            last_err.map(|e| e.to_string()).unwrap_or_default(),
            config.port + 1
        )
    })?;

    let state = Arc::new(AppState {
        config: config_store,
        projects: Mutex::new(projects),
        allow_secrets: config.allow_secrets,
        mcp_token: Mutex::new(token),
        token_file,
        admin_token,
        admin_sessions: Mutex::new(HashSet::new()),
        desktop_bootstrap: config.desktop_bootstrap.take(),
        port: config.port,
        started: Instant::now(),
        allow_shell: config.allow_shell,
        no_approval: config.no_approval,
        approvals: approval::ApprovalStore::new(),
        extra_programs: std::mem::take(&mut config.extra_programs),
        audit_lock: Mutex::new(()),
    });
    state.audit_global("startup", "-", true, None);

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/mcp", post(mcp_post).get(mcp_get).delete(mcp_get))
        // Wasla UI (admin cookie) — separate trust domain from /mcp.
        .route("/", get(ui::index))
        .route("/ui/login", get(ui::login_page).post(ui::login))
        .route("/ui/bootstrap", post(ui::bootstrap))
        .route("/ui/logout", post(ui::logout))
        .route("/api/status", get(ui::api_status))
        .route(
            "/api/projects",
            get(ui::api_projects).post(ui::api_add_project),
        )
        .route(
            "/api/projects/{id}",
            axum::routing::delete(ui::api_remove_project),
        )
        .route("/api/projects/{id}/toggle", post(ui::api_toggle_project))
        .route("/api/projects/{id}/tree", get(ui::api_tree))
        .route("/api/projects/{id}/file", get(ui::api_file))
        .route("/api/projects/{id}/git/status", get(ui::api_git_status))
        .route("/api/projects/{id}/git/diff", get(ui::api_git_diff))
        .route("/api/projects/{id}/activity", get(ui::api_activity))
        .route("/api/approvals", get(ui::api_approvals))
        .route("/api/approvals/{id}/approve", post(ui::api_approve))
        .route("/api/approvals/{id}/deny", post(ui::api_deny))
        .route("/api/token/regenerate", post(ui::api_regenerate_token))
        .route("/api/token/copy", post(ui::api_copy_token))
        .route("/ui/api/browse", get(ui::api_browse))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024))
        .with_state(state.clone());

    if config.banner {
        print_banner(&state, &token_source, admin_generated);
    }
    if config.console_approvals {
        spawn_console_thread(state.clone());
    }

    let port = config.port;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let serve = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        });
        if let Err(e) = serve.await {
            eprintln!("server error: {e}");
        }
    });
    Ok(RunningServer {
        port,
        shutdown: Some(shutdown_tx),
        task: Some(task),
    })
}

/// Reads `approve <id>` / `deny <id>` / `pending` from the bridge console.
/// This is how Ahmed personally authorizes important actions; there is no
/// network path to approve — only someone at this keyboard can.
fn spawn_console_thread(state: Arc<AppState>) {
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let line = match line {
                Ok(l) => l,
                Err(_) => break,
            };
            let mut parts = line.split_whitespace();
            let cmd = parts.next().unwrap_or("").to_ascii_lowercase();
            let arg = parts.next().unwrap_or("").to_ascii_lowercase();
            match cmd.as_str() {
                "" => {}
                "approve" | "deny" => {
                    if arg.is_empty() {
                        println!("  usage: {cmd} <id>   (example: {cmd} a1)");
                        continue;
                    }
                    let result = if cmd == "approve" {
                        state.approvals.approve(&arg)
                    } else {
                        state.approvals.deny(&arg)
                    };
                    match result {
                        Ok(req) => {
                            state.audit_for(
                                req.project_id.as_deref(),
                                if cmd == "approve" {
                                    "approval_approved"
                                } else {
                                    "approval_denied"
                                },
                                &format!("{}:{}", req.tool, req.id),
                                true,
                                false,
                                None,
                            );
                            if cmd == "approve" {
                                println!(
                                    "  [{}] APPROVED: {} — Muse can now retry it.",
                                    req.id, req.summary
                                );
                            } else {
                                println!(
                                    "  [{}] DENIED: {} — it will not run.",
                                    req.id, req.summary
                                );
                            }
                        }
                        Err(e) => println!("  {e}"),
                    }
                }
                "pending" | "approvals" => {
                    let list = state.approvals.list_pending();
                    if list.is_empty() {
                        println!("  No pending approval requests.");
                    } else {
                        for req in list {
                            println!(
                                "  [{}] {} (expires in {}s) — approve {} / deny {}",
                                req.id,
                                req.summary,
                                req.expires_in_secs(),
                                req.id,
                                req.id
                            );
                        }
                    }
                }
                "help" => {
                    println!("  Console commands: approve <id> | deny <id> | pending | help");
                    println!("  Stop the bridge with Ctrl+C.");
                }
                other => {
                    println!("  Unknown console command '{other}'. Try: approve <id>, deny <id>, pending, help");
                }
            }
            let _ = std::io::stdout().flush();
        }
        // stdin closed (e.g. running as a service): approvals simply cannot
        // be granted until the bridge is run in a console again.
    });
}
