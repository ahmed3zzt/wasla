//! Command execution.
//!
//! Default policy: an allowlist of dev programs, spawned directly with an
//! argument list — no shell is ever involved, so shell metacharacters in
//! arguments are inert text. `--allow-programs a,b` extends the allowlist.
//! `--allow-shell` (off by default) additionally enables `run_shell`, which
//! runs a real shell (PowerShell on Windows, `sh -c` on Unix) — that is
//! full command execution for anyone holding the token, by explicit opt-in.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::sandbox::Sandbox;
use crate::util::truncate_bytes;

pub const ALLOWED_PROGRAMS: [&str; 8] =
    ["bun", "bunx", "git", "cargo", "rustc", "node", "npm", "npx"];

pub const MAX_OUTPUT_BYTES: usize = 100 * 1024;
pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
pub const MAX_TIMEOUT_SECS: u64 = 600;

pub struct RunResult {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub timed_out: bool,
    pub duration_ms: u128,
}

/// Effective allowlist = built-in defaults + `--allow-programs` extras.
pub fn effective_allowlist(extra: &[String]) -> Vec<String> {
    let mut list: Vec<String> = ALLOWED_PROGRAMS.iter().map(|s| s.to_string()).collect();
    for e in extra {
        let e = e.trim().to_ascii_lowercase();
        if !e.is_empty() && !list.contains(&e) {
            list.push(e);
        }
    }
    list
}

/// Validate a `--allow-programs` entry: bare program names only.
pub fn validate_program_name(name: &str) -> Result<String, String> {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty()
        || !n
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
    {
        return Err(format!(
            "invalid program name '{name}' in --allow-programs (bare names only, no paths)"
        ));
    }
    Ok(n)
}

/// Validate the requested program against the allowlist and resolve it to
/// an executable on PATH. Paths are rejected: only bare names, so a
/// same-named script inside a root can never shadow the real tool.
///
/// Windows note: `bun`, `node`, `git`, `cargo`, `rustc` ship real `.exe`
/// files and are preferred. `npm`/`npx`/`bunx` often exist only as `.cmd`
/// shims; those are accepted as a fallback. Rust's std library (>= 1.77.2)
/// escapes arguments correctly when spawning `.cmd`/`.bat` files, so this
/// does not reintroduce shell injection.
pub fn resolve_program(program: &str, extra: &[String]) -> Result<(String, PathBuf), String> {
    let raw = program.trim();
    if raw.is_empty() || raw.contains('/') || raw.contains('\\') || raw.contains(':') {
        return Err(format!(
            "program must be a bare allowlisted name (no paths): '{program}'"
        ));
    }
    let lower = raw.to_ascii_lowercase();
    let base = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower)
        .to_string();
    let allowed = effective_allowlist(extra);
    if !allowed.contains(&base) {
        return Err(format!(
            "program '{raw}' is not allowlisted. Allowed: {}. \
             (Extend with --allow-programs, or enable --allow-shell, at bridge startup.)",
            allowed.join(", ")
        ));
    }
    let exe = find_on_path(&base).ok_or_else(|| {
        format!("allowlisted program '{base}' was not found on PATH on this machine")
    })?;
    Ok((base, exe))
}

fn find_on_path(base: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_var).collect();

    #[cfg(windows)]
    let candidates: Vec<String> = vec![
        format!("{base}.exe"),
        format!("{base}.cmd"),
        format!("{base}.bat"),
    ];
    #[cfg(not(windows))]
    let candidates: Vec<String> = vec![base.to_string()];

    for cand in &candidates {
        for dir in &dirs {
            let full = dir.join(cand);
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

/// Run an allowlisted program. `cwd_abs` must already be sandbox-resolved.
pub async fn run_command(
    sandbox: &Sandbox,
    program: &str,
    args: &[String],
    cwd_abs: &Path,
    timeout_secs: Option<u64>,
    extra_programs: &[String],
) -> Result<RunResult, String> {
    let (name, exe) = resolve_program(program, extra_programs)?;
    spawn_and_collect(sandbox, &name, &exe, args, cwd_abs, timeout_secs).await
}

/// Run a shell command line. Only reachable when `--allow-shell` is on;
/// the caller (tools layer) enforces that.
pub async fn run_shell(
    sandbox: &Sandbox,
    command: &str,
    cwd_abs: &Path,
    timeout_secs: Option<u64>,
) -> Result<RunResult, String> {
    if command.trim().is_empty() {
        return Err("command must not be empty".to_string());
    }
    #[cfg(windows)]
    let (name, exe, args) = {
        // Prefer the in-box Windows PowerShell by absolute path.
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let ps = PathBuf::from(sysroot).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let exe = if ps.is_file() {
            ps
        } else {
            find_on_path("powershell")
                .ok_or_else(|| "powershell.exe was not found on this machine".to_string())?
        };
        (
            "powershell".to_string(),
            exe,
            vec![
                "-NoProfile".to_string(),
                "-NonInteractive".to_string(),
                "-Command".to_string(),
                command.to_string(),
            ],
        )
    };
    #[cfg(not(windows))]
    let (name, exe, args) = (
        "sh".to_string(),
        PathBuf::from("/bin/sh"),
        vec!["-c".to_string(), command.to_string()],
    );
    spawn_and_collect(sandbox, &name, &exe, &args, cwd_abs, timeout_secs).await
}

/// Run an already-resolved executable (used for the git convenience tools).
pub async fn run_resolved(
    sandbox: &Sandbox,
    name: &str,
    exe: &Path,
    args: &[String],
    cwd_abs: &Path,
    timeout_secs: Option<u64>,
) -> Result<RunResult, String> {
    spawn_and_collect(sandbox, name, exe, args, cwd_abs, timeout_secs).await
}

async fn spawn_and_collect(
    sandbox: &Sandbox,
    name: &str,
    exe: &Path,
    args: &[String],
    cwd_abs: &Path,
    timeout_secs: Option<u64>,
) -> Result<RunResult, String> {
    if !cwd_abs.is_dir() {
        return Err("cwd is not a folder inside a root".to_string());
    }
    let timeout = timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, MAX_TIMEOUT_SECS);

    let started = std::time::Instant::now();
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .current_dir(cwd_abs)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // Never leak the bridge token (or git credential prompts) to children.
        .env_remove("WASLA_TOKEN")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("PAGER", "cat")
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to start '{name}': {e}"))?;
    let mut out_pipe = child.stdout.take().expect("stdout piped");
    let mut err_pipe = child.stderr.take().expect("stderr piped");

    let collect = async {
        let mut out = Vec::new();
        let mut err = Vec::new();
        // Read both pipes concurrently so a chatty child cannot deadlock.
        let (r1, r2) = tokio::join!(
            out_pipe.read_to_end(&mut out),
            err_pipe.read_to_end(&mut err)
        );
        let _ = (r1, r2);
        let status = child.wait().await;
        (out, err, status)
    };

    let (out_bytes, err_bytes, status, timed_out) =
        match tokio::time::timeout(Duration::from_secs(timeout), collect).await {
            Ok((out, err, status)) => (out, err, status.ok(), false),
            Err(_) => {
                // `collect` was dropped, which drops the child; kill_on_drop
                // terminates it. (Grandchildren of a shell may survive —
                // documented Phase 1 limitation.)
                (Vec::new(), Vec::new(), None, true)
            }
        };

    let stdout_full = String::from_utf8_lossy(&out_bytes).to_string();
    let stderr_full = String::from_utf8_lossy(&err_bytes).to_string();
    let half = MAX_OUTPUT_BYTES / 2;
    let (stdout, stdout_truncated) = truncate_bytes(&stdout_full, half);
    let (stderr, stderr_truncated) = truncate_bytes(&stderr_full, half);

    Ok(RunResult {
        program: name.to_string(),
        args: args.to_vec(),
        cwd: sandbox.rel_display(cwd_abs),
        exit_code: status.and_then(|s| s.code()),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        timed_out,
        duration_ms: started.elapsed().as_millis(),
    })
}

impl RunResult {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "program": self.program,
            "args": self.args,
            "cwd": self.cwd,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "duration_ms": self.duration_ms,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_enforced() {
        assert!(resolve_program("powershell", &[]).is_err());
        assert!(resolve_program("cmd", &[]).is_err());
        assert!(resolve_program("rm", &[]).is_err());
        assert!(resolve_program("./git", &[]).is_err());
        assert!(resolve_program(r"C:\tools\git.exe", &[]).is_err());
        // Allowlisted but maybe not installed: either resolves or reports
        // "not found on PATH" — never "not allowlisted".
        match resolve_program("git", &[]) {
            Ok((name, _)) => assert_eq!(name, "git"),
            Err(e) => assert!(e.contains("not found on PATH"), "{e}"),
        }
    }

    #[test]
    fn extra_programs_extend_allowlist() {
        let extra = vec!["python".to_string()];
        // No longer rejected for allowlist reasons (may be missing on PATH).
        match resolve_program("python", &extra) {
            Ok((name, _)) => assert_eq!(name, "python"),
            Err(e) => assert!(e.contains("not found on PATH"), "{e}"),
        }
        assert!(validate_program_name("python3.12").is_ok());
        assert!(validate_program_name(r"C:\evil.exe").is_err());
        assert!(validate_program_name("a/b").is_err());
        assert_eq!(effective_allowlist(&extra).last().unwrap(), "python");
    }
}
