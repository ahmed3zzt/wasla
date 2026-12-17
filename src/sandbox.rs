//! Root sandbox: every tool path is relative to one of the allowed root
//! folders. With a single root, paths are plain (`src/App.tsx`). With
//! multiple roots (`--root` repeated), paths are prefixed by root
//! (`root0/src/App.tsx`, `root1/notes.txt`) or selected with the optional
//! `root` argument (index or `"root1"`). Absolute paths, `..`, and
//! symlink/junction escapes are rejected, and secret files are denied
//! unless `--allow-secrets` was explicitly given at startup.

use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

#[derive(Debug, Clone)]
pub struct Resolved {
    pub abs: PathBuf,
    pub root_index: usize,
    /// Path inside its root, forward slashes ("." for the root itself).
    pub rel_in_root: String,
    /// Display path: plain for single-root, `rootN/...` for multi-root.
    pub display: String,
}

#[derive(Debug, Clone)]
pub struct Sandbox {
    /// Canonicalized roots (on Windows these carry the `\\?\` prefix).
    roots: Vec<PathBuf>,
    pub allow_secrets: bool,
}

impl Sandbox {
    pub fn new(roots: &[PathBuf], allow_secrets: bool) -> Result<Self, String> {
        if roots.is_empty() {
            return Err("at least one --root folder is required".to_string());
        }
        let mut canonical = Vec::new();
        for root in roots {
            let c = root
                .canonicalize()
                .map_err(|e| format!("root folder '{}' cannot be opened: {e}", root.display()))?;
            if !c.is_dir() {
                return Err(format!("root '{}' is not a folder", root.display()));
            }
            if !canonical.contains(&c) {
                canonical.push(c);
            }
        }
        Ok(Self {
            roots: canonical,
            allow_secrets,
        })
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    pub fn is_multi(&self) -> bool {
        self.roots.len() > 1
    }

    pub fn root_display(&self, index: usize) -> String {
        display_path(&self.roots[index])
    }

    /// Backups, trash and the audit log live under each project's own root.
    pub fn bridge_dir_for(&self, root_index: usize) -> PathBuf {
        self.roots[root_index].join(".wasla")
    }

    /// Resolve with an optional explicit root selector (from the `root`
    /// tool argument). A `rootN/` path prefix (multi-root only) also
    /// selects the root; if both are given they must agree.
    pub fn resolve(
        &self,
        rel: &str,
        access: Access,
        selector: Option<usize>,
    ) -> Result<Resolved, String> {
        let rel_trimmed = rel.trim();
        let rel = if rel_trimmed.is_empty() {
            "."
        } else {
            rel_trimmed
        };

        // Reject absolute forms explicitly, including Windows forms that a
        // Linux build would otherwise treat as plain names (and vice versa).
        let bytes = rel.as_bytes();
        let windows_drive = bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic();
        if rel.starts_with('/') || rel.starts_with('\\') || windows_drive {
            return Err(format!(
                "absolute paths are not allowed, use a path relative to a root: '{rel}'"
            ));
        }
        for comp in Path::new(rel).components() {
            match comp {
                Component::Normal(_) | Component::CurDir => {}
                _ => return Err(format!("path is not allowed: '{rel}'")),
            }
        }

        // Normalize separators so `a\b` and `a/b` mean the same on both OSes.
        let normalized = rel.replace('\\', "/");
        let mut parts: Vec<String> = Vec::new();
        for part in normalized.split('/') {
            match part {
                "" | "." => {}
                ".." => return Err(format!("path traversal ('..') is not allowed: '{rel}'")),
                other => parts.push(other.to_string()),
            }
        }

        // Root prefix, e.g. root1/src/App.tsx (only when multi-root, so a
        // real folder literally named "root0" still works single-root).
        let mut prefix_index: Option<usize> = None;
        if self.is_multi() {
            if let Some(first) = parts.first() {
                if let Some(idx) = parse_root_prefix(first) {
                    if idx >= self.roots.len() {
                        return Err(format!(
                            "root{idx} does not exist; this bridge has {} root(s): {}",
                            self.roots.len(),
                            self.roots
                                .iter()
                                .enumerate()
                                .map(|(i, r)| format!("root{i}={}", display_path(r)))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ));
                    }
                    prefix_index = Some(idx);
                    parts.remove(0);
                }
            }
        }

        let root_index = match (prefix_index, selector) {
            (Some(a), Some(b)) if a != b => {
                return Err(format!(
                    "conflicting root selection: path prefix says root{a}, 'root' argument says root{b}"
                ))
            }
            (Some(a), _) => a,
            (None, Some(b)) => {
                if b >= self.roots.len() {
                    return Err(format!(
                        "root{b} does not exist; this bridge has {} root(s)",
                        self.roots.len()
                    ));
                }
                b
            }
            (None, None) => 0,
        };
        let root = &self.roots[root_index];

        if let Some(reason) = deny_reason(&parts, access, self.allow_secrets) {
            return Err(reason);
        }

        let mut candidate = root.clone();
        for part in &parts {
            candidate.push(part);
        }

        // Canonicalize the nearest existing ancestor and verify containment
        // in THIS root (so root0 can never reach into root1 via a link).
        let mut ancestor = candidate.clone();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let abs = loop {
            match ancestor.canonicalize() {
                Ok(canon) => {
                    if !canon.starts_with(root) {
                        return Err(format!(
                            "path escapes its allowed root (symlink/junction?): '{rel}'"
                        ));
                    }
                    let mut resolved = canon;
                    for seg in tail.iter().rev() {
                        resolved.push(seg);
                    }
                    break resolved;
                }
                Err(_) => match ancestor.file_name() {
                    Some(name) => {
                        tail.push(name.to_os_string());
                        ancestor.pop();
                    }
                    None => return Err(format!("cannot resolve path: '{rel}'")),
                },
            }
        };

        let rel_in_root = if parts.is_empty() {
            ".".to_string()
        } else {
            parts.join("/")
        };
        let display = if self.is_multi() {
            if rel_in_root == "." {
                format!("root{root_index}")
            } else {
                format!("root{root_index}/{rel_in_root}")
            }
        } else {
            rel_in_root.clone()
        };
        Ok(Resolved {
            abs,
            root_index,
            rel_in_root,
            display,
        })
    }

    /// Display path for an absolute path known to be inside some root
    /// (used when walking directories). Falls back to the raw path.
    pub fn rel_display(&self, abs: &Path) -> String {
        // Longest matching root wins (roots may nest).
        let mut best: Option<(usize, &Path)> = None;
        for (i, root) in self.roots.iter().enumerate() {
            if abs.starts_with(root) {
                let len = root.as_os_str().len();
                if best.map(|(_, r)| r.as_os_str().len()).unwrap_or(0) < len {
                    best = Some((i, root));
                }
            }
        }
        match best {
            Some((i, root)) => {
                let rel = abs
                    .strip_prefix(root)
                    .map(|r| r.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                if self.is_multi() {
                    if rel.is_empty() {
                        format!("root{i}")
                    } else {
                        format!("root{i}/{rel}")
                    }
                } else if rel.is_empty() {
                    ".".to_string()
                } else {
                    rel
                }
            }
            None => display_path(abs),
        }
    }
}

/// `root12` -> Some(12); anything else -> None.
pub fn parse_root_prefix(part: &str) -> Option<usize> {
    let rest = part.to_ascii_lowercase().strip_prefix("root")?.to_string();
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

pub fn display_path(p: &Path) -> String {
    clean_path_str(&p.to_string_lossy())
}

/// Strip the Windows verbatim-path prefix that `canonicalize()` adds,
/// so users see `E:\play\kadr`, never `\\?\E:\play\kadr`.
/// `\\?\UNC\server\share` becomes `\\server\share`. Internal
/// sandbox checks keep using the canonical form; only strings that
/// leave the process (UI, API, banner, registry) are cleaned.
pub fn clean_path_str(s: &str) -> String {
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    s.to_string()
}

/// Directories whose contents are never listed/searched recursively.
pub fn is_skip_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "node_modules" | ".next" | ".git" | ".wasla" | "target"
    )
}

/// True when a relative path points at a secret file / secret folder.
/// Used for audit logging when --allow-secrets is on.
pub fn is_secret_rel(rel: &str) -> bool {
    let normalized = rel.replace('\\', "/");
    let parts: Vec<String> = normalized
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .map(|p| p.to_ascii_lowercase())
        .collect();
    if parts.iter().any(|p| p == ".ssh") {
        return true;
    }
    parts.last().map(|f| is_secret_file(f)).unwrap_or(false)
}

/// Returns Some(reason) when access to this relative path must be denied.
/// `.git/` and `.wasla/` stay denied even with --allow-secrets
/// (bridge integrity); the secret-file denylist and `.ssh/` are lifted
/// only by that explicit startup flag.
fn deny_reason(parts: &[String], access: Access, allow_secrets: bool) -> Option<String> {
    let lower: Vec<String> = parts.iter().map(|p| p.to_ascii_lowercase()).collect();

    for part in &lower {
        match part.as_str() {
            ".git" => {
                return Some(
                    "access to .git/ is denied; use git_status / git_diff / run_command with git instead"
                        .to_string(),
                )
            }
            ".wasla" => {
                return Some(
                    "access to .wasla/ (backups, trash, audit log) is denied".to_string(),
                )
            }
            ".ssh" if !allow_secrets => {
                return Some(
                    "access to .ssh/ is denied (start the bridge with --allow-secrets to lift this)"
                        .to_string(),
                )
            }
            _ => {}
        }
    }

    if access == Access::Write {
        for part in &lower {
            if part == "node_modules" || part == ".next" {
                return Some(format!(
                    "writing inside {part}/ is denied (it is generated output)"
                ));
            }
        }
    }

    if !allow_secrets {
        if let Some(file) = lower.last() {
            if is_secret_file(file) {
                return Some(format!(
                    "access to secret file '{file}' is denied (start the bridge with --allow-secrets to lift this)"
                ));
            }
        }
    }
    None
}

/// Secret-file denylist (filename only, already lowercased).
/// `.env.example` is explicitly allowed.
pub fn is_secret_file(file_lower: &str) -> bool {
    if file_lower == ".env.example" {
        return false;
    }
    if file_lower == ".env" || file_lower.starts_with(".env.") {
        return true;
    }
    if file_lower.ends_with(".pem")
        || file_lower.ends_with(".key")
        || file_lower.ends_with(".pfx")
        || file_lower.ends_with(".p12")
        || file_lower.ends_with(".keystore")
    {
        return true;
    }
    if file_lower.starts_with("id_rsa")
        || file_lower.starts_with("id_ed25519")
        || file_lower.starts_with("id_ecdsa")
        || file_lower.starts_with("id_dsa")
    {
        return true;
    }
    matches!(
        file_lower,
        ".netrc" | ".npmrc" | "credentials" | "credentials.json" | "wasla.token" | ".wasla-token"
    ) || file_lower.ends_with(".token")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wasla-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/hello.txt"), "hi\n").unwrap();
        fs::write(dir.join(".env"), "SECRET=1\n").unwrap();
        dir
    }

    fn single(tag: &str, allow_secrets: bool) -> (PathBuf, Sandbox) {
        let dir = temp_dir(tag);
        let sb = Sandbox::new(std::slice::from_ref(&dir), allow_secrets).unwrap();
        (dir, sb)
    }

    #[test]
    fn resolves_inside_root() {
        let (dir, sb) = single("inside", false);
        let p = sb.resolve("sub/hello.txt", Access::Read, None).unwrap();
        assert!(p.abs.ends_with("hello.txt"));
        assert_eq!(p.display, "sub/hello.txt");
        assert!(sb.resolve("sub/new.txt", Access::Write, None).is_ok());
        assert!(sb.resolve("new/deep/file.txt", Access::Write, None).is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_traversal_and_absolute() {
        let (dir, sb) = single("traversal", false);
        assert!(sb.resolve("../outside.txt", Access::Read, None).is_err());
        assert!(sb
            .resolve("sub/../../outside.txt", Access::Read, None)
            .is_err());
        assert!(sb.resolve("/etc/passwd", Access::Read, None).is_err());
        assert!(sb
            .resolve(r"C:\Windows\win.ini", Access::Read, None)
            .is_err());
        assert!(sb.resolve(r"\\server\share\x", Access::Read, None).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_secrets_and_git_by_default() {
        let (dir, sb) = single("secrets", false);
        assert!(sb.resolve(".env", Access::Read, None).is_err());
        assert!(sb.resolve(".env.local", Access::Read, None).is_err());
        assert!(sb.resolve(".env.example", Access::Read, None).is_ok());
        assert!(sb.resolve("cert.pem", Access::Read, None).is_err());
        assert!(sb.resolve("id_rsa", Access::Read, None).is_err());
        assert!(sb.resolve(".git/config", Access::Read, None).is_err());
        assert!(sb.resolve(".git/config", Access::Write, None).is_err());
        assert!(sb.resolve(".ssh/config", Access::Read, None).is_err());
        assert!(sb.resolve(".wasla/audit.log", Access::Read, None).is_err());
        assert!(sb
            .resolve("node_modules/x/index.js", Access::Write, None)
            .is_err());
        assert!(sb
            .resolve("node_modules/x/index.js", Access::Read, None)
            .is_ok());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn allow_secrets_lifts_secret_denylist_only() {
        let (dir, sb) = single("secrets-on", true);
        assert!(sb.resolve(".env", Access::Read, None).is_ok());
        assert!(sb.resolve("cert.pem", Access::Write, None).is_ok());
        assert!(sb.resolve(".ssh/config", Access::Read, None).is_ok());
        // Bridge integrity stays denied even in broad mode.
        assert!(sb.resolve(".git/config", Access::Write, None).is_err());
        assert!(sb.resolve(".wasla/audit.log", Access::Read, None).is_err());
        assert!(is_secret_rel(".env"));
        assert!(is_secret_rel("sub/.env.local"));
        assert!(!is_secret_rel("src/App.tsx"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn multi_root_prefix_and_selector() {
        let a = temp_dir("multi-a");
        let b = temp_dir("multi-b");
        fs::write(b.join("only-in-b.txt"), "b\n").unwrap();
        let sb = Sandbox::new(&[a.clone(), b.clone()], false).unwrap();
        assert!(sb.is_multi());

        // Prefix selects the root.
        let p = sb
            .resolve("root1/only-in-b.txt", Access::Read, None)
            .unwrap();
        assert_eq!(p.root_index, 1);
        assert_eq!(p.display, "root1/only-in-b.txt");
        assert!(p.abs.starts_with(sb.roots()[1].clone()));

        // Bare path defaults to root0.
        let p = sb.resolve("sub/hello.txt", Access::Read, None).unwrap();
        assert_eq!(p.root_index, 0);
        assert_eq!(p.display, "root0/sub/hello.txt");

        // Explicit selector argument form.
        let p = sb.resolve("only-in-b.txt", Access::Read, Some(1)).unwrap();
        assert_eq!(p.root_index, 1);

        // Prefix and selector must agree; unknown roots are rejected.
        assert!(sb.resolve("root1/x.txt", Access::Read, Some(0)).is_err());
        assert!(sb.resolve("root5/x.txt", Access::Read, None).is_err());
        assert!(sb.resolve("x.txt", Access::Read, Some(5)).is_err());

        // Traversal across roots is rejected.
        assert!(sb
            .resolve("root0/../root1/only-in-b.txt", Access::Read, None)
            .is_err());
        assert!(sb
            .resolve("root1/../../etc/passwd", Access::Read, None)
            .is_err());

        let _ = fs::remove_dir_all(a);
        let _ = fs::remove_dir_all(b);
    }

    #[test]
    fn clean_path_str_strips_windows_verbatim_prefix() {
        // The exact bug from Ahmed's screenshot.
        assert_eq!(
            clean_path_str(r"\\?\E:\play\New folder"),
            r"E:\play\New folder"
        );
        assert_eq!(clean_path_str(r"\\?\E:\"), r"E:\");
        // Verbatim UNC becomes a normal UNC path.
        assert_eq!(
            clean_path_str(r"\\?\UNC\server\share\kadr"),
            r"\\server\share\kadr"
        );
        // Normal paths are untouched.
        assert_eq!(clean_path_str(r"E:\play\kadr"), r"E:\play\kadr");
        assert_eq!(clean_path_str(r"\\server\share"), r"\\server\share");
        assert_eq!(clean_path_str("/home/ahmed/play"), "/home/ahmed/play");
        assert_eq!(clean_path_str("relative/path"), "relative/path");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        let (dir, sb) = single("symlink", false);
        std::os::unix::fs::symlink("/etc", dir.join("escape")).unwrap();
        assert!(sb.resolve("escape/passwd", Access::Read, None).is_err());
        assert!(sb.resolve("escape/new.txt", Access::Write, None).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}
