#!/usr/bin/env python3
"""End-to-end smoke tests for wasla.

Spawns the real server against temp roots, talks MCP JSON-RPC over HTTP
like a real client, and pipes approve/deny into its console stdin.

Usage: python tests/smoke.py [path-to-wasla-binary]
Default binary: target/debug/wasla (target/release with --release arg
handled by caller passing the path).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

TOKEN = "smoke-test-token-0123456789abcdef"
ADMIN = "smoke-admin-token-0123456789abcdef"
passed = 0
failed = 0


def check(name, cond, detail=""):
    global passed, failed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failed += 1
        print(f"  FAIL {name}  {detail}")


class Bridge:
    def __init__(self, binary, roots, port, extra_args=None):
        self.port = port
        self.config_dir = tempfile.mkdtemp(prefix="wasla-config-")
        env = dict(os.environ, WASLA_TOKEN=TOKEN, WASLA_ADMIN_TOKEN=ADMIN,
                   WASLA_CONFIG_DIR=self.config_dir)
        args = [binary]
        for r in roots:
            args += ["--root", r]
        args += ["--port", str(port)] + (extra_args or [])
        self.proc = subprocess.Popen(
            args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, env=env, text=True, bufsize=1,
        )
        self._id = 0
        for _ in range(100):
            try:
                if self.raw("GET", "/healthz")[1] == "ok":
                    return
            except Exception:
                pass
            if self.proc.poll() is not None:
                raise RuntimeError(f"bridge exited early:\n{self.proc.stdout.read()}")
            time.sleep(0.1)
        raise RuntimeError("bridge did not become healthy")

    def raw(self, method, path, body=None, token=TOKEN):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            method=method,
            data=body.encode() if body is not None else None,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                **({"Authorization": f"Bearer {token}"} if token else {}),
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def raw_full(self, method, path, body=None, headers=None):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        opener = urllib.request.build_opener(NoRedirect)
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", method=method,
            data=body.encode() if body is not None else None,
            headers={"Content-Type": "application/json", **(headers or {})},
        )
        try:
            with opener.open(req, timeout=10) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read().decode()

    def rpc(self, method, params=None, token=TOKEN):
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id,
                           "method": method, "params": params or {}})
        status, text = self.raw("POST", "/mcp", body, token=token)
        try:
            return status, json.loads(text)
        except Exception:
            return status, None

    def notify(self, method):
        body = json.dumps({"jsonrpc": "2.0", "method": method, "params": {}})
        return self.raw("POST", "/mcp", body)

    def call(self, name, arguments=None):
        status, resp = self.rpc("tools/call",
                                {"name": name, "arguments": arguments or {}})
        assert status == 200, (status, resp)
        result = resp["result"]
        return result

    def call_ok(self, name, arguments=None):
        result = self.call(name, arguments)
        assert not result.get("isError"), result
        return result["structuredContent"]

    def console(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        time.sleep(0.25)

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "target/debug/wasla"
    tmp = tempfile.mkdtemp(prefix="wasla-smoke-")
    root0 = os.path.join(tmp, "root0")
    root1 = os.path.join(tmp, "root1")
    os.makedirs(os.path.join(root0, "src"))
    os.makedirs(root1)
    with open(os.path.join(root0, "src", "hello.txt"), "w") as f:
        f.write("hello world\nsecond line\n")
    with open(os.path.join(root0, ".env"), "w") as f:
        f.write("SECRET=hunter2\n")
    with open(os.path.join(root1, "notes.txt"), "w") as f:
        f.write("notes in root1\n")

    print("== single-root, safe defaults ==")
    b = Bridge(binary, [root0], 18765)
    try:
        status, _ = b.raw("GET", "/healthz", token=None)
        check("healthz unauthenticated", status == 200)
        status, _ = b.rpc("initialize", {"protocolVersion": "2025-06-18"}, token=None)
        check("no token -> 401", status == 401, str(status))
        status, _ = b.rpc("initialize", {"protocolVersion": "2025-06-18"}, token="wrong-token-xxxxxxxx")
        check("wrong token -> 401", status == 401, str(status))

        status, resp = b.rpc("initialize", {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "smoke", "version": "0"},
        })
        check("initialize negotiates 2025-06-18",
              resp["result"]["protocolVersion"] == "2025-06-18", str(resp))
        status, text = b.notify("notifications/initialized")
        check("notification -> 202 empty", status == 202 and text == "", f"{status} {text!r}")
        status, _ = b.raw("GET", "/mcp")
        check("GET /mcp -> 405", status == 405, str(status))

        _, resp = b.rpc("tools/list")
        names = [t["name"] for t in resp["result"]["tools"]]
        check("tools/list has core tools",
              all(n in names for n in ["list_dir", "read_file", "write_file",
                                       "patch_file", "delete_file", "run_command",
                                       "git_status", "git_diff", "bridge_info",
                                       "list_tasks", "post_update"]),
              str(names))
        check("run_shell ABSENT without --allow-shell", "run_shell" not in names, str(names))

        info = b.call_ok("bridge_info")
        check("bridge_info root + approval gate on",
              info["root"].endswith("root0") and info["approval_gate"] is True, str(info))

        listing = b.call_ok("list_dir", {"path": ".", "max_depth": 2})
        paths = [e["path"] for e in listing["entries"]]
        check("list_dir sees src/hello.txt", "src/hello.txt" in paths, str(paths))

        read = b.call_ok("read_file", {"path": "src/hello.txt"})
        check("read_file content", "hello world" in read["content"] and read["total_lines"] == 2)

        r = b.call("read_file", {"path": "../outside.txt"})
        check("path traversal rejected", r.get("isError") is True, str(r))
        r = b.call("read_file", {"path": ".env"})
        check(".env read forbidden by default", r.get("isError") is True, str(r))
        r = b.call("run_command", {"program": "powershell", "args": ["-Command", "ls"]})
        check("non-allowlisted program rejected", r.get("isError") is True, str(r))
        r = b.call("run_shell", {"command": "echo hi"})
        check("run_shell call fails when flag off", r.get("isError") is True, str(r))

        # Free write + patch.
        w = b.call_ok("write_file", {"path": "src/new.txt", "content": "alpha\nbeta\n"})
        check("write_file free + created", w["created"] is True and w["bytes_written"] == 11)
        p = b.call_ok("patch_file", {"path": "src/new.txt",
                                     "old_text": "beta", "new_text": "gamma"})
        check("patch_file free + backup + diff",
              p["backup_path"] is not None and p["diff"]["added_lines"] == 1, str(p))
        r = b.call("patch_file", {"path": "src/new.txt",
                                  "old_text": "not-there", "new_text": "x"})
        check("patch 0 matches rejected", r.get("isError") is True, str(r))

        # Free dev command.
        cmd = b.call_ok("run_command", {"program": "git", "args": ["--version"]})
        check("run_command git --version", cmd["exit_code"] == 0 and "git" in cmd["stdout"], str(cmd))

        # Approval gate: delete.
        r = b.call("delete_file", {"path": "src/new.txt"})
        sc = r.get("structuredContent", {})
        check("delete without approval -> approval_required, not executed",
              sc.get("status") == "approval_required"
              and os.path.exists(os.path.join(root0, "src", "new.txt")), str(r))
        aid = sc["approval_id"]
        # Retry before approval: rejected.
        r = b.call("delete_file", {"path": "src/new.txt", "approval_id": aid})
        check("retry before console approval rejected", r.get("isError") is True, str(r))
        # Approve in console, wrong-args retry rejected, exact retry works.
        b.console(f"approve {aid}")
        r = b.call("delete_file", {"path": "src/hello.txt", "approval_id": aid})
        check("wrong-args retry rejected",
              r.get("isError") is True and os.path.exists(os.path.join(root0, "src", "hello.txt")),
              str(r))
        d = b.call_ok("delete_file", {"path": "src/new.txt", "approval_id": aid})
        check("approved delete executes to trash",
              not os.path.exists(os.path.join(root0, "src", "new.txt"))
              and "trash" in d["trash_path"], str(d))
        r = b.call("delete_file", {"path": "src/new.txt", "approval_id": aid})
        check("approval reuse rejected", r.get("isError") is True, str(r))

        # Denied approval.
        with open(os.path.join(root0, "keep.txt"), "w") as f:
            f.write("keep me\n")
        sc = b.call("delete_file", {"path": "keep.txt"})["structuredContent"]
        b.console(f"deny {sc['approval_id']}")
        r = b.call("delete_file", {"path": "keep.txt", "approval_id": sc["approval_id"]})
        check("denied delete rejected, file kept",
              r.get("isError") is True and os.path.exists(os.path.join(root0, "keep.txt")), str(r))

        # Sensitive config write needs approval; ordinary write does not.
        sc = b.call("write_file", {"path": "package.json", "content": "{}\n"})["structuredContent"]
        check("package.json write needs approval",
              sc.get("status") == "approval_required"
              and not os.path.exists(os.path.join(root0, "package.json")), str(sc))
        b.console(f"approve {sc['approval_id']}")
        b.call_ok("write_file", {"path": "package.json", "content": "{}\n",
                                 "approval_id": sc["approval_id"]})
        check("approved package.json write executes",
              os.path.exists(os.path.join(root0, "package.json")))

        # Package install needs approval (classification only; do not approve).
        sc = b.call("run_command", {"program": "bun", "args": ["add", "react"]})["structuredContent"]
        check("bun add needs approval", sc.get("status") == "approval_required", str(sc))
        b.console(f"deny {sc['approval_id']}")

        # Audit log exists and never contains the secret or token.
        audit = open(os.path.join(root0, ".wasla", "audit.log")).read()
        check("audit log written, no secret/token inside",
              "approval_request" in audit and "hunter2" not in audit and TOKEN not in audit)
    finally:
        b.stop()

    print("== multi-root + --allow-shell + --allow-secrets ==")
    b = Bridge(binary, [root0, root1], 18766,
               extra_args=["--allow-shell", "--allow-secrets"])
    try:
        _, resp = b.rpc("initialize", {"protocolVersion": "2025-11-25"})
        check("initialize negotiates 2025-11-25",
              resp["result"]["protocolVersion"] == "2025-11-25")
        _, resp = b.rpc("tools/list")
        names = [t["name"] for t in resp["result"]["tools"]]
        check("run_shell PRESENT with --allow-shell", "run_shell" in names, str(names))

        info = b.call_ok("bridge_info")
        prefixes = [r["prefix"] for r in info["roots"]]
        check("bridge_info lists root prefixes", prefixes == ["root0", "root1"], str(info))

        read = b.call_ok("read_file", {"path": "root1/notes.txt"})
        check("multi-root prefix read", "notes in root1" in read["content"], str(read))
        read = b.call_ok("read_file", {"path": "notes.txt", "root": 1})
        check("multi-root selector arg read", "notes in root1" in read["content"], str(read))
        r = b.call("read_file", {"path": "root0/../root1/notes.txt"})
        check("traversal across roots rejected", r.get("isError") is True, str(r))
        r = b.call("read_file", {"path": "root9/notes.txt"})
        check("unknown root rejected", r.get("isError") is True, str(r))

        read = b.call_ok("read_file", {"path": "root0/.env"})
        check(".env allowed ONLY with --allow-secrets", "SECRET=" in read["content"])

        # Shell: approval-gated even when enabled.
        marker = os.path.join(root1, "shell-ran.txt")
        cmd = f"echo shell-ok > shell-ran.txt" if os.name != "nt" else \
            "Set-Content shell-ran.txt shell-ok"
        sc = b.call("run_shell", {"command": cmd, "cwd": "root1"})["structuredContent"]
        check("run_shell needs approval, not executed",
              sc.get("status") == "approval_required" and not os.path.exists(marker), str(sc))
        b.console(f"approve {sc['approval_id']}")
        out = b.call_ok("run_shell", {"command": cmd, "cwd": "root1",
                                      "approval_id": sc["approval_id"]})
        check("approved run_shell executes",
              out["exit_code"] == 0 and os.path.exists(marker), str(out))
    finally:
        b.stop()

    print("== Wasla UI, projects, UI approvals ==")
    b = Bridge(binary, [root0], 18767)
    try:
        status, headers, _ = b.raw_full("GET", "/")
        check("UI without cookie redirects to login",
              status in (301, 302, 303, 307, 308)
              and "/ui/login" in headers.get("location", ""), f"{status} {headers}")
        status, _, _ = b.raw_full("GET", "/api/projects")
        check("API without cookie -> 401", status == 401, str(status))
        status, _, _ = b.raw_full("GET", "/api/projects",
                                  headers={"Authorization": f"Bearer {TOKEN}"})
        check("MCP token does NOT grant UI/API access", status == 401, str(status))
        status, _, _ = b.raw_full("POST", "/ui/login",
                                  body=json.dumps({"token": "wrong-admin-token-xxxx"}))
        check("wrong admin token -> 401", status == 401, str(status))
        status, headers, _ = b.raw_full("POST", "/ui/login",
                                        body=json.dumps({"token": ADMIN}))
        cookie = headers.get("set-cookie", "").split(";")[0]
        check("admin login sets HttpOnly cookie",
              status == 200 and cookie.startswith("wasla_admin=")
              and "HttpOnly" in headers.get("set-cookie", ""), f"{status} {headers}")
        auth = {"Cookie": cookie}
        status, _, html = b.raw_full("GET", "/", headers=auth)
        check("UI loads with admin cookie (English, Wasla)",
              status == 200 and "Wasla" in html and "Projects" in html
              and 'lang="en"' in html, f"{status}")
        # Admin cookie must not call MCP tools.
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        status, _, _ = b.raw_full("POST", "/mcp", body=body, headers=auth)
        check("admin cookie does NOT grant MCP access", status == 401, str(status))

        # Folder picker browse API (admin only).
        import urllib.parse
        q = lambda **kw: urllib.parse.urlencode(kw)
        status, _, _ = b.raw_full("GET", "/ui/api/browse")
        check("browse without cookie -> 401", status == 401, str(status))
        status, _, _ = b.raw_full("GET", "/ui/api/browse",
                                  headers={"Authorization": f"Bearer {TOKEN}"})
        check("MCP token cannot browse folders", status == 401, str(status))
        status, _, text = b.raw_full("GET", "/ui/api/browse", headers=auth)
        roots = json.loads(text)
        check("browse roots lists drives/roots",
              status == 200 and roots["path"] == "" and len(roots["entries"]) >= 1,
              text[:200])
        status, _, text = b.raw_full(
            "GET", "/ui/api/browse?" + q(path=tmp), headers=auth)
        listing = json.loads(text)
        names = [e["name"] for e in listing["entries"]]
        check("browse lists subfolders with parent + breadcrumbs",
              status == 200 and "root0" in names and "root1" in names
              and listing["parent"] and listing["breadcrumbs"]
              and listing["breadcrumbs"][-1]["path"] == listing["path"],
              text[:300])
        status, _, text = b.raw_full(
            "GET", "/ui/api/browse?" + q(path=os.path.join(tmp, "nope")),
            headers=auth)
        check("browse nonexistent path -> 400", status == 400, f"{status} {text[:120]}")
        status, _, text = b.raw_full(
            "GET", "/ui/api/browse?" + q(path="relative/path"), headers=auth)
        check("browse relative path -> 400", status == 400, f"{status} {text[:120]}")
        # Windows verbatim prefix must never reach the UI (screenshot bug:
        # breadcrumb showed the \\?\ prefix). Browse a verbatim-style
        # path on Windows; on Unix just assert no response contains it.
        check("browse responses contain no verbatim prefix",
              "\\\\?" not in json.dumps(listing) and "\\\\?" not in json.dumps(roots),
              json.dumps(listing)[:200])
        if os.name == "nt":
            verbatim = "\\\\?\\" + tmp
            status, _, text = b.raw_full(
                "GET", "/ui/api/browse?" + q(path=verbatim), headers=auth)
            vlisting = json.loads(text)
            check("browse verbatim path returns clean paths",
                  status == 200 and not vlisting["path"].startswith("\\\\?")
                  and all(not c["path"].startswith("\\\\?")
                          for c in vlisting["breadcrumbs"])
                  and all(not e["path"].startswith("\\\\?")
                          for e in vlisting["entries"]),
                  text[:300])
        # Desktop bootstrap endpoint does not exist in CLI mode.
        status, _, _ = b.raw_full("POST", "/ui/bootstrap",
                                  body=json.dumps({"secret": "x" * 64}))
        check("bootstrap 404 in CLI mode (desktop only)", status == 404, str(status))

        # Status carries dashboard fields.
        status, _, text = b.raw_full("GET", "/api/status", headers=auth)
        st = json.loads(text)
        check("status has version 1.0.0 + audit_today",
              st["version"] == "1.0.0" and isinstance(st["audit_today"], int),
              text[:200])

        # Copy-token endpoint: admin cookie only. The MCP bearer token
        # itself must not be able to fetch it, and the audit log must
        # record the copy event without the value.
        status, _, _ = b.raw_full("POST", "/api/token/copy", body="{}")
        check("copy token without cookie -> 401", status == 401, str(status))
        status, _, _ = b.raw_full("POST", "/api/token/copy", body="{}",
                                  headers={"Authorization": f"Bearer {TOKEN}"})
        check("MCP token cannot fetch copy-token endpoint", status == 401, str(status))
        status, _, text = b.raw_full("POST", "/api/token/copy", body="{}",
                                     headers=auth)
        check("admin can copy current MCP token",
              status == 200 and json.loads(text)["token"] == TOKEN, text[:200])
        audit_text = open(os.path.join(b.config_dir, "audit.log")).read()
        check("copy event audit-logged without the value",
              "ui_copy_token" in audit_text and TOKEN not in audit_text,
              audit_text[-300:])

        # Onboarding assets ship in the UI page.
        status, _, text = b.raw_full("GET", "/", headers=auth)
        check("setup guide onboarding present in UI",
              status == 200 and "Connect Muse to this PC" in text
              and "guide-copy-token" in text and "open-guide" in text
              and "never into the chat" in text,
              text[:200])

        # Projects CRUD via API.
        status, _, text = b.raw_full("POST", "/api/projects", headers=auth,
            body=json.dumps({"name": "Second", "root": root1}))
        proj = json.loads(text)["project"]
        check("add project via UI API", status == 200 and proj["id"] == "second", text)
        status, _, text = b.raw_full("GET", "/api/projects", headers=auth)
        ids = [p["id"] for p in json.loads(text)["projects"]]
        check("list projects via UI API", "second" in ids and "root0" in ids, str(ids))
        status, _, _ = b.raw_full("POST", "/api/projects/second/toggle",
                                  headers=auth, body=json.dumps({"enabled": False}))
        r = b.call("read_file", {"path": "notes.txt", "project": "second"})
        check("disabled project rejected by MCP", r.get("isError") is True, str(r))
        b.raw_full("POST", "/api/projects/second/toggle",
                   headers=auth, body=json.dumps({"enabled": True}))

        # Project isolation.
        read = b.call_ok("read_file", {"path": "notes.txt", "project": "second"})
        check("project-scoped read works", "notes in root1" in read["content"])
        r = b.call("read_file", {"path": "root1/notes.txt", "project": "root0"})
        check("project A cannot read project B via prefix",
              r.get("isError") is True, str(r))
        r = b.call("read_file", {"path": "../root1/notes.txt", "project": "root0"})
        check("project A cannot traverse into project B",
              r.get("isError") is True, str(r))

        # No chat in the UI (v3): thread endpoints are gone, but the
        # MCP thread tools still work for Muse's own notes.
        status, _, _ = b.raw_full("POST", "/api/projects/second/thread", headers=auth,
            body=json.dumps({"message": "hello"}))
        check("UI thread endpoint removed", status == 404, str(status))
        status, _, _ = b.raw_full("GET", "/api/projects/second/audit", headers=auth)
        check("old UI audit endpoint stays removed", status == 404, str(status))

        # Activity tab API: what Muse did, admin only, filterable.
        b.call_ok("write_file", {"path": "activity-probe.txt",
                                 "content": "probe-content-xyz", "project": "second"})
        b.call_ok("read_file", {"path": "activity-probe.txt", "project": "second"})
        status, _, _ = b.raw_full("GET", "/api/projects/second/activity")
        check("activity without cookie -> 401", status == 401, str(status))
        status, _, _ = b.raw_full("GET", "/api/projects/second/activity",
                                  headers={"Authorization": f"Bearer {TOKEN}"})
        check("MCP token cannot use activity API", status == 401, str(status))
        status, _, text = b.raw_full("GET", "/api/projects/second/activity",
                                     headers=auth)
        act = json.loads(text)
        tools_seen = [e["tool"] for e in act["entries"]]
        check("activity (changes) shows write, hides reads, newest first",
              status == 200 and act["filter"] == "changes"
              and "write_file" in tools_seen and "read_file" not in tools_seen
              and any(e["target"] == "activity-probe.txt" and e["ok"]
                      for e in act["entries"])
              and TOKEN not in text and "probe-content-xyz" not in text,
              text[:300])
        status, _, text = b.raw_full(
            "GET", "/api/projects/second/activity?filter=all", headers=auth)
        act_all = json.loads(text)
        check("activity (all) includes reads",
              status == 200 and act_all["filter"] == "all"
              and "read_file" in [e["tool"] for e in act_all["entries"]],
              text[:300])
        status, _, _ = b.raw_full("GET", "/api/projects/nope/activity",
                                  headers=auth)
        check("activity unknown project -> 404", status == 404, str(status))
        b.call_ok("post_update", {"project": "second",
                                  "message": "Done, notes page fixed",
                                  "status": "completed"})
        tasks = b.call_ok("list_tasks", {"project": "second"})
        check("MCP post_update/list_tasks still work",
              any(m["role"] == "assistant" and "fixed" in m["message"]
                  for m in tasks["messages"]), str(tasks))

        # Workspace files API: tree + read, sandboxed, secrets locked.
        status, _, _ = b.raw_full("GET", "/api/projects/root0/tree",
                                  headers={"Authorization": f"Bearer {TOKEN}"})
        check("MCP token cannot use tree API", status == 401, str(status))
        status, _, text = b.raw_full("GET", "/api/projects/root0/tree", headers=auth)
        entries = {e["name"]: e for e in json.loads(text)["entries"]}
        check("tree lists root with .env locked",
              status == 200 and entries.get(".env", {}).get("locked") is True
              and "src" in entries, text[:300])
        status, _, text = b.raw_full(
            "GET", "/api/projects/root0/file?" + q(path="src/hello.txt"),
            headers=auth)
        f = json.loads(text)
        check("file viewer reads text file",
              status == 200 and "hello world" in f["content"] and f["lines"] == 2,
              text[:200])
        status, _, text = b.raw_full(
            "GET", "/api/projects/root0/file?" + q(path=".env"), headers=auth)
        check("file viewer refuses .env (403 locked)",
              status == 403 and json.loads(text).get("locked") is True
              and "hunter2" not in text, f"{status} {text[:160]}")
        status, _, _ = b.raw_full(
            "GET", "/api/projects/root0/file?" + q(path="../root1/notes.txt"),
            headers=auth)
        check("file viewer traversal rejected", status == 400, str(status))
        status, _, _ = b.raw_full(
            "GET", "/api/projects/root0/tree?" + q(path="../"), headers=auth)
        check("tree traversal rejected", status == 400, str(status))
        with open(os.path.join(root0, "bin.dat"), "wb") as fh:
            fh.write(b"\x00\x01\x02")
        status, _, text = b.raw_full(
            "GET", "/api/projects/root0/file?" + q(path="bin.dat"), headers=auth)
        check("file viewer refuses binary",
              status == 415 and json.loads(text).get("binary") is True,
              f"{status} {text[:160]}")

        # Workspace git API: non-repo first, then a real repo in root1.
        status, _, text = b.raw_full("GET", "/api/projects/root0/git/status",
                                     headers=auth)
        check("git status non-repo reported cleanly",
              status == 200 and json.loads(text)["is_repo"] is False, text[:200])
        subprocess.run(["git", "init", "-q", root1], check=True)
        status, _, text = b.raw_full("GET", "/api/projects/second/git/status",
                                     headers=auth)
        gs = json.loads(text)
        check("git status lists untracked file",
              gs["is_repo"] is True
              and any(f["path"] == "notes.txt" for f in gs["files"]), text[:300])
        status, _, text = b.raw_full(
            "GET", "/api/projects/second/git/diff?" + q(path="../root0/.env"),
            headers=auth)
        check("git diff traversal rejected", status == 400, f"{status} {text[:120]}")
        status, _, _ = b.raw_full("GET", "/api/projects/second/git/status",
                                  headers={"Authorization": f"Bearer {TOKEN}"})
        check("MCP token cannot use git API", status == 401, str(status))

        # Approval via UI API (and MCP token cannot approve).
        with open(os.path.join(root0, "ui-delete.txt"), "w") as f:
            f.write("bye\n")
        sc = b.call("delete_file", {"path": "ui-delete.txt"})["structuredContent"]
        aid = sc["approval_id"]
        status, _, _ = b.raw_full("POST", f"/api/approvals/{aid}/approve",
                                  headers={"Authorization": f"Bearer {TOKEN}"})
        check("MCP token cannot approve via UI API", status == 401, str(status))
        status, _, text = b.raw_full("GET", "/api/approvals", headers=auth)
        check("pending approval listed in UI API",
              any(a["id"] == aid for a in json.loads(text)["pending"]), text)
        status, _, _ = b.raw_full("POST", f"/api/approvals/{aid}/approve", headers=auth)
        check("admin approves via UI API", status == 200, str(status))
        d = b.call_ok("delete_file", {"path": "ui-delete.txt", "approval_id": aid})
        check("UI-approved delete executes",
              not os.path.exists(os.path.join(root0, "ui-delete.txt")), str(d))
        status, _, text = b.raw_full("GET", "/api/approvals", headers=auth)
        hist = json.loads(text).get("history", [])
        check("approvals history shows the decision",
              any(h["decision"] == "approved" for h in hist), text[:300])

        # Remove project.
        status, _, _ = b.raw_full("DELETE", "/api/projects/second", headers=auth)
        status2, _, text = b.raw_full("GET", "/api/projects", headers=auth)
        ids = [p["id"] for p in json.loads(text)["projects"]]
        check("remove project via UI API",
              status == 200 and "second" not in ids, f"{status} {ids}")
    finally:
        b.stop()

    shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n{passed} passed, {failed} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
