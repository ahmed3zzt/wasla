# Wasla

**Give Muse safe, direct access to your project folders — no more ZIP files.**

Wasla is a Windows desktop app written in Rust. It runs a small [MCP](https://modelcontextprotocol.io) server on your PC and exposes it to Muse over your private [Tailscale](https://tailscale.com) network. Muse can then read, edit, search, and test code directly inside the project folders you choose — while you stay in control of every important action.

> Built after one too many rounds of "download this update.zip, unzip it over the project, hope nothing is missing."

## Why Wasla

Working with an AI assistant on a local project usually means shipping archives back and forth. Files get missed, old copies get mixed with new ones, and every error needs a screenshot. Wasla removes that loop:

- Muse works **in your actual project folder**, sees the real files, and runs your real tests.
- You review everything from a clean desktop app: files, git changes, activity, and approvals.
- Nothing important happens without your approval, and secrets are always off-limits.

## Features

- **Desktop app** (Tauri 2 + WebView2) with system tray — close the window and Wasla keeps running quietly; quit from the tray to stop it completely.
- **Projects** — add any folder with the native Windows folder picker. Muse can only work inside the projects you add, nowhere else.
- **Files** — browse the project tree and view files read-only. Secret files (`.env`, keys, certificates) are shown locked and can never be opened.
- **Changes** — git status and per-file diffs with added/removed line highlighting.
- **Activity** — a timeline of everything Muse actually did: files written, commands run, approvals requested and decided. Not just git changes.
- **Approvals** — important actions wait for your decision in the app before they execute.
- **First-run setup guide** built into the app, plus a copy-token button for connecting Muse.
- **Dark, simple UI** — graphite + amber, flat colors, no clutter. English interface.

## Permission model

Wasla enforces three tiers on the server side. These are not promises in a prompt; the bridge itself refuses to cross them.

| Tier | What Muse can do |
| --- | --- |
| **Free** | List, read, and search files; create and edit project files; run ordinary dev commands (`bun`, `git`, `cargo`, `node`, …); view git status and diffs |
| **Ask first** | Delete files, install packages, `git commit` / `push` / `checkout` / `reset`, edit sensitive config (`package.json`, `Cargo.toml`, workflow files, …), run shell commands |
| **Forbidden** | Read or touch secrets (`.env`, private keys, certificates, credential stores), access anything outside your project folders |

Extra safety nets:

- Every file write keeps a **backup** of the previous version.
- Deletes go to a **trash folder** inside the project, never permanent.
- Every action is written to an **audit log** you can inspect in the Activity tab.
- Approval requests expire after 10 minutes and are bound to the exact action you approved.
- The bridge binds to `127.0.0.1` only. It is reachable from outside your PC solely through your Tailscale network, and every MCP request needs a bearer token.

## How it works

```mermaid
flowchart LR
    A[Muse] -- "MCP over HTTPS<br/>(your tailnet only)" --> B[Tailscale Serve]
    B --> C[Wasla on your PC<br/>127.0.0.1:8765]
    C --> D[Your project folders]
    C --> E[Wasla desktop app<br/>files · changes · activity · approvals]
```

1. Wasla runs an MCP server on `127.0.0.1:8765` and shows its UI in a desktop window.
2. `tailscale serve` publishes that port on your private tailnet with HTTPS. It is never exposed to the public internet.
3. Muse connects with a bearer token you provide through its secure credential setup — the token never goes through chat.
4. Muse calls tools (`list_dir`, `read_file`, `write_file`, `patch_file`, `run_command`, …). Wasla checks every call against the permission model before executing it.

## Install

1. Download `Wasla_1.0.0_x64-setup.exe` from the releases page and run it.
   - The installer is not code-signed yet, so Windows SmartScreen may warn you. Choose **More info → Run anyway**. The full source is in this repository if you want to review or build it yourself.
2. Install [Tailscale](https://tailscale.com/download/windows) and sign in:
   ```powershell
   winget install --id Tailscale.Tailscale -e
   ```
3. Open Wasla and add your project folder.
4. In PowerShell, publish Wasla on your tailnet:
   ```powershell
   tailscale serve --bg --https=443 http://127.0.0.1:8765
   tailscale serve status
   ```
5. Tell Muse your `https://<machine>.<tailnet>.ts.net` address in chat, and paste the MCP token from **Wasla → Settings → Copy MCP token** only into Muse's secure link — never into the chat itself.

A step-by-step guide in Arabic is available in [SHARE_GUIDE.md](SHARE_GUIDE.md).

## Build from source

Requirements: [Rust](https://rustup.rs) (stable), and WebView2 (ships with Windows 11).

```powershell
cargo install tauri-cli --version ^2   # once
cargo tauri build
```

The installer is produced at:

```text
src-tauri\target\release\bundle\nsis\Wasla_1.0.0_x64-setup.exe
```

The headless CLI bridge (no desktop window) builds with plain Cargo:

```powershell
cargo build --release
.\target\release\wasla.exe --root E:\play
```

Run the test suite:

```powershell
cargo test
python tests/smoke.py target/release/wasla
```

## Tech stack

- **Rust** — bridge server (axum + tokio), hand-rolled MCP Streamable HTTP (JSON-RPC), sandbox and approval engine
- **Tauri 2** — desktop shell, tray, native folder dialog
- **Tailscale Serve** — private HTTPS transport between Muse and your PC
- No Electron, no bundled Chromium, no cloud backend, no telemetry

## Project layout

```text
src/
  main.rs       CLI entry point
  lib.rs        library root shared by CLI and desktop app
  server.rs     HTTP server, MCP endpoint, routing
  sandbox.rs    path boundary and secret denylist
  approval.rs   ask-first classification and approval store
  tools.rs      MCP tool implementations, backups, trash, diffs
  runner.rs     allowlisted command execution (no shell by default)
  config.rs     projects registry, threads, tokens
  ui.rs         desktop UI API (browse, tree, file, git, activity)
  ui_app.html   the entire frontend, one file, no build step
  audit.rs      append-only audit log
src-tauri/      desktop app shell (window, tray, installer config)
tests/          end-to-end smoke tests over real HTTP
```

Detailed development notes live in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Security notes

- Wasla only works while your PC is on, the app is running, and `tailscale serve` is up. Closing the window hides it to the tray; **Quit** from the tray stops access immediately.
- The MCP token and the UI admin token are separate secrets; neither grants the other's access.
- If Muse suddenly gets `401` errors, the token was probably rotated. Copy the current one from **Settings → Copy MCP token** and reconnect through Muse's secure link.
- Optional flags exist for broader access (`--allow-shell`, `--allow-secrets`, `--no-approval`). They are off by default, print loud warnings, and are not recommended.

## Roadmap

- Background dev-server management (start, logs, stop) from the app
- Code signing for the installer
- macOS and Linux desktop builds

## License

MIT

---

Made by **Ahmed Ezz AlHimaly**.
