# Wasla — وصلة

**Use Muse as your coding agent, right inside your project.**

Wasla is a Windows desktop app that connects Muse to the project folders you choose on your PC, over your private [Tailscale](https://tailscale.com) network. Muse reads your codebase, edits real files, runs your tests and fixes what fails — while you approve anything important.

🌐 Website: https://ahmed3zzt.github.io/wasla/
⬇️ Download: https://github.com/ahmed3zzt/wasla/releases/latest

## Chat assistant vs. coding agent

| Muse in chat only | Muse with Wasla |
| --- | --- |
| You copy code back and forth | Muse edits the real files itself |
| It can't see your project | It explores your codebase |
| It can't run your tests | It runs tests and fixes failures |
| You apply every change by hand | You just review and approve |

## Features

- 📁 **Your folders only** — add projects with the native Windows folder picker; nothing else is reachable.
- ✅ **Approvals** — deletes, installs, `git commit`/`push` and sensitive config wait for your decision in the app.
- 🔒 **Secrets locked** — `.env`, private keys and certificates can never be opened.
- ↩️ **Undo built in** — every write keeps a backup; deletes go to a trash folder in the project.
- 🧾 **Activity log** — everything Muse did: files, commands, approvals.
- 🖥️ **Desktop app** — Tauri 2 + system tray. Close the window, Wasla keeps running; quit from the tray to cut access.

## Permission model

Enforced by Wasla itself, not by a prompt:

| Tier | What Muse can do |
| --- | --- |
| **Free** | Read, search and edit project files; run dev commands (`bun`, `git`, `cargo`, `node`…); view git status/diffs |
| **Ask first** | Delete files, install packages, `git commit`/`push`/`checkout`/`reset`, edit sensitive config, shell commands |
| **Forbidden** | Secrets (`.env`, keys, certificates); anything outside your project folders |

Wasla listens only on `127.0.0.1`. It is reachable solely through your private tailnet, and every request needs your secret token.

## Setup (5 minutes)

1. **Install Wasla** from [Releases](https://github.com/ahmed3zzt/wasla/releases/latest). If SmartScreen warns (the installer isn't code-signed yet), choose **More info → Run anyway**.
2. **Install [Tailscale](https://tailscale.com/download/windows)** and sign in.
3. Open Wasla → **Add project** → pick your project folder.
4. In PowerShell, expose Wasla on your tailnet:

   ```powershell
   tailscale serve --bg 8765
   ```

5. In Wasla, **Settings → Copy MCP token**, then connect Muse using your Tailscale address (`https://<machine>.<tailnet>.ts.net/mcp`) and the token through Muse's secure setup. Never paste the token in chat.

Then just ask Muse to build, fix or explain — it works in your project, and important actions wait for your approval in the app.

## Build from source

Requires [Rust](https://rustup.rs) and the Tauri 2 prerequisites.

```powershell
cargo tauri build
# installer: src-tauri\target\release\bundle\nsis\Wasla_1.0.0_x64-setup.exe
```

Run the tests:

```powershell
cargo test
python tests/smoke.py target/release/wasla
```

## Tech

Rust (axum + tokio) · Tauri 2 · MCP Streamable HTTP · Tailscale Serve. No Electron, no cloud backend, no telemetry.

## License

MIT

---

Made by **Ahmed Ezz AlHimaly**.
