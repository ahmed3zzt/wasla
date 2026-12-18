# Wasla — وصلة

**Use any AI assistant as your coding agent, right inside your project.**

Wasla is a Windows desktop app that connects your AI assistant to the project folders you choose on your PC, over your private [Tailscale](https://tailscale.com) network. Your assistant reads your codebase, edits real files, runs your tests and fixes what fails — while you approve anything important.

Wasla speaks [MCP](https://modelcontextprotocol.io), the open protocol for AI tools, so it is not tied to one assistant: it works with Muse today, and other MCP-compatible assistants and editors — such as Cursor, Windsurf, Cline or VS Code — can connect the same way.

🌐 Website: https://ahmed3zzt.github.io/wasla/
⬇️ Download: https://github.com/ahmed3zzt/wasla/releases/latest

## Chat assistant vs. coding agent

| AI assistant in chat only | AI assistant with Wasla |
| --- | --- |
| You copy code back and forth | The assistant edits the real files itself |
| It can't see your project | It explores your codebase |
| It can't run your tests | It runs tests and fixes failures |
| You apply every change by hand | You just review and approve |

## Features

- 📁 **Your folders only** — add projects with the native Windows folder picker; nothing else is reachable.
- ✅ **Approvals** — deletes, installs, `git commit`/`push` and sensitive config wait for your decision in the app.
- 🔒 **Secrets locked** — `.env`, private keys and certificates can never be opened.
- ↩️ **Undo built in** — every write keeps a backup; deletes go to a trash folder in the project.
- 🧾 **Activity log** — everything the assistant did: files, commands, approvals.
- 🖥️ **Desktop app** — Tauri 2 + system tray. Close the window, Wasla keeps running; quit from the tray to cut access.

## Permission model

Enforced by Wasla itself, not by a prompt:

| Tier | What the assistant can do |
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

5. In Wasla, **Settings → Copy MCP token**, then connect your assistant using your Tailscale address (`https://<machine>.<tailnet>.ts.net/mcp`) and the token through its secure setup. Never paste the token in chat.

Then just ask your assistant to build, fix or explain — it works in your project, and important actions wait for your approval in the app.

## Connect your AI assistant

Send this prompt to any MCP-compatible assistant. Replace `<WASLA_URL>` with `http://127.0.0.1:8765/mcp` if the assistant runs on the same PC, or your Tailscale address `https://<device>.<tailnet>.ts.net/mcp`, and `<MCP_TOKEN>` with the token from Wasla **Settings → Copy MCP token** (put it in the assistant's MCP settings, never share it).

Note: the prompt alone doesn't connect anything — the assistant must support MCP, and the connection itself is added in its settings with the URL and token above. The prompt makes it understand Wasla and work on it correctly from the first message.

```text
You are my coding agent. Connect to Wasla, my local MCP dev bridge, and work directly inside my real project folders on my PC.

Connection details:
- MCP server name: wasla
- Transport: Streamable HTTP
- URL: <WASLA_URL>
- Auth: Authorization: Bearer <MCP_TOKEN>

If you can add MCP servers yourself, add Wasla with the details above now. If you cannot, give me the exact config/settings steps for your platform, then wait for me to confirm it is connected.

After connecting:
1. Call bridge_info first and tell me which projects are connected.
2. Work only inside those connected project folders.
3. Never read or ask for secrets: no .env files, keys, tokens, or credentials.
4. You may freely read, search, write, and patch code and project files, and run ordinary dev commands (tests, build, git status/diff).
5. Ask me before anything important: deleting files, installing packages, git commit/push/pull/reset, shell commands, or editing sensitive config files.
6. If a tool returns approval_required, stop, tell me what is waiting for my approval in the Wasla app, and only retry the same call with the approval_id after I confirm I approved it.
7. After every change, verify it (read the file back and/or run the tests) and tell me exactly which files you changed.
8. If the connection fails, do not keep retrying. Tell me to check that my PC is on, Wasla is running, and tailscale serve is up.

My first task: <WRITE YOUR TASK HERE>
```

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
