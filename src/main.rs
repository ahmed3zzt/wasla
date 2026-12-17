//! Headless CLI entry point. The desktop app in `src-tauri/` runs the
//! same server in-process; this binary is for console/service use:
//! `wasla --root E:\play --port 8765`.

fn main() {
    wasla::cli_main();
}
