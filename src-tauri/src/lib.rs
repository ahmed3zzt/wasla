//! Wasla desktop app: a normal Windows application (Tauri 2, system
//! WebView2 — no Electron, no browser, no URL to type).
//!
//! It runs the exact same bridge server as the CLI, in-process, and
//! shows the Wasla UI in its own window. Closing the window hides it
//! to the system tray so the bridge keeps running for Muse; Quit in
//! the tray menu stops everything. A second launch just focuses the
//! running window (single-instance).
//!
//! Auto-login: a fresh bootstrap secret is generated per launch, kept
//! only in this process's memory, and injected into the webview with
//! an initialization script. The page exchanges it at POST
//! /ui/bootstrap for a normal admin session cookie, so Ahmed never
//! pastes the admin token into his own app. The endpoint exists only
//! when the server was started by this app; CLI mode 404s it. See
//! `ui::bootstrap` in the core crate for the full reasoning.

use std::sync::Mutex;

use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

struct DesktopState {
    server: Mutex<Option<wasla::RunningServer>>,
}

fn generate_secret() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS random source");
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn show_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub fn run() {
    let bootstrap_secret = generate_secret();

    // Start the bridge on its own thread/runtime. start_server binds
    // before returning, so the port is known before the window opens.
    // Port fallback: if 8765 is taken (e.g. the CLI is running), the
    // app still opens on the next free port instead of failing.
    let (port_tx, port_rx) =
        std::sync::mpsc::channel::<Result<(u16, wasla::RunningServer), String>>();
    let secret_for_server = bootstrap_secret.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        runtime.block_on(async move {
            let config = wasla::ServerConfig {
                desktop_bootstrap: Some(secret_for_server),
                console_approvals: false,
                banner: false,
                port_fallback: true,
                ..wasla::ServerConfig::default()
            };
            let result = wasla::start_server(config)
                .await
                .map(|server| (server.port, server));
            let _ = port_tx.send(result);
            // Keep the runtime (and therefore the server task) alive
            // until the process exits via tray Quit.
            std::future::pending::<()>().await;
        });
    });

    let (port, server) = match port_rx.recv() {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            eprintln!("Wasla could not start its local server: {e}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("Wasla server thread died during startup");
            std::process::exit(1);
        }
    };

    let init_script = format!(
        "window.__WASLA_BOOTSTRAP__ = {};",
        serde_json::to_string(&bootstrap_secret).unwrap_or_else(|_| "\"\"".to_string())
    );

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .manage(DesktopState {
            server: Mutex::new(Some(server)),
        })
        .setup(move |app| {
            let url: tauri::Url = format!("http://127.0.0.1:{port}/")
                .parse()
                .expect("loopback URL");
            WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url))
                .title("Wasla")
                .inner_size(1200.0, 800.0)
                .min_inner_size(900.0, 600.0)
                .background_color(tauri::window::Color(23, 24, 28, 255))
                .initialization_script(&init_script)
                .build()?;

            // System tray: Show / Hide / Quit. Left click shows.
            let show = MenuItem::with_id(app, "show", "Show Wasla", true, None::<&str>)?;
            let hide = MenuItem::with_id(app, "hide", "Hide", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &hide, &quit])?;
            let mut tray = TrayIconBuilder::new()
                .tooltip("Wasla")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main(app),
                    "hide" => {
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.hide();
                        }
                    }
                    "quit" => {
                        // Stop the bridge, then exit. This is the only
                        // way out; closing the window just hides it.
                        if let Some(state) = app.try_state::<DesktopState>() {
                            if let Ok(mut slot) = state.server.lock() {
                                if let Some(server) = slot.take() {
                                    tauri::async_runtime::block_on(server.shutdown());
                                }
                            }
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Close = hide to tray; the bridge keeps running for Muse.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running Wasla desktop app");
}
