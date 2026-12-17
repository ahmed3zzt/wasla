//! Wasla core library: the MCP bridge server shared by the CLI binary
//! (`wasla.exe --root ...`, headless) and the Tauri desktop app
//! (`src-tauri/`, normal Windows application with tray icon).
//!
//! Both front-ends run the exact same server code, so the security
//! model — localhost bind, bearer token on /mcp, admin cookie on the
//! UI, root sandbox, approval gate — is identical either way.

mod approval;
mod audit;
mod config;
mod runner;
mod sandbox;
mod tools;
mod ui;
mod util;

pub mod server;

pub use server::{cli_main, start_server, RunningServer, ServerConfig};
