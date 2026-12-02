pub mod action;
pub mod app;
pub mod capture;
pub mod cli;
pub mod cli_output;
pub mod components;
pub mod config;
pub mod enums;
pub mod layout;
pub mod mdns;
pub mod mode;
pub mod privs;
pub mod scan_core;
pub mod tui;
pub mod utils;
pub mod widgets;

use clap::Parser;
use cli::Cli;
use color_eyre::eyre::Result;

use crate::{
    app::App,
    utils::{initialize_logging, initialize_panic_handler},
};

async fn tokio_main() -> Result<()> {
    initialize_logging()?;

    initialize_panic_handler()?;

    let args = Cli::parse();

    // -- one-shot CLI subcommands print to stdout and exit; no subcommand starts the TUI
    if let Some(command) = args.command {
        cli::run(command).await?;
        return Ok(());
    }

    let mut app = App::new(args.tick_rate, args.frame_rate)?;
    app.run().await?;

    Ok(())
}

fn main() -> Result<()> {
    // -- before any thread exists: a setuid run must not trust the caller's
    // PATH or file-location variables
    privs::sanitize_environment();
    // -- a setcap install: let `iw` inherit the network capabilities
    #[cfg(target_os = "linux")]
    privs::caps::raise_ambient_net_caps();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if let Err(e) = runtime.block_on(tokio_main()) {
        eprintln!("{} error: Something went wrong", env!("CARGO_PKG_NAME"));
        Err(e)
    } else {
        Ok(())
    }
}
