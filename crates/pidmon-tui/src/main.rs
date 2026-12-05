#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use pidmon_core::config::DEFAULT_SOCKET_PATH;

/// Command-line options for the `pidmon-tui` terminal client.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "pidmon-tui",
    version,
    about = "Pidmon terminal security dashboard"
)]
struct CliArgs {
    /// Path to the `pidmond` Unix domain socket.
    #[arg(short, long, value_name = "PATH", default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,
}

#[cfg(unix)]
#[tokio::main]
async fn main() -> ExitCode {
    let args = CliArgs::parse();

    install_panic_hook();
    let mut terminal = ratatui::init();
    let result = pidmon_tui::app::run_tui(&mut terminal, args.socket).await;
    ratatui::restore();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("pidmon-tui error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    let _ = CliArgs::parse();
    eprintln!("pidmon-tui is supported only on Linux/Unix hosts");
    ExitCode::FAILURE
}

#[cfg(unix)]
fn install_panic_hook() {
    let original_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        ratatui::restore();
        original_hook(panic_info);
    }));
}
