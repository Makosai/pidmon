#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use pidmond::config::{CliArgs, load_config};

#[cfg(unix)]
#[tokio::main]
async fn main() -> ExitCode {
    let args = CliArgs::parse();

    let cfg = match load_config(
        args.config.as_deref(),
        args.socket.as_deref(),
        args.log_level,
    ) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("pidmond configuration error: {err:#}");
            return ExitCode::FAILURE;
        }
    };

    init_logging(cfg.log_level);

    let server = match pidmond::ipc::bind_server(cfg) {
        Ok(server) => server,
        Err(err) => {
            error!(error = %format!("{err:#}"), "failed to bind pidmond IPC server");
            return ExitCode::FAILURE;
        }
    };

    info!(
        socket = %server.socket_path().display(),
        version = env!("CARGO_PKG_VERSION"),
        "pidmond listening"
    );

    if let Err(err) = server.serve(shutdown_signal()).await {
        error!(error = %format!("{err:#}"), "pidmond exited with error");
        return ExitCode::FAILURE;
    }

    info!("pidmond shut down cleanly");
    ExitCode::SUCCESS
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    eprintln!("pidmond is supported only on Linux/Unix hosts");
    ExitCode::FAILURE
}

#[cfg(unix)]
fn init_logging(level: pidmon_core::LogLevel) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level.as_str()));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .compact()
        .init();
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = match signal(SignalKind::terminate()) {
        Ok(sig) => Some(sig),
        Err(err) => {
            error!(error = %err, "failed to install SIGTERM handler");
            None
        }
    };

    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            if let Err(err) = res {
                error!(error = %err, "SIGINT handler error");
            }
            info!("received SIGINT, shutting down");
        }
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {
            info!("received SIGTERM, shutting down");
        }
    }
}
