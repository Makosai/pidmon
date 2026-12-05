use std::path::PathBuf;
use std::time::Duration;

use pidmon_core::{AuthTier, DaemonStatus};

use crate::transport::backoff::ReconnectBackoff;

/// Current daemon connection lifecycle state displayed by UI clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting { attempt: u32, last_error: String },
}

/// Shared headless client state rendered by `pidmon-tui` and future UIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppModel {
    pub socket_path: PathBuf,
    pub connection: ConnectionState,
    pub daemon_version: Option<String>,
    pub protocol_version: Option<u16>,
    pub auth_tier: Option<AuthTier>,
    pub status: Option<DaemonStatus>,
    pub last_ping_ms: Option<u64>,
    pub notice: Option<String>,
    pub should_quit: bool,
}

impl AppModel {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            connection: ConnectionState::Disconnected,
            daemon_version: None,
            protocol_version: None,
            auth_tier: None,
            status: None,
            last_ping_ms: None,
            notice: None,
            should_quit: false,
        }
    }
}

/// Pure input events driving state transitions in `update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAction {
    ConnectRequested,
    Connected {
        daemon_version: String,
        protocol_version: u16,
        auth_tier: AuthTier,
    },
    StatusUpdated(DaemonStatus),
    PingMeasured {
        latency_ms: u64,
    },
    RefreshRequested,
    ConnectionLost {
        reason: String,
    },
    DaemonError {
        message: String,
    },
    QuitRequested,
}

/// Side-effect commands emitted by `update` for the runtime event loop to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppCommand {
    Connect,
    FetchStatusAndPing,
    ScheduleReconnect { delay: Duration },
}

/// Pure Model-View-Update reducer transitioning `AppModel` and emitting runtime commands.
pub fn update(
    model: &mut AppModel,
    action: AppAction,
    backoff: &mut ReconnectBackoff,
) -> Vec<AppCommand> {
    match action {
        AppAction::ConnectRequested => {
            model.connection = ConnectionState::Connecting;
            model.notice = Some(format!("Connecting to {}...", model.socket_path.display()));
            vec![AppCommand::Connect]
        }
        AppAction::Connected {
            daemon_version,
            protocol_version,
            auth_tier,
        } => {
            backoff.reset();
            model.connection = ConnectionState::Connected;
            model.daemon_version = Some(daemon_version);
            model.protocol_version = Some(protocol_version);
            model.auth_tier = Some(auth_tier);
            model.notice = Some("Connected to pidmond".to_string());
            vec![AppCommand::FetchStatusAndPing]
        }
        AppAction::StatusUpdated(status) => {
            model.auth_tier = Some(status.auth_tier);
            model.daemon_version = Some(status.info.version.clone());
            model.protocol_version = Some(status.info.protocol_version);
            model.status = Some(status);
            Vec::new()
        }
        AppAction::PingMeasured { latency_ms } => {
            model.last_ping_ms = Some(latency_ms);
            Vec::new()
        }
        AppAction::RefreshRequested => match model.connection {
            ConnectionState::Connected => {
                model.notice = Some("Refreshing daemon status...".to_string());
                vec![AppCommand::FetchStatusAndPing]
            }
            ConnectionState::Connecting => Vec::new(),
            ConnectionState::Disconnected | ConnectionState::Reconnecting { .. } => {
                model.connection = ConnectionState::Connecting;
                model.notice = Some("Reconnecting now...".to_string());
                vec![AppCommand::Connect]
            }
        },
        AppAction::ConnectionLost { reason } => {
            let delay = backoff.next_delay();
            let attempt = backoff.attempts();
            model.connection = ConnectionState::Reconnecting {
                attempt,
                last_error: reason.clone(),
            };
            model.status = None;
            model.last_ping_ms = None;
            model.notice = Some(format!("Disconnected ({reason}); retrying..."));
            vec![AppCommand::ScheduleReconnect { delay }]
        }
        AppAction::DaemonError { message } => {
            model.notice = Some(format!("Daemon error: {message}"));
            Vec::new()
        }
        AppAction::QuitRequested => {
            model.should_quit = true;
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests;
