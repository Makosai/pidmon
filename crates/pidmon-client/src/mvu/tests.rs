use std::path::PathBuf;
use std::time::Duration;

use pidmon_core::{AuthTier, DaemonInfo, DaemonStatus, IPC_PROTOCOL_VERSION};

use super::*;

fn sample_status(socket_path: PathBuf) -> DaemonStatus {
    DaemonStatus {
        info: DaemonInfo {
            version: "0.1.0".to_string(),
            protocol_version: IPC_PROTOCOL_VERSION,
            pid: 4242,
            hostname: "workstation".to_string(),
        },
        uptime_secs: 125,
        socket_path,
        auth_tier: AuthTier::ReadOnly,
        active_clients: 1,
    }
}

#[test]
fn transitions_through_connect_status_ping_and_quit() {
    let socket = PathBuf::from("/run/pidmon/pidmond.sock");
    let mut model = AppModel::new(socket.clone());
    let mut backoff = ReconnectBackoff::default();

    assert_eq!(model.connection, ConnectionState::Disconnected);

    let cmds = update(&mut model, AppAction::ConnectRequested, &mut backoff);
    assert_eq!(model.connection, ConnectionState::Connecting);
    assert_eq!(cmds, vec![AppCommand::Connect]);

    let cmds = update(
        &mut model,
        AppAction::Connected {
            daemon_version: "0.1.0".to_string(),
            protocol_version: IPC_PROTOCOL_VERSION,
            auth_tier: AuthTier::Control,
        },
        &mut backoff,
    );
    assert_eq!(model.connection, ConnectionState::Connected);
    assert_eq!(model.auth_tier, Some(AuthTier::Control));
    assert_eq!(cmds, vec![AppCommand::FetchStatusAndPing]);

    let status = sample_status(socket);
    let cmds = update(
        &mut model,
        AppAction::StatusUpdated(status.clone()),
        &mut backoff,
    );
    assert!(cmds.is_empty());
    assert_eq!(model.status, Some(status));
    assert_eq!(model.auth_tier, Some(AuthTier::ReadOnly));

    let cmds = update(
        &mut model,
        AppAction::PingMeasured { latency_ms: 2 },
        &mut backoff,
    );
    assert!(cmds.is_empty());
    assert_eq!(model.last_ping_ms, Some(2));

    let cmds = update(&mut model, AppAction::QuitRequested, &mut backoff);
    assert!(cmds.is_empty());
    assert!(model.should_quit);
}

#[test]
fn connection_loss_clears_stale_status_and_backs_off_with_cap() {
    let mut model = AppModel::new(PathBuf::from("/tmp/pidmond.sock"));
    let mut backoff = ReconnectBackoff::new(Duration::from_millis(250), Duration::from_secs(1));

    let _ = update(
        &mut model,
        AppAction::Connected {
            daemon_version: "0.1.0".to_string(),
            protocol_version: IPC_PROTOCOL_VERSION,
            auth_tier: AuthTier::Control,
        },
        &mut backoff,
    );
    let _ = update(
        &mut model,
        AppAction::PingMeasured { latency_ms: 4 },
        &mut backoff,
    );

    let cmds1 = update(
        &mut model,
        AppAction::ConnectionLost {
            reason: "socket closed".to_string(),
        },
        &mut backoff,
    );
    assert_eq!(
        cmds1,
        vec![AppCommand::ScheduleReconnect {
            delay: Duration::from_millis(250)
        }]
    );
    assert!(model.status.is_none());
    assert!(model.last_ping_ms.is_none());
    assert_eq!(
        model.connection,
        ConnectionState::Reconnecting {
            attempt: 1,
            last_error: "socket closed".to_string()
        }
    );

    let cmds2 = update(
        &mut model,
        AppAction::ConnectionLost {
            reason: "refused".to_string(),
        },
        &mut backoff,
    );
    assert_eq!(
        cmds2,
        vec![AppCommand::ScheduleReconnect {
            delay: Duration::from_millis(500)
        }]
    );

    let cmds3 = update(
        &mut model,
        AppAction::ConnectionLost {
            reason: "refused".to_string(),
        },
        &mut backoff,
    );
    assert_eq!(
        cmds3,
        vec![AppCommand::ScheduleReconnect {
            delay: Duration::from_secs(1)
        }]
    );

    // Subsequent retries stay capped at max delay.
    let cmds4 = update(
        &mut model,
        AppAction::ConnectionLost {
            reason: "refused".to_string(),
        },
        &mut backoff,
    );
    assert_eq!(
        cmds4,
        vec![AppCommand::ScheduleReconnect {
            delay: Duration::from_secs(1)
        }]
    );

    // Successful reconnect resets backoff attempts back to 0.
    let _ = update(
        &mut model,
        AppAction::Connected {
            daemon_version: "0.1.0".to_string(),
            protocol_version: IPC_PROTOCOL_VERSION,
            auth_tier: AuthTier::Control,
        },
        &mut backoff,
    );
    assert_eq!(backoff.attempts(), 0);
}

#[test]
fn refresh_triggers_reconnect_when_disconnected_or_reconnecting() {
    let mut model = AppModel::new(PathBuf::from("/tmp/pidmond.sock"));
    let mut backoff = ReconnectBackoff::default();

    let cmds = update(&mut model, AppAction::RefreshRequested, &mut backoff);
    assert_eq!(model.connection, ConnectionState::Connecting);
    assert_eq!(cmds, vec![AppCommand::Connect]);

    // While already connecting, duplicate refresh is ignored.
    let cmds = update(&mut model, AppAction::RefreshRequested, &mut backoff);
    assert!(cmds.is_empty());

    let _ = update(
        &mut model,
        AppAction::DaemonError {
            message: "permission denied".to_string(),
        },
        &mut backoff,
    );
    assert_eq!(
        model.notice.as_deref(),
        Some("Daemon error: permission denied")
    );
}
