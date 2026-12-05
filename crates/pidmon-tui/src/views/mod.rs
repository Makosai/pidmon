use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};

use pidmon_client::AppModel;

use crate::molecules::{render_footer, render_header};
use crate::organisms::render_daemon_status_card;

/// Renders the standby dashboard composed from header, daemon status card, and footer.
pub fn render_standby_view(frame: &mut Frame<'_>, model: &AppModel) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    render_header(frame, chunks[0], model);
    render_daemon_status_card(frame, chunks[1], model);
    render_footer(frame, chunks[2], model);
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use pidmon_client::{AppModel, ConnectionState};
    use pidmon_core::{AuthTier, DaemonInfo, DaemonStatus, IPC_PROTOCOL_VERSION};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::render_standby_view;

    fn render_to_string(model: &AppModel) -> String {
        let backend = TestBackend::new(80, 20);
        let mut terminal = Terminal::new(backend).expect("test terminal");
        terminal
            .draw(|frame| render_standby_view(frame, model))
            .expect("draw standby view");

        let buffer = terminal.backend().buffer();
        let mut text = String::new();
        for y in 0..buffer.area.height {
            for x in 0..buffer.area.width {
                text.push_str(buffer[(x, y)].symbol());
            }
            text.push('\n');
        }
        text
    }

    #[test]
    fn renders_disconnected_and_reconnecting_states_cleanly() {
        let mut model = AppModel::new(PathBuf::from("/run/pidmon/pidmond.sock"));
        let disconnected = render_to_string(&model);
        assert!(disconnected.contains("DISCONNECTED"));
        assert!(disconnected.contains("/run/pidmon/pidmond.sock"));

        model.connection = ConnectionState::Reconnecting {
            attempt: 2,
            last_error: "connection refused".to_string(),
        };
        let reconnecting = render_to_string(&model);
        assert!(reconnecting.contains("RECONNECTING"));
        assert!(reconnecting.contains("attempt 2"));
    }

    #[test]
    fn renders_connected_status_with_auth_tier_and_ping() {
        let socket = PathBuf::from("/tmp/pidmond-test.sock");
        let mut model = AppModel::new(socket.clone());
        model.connection = ConnectionState::Connected;
        model.daemon_version = Some("0.1.0".to_string());
        model.protocol_version = Some(IPC_PROTOCOL_VERSION);
        model.auth_tier = Some(AuthTier::Control);
        model.last_ping_ms = Some(3);
        model.status = Some(DaemonStatus {
            info: DaemonInfo {
                version: "0.1.0".to_string(),
                protocol_version: IPC_PROTOCOL_VERSION,
                pid: 777,
                hostname: "linux-box".to_string(),
            },
            uptime_secs: 3665,
            socket_path: socket,
            auth_tier: AuthTier::Control,
            active_clients: 1,
        });

        let screen = render_to_string(&model);
        assert!(screen.contains("CONNECTED"));
        assert!(screen.contains("CONTROL"));
        assert!(screen.contains("linux-box"));
        assert!(screen.contains("1h 01m 05s"));
        assert!(screen.contains("3 ms"));
    }
}
