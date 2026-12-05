use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use pidmon_client::{AppModel, ConnectionState};

/// Renders the primary daemon status overview panel.
pub fn render_daemon_status_card(frame: &mut Frame<'_>, area: Rect, model: &AppModel) {
    let mut lines = vec![
        kv_line("Socket", model.socket_path.display().to_string()),
        kv_line("State", describe_connection(&model.connection)),
    ];

    if let Some(status) = &model.status {
        let ping_text = model
            .last_ping_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "pending".to_string());

        lines.push(kv_line("Host", status.info.hostname.clone()));
        lines.push(kv_line("Daemon Version", status.info.version.clone()));
        lines.push(kv_line(
            "IPC Protocol",
            format!("v{}", status.info.protocol_version),
        ));
        lines.push(kv_line("Daemon PID", status.info.pid.to_string()));
        lines.push(kv_line("Uptime", format_uptime(status.uptime_secs)));
        lines.push(kv_line("Auth Tier", status.auth_tier.to_string()));
        lines.push(kv_line("Active Clients", status.active_clients.to_string()));
        lines.push(kv_line("Ping RTT", ping_text));
    } else {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "Waiting for pidmond telemetry connection. Press 'r' to retry or 'q' to exit.",
            Style::default().fg(Color::Gray),
        ));
    }

    let card = Paragraph::new(lines)
        .block(
            Block::default()
                .title(" Daemon Status ")
                .borders(Borders::ALL),
        )
        .wrap(Wrap { trim: false });

    frame.render_widget(card, area);
}

fn kv_line(label: &'static str, value: String) -> Line<'static> {
    Line::from(vec![
        Span::styled(
            format!(" {label:<16} "),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(value),
    ])
}

fn describe_connection(state: &ConnectionState) -> String {
    match state {
        ConnectionState::Disconnected => "Disconnected".to_string(),
        ConnectionState::Connecting => "Connecting...".to_string(),
        ConnectionState::Connected => "Connected".to_string(),
        ConnectionState::Reconnecting {
            attempt,
            last_error,
        } => format!("Reconnecting (attempt {attempt}): {last_error}"),
    }
}

fn format_uptime(total_secs: u64) -> String {
    let hours = total_secs / 3_600;
    let minutes = (total_secs % 3_600) / 60;
    let seconds = total_secs % 60;
    format!("{hours}h {minutes:02}m {seconds:02}s")
}
