use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;

use pidmon_client::ConnectionState;
use pidmon_core::AuthTier;

/// Styled status pill summarizing the daemon IPC connection state.
pub fn connection_pill(state: &ConnectionState) -> Span<'static> {
    match state {
        ConnectionState::Connected => Span::styled(
            " CONNECTED ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        ConnectionState::Connecting => Span::styled(
            " CONNECTING ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        ConnectionState::Reconnecting { .. } => Span::styled(
            " RECONNECTING ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        ),
        ConnectionState::Disconnected => Span::styled(
            " DISCONNECTED ",
            Style::default()
                .fg(Color::White)
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        ),
    }
}

/// Styled badge indicating the peer's resolved `SO_PEERCRED` authorization tier.
pub fn auth_tier_badge(tier: Option<AuthTier>) -> Span<'static> {
    match tier {
        Some(AuthTier::Control) => Span::styled(
            " CONTROL ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Some(AuthTier::ReadOnly) => Span::styled(
            " READ-ONLY ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Blue)
                .add_modifier(Modifier::BOLD),
        ),
        None => Span::styled(
            " AUTH: NONE ",
            Style::default().fg(Color::Gray).bg(Color::DarkGray),
        ),
    }
}

/// Keybinding hint pair rendered inside footer bars.
pub fn key_hint(key: &'static str, label: &'static str) -> Vec<Span<'static>> {
    vec![
        Span::styled(
            format!("[{key}]"),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(" {label}  ")),
    ]
}
