use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use pidmon_client::AppModel;

use crate::atoms::{auth_tier_badge, connection_pill, key_hint};

/// Renders the top header bar with application title, connection state, auth tier, and version.
pub fn render_header(frame: &mut Frame<'_>, area: Rect, model: &AppModel) {
    let version = model
        .daemon_version
        .as_deref()
        .map(|v| format!("pidmond v{v}"))
        .unwrap_or_else(|| "pidmond n/a".to_string());

    let line = Line::from(vec![
        Span::styled(
            " PIDMON ",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        connection_pill(&model.connection),
        Span::raw(" "),
        auth_tier_badge(model.auth_tier),
        Span::raw(format!("  {version}")),
    ]);

    let header = Paragraph::new(line).block(Block::default().borders(Borders::ALL));
    frame.render_widget(header, area);
}

/// Renders the bottom footer strip with keybindings and the latest status notice.
pub fn render_footer(frame: &mut Frame<'_>, area: Rect, model: &AppModel) {
    let mut spans = Vec::new();
    spans.push(Span::raw(" "));
    spans.extend(key_hint("r", "Refresh"));
    spans.extend(key_hint("q", "Quit"));

    if let Some(notice) = &model.notice {
        spans.push(Span::styled(
            format!("| {notice}"),
            Style::default().fg(Color::Gray),
        ));
    }

    let footer = Paragraph::new(Line::from(spans)).block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, area);
}
