use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use crossterm::event::{Event, EventStream, KeyCode, KeyEventKind, KeyModifiers};
use futures::StreamExt;
use pidmon_client::{AppAction, AppCommand, AppModel, IpcClient, ReconnectBackoff, update};
use ratatui::DefaultTerminal;
use tokio::time::{Instant, interval, sleep_until};

use crate::views::render_standby_view;

const POLL_INTERVAL: Duration = Duration::from_secs(2);
const CLIENT_NAME: &str = "pidmon-tui";

/// Runs the async Model-View-Update event loop until the user exits.
pub async fn run_tui(terminal: &mut DefaultTerminal, socket_path: PathBuf) -> Result<()> {
    let mut model = AppModel::new(socket_path);
    let mut backoff = ReconnectBackoff::default();
    let mut client: Option<IpcClient> = None;
    let mut ping_nonce: u64 = 1;
    let mut reconnect_deadline: Option<Instant> = None;
    let mut pending_commands: VecDeque<AppCommand> = VecDeque::new();

    pending_commands.extend(update(
        &mut model,
        AppAction::ConnectRequested,
        &mut backoff,
    ));

    let mut events = EventStream::new();
    let mut poll_tick = interval(POLL_INTERVAL);
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        drain_commands(
            &mut pending_commands,
            &mut model,
            &mut backoff,
            &mut client,
            &mut ping_nonce,
            &mut reconnect_deadline,
        )
        .await;

        terminal.draw(|frame| render_standby_view(frame, &model))?;

        if model.should_quit {
            break;
        }

        tokio::select! {
            maybe_event = events.next() => {
                match maybe_event {
                    Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                        if let Some(action) = map_key_to_action(key.code, key.modifiers) {
                            pending_commands.extend(update(&mut model, action, &mut backoff));
                        }
                    }
                    Some(Ok(Event::Resize(_, _))) => {}
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        pending_commands.extend(update(
                            &mut model,
                            AppAction::DaemonError { message: err.to_string() },
                            &mut backoff,
                        ));
                    }
                    None => break,
                }
            }
            _ = poll_tick.tick(), if client.is_some() => {
                pending_commands.push_back(AppCommand::FetchStatusAndPing);
            }
            _ = async {
                if let Some(deadline) = reconnect_deadline {
                    sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                reconnect_deadline = None;
                pending_commands.extend(update(&mut model, AppAction::ConnectRequested, &mut backoff));
            }
        }
    }

    Ok(())
}

async fn drain_commands(
    queue: &mut VecDeque<AppCommand>,
    model: &mut AppModel,
    backoff: &mut ReconnectBackoff,
    client: &mut Option<IpcClient>,
    ping_nonce: &mut u64,
    reconnect_deadline: &mut Option<Instant>,
) {
    while let Some(cmd) = queue.pop_front() {
        match cmd {
            AppCommand::Connect => {
                *reconnect_deadline = None;
                match IpcClient::connect(&model.socket_path, CLIENT_NAME).await {
                    Ok((connected, info)) => {
                        *client = Some(connected);
                        queue.extend(update(
                            model,
                            AppAction::Connected {
                                daemon_version: info.daemon_version,
                                protocol_version: info.protocol_version,
                                auth_tier: info.auth_tier,
                            },
                            backoff,
                        ));
                    }
                    Err(err) => {
                        *client = None;
                        queue.extend(update(
                            model,
                            AppAction::ConnectionLost {
                                reason: err.to_string(),
                            },
                            backoff,
                        ));
                    }
                }
            }
            AppCommand::FetchStatusAndPing => {
                let Some(active) = client.as_mut() else {
                    continue;
                };

                let nonce = *ping_nonce;
                *ping_nonce = ping_nonce.wrapping_add(1);

                match active.ping(nonce).await {
                    Ok(rtt) => {
                        let latency_ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
                        queue.extend(update(
                            model,
                            AppAction::PingMeasured { latency_ms },
                            backoff,
                        ));
                    }
                    Err(err) => {
                        *client = None;
                        queue.extend(update(
                            model,
                            AppAction::ConnectionLost {
                                reason: err.to_string(),
                            },
                            backoff,
                        ));
                        continue;
                    }
                }

                match active.get_status().await {
                    Ok(status) => {
                        queue.extend(update(model, AppAction::StatusUpdated(status), backoff));
                    }
                    Err(err) => {
                        *client = None;
                        queue.extend(update(
                            model,
                            AppAction::ConnectionLost {
                                reason: err.to_string(),
                            },
                            backoff,
                        ));
                    }
                }
            }
            AppCommand::ScheduleReconnect { delay } => {
                *reconnect_deadline = Some(Instant::now() + delay);
            }
        }
    }
}

fn map_key_to_action(code: KeyCode, modifiers: KeyModifiers) -> Option<AppAction> {
    match code {
        KeyCode::Char('q') | KeyCode::Char('Q') => Some(AppAction::QuitRequested),
        KeyCode::Char('c') if modifiers.contains(KeyModifiers::CONTROL) => {
            Some(AppAction::QuitRequested)
        }
        KeyCode::Char('r') | KeyCode::Char('R') => Some(AppAction::RefreshRequested),
        _ => None,
    }
}
