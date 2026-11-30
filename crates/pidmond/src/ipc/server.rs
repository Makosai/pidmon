use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use pidmon_core::protocol::MAX_CLIENT_NAME_BYTES;
use pidmon_core::{
    AuthTier, ClientRequest, DaemonConfig, DaemonInfo, DaemonResponse, DaemonStatus, ErrorCode,
    FRAME_LEN_PREFIX_BYTES, IPC_PROTOCOL_VERSION, MAX_IPC_FRAME_BYTES, decode_payload,
    encode_payload,
};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use tracing::{debug, info, warn};

use crate::ipc::auth::{AuthPolicy, PeerCred};
use crate::ipc::socket::{bind_unix_socket, remove_stale_socket};

const MAX_CONCURRENT_CLIENTS: usize = 64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

struct DaemonState {
    config: DaemonConfig,
    auth: AuthPolicy,
    started_at: Instant,
    hostname: String,
    daemon_version: String,
    active_clients: AtomicU32,
}

/// Active Unix socket listener bound and ready to accept authorized clients.
pub struct BoundServer {
    listener: UnixListener,
    state: Arc<DaemonState>,
}

/// Binds the `pidmond` Unix domain socket with safe stale-socket checks and `SO_PEERCRED` policy.
pub fn bind_server(config: DaemonConfig) -> Result<BoundServer> {
    config.validate()?;
    let auth = AuthPolicy::from_host(&config.read_group, &config.admin_group);
    let listener = bind_unix_socket(&config.socket_path, &auth)?;
    let hostname = read_hostname();

    let state = Arc::new(DaemonState {
        config,
        auth,
        started_at: Instant::now(),
        hostname,
        daemon_version: env!("CARGO_PKG_VERSION").to_string(),
        active_clients: AtomicU32::new(0),
    });

    Ok(BoundServer { listener, state })
}

impl BoundServer {
    pub fn socket_path(&self) -> &Path {
        &self.state.config.socket_path
    }

    /// Runs the accept loop until `shutdown` resolves, then drains connections and removes the socket.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
        let mut tasks = tokio::task::JoinSet::new();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                accept_res = self.listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                                warn!("rejecting IPC client: concurrent client limit reached");
                                drop(stream);
                                continue;
                            };

                            let state = Arc::clone(&self.state);
                            tasks.spawn(async move {
                                let _permit = permit;
                                handle_client(stream, state).await;
                            });
                        }
                        Err(err) => {
                            warn!(error = %err, "failed to accept Unix socket connection");
                        }
                    }
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }

        let _ = timeout(DRAIN_TIMEOUT, async {
            while tasks.join_next().await.is_some() {}
        })
        .await;
        tasks.abort_all();

        drop(self.listener);
        if let Err(err) = remove_stale_socket(&self.state.config.socket_path) {
            warn!(
                socket = %self.state.config.socket_path.display(),
                error = %format!("{err:#}"),
                "failed to clean up Unix socket on shutdown"
            );
        }

        Ok(())
    }
}

struct ActiveClientGuard(Arc<DaemonState>);

impl ActiveClientGuard {
    fn enter(state: Arc<DaemonState>) -> Self {
        state.active_clients.fetch_add(1, Ordering::Relaxed);
        Self(state)
    }
}

impl Drop for ActiveClientGuard {
    fn drop(&mut self) {
        self.0.active_clients.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_client(stream: UnixStream, state: Arc<DaemonState>) {
    let cred = match stream.peer_cred() {
        Ok(cred) => PeerCred {
            uid: cred.uid(),
            gid: cred.gid(),
            pid: cred.pid(),
        },
        Err(err) => {
            warn!(error = %err, "failed to read SO_PEERCRED for incoming client");
            return;
        }
    };

    let Some(auth_tier) = state.auth.authorize_host_peer(cred) else {
        warn!(
            uid = cred.uid,
            gid = cred.gid,
            pid = ?cred.pid,
            "rejected unauthorized IPC peer"
        );
        return;
    };

    let _guard = ActiveClientGuard::enter(Arc::clone(&state));
    debug!(
        uid = cred.uid,
        gid = cred.gid,
        pid = ?cred.pid,
        tier = %auth_tier,
        "accepted authorized IPC peer"
    );

    let codec = LengthDelimitedCodec::builder()
        .big_endian()
        .length_field_length(FRAME_LEN_PREFIX_BYTES)
        .max_frame_length(MAX_IPC_FRAME_BYTES)
        .new_codec();
    let mut framed = Framed::new(stream, codec);

    let handshake_res = timeout(HANDSHAKE_TIMEOUT, framed.next()).await;
    let first_frame = match handshake_res {
        Ok(Some(Ok(bytes))) => bytes,
        Ok(Some(Err(err))) => {
            debug!(error = %err, "invalid initial IPC frame");
            let _ = send_response(
                &mut framed,
                &DaemonResponse::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "invalid or oversized IPC frame".to_string(),
                },
            )
            .await;
            return;
        }
        Ok(None) => return,
        Err(_) => {
            debug!("closing IPC client after handshake timeout");
            return;
        }
    };

    let handshake = match decode_payload::<ClientRequest>(&first_frame) {
        Ok(ClientRequest::Handshake {
            protocol_version,
            client_name,
        }) => (protocol_version, client_name),
        Ok(_) => {
            let _ = send_response(
                &mut framed,
                &DaemonResponse::Error {
                    code: ErrorCode::InvalidRequest,
                    message: "first IPC message must be Handshake".to_string(),
                },
            )
            .await;
            return;
        }
        Err(err) => {
            let _ = send_response(
                &mut framed,
                &DaemonResponse::Error {
                    code: ErrorCode::InvalidRequest,
                    message: format!("malformed IPC payload: {err}"),
                },
            )
            .await;
            return;
        }
    };

    let (client_proto, client_name) = handshake;
    if client_proto != IPC_PROTOCOL_VERSION {
        let _ = send_response(
            &mut framed,
            &DaemonResponse::Error {
                code: ErrorCode::UnsupportedProtocol,
                message: format!(
                    "unsupported protocol version {client_proto}; daemon requires {IPC_PROTOCOL_VERSION}"
                ),
            },
        )
        .await;
        return;
    }

    if !is_valid_client_name(&client_name) {
        let _ = send_response(
            &mut framed,
            &DaemonResponse::Error {
                code: ErrorCode::InvalidRequest,
                message: "invalid client_name in handshake".to_string(),
            },
        )
        .await;
        return;
    }

    info!(
        client = client_name,
        uid = cred.uid,
        tier = %auth_tier,
        "IPC client handshake succeeded"
    );

    let ack = DaemonResponse::HandshakeAck {
        protocol_version: IPC_PROTOCOL_VERSION,
        daemon_version: state.daemon_version.clone(),
        auth_tier,
    };
    if send_response(&mut framed, &ack).await.is_err() {
        return;
    }

    while let Some(frame_res) = framed.next().await {
        let bytes = match frame_res {
            Ok(bytes) => bytes,
            Err(err) => {
                debug!(error = %err, "closing IPC client after frame error");
                let _ = send_response(
                    &mut framed,
                    &DaemonResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: "invalid or oversized IPC frame".to_string(),
                    },
                )
                .await;
                break;
            }
        };

        let request = match decode_payload::<ClientRequest>(&bytes) {
            Ok(req) => req,
            Err(err) => {
                let _ = send_response(
                    &mut framed,
                    &DaemonResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: format!("malformed IPC payload: {err}"),
                    },
                )
                .await;
                break;
            }
        };

        let response = dispatch_request(request, auth_tier, &state);
        if send_response(&mut framed, &response).await.is_err() {
            break;
        }
    }
}

fn dispatch_request(
    request: ClientRequest,
    auth_tier: AuthTier,
    state: &DaemonState,
) -> DaemonResponse {
    match request {
        ClientRequest::Handshake { .. } => DaemonResponse::Error {
            code: ErrorCode::InvalidRequest,
            message: "handshake already completed".to_string(),
        },
        ClientRequest::Ping { nonce } => DaemonResponse::Pong { nonce },
        ClientRequest::GetStatus => DaemonResponse::Status(DaemonStatus {
            info: DaemonInfo {
                version: state.daemon_version.clone(),
                protocol_version: IPC_PROTOCOL_VERSION,
                pid: std::process::id(),
                hostname: state.hostname.clone(),
            },
            uptime_secs: state.started_at.elapsed().as_secs(),
            socket_path: state.config.socket_path.clone(),
            auth_tier,
            active_clients: state.active_clients.load(Ordering::Relaxed),
        }),
    }
}

async fn send_response(
    framed: &mut Framed<UnixStream, LengthDelimitedCodec>,
    resp: &DaemonResponse,
) -> Result<()> {
    let payload = encode_payload(resp)?;
    framed.send(Bytes::from(payload)).await?;
    Ok(())
}

fn is_valid_client_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CLIENT_NAME_BYTES
        && !name.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn read_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}
