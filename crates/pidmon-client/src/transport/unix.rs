use std::path::Path;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use pidmon_core::{
    AuthTier, ClientRequest, CoreError, DaemonResponse, DaemonStatus, FRAME_LEN_PREFIX_BYTES,
    IPC_PROTOCOL_VERSION, MAX_IPC_FRAME_BYTES, decode_payload, encode_payload,
};
use tokio::net::UnixStream;
use tokio::time::timeout;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

use crate::error::ClientError;

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Negotiated session metadata returned after a successful daemon handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeInfo {
    pub protocol_version: u16,
    pub daemon_version: String,
    pub auth_tier: AuthTier,
}

/// Framed async Unix domain socket client communicating with `pidmond`.
pub struct IpcClient {
    framed: Framed<UnixStream, LengthDelimitedCodec>,
    request_timeout: Duration,
}

impl IpcClient {
    /// Connects to `socket_path` and completes the versioned `Handshake` exchange.
    pub async fn connect(
        socket_path: &Path,
        client_name: &str,
    ) -> Result<(Self, HandshakeInfo), ClientError> {
        let stream = timeout(DEFAULT_REQUEST_TIMEOUT, UnixStream::connect(socket_path))
            .await
            .map_err(|_| ClientError::Timeout)??;

        let codec = LengthDelimitedCodec::builder()
            .big_endian()
            .length_field_length(FRAME_LEN_PREFIX_BYTES)
            .max_frame_length(MAX_IPC_FRAME_BYTES)
            .new_codec();

        let mut client = Self {
            framed: Framed::new(stream, codec),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        };

        let response = client
            .send_request(&ClientRequest::Handshake {
                protocol_version: IPC_PROTOCOL_VERSION,
                client_name: client_name.to_string(),
            })
            .await?;

        match response {
            DaemonResponse::HandshakeAck {
                protocol_version,
                daemon_version,
                auth_tier,
            } => {
                if protocol_version != IPC_PROTOCOL_VERSION {
                    return Err(ClientError::Core(CoreError::ProtocolVersionMismatch {
                        client: IPC_PROTOCOL_VERSION,
                        daemon: protocol_version,
                    }));
                }

                Ok((
                    client,
                    HandshakeInfo {
                        protocol_version,
                        daemon_version,
                        auth_tier,
                    },
                ))
            }
            DaemonResponse::Error { code, message } => {
                Err(ClientError::DaemonError { code, message })
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Sends a `Ping` request and returns measured round-trip latency upon matching `Pong`.
    pub async fn ping(&mut self, nonce: u64) -> Result<Duration, ClientError> {
        let started = Instant::now();
        let response = self.send_request(&ClientRequest::Ping { nonce }).await?;
        let elapsed = started.elapsed();

        match response {
            DaemonResponse::Pong { nonce: reply } if reply == nonce => Ok(elapsed),
            DaemonResponse::Error { code, message } => {
                Err(ClientError::DaemonError { code, message })
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Queries the daemon for its current operational snapshot.
    pub async fn get_status(&mut self) -> Result<DaemonStatus, ClientError> {
        let response = self.send_request(&ClientRequest::GetStatus).await?;
        match response {
            DaemonResponse::Status(status) => Ok(status),
            DaemonResponse::Error { code, message } => {
                Err(ClientError::DaemonError { code, message })
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    async fn send_request(
        &mut self,
        request: &ClientRequest,
    ) -> Result<DaemonResponse, ClientError> {
        let payload = encode_payload(request)?;

        timeout(self.request_timeout, self.framed.send(Bytes::from(payload)))
            .await
            .map_err(|_| ClientError::Timeout)??;

        let frame = timeout(self.request_timeout, self.framed.next())
            .await
            .map_err(|_| ClientError::Timeout)?
            .ok_or(ClientError::ConnectionClosed)??;

        let response = decode_payload::<DaemonResponse>(&frame)?;
        Ok(response)
    }
}
