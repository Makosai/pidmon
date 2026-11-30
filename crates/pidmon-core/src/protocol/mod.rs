use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::domain::{AuthTier, DaemonStatus};
use crate::error::CoreError;

/// Current binary IPC protocol version exchanged during handshake.
pub const IPC_PROTOCOL_VERSION: u16 = 1;

/// Hard maximum IPC frame payload length enforced before allocation or deserialization.
pub const MAX_IPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Length of the big-endian `u32` frame header prefix in bytes.
pub const FRAME_LEN_PREFIX_BYTES: usize = 4;

/// Maximum allowed UTF-8 byte length for a client identification string during handshake.
pub const MAX_CLIENT_NAME_BYTES: usize = 128;

/// Requests sent by unprivileged clients (`pidmon-tui`, `pidmon`, `pidmon-gui`) to `pidmond`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientRequest {
    Handshake {
        protocol_version: u16,
        client_name: String,
    },
    Ping {
        nonce: u64,
    },
    GetStatus,
}

/// Structured error categories returned over IPC without leaking internal traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    UnsupportedProtocol,
    Unauthorized,
    InvalidRequest,
    Internal,
}

/// Responses sent by `pidmond` to connected clients over the local Unix socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaemonResponse {
    HandshakeAck {
        protocol_version: u16,
        daemon_version: String,
        auth_tier: AuthTier,
    },
    Pong {
        nonce: u64,
    },
    Status(DaemonStatus),
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// Encodes an IPC message into a bounded `postcard` payload without a length prefix.
pub fn encode_payload<T: Serialize>(msg: &T) -> Result<Vec<u8>, CoreError> {
    let payload = postcard::to_stdvec(msg)?;
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(CoreError::FrameTooLarge {
            len: payload.len(),
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    Ok(payload)
}

/// Encodes an IPC message as a 4-byte big-endian length prefix followed by a `postcard` payload.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>, CoreError> {
    let payload = encode_payload(msg)?;
    let len_u32 = u32::try_from(payload.len()).map_err(|_| CoreError::FrameTooLarge {
        len: payload.len(),
        max: MAX_IPC_FRAME_BYTES,
    })?;

    let mut frame = Vec::with_capacity(FRAME_LEN_PREFIX_BYTES + payload.len());
    frame.extend_from_slice(&len_u32.to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

/// Parses and bounds-checks the 4-byte big-endian length header before allocating payload buffers.
pub fn decode_frame_length(header: &[u8]) -> Result<usize, CoreError> {
    if header.len() < FRAME_LEN_PREFIX_BYTES {
        return Err(CoreError::FrameTruncated {
            expected: FRAME_LEN_PREFIX_BYTES,
            actual: header.len(),
        });
    }

    let mut raw = [0u8; FRAME_LEN_PREFIX_BYTES];
    raw.copy_from_slice(&header[..FRAME_LEN_PREFIX_BYTES]);
    let len = u32::from_be_bytes(raw) as usize;

    if len > MAX_IPC_FRAME_BYTES {
        return Err(CoreError::FrameTooLarge {
            len,
            max: MAX_IPC_FRAME_BYTES,
        });
    }

    Ok(len)
}

/// Decodes a complete length-prefixed frame, rejecting oversized, truncated, or trailing bytes.
pub fn decode_frame<T: DeserializeOwned>(frame: &[u8]) -> Result<T, CoreError> {
    let payload_len = decode_frame_length(frame)?;
    let expected_total = FRAME_LEN_PREFIX_BYTES + payload_len;

    if frame.len() < expected_total {
        return Err(CoreError::FrameTruncated {
            expected: expected_total,
            actual: frame.len(),
        });
    }

    if frame.len() > expected_total {
        return Err(CoreError::TrailingBytes {
            extra: frame.len() - expected_total,
        });
    }

    decode_payload(&frame[FRAME_LEN_PREFIX_BYTES..expected_total])
}

/// Decodes a raw `postcard` payload, rejecting oversized inputs and unconsumed trailing bytes.
pub fn decode_payload<T: DeserializeOwned>(payload: &[u8]) -> Result<T, CoreError> {
    if payload.len() > MAX_IPC_FRAME_BYTES {
        return Err(CoreError::FrameTooLarge {
            len: payload.len(),
            max: MAX_IPC_FRAME_BYTES,
        });
    }

    let (msg, remainder) = postcard::take_from_bytes::<T>(payload)?;
    if !remainder.is_empty() {
        return Err(CoreError::TrailingBytes {
            extra: remainder.len(),
        });
    }

    Ok(msg)
}

#[cfg(test)]
mod tests;
