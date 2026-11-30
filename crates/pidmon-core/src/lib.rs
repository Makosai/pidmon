#![forbid(unsafe_code)]

pub mod config;
pub mod domain;
pub mod error;
pub mod protocol;

pub use config::DaemonConfig;
pub use domain::{AuthTier, DaemonInfo, DaemonStatus, LogLevel};
pub use error::CoreError;
pub use protocol::{
    ClientRequest, DaemonResponse, ErrorCode, FRAME_LEN_PREFIX_BYTES, IPC_PROTOCOL_VERSION,
    MAX_IPC_FRAME_BYTES, decode_frame, decode_frame_length, decode_payload, encode_frame,
    encode_payload,
};
