use pidmon_core::{CoreError, ErrorCode};
use thiserror::Error;

/// Errors returned by local Unix socket IPC transport and protocol negotiation.
#[derive(Debug, Error)]
pub enum ClientError {
    #[error("IPC I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("IPC codec error: {0}")]
    Core(#[from] CoreError),

    #[error("IPC request timed out")]
    Timeout,

    #[error("daemon closed IPC connection")]
    ConnectionClosed,

    #[error("unexpected IPC response variant from daemon")]
    UnexpectedResponse,

    #[error("daemon rejected request ({code:?}): {message}")]
    DaemonError { code: ErrorCode, message: String },
}
