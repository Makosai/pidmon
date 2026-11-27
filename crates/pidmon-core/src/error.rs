use thiserror::Error;

/// Errors produced by pure domain validation, configuration parsing, and IPC framing.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("configuration input exceeds maximum size of {max} bytes (got {len})")]
    ConfigTooLarge { len: usize, max: usize },

    #[error("configuration parse error: {0}")]
    ConfigParse(#[from] toml::de::Error),

    #[error("invalid configuration ({field}): {reason}")]
    ConfigValidation { field: &'static str, reason: String },

    #[error("IPC frame exceeds maximum size of {max} bytes (got {len})")]
    FrameTooLarge { len: usize, max: usize },

    #[error("IPC frame is truncated (expected {expected} bytes, got {actual})")]
    FrameTruncated { expected: usize, actual: usize },

    #[error("IPC frame contains {extra} trailing unconsumed bytes")]
    TrailingBytes { extra: usize },

    #[error("IPC serialization error: {0}")]
    Serialization(#[from] postcard::Error),

    #[error("unsupported IPC protocol version {client} (daemon supports {daemon})")]
    ProtocolVersionMismatch { client: u16, daemon: u16 },

    #[error("permission denied: {0}")]
    Unauthorized(String),
}
