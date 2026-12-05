#![forbid(unsafe_code)]

pub mod error;
pub mod mvu;
pub mod transport;

pub use error::ClientError;
pub use mvu::{AppAction, AppCommand, AppModel, ConnectionState, update};
pub use transport::backoff::ReconnectBackoff;

#[cfg(unix)]
pub use transport::unix::{HandshakeInfo, IpcClient};
