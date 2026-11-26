#![deny(unsafe_code)]

pub mod bridge;
pub mod dpi_probe;
pub mod pac;
pub mod upstream;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Connection timed out")]
    Timeout,

    #[error("Invalid target or parameter: {0}")]
    InvalidTarget(String),

    #[error("DNS resolution failed for `{0}`")]
    DnsFailed(String),

    #[error("Proxy rejected CONNECT with HTTP {status}: {reason}")]
    ProxyRejected { status: u16, reason: String },

    #[error("SOCKS handshake error: {0}")]
    SocksError(String),

    #[error("TLS error: {0}")]
    TlsError(String),
}

pub type Result<T> = std::result::Result<T, NetError>;
