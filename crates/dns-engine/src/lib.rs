#![deny(unsafe_code)]

pub mod benchmark;
pub mod client;
pub mod fakeip;
pub mod mobileconfig;
pub mod nrpt_native;
pub mod router;
pub mod sanity;
pub mod server;
pub mod windows_dns;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Core error: {0}")]
    Core(#[from] agent_ai_proxy_core::CoreError),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Invalid bind address `{0}`: must be loopback")]
    InvalidBindAddress(String),

    #[error("DNS protocol error: {0}")]
    Protocol(String),

    #[error("TLS/QUIC error: {0}")]
    Tls(String),

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("Invalid mobileconfig: {0}")]
    InvalidMobileconfig(String),

    #[error("Timeout")]
    Timeout,

    #[error("Upstream DNS failed: {0}")]
    UpstreamFailed(String),

    #[error("Windows DNS operation failed: {0}")]
    WindowsDns(String),
}

pub type Result<T> = std::result::Result<T, DnsError>;

pub use benchmark::{DnsBenchRow, DnsVerdict, run_dns_benchmark};
pub use client::exchange_dns;
pub use fakeip::FakeIpTable;
pub use mobileconfig::parse_mobileconfig;
pub use router::DomainDnsRouter;
pub use sanity::is_bogus_answer;
pub use server::LocalDnsServer;
