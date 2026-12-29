#![deny(unsafe_code)]

pub mod amnezia;
pub mod autoroute;
pub mod bridge;
pub mod dpi_probe;
pub mod finder;
pub mod pac;
pub mod probe;
pub mod upstream;
pub mod warp;
pub mod xray_config;
pub mod xray_supervisor;
pub mod xray_uri;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Core error: {0}")]
    Core(#[from] agent_ai_proxy_core::CoreError),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Connection timed out")]
    Timeout,

    #[error("Invalid target or parameter: {0}")]
    InvalidTarget(String),

    #[error("DNS resolution failed for `{0}`")]
    DnsFailed(String),

    #[error("Proxy rejected CONNECT with HTTP {status}: {reason}")]
    ProxyRejected { status: u16, reason: String },

    #[error("Destination unreachable via upstream: {0}")]
    DestinationUnreachable(String),

    #[error("SOCKS handshake error: {0}")]
    SocksError(String),

    #[error("TLS error: {0}")]
    TlsError(String),

    #[error("Xray sidecar error: {0}")]
    Xray(String),

    #[error("Auto-route failed: {0}")]
    AutoRouteFailed(String),
}

pub type Result<T> = std::result::Result<T, NetError>;

pub use autoroute::{
    DeepSweepCandidate, DeepSweepMode, DeepSweepProgress, DeepSweepRecommendation, DeepSweepResult,
    DeepSweepStepResult, DeepSweepStepStatus, compose_deep_sweep_recommendation,
};
pub use bridge::{AsyncDnsCandidateResolver, ServiceUpstreamHealth, TrafficEvent};
pub use warp::{
    UsqueSupervisor, WARP_FAST_PROBE_TIMEOUT, WarpRaceOutcome, WarpTransportKind,
    build_usque_l4_socks_args, build_usque_register_args, race_warp_endpoint_probes,
    start_and_verify_builtin_warp_with_masque, start_usque_masque_socks,
};
