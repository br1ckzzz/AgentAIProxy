#![deny(unsafe_code)]

//! Core foundation crate for AgentAIProxy:
//! - Windows filesystem paths (`paths`)
//! - Versioned configuration & atomic persistence (`config`)
//! - Selective domain & IP routing rules (`routing`)
//! - Windows DPAPI encrypted secret storage (`dpapi`)
//! - Release-pinned sidecar checksum registry & SHA-256 verification (`sidecars`)
//! - Windows Job Object child process lifecycle (`job_object`)
//! - Secret-redacting structured logging & ring buffer (`logging`)

pub mod config;
pub mod dpapi;
pub mod dpi;
pub mod job_object;
pub mod logging;
pub mod paths;
pub mod routing;
pub mod sidecars;

use thiserror::Error;

/// Unified error type for `agent-ai-proxy-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Base64 decoding error: {0}")]
    Base64(#[from] base64::DecodeError),

    #[error("UTF-8 decoding error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Missing environment variable: {0}")]
    MissingEnv(String),

    #[error("Win32 API `{op}` failed with error code {code}")]
    Win32 { op: &'static str, code: u32 },
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, CoreError>;

pub use config::{
    AmneziaWgSummary, AntigravityAccount, AntigravityModelQuota, AntigravityQuotaGroup,
    AntigravityQuotaSnapshot, AppConfig, AutostartBypassMode, CONFIG_FILE_NAME, CONFIG_VERSION,
    ConfigStore, DnsProtocol, DnsRoutingScope, DnsServerConfig, DpiStrategy,
    MAX_NETWORK_ROUTE_MEMORY, NetworkRouteMemoryEntry, ProfileKind, ProfileSubscription,
    ProxyProfile, SocksVersion, ThemeMode, UiMode, WindowSize, XrayProtocol, XraySummary,
    default_public_proxy_sources, ensure_builtin_dns_servers, ensure_builtin_profiles,
    write_atomic_bytes, write_atomic_bytes_with_mode,
};
pub use dpapi::SecretStore;
pub use job_object::KillOnDropJob;
pub use logging::{LogEntry, LogLevel, LogRingBuffer, RedactingLogLayer, redact_secrets};
pub use paths::AppPaths;
pub use routing::{
    AiService, AiServiceGroup, DomainMatchKind, DomainRule, RouteAction, RoutingConfig,
    default_tspu_assist_domains, is_local_or_private_host, normalize_host, service_group_for_host,
};
pub use sidecars::{
    PinnedArtifact, SidecarKind, USQUE_DARWIN_AMD64, USQUE_DARWIN_ARM64, USQUE_LINUX_AMD64,
    USQUE_LINUX_ARM64, USQUE_WINDOWS_AMD64, USQUE_WINDOWS_ARM64, find_artifact, pinned_artifacts,
    usque_artifact_for_target, verify_file_sha256, verify_reader_sha256,
};
