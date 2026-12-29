#![deny(unsafe_code)]

//! Tauri v2 desktop backend for `AgentAIProxy`.
//!
//! Coordinates the unprivileged local split-tunnel bridge, domain-aware DNS router,
//! DPAPI-encrypted secret store, Xray sidecar supervisor, resident elevated helper RPC,
//! application lifecycle/diagnostics/updater, system tray, and single-instance mutex.

pub mod commands;
pub mod file_dialog;
pub mod shutdown_hook;
pub mod single_instance;
pub mod state;
pub mod tray;

use thiserror::Error;

/// Unified error type for `agent-ai-proxy-desktop`.
#[derive(Debug, Error)]
pub enum DesktopError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core error: {0}")]
    Core(#[from] agent_ai_proxy_core::CoreError),

    #[error("DNS error: {0}")]
    Dns(#[from] agent_ai_proxy_dns_engine::DnsError),

    #[error("network engine error: {0}")]
    Net(#[from] agent_ai_proxy_net_engine::NetError),

    #[error("elevated helper error: {0}")]
    Helper(#[from] agent_ai_proxy_elevated_helper::HelperError),

    #[error("app manager error: {0}")]
    AppManager(#[from] agent_ai_proxy_app_manager::AppManagerError),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("HTTP error: {0}")]
    Http(String),

    #[error("archive error: {0}")]
    Archive(String),

    #[error("Win32 API `{op}` failed with error code {code}")]
    Win32 { op: &'static str, code: u32 },
}

pub type Result<T> = std::result::Result<T, DesktopError>;

pub use state::{
    AppCoordinator, AppStateSnapshot, AutostartSettingsView, CliCommand, CustomAppInput,
    DpiProbeReportView, DpiStrategyProbeResultView, NodeStabilityEntry, ProxyProfileView,
    RouteStateSnapshot, SaveProfileInput, ServiceRouteHealthState, ServiceRouteStatusEntry,
    SidecarStatus, parse_cli_args, run_cli_recover,
};
