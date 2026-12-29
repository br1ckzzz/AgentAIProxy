#![deny(unsafe_code)]

//! Application scanner, console trampoline shim coordinator, reversible config/shortcut
//! setup, selective Windows PAC, browser extension exporter, and offline recovery.

pub mod antigravity;
pub mod autostart;
pub mod configurator;
pub mod diagnostics;
pub mod extension;
pub mod external_proxies;
pub mod icons;
pub mod launcher;
mod net_inspect;
pub mod recovery;
pub mod scanner;
pub mod updater;
pub mod windows_pac;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use configurator::{rollback_app, setup_app, verify_and_repair_app};
pub use diagnostics::{
    ClientAuditItem, DiagnosticsReport, SystemConflictReport, find_running_desktop_apps,
    format_copyable_report, run_client_audit, run_full_diagnostics, run_service_diagnostics,
    run_system_conflict_scan,
};
pub use extension::export_browser_extension;
pub use external_proxies::{DiscoveredExternalProxy, discover_external_proxies};
pub use icons::{
    default_icon_cache_dir, extract_app_icon_data_url, extract_icon_from_exe, populate_app_icons,
};
pub use launcher::{
    LaunchOutcome, LaunchSpec, build_interactive_cli_console_command, build_launch_spec,
    launch_via_proxy, launch_with_options, uses_chromium_proxy_flag,
};
pub use recovery::{RecoveryOptions, RecoveryReport, recover_internet};
pub use scanner::{
    AppPathOverride, apply_app_overrides, load_app_overrides_file, load_custom_apps_file,
    scan_installed_apps,
};
pub use updater::{
    DEFAULT_GITHUB_REPO, UpdateStatus, check_github_release, check_github_release_with_base,
    check_github_release_with_proxy, download_and_verify_release,
    download_and_verify_release_with_proxy, is_newer_version, lookup_checksum,
    score_release_asset_for_target,
};

/// Unified error type for `agent-ai-proxy-app-manager`.
#[derive(Debug, Error)]
pub enum AppManagerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("core error: {0}")]
    Core(#[from] agent_ai_proxy_core::CoreError),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("backup verification failed: {0}")]
    BackupIntegrity(String),

    #[error("process execution failed: {0}")]
    Process(String),

    #[error("Win32 API `{op}` failed with error code {code}")]
    Win32 { op: &'static str, code: u32 },

    #[error("HTTP request failed: {0}")]
    Http(String),

    #[error("update verification failed: {0}")]
    Update(String),
}

pub type Result<T> = std::result::Result<T, AppManagerError>;

/// Supported application families for targeted proxy/config/launch handling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppFamily {
    Antigravity,
    VsCode,
    Cursor,
    Windsurf,
    Vscodium,
    Codex,
    Claude,
    Gemini,
    OpenCode,
    JetBrains,
    Git,
    Custom,
}

/// Discovered or user-defined application entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEntry {
    pub id: String,
    pub display_name: String,
    pub family: AppFamily,
    pub exe_path: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub is_cli: bool,
    pub is_msix: bool,
    pub installed: bool,
    pub configured: bool,
    pub custom: bool,
    #[serde(default)]
    pub chromium_flag_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_data_url: Option<String>,
}

/// Summary of changes applied by `setup_app`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetupReport {
    pub app_id: String,
    pub modified_files: Vec<PathBuf>,
    pub modified_shortcuts: Vec<PathBuf>,
    pub created_shims: Vec<PathBuf>,
}

/// Summary of changes reverted by `rollback_app`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReport {
    pub app_id: String,
    pub restored_files: Vec<PathBuf>,
    pub removed_files: Vec<PathBuf>,
}

/// Drift detection and repair report from `verify_and_repair_app`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub app_id: String,
    pub ok: bool,
    pub drifted_items: Vec<String>,
    pub repaired: bool,
}

/// Atomically writes `bytes` to `target` using the shared core implementation.
pub(crate) fn write_atomic_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    agent_ai_proxy_core::write_atomic_bytes(target, bytes)?;
    Ok(())
}

/// Validates an `app.id` so it cannot escape a backup directory.
pub fn validate_app_id(id: &str) -> Result<&str> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppManagerError::InvalidInput(format!(
            "invalid app id `{id}`"
        )));
    }
    Ok(trimmed)
}
