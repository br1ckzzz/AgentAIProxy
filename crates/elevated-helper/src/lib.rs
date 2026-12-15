#![deny(unsafe_code)]

//! Resident elevated helper for `AgentAIProxy`.
//!
//! Hosts privileged Windows operations behind an explicit SDDL-ACL named pipe
//! (`\\.\pipe\AgentAIProxy.Elevated.<parent_pid>`), verifies SHA-256 checksums of
//! elevated binaries before staging into `%ProgramData%\AgentAIProxy\bin\`, and
//! runs an OS-level parent-PID watchdog that tears down DNS/Wintun/Winws on GUI exit.

pub mod pipe_acl;
pub mod rpc;
pub mod shutdown;
pub mod staging;
pub mod winws;

use thiserror::Error;

/// Unified error type for `agent-ai-proxy-elevated-helper`.
#[derive(Debug, Error)]
pub enum HelperError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Core error: {0}")]
    Core(#[from] agent_ai_proxy_core::CoreError),

    #[error("DNS error: {0}")]
    Dns(#[from] agent_ai_proxy_dns_engine::DnsError),

    #[error("Wintun error: {0}")]
    Wintun(#[from] agent_ai_proxy_wintun_engine::WintunError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Verification failed: {0}")]
    Verification(String),

    #[error("IPC error: {0}")]
    Ipc(String),

    #[error("Timeout: {0}")]
    Timeout(String),

    #[error("Win32 API `{op}` failed with error code {code}")]
    Win32 { op: &'static str, code: u32 },
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, HelperError>;

pub use rpc::{ElevatedClient, HelperRequest, HelperResponse, pipe_name};

/// Attaches an OS background thread that blocks on `WaitForSingleObject(parent_pid)`
/// and invokes `on_parent_exit` immediately when the GUI process exits or crashes.
pub fn spawn_parent_watchdog(
    parent_pid: u32,
    on_parent_exit: impl FnOnce() + Send + 'static,
) -> Result<()> {
    let raw_handle = pipe_acl::open_process_for_wait(parent_pid)?;
    if let Err(err) = std::thread::Builder::new()
        .name("parent-watchdog".into())
        .spawn(move || {
            pipe_acl::wait_and_close_process_handle(raw_handle);
            on_parent_exit();
        })
    {
        pipe_acl::close_process_handle(raw_handle);
        return Err(HelperError::Io(err));
    }
    Ok(())
}
