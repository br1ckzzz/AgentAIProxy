#![deny(unsafe_code)]

//! Selective split-tunnel Wintun engine (`198.18.0.0/15` Fake-IP routing only).

pub mod pid;
pub mod router;
pub mod stack;
pub mod wintun_ffi;

use thiserror::Error;

/// Unified error type for `agent-ai-proxy-wintun-engine`.
#[derive(Debug, Error)]
pub enum WintunError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),

    #[error("Wintun DLL error: {0}")]
    Dll(String),

    #[error("Wintun adapter/session error: {0}")]
    Session(String),

    #[error("Windows routing configuration error: {0}")]
    Route(String),

    #[error("Win32 API `{op}` failed with error code {code}")]
    Win32 { op: &'static str, code: u32 },
}

/// Crate result alias.
pub type Result<T> = std::result::Result<T, WintunError>;

pub use pid::resolve_tcp_v4_owner_exe;
pub use router::{
    SplitTunConfig, TunStats, WINTUN_ADAPTER_IP, WINTUN_ADAPTER_MASK, WINTUN_ADAPTER_NAME,
    WINTUN_ROUTE_PREFIX, WintunRouter, netsh_cleanup_commands, netsh_configure_commands,
    netsh_set_route_command,
};
pub use stack::{
    DEFAULT_TUN_EXCLUDED_EXES, PacketDecision, TUN_MTU, TunStack, TunStatsCounters,
    build_icmp_port_unreachable, handle_ipv4_packet, handle_ipv4_packet_with_pid_lookup,
    is_fake_ip,
};
