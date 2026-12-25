use std::io::Read;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use agent_ai_proxy_core::{LogLevel, LogRingBuffer};
use agent_ai_proxy_dns_engine::FakeIpTable;

use crate::stack::{TUN_MTU, TunStack, TunStatsCounters};
use crate::wintun_ffi::{WintunAdapter, WintunLibrary, WintunSession};
use crate::{Result, WintunError};

/// Virtual adapter name created by Wintun (Windows) or `/dev/net/tun` (Linux, <= 15 bytes `IFNAMSIZ`).
#[cfg(windows)]
pub const WINTUN_ADAPTER_NAME: &str = "AgentAIProxy TUN";
#[cfg(not(windows))]
pub const WINTUN_ADAPTER_NAME: &str = "agentaiproxy0";
/// Tunnel type reported to Windows Network Connections.
pub const WINTUN_TUNNEL_TYPE: &str = "AgentAIProxy";
/// Adapter unicast IPv4 inside `198.18.0.0/15`.
pub const WINTUN_ADAPTER_IP: &str = "198.18.0.1";
/// Adapter subnet mask for `/15`.
pub const WINTUN_ADAPTER_MASK: &str = "255.254.0.0";
/// ONLY route ever installed by `WintunRouter` — never `0.0.0.0/0`.
pub const WINTUN_ROUTE_PREFIX: &str = "198.18.0.0/15";
const WINTUN_SESSION_RING_CAPACITY: u32 = 0x40_0000; // 4 MiB
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const NETSH_TIMEOUT: Duration = Duration::from_secs(15);

/// Split-tunnel Wintun engine configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitTunConfig {
    pub wintun_dll: PathBuf,
    pub expected_sha256: Option<String>,
    pub bridge_port: u16,
    pub allowed_exe_names: Option<Vec<String>>,
    pub allow_non443_udp_socks_port: Option<u16>,
}

/// Live traffic and filtering statistics for `WintunRouter`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunStats {
    pub active_flows: usize,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub dropped_quic: u64,
    pub bypassed_pid_flows: u64,
}

/// Builds the `netsh` argument lists used to configure the TUN adapter (`198.18.0.1/15`,
/// MTU `1420`) and install ONLY the `198.18.0.0/15` Fake-IP route (never `0.0.0.0/0`).
pub fn netsh_configure_commands(adapter_name: &str) -> Vec<Vec<String>> {
    vec![
        vec![
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "address".into(),
            format!("name={adapter_name}"),
            "source=static".into(),
            format!("address={WINTUN_ADAPTER_IP}"),
            format!("mask={WINTUN_ADAPTER_MASK}"),
        ],
        vec![
            "interface".into(),
            "ipv4".into(),
            "set".into(),
            "subinterface".into(),
            adapter_name.into(),
            format!("mtu={TUN_MTU}"),
            "store=active".into(),
        ],
        vec![
            "interface".into(),
            "ipv4".into(),
            "add".into(),
            "route".into(),
            format!("prefix={WINTUN_ROUTE_PREFIX}"),
            format!("interface={adapter_name}"),
            "metric=5".into(),
            "store=active".into(),
        ],
    ]
}

/// Builds the `netsh` fallback argument list used to update an existing `198.18.0.0/15` route
/// (for example, the automatic on-link `/15` route created by `netsh interface ipv4 set address`).
pub fn netsh_set_route_command(adapter_name: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "route".into(),
        format!("prefix={WINTUN_ROUTE_PREFIX}"),
        format!("interface={adapter_name}"),
        "metric=5".into(),
        "store=active".into(),
    ]
}

/// Builds the `netsh` argument list used to inspect IPv4 addresses on `adapter_name`.
pub fn netsh_show_addresses_command(adapter_name: &str) -> Vec<String> {
    vec![
        "interface".into(),
        "ipv4".into(),
        "show".into(),
        "addresses".into(),
        format!("name={adapter_name}"),
    ]
}

/// Returns `true` if a `netsh` error message indicates an IPv4 address / object conflict
/// (`already exists` or Russian `Этот объект уже существует`, case-insensitive).
pub fn is_address_already_exists_error(err_msg: &str) -> bool {
    let lower = err_msg.to_lowercase();
    lower.contains("already exists") || lower.contains("этот объект уже существует")
}

/// Returns `true` if `netsh interface ipv4 show addresses` output contains `ip` as a whole token
/// (preventing prefix matches like `198.18.0.10` when looking for `198.18.0.1`).
pub fn show_addresses_contains_ip(output: &str, ip: &str) -> bool {
    output
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .any(|tok| tok == ip)
}

/// Builds the `netsh` argument list used to remove the `198.18.0.0/15` route on shutdown.
pub fn netsh_cleanup_commands(adapter_name: &str) -> Vec<Vec<String>> {
    vec![vec![
        "interface".into(),
        "ipv4".into(),
        "delete".into(),
        "route".into(),
        format!("prefix={WINTUN_ROUTE_PREFIX}"),
        format!("interface={adapter_name}"),
        "store=active".into(),
    ]]
}

/// Windows Wintun split-tunnel router managing the virtual adapter, `198.18.0.0/15` route,
/// and background `smoltcp` TCP/ICMP packet loop.
pub struct WintunRouter {
    adapter: Option<Arc<WintunAdapter>>,
    stop_flag: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    stats: Arc<TunStatsCounters>,
    logger: Option<Arc<LogRingBuffer>>,
}

impl WintunRouter {
    /// Starts the Wintun split-tunnel router without an attached log ring buffer.
    pub fn start(cfg: SplitTunConfig, fake_ip: Arc<FakeIpTable>) -> Result<Self> {
        Self::start_with_logger(cfg, fake_ip, None)
    }

    /// Starts the Wintun split-tunnel router and emits lifecycle diagnostics to `logger`.
    pub fn start_with_logger(
        cfg: SplitTunConfig,
        fake_ip: Arc<FakeIpTable>,
        logger: Option<Arc<LogRingBuffer>>,
    ) -> Result<Self> {
        if cfg.bridge_port == 0 {
            return Err(WintunError::InvalidConfig(
                "bridge_port must be non-zero".into(),
            ));
        }

        let lib = WintunLibrary::load_verified(&cfg.wintun_dll, cfg.expected_sha256.as_deref())?;
        let adapter_name = WINTUN_ADAPTER_NAME;
        let adapter = WintunAdapter::create(lib, adapter_name, WINTUN_TUNNEL_TYPE)?;
        let tun_if_index = adapter.interface_index().ok();

        configure_interface_and_routes(adapter_name)?;

        let session = match adapter.start_session(WINTUN_SESSION_RING_CAPACITY) {
            Ok(s) => s,
            Err(err) => {
                cleanup_routes_best_effort();
                return Err(err);
            }
        };

        let stats = Arc::new(TunStatsCounters::default());
        let stop_flag = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop_flag);
        let worker_stats = Arc::clone(&stats);
        let worker_logger = logger.clone();

        let worker = thread::Builder::new()
            .name("wintun-router".into())
            .spawn(move || {
                run_router_loop(
                    session,
                    cfg,
                    fake_ip,
                    tun_if_index,
                    worker_stats,
                    worker_stop,
                    worker_logger,
                );
            })
            .map_err(|e| {
                cleanup_routes_best_effort();
                WintunError::Session(format!("failed to spawn wintun worker thread: {e}"))
            })?;

        if let Some(log) = &logger {
            log.push(
                LogLevel::Info,
                "Wintun",
                format!(
                    "Started split-tunnel adapter `{WINTUN_ADAPTER_NAME}` ({WINTUN_ROUTE_PREFIX}) -> bridge 127.0.0.1"
                ),
            );
        }

        Ok(Self {
            adapter: Some(adapter),
            stop_flag,
            worker: Some(worker),
            stats,
            logger,
        })
    }

    /// Returns a point-in-time snapshot of TUN flow and byte counters.
    pub fn stats(&self) -> TunStats {
        TunStats {
            active_flows: self.stats.active_flows.load(Ordering::Relaxed),
            bytes_tx: self.stats.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.stats.bytes_rx.load(Ordering::Relaxed),
            dropped_quic: self.stats.dropped_quic.load(Ordering::Relaxed),
            bypassed_pid_flows: self.stats.bypassed_pid_flows.load(Ordering::Relaxed),
        }
    }

    /// Stops the packet loop, removes the `198.18.0.0/15` route, and closes the Wintun adapter.
    pub fn stop(&mut self) -> Result<()> {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        cleanup_routes_best_effort();
        self.adapter.take();
        if let Some(log) = &self.logger {
            log.push(
                LogLevel::Info,
                "Wintun",
                format!("Stopped split-tunnel adapter `{WINTUN_ADAPTER_NAME}`"),
            );
        }
        Ok(())
    }
}

impl Drop for WintunRouter {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn run_router_loop(
    mut session: WintunSession,
    cfg: SplitTunConfig,
    fake_ip: Arc<FakeIpTable>,
    tun_if_index: Option<u32>,
    stats: Arc<TunStatsCounters>,
    stop_flag: Arc<AtomicBool>,
    logger: Option<Arc<LogRingBuffer>>,
) {
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            if let Some(log) = logger {
                log.push(
                    LogLevel::Error,
                    "Wintun",
                    format!("Failed to initialize Tokio runtime for Wintun loop: {err}"),
                );
            }
            return;
        }
    };

    let rt_handle = rt.handle().clone();
    let mut stack = TunStack::new(
        cfg.bridge_port,
        fake_ip,
        cfg.allowed_exe_names,
        tun_if_index,
        stats,
        logger.clone(),
    );

    // Run the synchronous Wintun wait/poll loop on this dedicated OS thread so
    // `wait_read_event` never stalls async upstream relay tasks on the 2-thread Tokio pool.
    while !stop_flag.load(Ordering::Relaxed) {
        let mut processed = 0usize;
        for _ in 0..64 {
            match session.receive_packet() {
                Ok(Some(pkt)) => {
                    stack.process_inbound_packet(&pkt, &rt_handle);
                    processed += 1;
                }
                Ok(None) => break,
                Err(err) => {
                    if let Some(log) = &logger {
                        log.push(
                            LogLevel::Warn,
                            "Wintun",
                            format!("Wintun receive error: {err}"),
                        );
                    }
                    break;
                }
            }
        }

        stack.poll_and_relay(&rt_handle);

        let outbound = stack.drain_outbound_packets();
        let sent_count = outbound.len();
        for pkt in outbound {
            if let Err(err) = session.send_packet(&pkt)
                && let Some(log) = &logger
            {
                log.push(
                    LogLevel::Warn,
                    "Wintun",
                    format!("Wintun send error: {err}"),
                );
            }
        }

        if processed == 0 && sent_count == 0 {
            let wait_ms = stack
                .poll_delay_ms()
                .map(|ms| ms.clamp(1, 20))
                .unwrap_or(20);
            let _ = session.wait_read_event(wait_ms);
        }
    }
}

#[cfg(windows)]
fn configure_interface_and_routes(adapter_name: &str) -> Result<()> {
    let commands = netsh_configure_commands(adapter_name);
    let set_route_fallback = netsh_set_route_command(adapter_name);

    for (idx, args) in commands.iter().enumerate() {
        if args.iter().any(|a| a.contains("0.0.0.0/0")) {
            cleanup_routes_best_effort();
            return Err(WintunError::Route(
                "refusing to install 0.0.0.0/0 default route in split-tunnel mode".into(),
            ));
        }

        let is_set_address =
            idx == 0 && args.iter().any(|a| a == "set") && args.iter().any(|a| a == "address");
        let is_add_route = idx + 1 == commands.len() && args.iter().any(|a| a == "add");
        if let Err(err) = run_netsh(args) {
            if is_set_address && is_address_already_exists_error(&err.to_string()) {
                let show_args = netsh_show_addresses_command(adapter_name);
                let already_on_adapter = run_netsh_capture(&show_args)
                    .map(|out| show_addresses_contains_ip(&out, WINTUN_ADAPTER_IP))
                    .unwrap_or(false);
                if already_on_adapter {
                    continue;
                }
                cleanup_routes_best_effort();
                return Err(WintunError::Route(format!(
                    "ADDRESS_CONFLICT_198_18_0_1: {err}"
                )));
            }
            if is_add_route {
                if set_route_fallback.iter().any(|a| a.contains("0.0.0.0/0")) {
                    cleanup_routes_best_effort();
                    return Err(WintunError::Route(
                        "refusing to install 0.0.0.0/0 default route in split-tunnel mode".into(),
                    ));
                }
                if run_netsh(&set_route_fallback).is_ok() {
                    continue;
                }
            }
            cleanup_routes_best_effort();
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn configure_interface_and_routes(adapter_name: &str) -> Result<()> {
    let commands: Vec<Vec<String>> = vec![
        vec![
            "addr".into(),
            "replace".into(),
            format!("{WINTUN_ADAPTER_IP}/15"),
            "dev".into(),
            adapter_name.into(),
        ],
        vec![
            "link".into(),
            "set".into(),
            "dev".into(),
            adapter_name.into(),
            "mtu".into(),
            TUN_MTU.to_string(),
            "up".into(),
        ],
        vec![
            "route".into(),
            "replace".into(),
            WINTUN_ROUTE_PREFIX.into(),
            "dev".into(),
            adapter_name.into(),
        ],
    ];
    for args in &commands {
        if args.iter().any(|a| a.contains("0.0.0.0/0")) {
            cleanup_routes_best_effort();
            return Err(WintunError::Route(
                "refusing to install 0.0.0.0/0 default route in split-tunnel mode".into(),
            ));
        }
        if let Err(err) = run_netsh(args) {
            cleanup_routes_best_effort();
            return Err(err);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn cleanup_routes_best_effort() {
    for args in netsh_cleanup_commands(WINTUN_ADAPTER_NAME) {
        let _ = run_netsh(&args);
    }
}

#[cfg(not(windows))]
fn cleanup_routes_best_effort() {
    let _ = run_netsh(&[
        "route".into(),
        "del".into(),
        WINTUN_ROUTE_PREFIX.into(),
        "dev".into(),
        WINTUN_ADAPTER_NAME.into(),
    ]);
    let _ = run_netsh(&[
        "link".into(),
        "set".into(),
        "dev".into(),
        WINTUN_ADAPTER_NAME.into(),
        "down".into(),
    ]);
}

#[cfg(windows)]
fn system32_netsh() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32").join("netsh.exe")
}

fn run_netsh(args: &[String]) -> Result<()> {
    run_netsh_capture(args).map(|_| ())
}

fn run_netsh_capture(args: &[String]) -> Result<String> {
    #[cfg(windows)]
    let mut cmd = Command::new(system32_netsh());
    #[cfg(not(windows))]
    let mut cmd = Command::new("ip");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().map_err(WintunError::Io)?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = s.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + NETSH_TIMEOUT;
    let status = loop {
        match child.try_wait().map_err(WintunError::Io)? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(WintunError::Route(format!(
                    "netsh {} timed out after {}s",
                    args.join(" "),
                    NETSH_TIMEOUT.as_secs()
                )));
            }
            None => thread::sleep(Duration::from_millis(25)),
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(WintunError::Route(format!(
            "netsh {} failed ({}): {} {}",
            args.join(" "),
            status,
            stdout.trim(),
            stderr.trim()
        )));
    }
    Ok(stdout)
}
