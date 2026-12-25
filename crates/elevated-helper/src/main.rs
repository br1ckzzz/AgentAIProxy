#![deny(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use agent_ai_proxy_core::{
    AppPaths, DnsProtocol, DnsRoutingScope, DnsServerConfig, DpiStrategy, RoutingConfig,
};
use agent_ai_proxy_dns_engine::windows_dns::{self, NrptSnapshot};
use agent_ai_proxy_dns_engine::{DomainDnsRouter, FakeIpTable, LocalDnsServer};
#[cfg(windows)]
use agent_ai_proxy_elevated_helper::pipe_acl::create_acl_named_pipe_server;
use agent_ai_proxy_elevated_helper::pipe_acl::validate_sid_string;
#[cfg(windows)]
use agent_ai_proxy_elevated_helper::rpc::pipe_name;
#[cfg(windows)]
use agent_ai_proxy_elevated_helper::rpc::serve_acl_pipe_loop;
use agent_ai_proxy_elevated_helper::rpc::{HelperRequest, HelperResponse};
#[cfg(unix)]
use agent_ai_proxy_elevated_helper::rpc::{pipe_name_for_caller, serve_unix_socket_loop};
use agent_ai_proxy_elevated_helper::winws::WinwsManager;
use agent_ai_proxy_elevated_helper::{HelperError, Result, spawn_parent_watchdog, staging};
use agent_ai_proxy_wintun_engine::{SplitTunConfig, WintunRouter};
use tokio::sync::{Mutex, watch};
use tokio::time::timeout;

const TEARDOWN_TIMEOUT: Duration = Duration::from_secs(20);

struct CliArgs {
    parent_pid: u32,
    caller_sid: String,
}

struct HelperState {
    paths: AppPaths,
    routing: Arc<RwLock<RoutingConfig>>,
    fake_ip: Arc<FakeIpTable>,
    dns_router: Option<Arc<DomainDnsRouter>>,
    dns_server: Option<LocalDnsServer>,
    wintun_router: Option<WintunRouter>,
    winws: WinwsManager,
    dns_snapshot: Option<NrptSnapshot>,
    nrpt_active: bool,
    manual_dns_active: bool,
}

impl HelperState {
    fn new(paths: AppPaths) -> Self {
        Self {
            paths,
            routing: Arc::new(RwLock::new(RoutingConfig::default())),
            fake_ip: Arc::new(FakeIpTable::new()),
            dns_router: None,
            dns_server: None,
            wintun_router: None,
            #[cfg(windows)]
            winws: WinwsManager::default(),
            #[cfg(not(windows))]
            winws: WinwsManager,
            dns_snapshot: None,
            nrpt_active: false,
            manual_dns_active: false,
        }
    }

    async fn ensure_dns_server(
        &mut self,
        dns_servers: Vec<DnsServerConfig>,
        active_dns_id: Option<String>,
        routing: RoutingConfig,
        dpi: DpiStrategy,
        enable_fake_ip: bool,
    ) -> Result<()> {
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = routing;

        let router = if let Some(existing) = &self.dns_router {
            existing.update_servers(dns_servers, active_dns_id);
            existing.update_dpi(dpi);
            existing.set_fake_ip_table(enable_fake_ip.then(|| Arc::clone(&self.fake_ip)));
            Arc::clone(existing)
        } else {
            let created = Arc::new(DomainDnsRouter::new(
                Arc::clone(&self.routing),
                dns_servers,
                active_dns_id,
                dpi,
                None,
            ));
            created.set_fake_ip_table(enable_fake_ip.then(|| Arc::clone(&self.fake_ip)));
            created
        };

        if let Some(snapshot) = &self.dns_snapshot {
            router.set_bypass_servers(bypass_servers_from_snapshot(snapshot));
        }

        if self.dns_server.is_none() {
            let bind_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
            let bind_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 53));
            let srv = match LocalDnsServer::start(bind_v4, Some(bind_v6), Arc::clone(&router)).await
            {
                Ok(srv) => srv,
                Err(err) => {
                    tracing::warn!(
                        subsystem = "ElevatedDns",
                        error = %err,
                        "Failed to bind IPv6 ::1:53 DNS listener; falling back to IPv4 127.0.0.1:53"
                    );
                    LocalDnsServer::start(bind_v4, None, Arc::clone(&router)).await?
                }
            };
            self.dns_server = Some(srv);
        }

        self.dns_router = Some(router);
        Ok(())
    }

    async fn stop_wintun_if_running(&mut self) -> Result<bool> {
        let Some(mut router) = self.wintun_router.take() else {
            return Ok(false);
        };
        let stop_res = tokio::task::spawn_blocking(move || router.stop())
            .await
            .map_err(|e| HelperError::Ipc(format!("wintun stop task failed: {e}")))?;
        if let Some(dns_router) = &self.dns_router {
            dns_router.set_fake_ip_table(None);
        }
        self.fake_ip.clear();
        stop_res?;
        Ok(true)
    }

    fn shutdown_dns_if_no_wintun(&mut self) {
        if self.wintun_router.is_none() {
            if let Some(srv) = self.dns_server.take() {
                srv.shutdown();
            }
            self.dns_router = None;
        }
    }

    async fn ensure_dns_snapshot(&mut self) -> Result<()> {
        if self.dns_snapshot.is_none() {
            let snap = windows_dns::create_snapshot(&self.paths.dns_backups_dir()).await?;
            self.dns_snapshot = Some(snap);
        }
        Ok(())
    }
}

fn is_disallowed_bypass_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_multicast(),
    }
}

fn bypass_servers_from_snapshot(snapshot: &NrptSnapshot) -> Vec<DnsServerConfig> {
    let mut seen: Vec<IpAddr> = Vec::new();
    let mut servers = Vec::new();

    for adapter in &snapshot.adapters {
        for raw in adapter
            .ipv4_servers
            .iter()
            .chain(adapter.ipv6_servers.iter())
        {
            let Ok(ip) = raw.trim().parse::<IpAddr>() else {
                continue;
            };
            if is_disallowed_bypass_dns_ip(ip) || seen.contains(&ip) {
                continue;
            }
            let idx = seen.len();
            seen.push(ip);
            servers.push(DnsServerConfig {
                id: format!("bypass-adapter-{idx}"),
                name: format!("Adapter DNS {ip}"),
                protocol: DnsProtocol::Udp,
                endpoint: SocketAddr::new(ip, 53).to_string(),
                bootstrap_ips: vec![ip],
                port: Some(53),
                sni_override: None,
                use_dpi_desync: false,
                routing_scope: DnsRoutingScope::FallbackOnly,
                built_in: true,
            });
        }
    }

    servers.push(DnsServerConfig {
        id: "bypass-doh-cf".into(),
        name: "Bypass DoH Cloudflare".into(),
        protocol: DnsProtocol::Doh,
        endpoint: "https://1.1.1.1/dns-query".into(),
        bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))],
        port: Some(443),
        sni_override: None,
        use_dpi_desync: false,
        routing_scope: DnsRoutingScope::FallbackOnly,
        built_in: true,
    });
    servers.push(DnsServerConfig {
        id: "bypass-doh-google".into(),
        name: "Bypass DoH Google".into(),
        protocol: DnsProtocol::Doh,
        endpoint: "https://8.8.8.8/dns-query".into(),
        bootstrap_ips: vec![IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))],
        port: Some(443),
        sni_override: None,
        use_dpi_desync: false,
        routing_scope: DnsRoutingScope::FallbackOnly,
        built_in: true,
    });

    servers
}

fn parse_cli_args() -> Result<CliArgs> {
    let mut parent_pid: Option<u32> = None;
    let mut caller_sid: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--parent-pid" => {
                let raw = args.next().ok_or_else(|| {
                    HelperError::InvalidInput("missing value for `--parent-pid`".into())
                })?;
                let pid = raw.parse::<u32>().map_err(|e| {
                    HelperError::InvalidInput(format!("invalid `--parent-pid` `{raw}`: {e}"))
                })?;
                if pid == 0 {
                    return Err(HelperError::InvalidInput(
                        "`--parent-pid` must be non-zero".into(),
                    ));
                }
                parent_pid = Some(pid);
            }
            "--caller-sid" => {
                let raw = args.next().ok_or_else(|| {
                    HelperError::InvalidInput("missing value for `--caller-sid`".into())
                })?;
                validate_sid_string(&raw)?;
                caller_sid = Some(raw);
            }
            other => {
                return Err(HelperError::InvalidInput(format!(
                    "unknown argument `{other}`"
                )));
            }
        }
    }

    let parent_pid = parent_pid.ok_or_else(|| {
        HelperError::InvalidInput("required `--parent-pid <pid>` argument missing".into())
    })?;
    let caller_sid = caller_sid.ok_or_else(|| {
        HelperError::InvalidInput("required `--caller-sid <sid>` argument missing".into())
    })?;

    Ok(CliArgs {
        parent_pid,
        caller_sid,
    })
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_target(false)
        .compact()
        .init();

    let cli = match parse_cli_args() {
        Ok(c) => c,
        Err(err) => {
            tracing::error!(subsystem = "ElevatedMain", error = %err, "Argument error");
            return ExitCode::from(2);
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            tracing::error!(subsystem = "ElevatedMain", error = %err, "Tokio runtime init failed");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run_helper(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(subsystem = "ElevatedMain", error = %err, "Elevated helper exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn run_helper(cli: CliArgs) -> Result<()> {
    let paths = AppPaths::resolve()?;
    let state = Arc::new(Mutex::new(HelperState::new(paths)));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    #[cfg(windows)]
    let pipe = pipe_name(cli.parent_pid);
    #[cfg(unix)]
    let caller_uid = cli.caller_sid.trim().parse::<u32>().unwrap_or(0);
    #[cfg(unix)]
    let pipe = pipe_name_for_caller(cli.parent_pid, caller_uid);
    #[cfg(windows)]
    let server = create_acl_named_pipe_server(&pipe, &cli.caller_sid, true)?;

    let watchdog_tx = shutdown_tx.clone();
    if let Err(err) = spawn_parent_watchdog(cli.parent_pid, move || {
        tracing::warn!(
            subsystem = "ElevatedWatchdog",
            parent_pid = cli.parent_pid,
            "GUI parent process exited; triggering unconditional elevated teardown"
        );
        let _ = watchdog_tx.send(true);
    }) {
        tracing::error!(
            subsystem = "ElevatedWatchdog",
            parent_pid = cli.parent_pid,
            error = %err,
            "Failed to attach parent watchdog; tearing down immediately"
        );
        let _ = timeout(TEARDOWN_TIMEOUT, teardown_all(&state)).await;
        return Err(err);
    }

    let os_shutdown_tx = shutdown_tx.clone();
    let os_shutdown_guard =
        agent_ai_proxy_elevated_helper::shutdown::install_os_shutdown_handler(move || {
            let _ = os_shutdown_tx.send(true);
        });

    let ctrl_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = ctrl_tx.send(true);
        }
    });

    tracing::info!(
        subsystem = "ElevatedMain",
        pipe = %pipe,
        parent_pid = cli.parent_pid,
        "Resident elevated helper listening on ACL named pipe"
    );

    let handler_state = Arc::clone(&state);
    #[cfg(windows)]
    let serve_res = serve_acl_pipe_loop(
        server,
        pipe,
        cli.caller_sid,
        shutdown_tx,
        shutdown_rx,
        move |req| {
            let st = Arc::clone(&handler_state);
            async move { handle_request(&st, req).await }
        },
    )
    .await;
    #[cfg(unix)]
    let serve_res = {
        serve_unix_socket_loop(pipe, caller_uid, shutdown_tx, shutdown_rx, move |req| {
            let st = Arc::clone(&handler_state);
            async move { handle_request(&st, req).await }
        })
        .await
    };

    let _ = timeout(TEARDOWN_TIMEOUT, teardown_all(&state)).await;
    os_shutdown_guard.mark_teardown_complete();
    serve_res
}

async fn handle_request(state: &Arc<Mutex<HelperState>>, req: HelperRequest) -> HelperResponse {
    let mut guard = state.lock().await;
    match dispatch_request(&mut guard, req).await {
        Ok(resp) => resp,
        Err(err) => HelperResponse::err(err.to_string()),
    }
}

async fn dispatch_request(state: &mut HelperState, req: HelperRequest) -> Result<HelperResponse> {
    match req {
        HelperRequest::Ping => Ok(HelperResponse::ok_data(
            "pong",
            serde_json::json!({
                "pid": std::process::id(),
                "nrpt_active": state.nrpt_active,
                "manual_dns_active": state.manual_dns_active,
                "split_tun_active": state.wintun_router.is_some(),
                "winws_active": state.winws.is_running(),
            }),
        )),
        HelperRequest::StageBinary { kind, source_path } => {
            let dest_dir = state.paths.elevated_bin_dir();
            let dest = tokio::task::spawn_blocking(move || {
                staging::verify_and_stage_elevated(kind, &source_path, &dest_dir)
            })
            .await
            .map_err(|e| HelperError::Ipc(format!("staging task join failed: {e}")))??;
            Ok(HelperResponse::ok_data(
                "staged elevated binary",
                serde_json::json!({ "path": dest }),
            ))
        }
        HelperRequest::EnableSessionNrpt {
            domains,
            dns_servers,
            active_dns_id,
            routing,
            dpi,
        } => {
            for d in &domains {
                windows_dns::validate_domain_label(d)?;
            }
            state.ensure_dns_snapshot().await?;
            state
                .ensure_dns_server(
                    dns_servers,
                    active_dns_id,
                    routing,
                    dpi,
                    state.wintun_router.is_some(),
                )
                .await?;
            if let Err(err) = windows_dns::apply_session_nrpt(&domains, 53).await {
                state.shutdown_dns_if_no_wintun();
                return Err(HelperError::Dns(err));
            }
            state.nrpt_active = true;
            Ok(HelperResponse::ok("session NRPT enabled"))
        }
        HelperRequest::DisableSessionNrpt => {
            let wintun_stopped = state.stop_wintun_if_running().await?;
            windows_dns::remove_owned_nrpt().await?;
            state.nrpt_active = false;
            state.shutdown_dns_if_no_wintun();
            Ok(HelperResponse::ok_data(
                "session NRPT disabled",
                serde_json::json!({ "wintun_stopped": wintun_stopped }),
            ))
        }
        HelperRequest::ApplyManualAdapterDns { adapters, v4, v6 } => {
            if adapters.is_empty() {
                return Err(HelperError::InvalidInput(
                    "at least one network adapter name is required".into(),
                ));
            }
            for a in &adapters {
                windows_dns::validate_adapter_name(a)?;
            }
            windows_dns::validate_manual_adapter_ips(&v4, &v6)?;
            state.ensure_dns_snapshot().await?;
            let marker = state.paths.dns_backups_dir().join("manual-dns.active");

            match windows_dns::apply_manual_adapter_dns_batch(&adapters, &v4, &v6).await {
                Ok(()) => {
                    state.manual_dns_active = true;
                    let _ = std::fs::write(&marker, b"1");
                    Ok(HelperResponse::ok_data(
                        "manual adapter DNS applied and verified",
                        serde_json::json!({
                            "applied": true,
                            "applied_adapters": adapters,
                            "rolled_back": false,
                        }),
                    ))
                }
                Err(apply_err) => {
                    let snap = state.dns_snapshot.clone();
                    if let Some(snap) = snap {
                        match windows_dns::restore_from_snapshot(&snap).await {
                            Ok(()) => {
                                state.manual_dns_active = false;
                                let _ = std::fs::remove_file(&marker);
                                Ok(HelperResponse::ok_data(
                                    format!(
                                        "DNS verification failed; rolled back cleanly: {apply_err}"
                                    ),
                                    serde_json::json!({
                                        "applied": false,
                                        "applied_adapters": [],
                                        "failed_error": apply_err.to_string(),
                                        "rolled_back": true,
                                        "rollback_succeeded": true,
                                    }),
                                ))
                            }
                            Err(rb_err) => {
                                state.manual_dns_active = true;
                                let _ = std::fs::write(&marker, b"1");
                                Ok(HelperResponse::ok_data(
                                    format!(
                                        "DNS apply failed ({apply_err}); rollback failed: {rb_err}"
                                    ),
                                    serde_json::json!({
                                        "applied": false,
                                        "applied_adapters": [],
                                        "failed_error": apply_err.to_string(),
                                        "rolled_back": true,
                                        "rollback_succeeded": false,
                                        "rollback_error": rb_err.to_string(),
                                    }),
                                ))
                            }
                        }
                    } else {
                        Err(apply_err.into())
                    }
                }
            }
        }
        HelperRequest::RestoreDns => {
            let wintun_stopped = state.stop_wintun_if_running().await?;
            let marker = state.paths.dns_backups_dir().join("manual-dns.active");
            let persisted_manual = marker.is_file();
            let snap = state.dns_snapshot.take().or_else(|| {
                if persisted_manual {
                    windows_dns::load_latest_snapshot(&state.paths.dns_backups_dir())
                } else {
                    None
                }
            });
            if (state.manual_dns_active || persisted_manual)
                && let Some(snap) = snap
            {
                windows_dns::restore_from_snapshot(&snap).await?;
            } else {
                windows_dns::remove_owned_nrpt_and_flush().await?;
            }
            let _ = std::fs::remove_file(&marker);
            state.nrpt_active = false;
            state.manual_dns_active = false;
            state.shutdown_dns_if_no_wintun();
            Ok(HelperResponse::ok_data(
                "DNS restored from snapshot",
                serde_json::json!({ "wintun_stopped": wintun_stopped }),
            ))
        }
        HelperRequest::FullResetDns => {
            let wintun_stopped = state.stop_wintun_if_running().await?;
            windows_dns::full_reset_dns_and_nrpt().await?;
            let _ = std::fs::remove_file(state.paths.dns_backups_dir().join("manual-dns.active"));
            state.dns_snapshot = None;
            state.nrpt_active = false;
            state.manual_dns_active = false;
            state.shutdown_dns_if_no_wintun();
            Ok(HelperResponse::ok_data(
                "full DNS and NRPT reset completed",
                serde_json::json!({ "wintun_stopped": wintun_stopped }),
            ))
        }
        HelperRequest::StartSplitTun {
            bridge_port,
            domains,
            dns_servers,
            active_dns_id,
            routing,
            dpi,
            allowed_exes,
        } => {
            if bridge_port == 0 {
                return Err(HelperError::InvalidInput(
                    "bridge_port must be non-zero".into(),
                ));
            }
            for d in &domains {
                windows_dns::validate_domain_label(d)?;
            }

            #[cfg(windows)]
            let (wintun_dll, expected_wintun_sha) = {
                let bin_dir = state.paths.elevated_bin_dir();
                let dll =
                    tokio::task::spawn_blocking(move || staging::verify_staged_wintun(&bin_dir))
                        .await
                        .map_err(|e| {
                            HelperError::Ipc(format!("wintun verification task failed: {e}"))
                        })??;
                let sha = agent_ai_proxy_core::pinned_artifacts()
                    .iter()
                    .find(|a| a.kind == agent_ai_proxy_core::SidecarKind::Wintun)
                    .map(|a| a.sha256.to_string());
                (dll, sha)
            };
            #[cfg(not(windows))]
            let (wintun_dll, expected_wintun_sha) = (std::path::PathBuf::new(), None);

            if let Some(mut existing) = state.wintun_router.take() {
                let _ = tokio::task::spawn_blocking(move || existing.stop()).await;
            }
            state.fake_ip.clear();
            state.ensure_dns_snapshot().await?;
            state
                .ensure_dns_server(dns_servers, active_dns_id, routing, dpi, true)
                .await?;

            // Create and bring up the TUN interface (`agentaiproxy0` on Linux / Wintun on Windows)
            // BEFORE applying session NRPT / `systemd-resolved` split DNS so `/sys/class/net/agentaiproxy0`
            // already exists on Linux and DNS never falls back to modifying the physical adapter.
            let cfg = SplitTunConfig {
                wintun_dll,
                expected_sha256: expected_wintun_sha,
                bridge_port,
                allowed_exe_names: allowed_exes,
                allow_non443_udp_socks_port: None,
            };
            let fake_ip = Arc::clone(&state.fake_ip);
            let start_res = tokio::task::spawn_blocking(move || WintunRouter::start(cfg, fake_ip))
                .await
                .map_err(|e| HelperError::Ipc(format!("wintun start task failed: {e}")))?;

            let mut router = match start_res {
                Ok(router) => router,
                Err(err) => {
                    if let Some(dns_router) = &state.dns_router {
                        dns_router.set_fake_ip_table(None);
                    }
                    state.fake_ip.clear();
                    state.shutdown_dns_if_no_wintun();
                    return Err(HelperError::Wintun(err));
                }
            };

            if let Err(err) = windows_dns::apply_session_nrpt(&domains, 53).await {
                let _ = tokio::task::spawn_blocking(move || router.stop()).await;
                if let Some(dns_router) = &state.dns_router {
                    dns_router.set_fake_ip_table(None);
                }
                state.fake_ip.clear();
                state.shutdown_dns_if_no_wintun();
                return Err(HelperError::Dns(err));
            }
            state.nrpt_active = true;
            state.wintun_router = Some(router);
            Ok(HelperResponse::ok("split-tunnel Wintun started"))
        }
        HelperRequest::StopSplitTun => {
            if let Some(mut router) = state.wintun_router.take() {
                tokio::task::spawn_blocking(move || router.stop())
                    .await
                    .map_err(|e| HelperError::Ipc(format!("wintun stop task failed: {e}")))??;
            }
            if let Some(router) = &state.dns_router {
                router.set_fake_ip_table(None);
            }
            state.fake_ip.clear();
            windows_dns::remove_owned_nrpt().await?;
            state.nrpt_active = false;
            state.shutdown_dns_if_no_wintun();
            Ok(HelperResponse::ok("split-tunnel Wintun stopped"))
        }
        HelperRequest::StartWinws { preset, hosts } => {
            let mut mgr = std::mem::take(&mut state.winws);
            let bin_dir = state.paths.elevated_bin_dir();
            let (mgr, res) = tokio::task::spawn_blocking(move || {
                let r = mgr.start(&bin_dir, &preset, &hosts);
                (mgr, r)
            })
            .await
            .map_err(|e| HelperError::Ipc(format!("winws start task failed: {e}")))?;
            state.winws = mgr;
            res?;
            Ok(HelperResponse::ok("winws started"))
        }
        HelperRequest::StopWinws => {
            stop_winws_blocking(state).await;
            Ok(HelperResponse::ok("winws stopped"))
        }
        HelperRequest::Shutdown => {
            teardown_locked(state).await;
            Ok(HelperResponse::ok("shutting down"))
        }
    }
}

async fn stop_winws_blocking(state: &mut HelperState) {
    let mut mgr = std::mem::take(&mut state.winws);
    if let Ok(mgr_back) = tokio::task::spawn_blocking(move || {
        mgr.stop();
        mgr
    })
    .await
    {
        state.winws = mgr_back;
    }
}

async fn teardown_all(state: &Arc<Mutex<HelperState>>) {
    let mut guard = state.lock().await;
    teardown_locked(&mut guard).await;
}

async fn teardown_locked(state: &mut HelperState) {
    if let Some(mut router) = state.wintun_router.take() {
        let _ = tokio::task::spawn_blocking(move || router.stop()).await;
    }
    stop_winws_blocking(state).await;
    if let Some(srv) = state.dns_server.take() {
        srv.shutdown();
    }
    state.dns_router = None;
    state.fake_ip.clear();

    let snap = state.dns_snapshot.take();
    if state.manual_dns_active
        && let Some(snap) = snap
    {
        let _ = windows_dns::restore_from_snapshot(&snap).await;
    } else if state.nrpt_active {
        let _ = windows_dns::remove_owned_nrpt_and_flush().await;
    }
    state.nrpt_active = false;
    state.manual_dns_active = false;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(tmp: &tempfile::TempDir) -> HelperState {
        let root = tmp.path().to_path_buf();
        HelperState::new(AppPaths::from_roots(
            root.join("cfg"),
            root.join("data"),
            root.join("progdata"),
        ))
    }

    #[tokio::test]
    async fn teardown_locked_is_idempotent_and_clears_dns_server_and_router() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = test_state(&tmp);

        let router = Arc::new(DomainDnsRouter::new(
            Arc::clone(&state.routing),
            Vec::new(),
            None,
            DpiStrategy::Off,
            None,
        ));
        let srv = LocalDnsServer::start(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            None,
            Arc::clone(&router),
        )
        .await
        .expect("start loopback DNS server on ephemeral port");
        state.dns_router = Some(router);
        state.dns_server = Some(srv);
        state.manual_dns_active = true;
        state.fake_ip.assign("api.openai.com");

        teardown_locked(&mut state).await;
        assert!(state.dns_server.is_none());
        assert!(state.dns_router.is_none());
        assert!(!state.nrpt_active);
        assert!(!state.manual_dns_active);
        assert!(state.fake_ip.lookup(Ipv4Addr::new(198, 18, 0, 2)).is_none());

        // Second invocation must remain idempotent and never error/panic.
        teardown_locked(&mut state).await;
        assert!(state.dns_server.is_none());
        assert!(state.dns_router.is_none());
    }

    #[tokio::test]
    async fn shutdown_dns_if_no_wintun_cleans_up_router_and_server() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = test_state(&tmp);

        let router = Arc::new(DomainDnsRouter::new(
            Arc::clone(&state.routing),
            Vec::new(),
            None,
            DpiStrategy::Off,
            None,
        ));
        let srv = LocalDnsServer::start(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            None,
            Arc::clone(&router),
        )
        .await
        .expect("start loopback DNS server on ephemeral port");
        state.dns_router = Some(router);
        state.dns_server = Some(srv);

        state.shutdown_dns_if_no_wintun();
        assert!(state.dns_server.is_none());
        assert!(state.dns_router.is_none());
    }

    #[tokio::test]
    async fn dispatch_shutdown_tears_down_state_before_returning_ok() {
        let tmp = tempfile::tempdir().unwrap();
        let mut state = test_state(&tmp);

        let router = Arc::new(DomainDnsRouter::new(
            Arc::clone(&state.routing),
            Vec::new(),
            None,
            DpiStrategy::Off,
            None,
        ));
        let srv = LocalDnsServer::start(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            None,
            Arc::clone(&router),
        )
        .await
        .expect("start loopback DNS server on ephemeral port");
        state.dns_router = Some(router);
        state.dns_server = Some(srv);
        state.manual_dns_active = true;

        let resp = dispatch_request(&mut state, HelperRequest::Shutdown)
            .await
            .expect("shutdown response");
        assert!(
            matches!(resp, HelperResponse::Ok { ref message, .. } if message == "shutting down")
        );
        assert!(state.dns_server.is_none());
        assert!(state.dns_router.is_none());
        assert!(!state.manual_dns_active);
    }

    #[test]
    fn bypass_servers_from_snapshot_filters_local_and_appends_doh_fallbacks() {
        let snap = NrptSnapshot {
            id: "snap-1".into(),
            created_at_unix_ms: 0,
            reg_backup_path: None,
            adapters: vec![
                windows_dns::AdapterDnsBackup {
                    interface_alias: "Ethernet".into(),
                    interface_index: 1,
                    ipv4_servers: vec![
                        "127.0.0.1".into(),
                        "0.0.0.0".into(),
                        "198.18.0.1".into(),
                        "192.168.1.1".into(),
                        "1.1.1.1".into(),
                    ],
                    ipv6_servers: vec!["::1".into(), "2606:4700:4700::1111".into()],
                },
                windows_dns::AdapterDnsBackup {
                    interface_alias: "Wi-Fi".into(),
                    interface_index: 2,
                    ipv4_servers: vec!["192.168.1.1".into(), "9.9.9.9".into()],
                    ipv6_servers: Vec::new(),
                },
            ],
        };

        let servers = bypass_servers_from_snapshot(&snap);
        let endpoints: Vec<&str> = servers.iter().map(|s| s.endpoint.as_str()).collect();
        assert_eq!(
            endpoints,
            vec![
                "192.168.1.1:53",
                "1.1.1.1:53",
                "[2606:4700:4700::1111]:53",
                "9.9.9.9:53",
                "https://1.1.1.1/dns-query",
                "https://8.8.8.8/dns-query",
            ]
        );
    }
}
