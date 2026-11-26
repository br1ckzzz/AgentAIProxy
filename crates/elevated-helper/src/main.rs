#![deny(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use agent_ai_proxy_core::{AppPaths, DnsServerConfig, DpiStrategy, RoutingConfig};
use agent_ai_proxy_dns_engine::windows_dns::{self, NrptSnapshot};
use agent_ai_proxy_dns_engine::{DomainDnsRouter, FakeIpTable, LocalDnsServer};
use agent_ai_proxy_elevated_helper::pipe_acl::{create_acl_named_pipe_server, validate_sid_string};
use agent_ai_proxy_elevated_helper::rpc::{
    HelperRequest, HelperResponse, pipe_name, serve_acl_pipe_loop,
};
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
            winws: WinwsManager::default(),
            dns_snapshot: None,
            nrpt_active: false,
            manual_dns_active: false,
        }
    }

    async fn ensure_dns_server(
        &mut self,
        dns_servers: Vec<DnsServerConfig>,
        routing: RoutingConfig,
        dpi: DpiStrategy,
        enable_fake_ip: bool,
    ) -> Result<()> {
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = routing;

        if let Some(router) = &self.dns_router {
            router.update_servers(dns_servers, None);
            router.update_dpi(dpi);
            router.set_fake_ip_table(enable_fake_ip.then(|| Arc::clone(&self.fake_ip)));
        } else {
            let router = Arc::new(DomainDnsRouter::new(
                Arc::clone(&self.routing),
                dns_servers,
                None,
                dpi,
                None,
            ));
            router.set_fake_ip_table(enable_fake_ip.then(|| Arc::clone(&self.fake_ip)));
            self.dns_router = Some(router);
        }

        if self.dns_server.is_none() {
            let Some(router) = self.dns_router.clone() else {
                return Err(HelperError::Ipc("DNS router missing".into()));
            };
            let bind_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 53));
            let srv = LocalDnsServer::start(bind_v4, None, router).await?;
            self.dns_server = Some(srv);
        }

        Ok(())
    }

    async fn ensure_dns_snapshot(&mut self) -> Result<()> {
        if self.dns_snapshot.is_none() {
            let snap = windows_dns::create_snapshot(&self.paths.dns_backups_dir()).await?;
            self.dns_snapshot = Some(snap);
        }
        Ok(())
    }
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

    let pipe = pipe_name(cli.parent_pid);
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

    let _ = timeout(TEARDOWN_TIMEOUT, teardown_all(&state)).await;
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
            let dest = staging::verify_and_stage_elevated(
                kind,
                &source_path,
                &state.paths.elevated_bin_dir(),
            )?;
            Ok(HelperResponse::ok_data(
                "staged elevated binary",
                serde_json::json!({ "path": dest }),
            ))
        }
        HelperRequest::EnableSessionNrpt {
            domains,
            dns_servers,
            routing,
            dpi,
        } => {
            for d in &domains {
                windows_dns::validate_domain_label(d)?;
            }
            state.ensure_dns_snapshot().await?;
            state
                .ensure_dns_server(dns_servers, routing, dpi, state.wintun_router.is_some())
                .await?;
            windows_dns::apply_session_nrpt(&domains, 53).await?;
            state.nrpt_active = true;
            Ok(HelperResponse::ok("session NRPT enabled"))
        }
        HelperRequest::DisableSessionNrpt => {
            windows_dns::remove_owned_nrpt().await?;
            state.nrpt_active = false;
            if state.wintun_router.is_none() {
                if let Some(srv) = state.dns_server.take() {
                    srv.shutdown();
                }
                state.dns_router = None;
            }
            Ok(HelperResponse::ok("session NRPT disabled"))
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
            for adapter in &adapters {
                windows_dns::apply_manual_adapter_dns(adapter, &v4, &v6).await?;
            }
            state.manual_dns_active = true;
            Ok(HelperResponse::ok("manual adapter DNS applied"))
        }
        HelperRequest::RestoreDns => {
            if let Some(snap) = state.dns_snapshot.take() {
                windows_dns::restore_from_snapshot(&snap).await?;
            } else {
                windows_dns::remove_owned_nrpt().await?;
            }
            state.nrpt_active = false;
            state.manual_dns_active = false;
            Ok(HelperResponse::ok("DNS restored from snapshot"))
        }
        HelperRequest::FullResetDns => {
            windows_dns::full_reset_dns_and_nrpt().await?;
            state.dns_snapshot = None;
            state.nrpt_active = false;
            state.manual_dns_active = false;
            Ok(HelperResponse::ok("full DNS and NRPT reset completed"))
        }
        HelperRequest::StartSplitTun {
            bridge_port,
            domains,
            dns_servers,
            routing,
            dpi,
            allowed_exes,
        } => {
            if bridge_port == 0 {
                return Err(HelperError::InvalidInput(
                    "bridge_port must be non-zero".into(),
                ));
            }
            let wintun_dll = staging::verify_staged_wintun(&state.paths.elevated_bin_dir())?;
            for d in &domains {
                windows_dns::validate_domain_label(d)?;
            }

            if let Some(mut existing) = state.wintun_router.take() {
                let _ = existing.stop();
            }
            state.fake_ip.clear();
            state.ensure_dns_snapshot().await?;
            state
                .ensure_dns_server(dns_servers, routing, dpi, true)
                .await?;
            windows_dns::apply_session_nrpt(&domains, 53).await?;
            state.nrpt_active = true;

            let cfg = SplitTunConfig {
                wintun_dll,
                bridge_port,
                allowed_exe_names: allowed_exes,
                allow_non443_udp_socks_port: None,
            };
            match WintunRouter::start(cfg, Arc::clone(&state.fake_ip)) {
                Ok(router) => {
                    state.wintun_router = Some(router);
                    Ok(HelperResponse::ok("split-tunnel Wintun started"))
                }
                Err(err) => {
                    let _ = windows_dns::remove_owned_nrpt().await;
                    state.nrpt_active = false;
                    if let Some(router) = &state.dns_router {
                        router.set_fake_ip_table(None);
                    }
                    state.fake_ip.clear();
                    if let Some(srv) = state.dns_server.take() {
                        srv.shutdown();
                    }
                    state.dns_router = None;
                    Err(HelperError::Wintun(err))
                }
            }
        }
        HelperRequest::StopSplitTun => {
            if let Some(mut router) = state.wintun_router.take() {
                router.stop()?;
            }
            if let Some(router) = &state.dns_router {
                router.set_fake_ip_table(None);
            }
            state.fake_ip.clear();
            windows_dns::remove_owned_nrpt().await?;
            state.nrpt_active = false;
            if let Some(srv) = state.dns_server.take() {
                srv.shutdown();
            }
            state.dns_router = None;
            Ok(HelperResponse::ok("split-tunnel Wintun stopped"))
        }
        HelperRequest::StartWinws { preset, hosts } => {
            state
                .winws
                .start(&state.paths.elevated_bin_dir(), &preset, &hosts)?;
            Ok(HelperResponse::ok("winws started"))
        }
        HelperRequest::StopWinws => {
            state.winws.stop();
            Ok(HelperResponse::ok("winws stopped"))
        }
        HelperRequest::Shutdown => Ok(HelperResponse::ok("shutting down")),
    }
}

async fn teardown_all(state: &Arc<Mutex<HelperState>>) {
    let mut guard = state.lock().await;
    if let Some(mut router) = guard.wintun_router.take() {
        let _ = router.stop();
    }
    guard.winws.stop();
    if let Some(srv) = guard.dns_server.take() {
        srv.shutdown();
    }
    guard.dns_router = None;
    guard.fake_ip.clear();

    if let Some(snap) = guard.dns_snapshot.take() {
        let _ = windows_dns::restore_from_snapshot(&snap).await;
    } else if guard.nrpt_active {
        let _ = windows_dns::remove_owned_nrpt().await;
    }
    guard.nrpt_active = false;
    guard.manual_dns_active = false;
}
