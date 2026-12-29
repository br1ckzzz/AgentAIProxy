use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_ai_proxy_app_manager::{
    AppEntry, AppFamily, export_browser_extension, find_running_desktop_apps, setup_app,
    verify_and_repair_app, windows_pac,
};
use agent_ai_proxy_core::{
    AiService, DpiStrategy, LogLevel, ProfileKind, RoutingConfig, SidecarKind, redact_secrets,
};
#[cfg(windows)]
use agent_ai_proxy_core::{pinned_artifacts, verify_file_sha256};
use agent_ai_proxy_elevated_helper::HelperRequest;
use agent_ai_proxy_net_engine::amnezia::{ImportedAmneziaPayload, parse_amnezia_or_wireguard};
use agent_ai_proxy_net_engine::autoroute::{
    AsyncDnsCandidateResolver, AutoRouteAttempt, AutoRouteProgress, AutoRouteRequest,
    AutoRouteResult, AutoRouter, RouteTier,
};
use agent_ai_proxy_net_engine::dpi_probe::probe_userspace_strategies;
use agent_ai_proxy_net_engine::finder::{
    ScanProgress, TunnelCache, TunnelFinder, VerifiedTunnel, default_public_proxy_sources,
    parse_proxy_uri_to_upstream,
};
use agent_ai_proxy_net_engine::pac::generate_pac;
use agent_ai_proxy_net_engine::probe::{
    ProbeFailureKind, ServiceProbeResult, contains_geo_block_marker, primary_target_host,
    probe_tcp_endpoint, verify_service_via_proxy,
};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use agent_ai_proxy_net_engine::xray_uri::parse_share_uri;
use tauri::Emitter;

use crate::{DesktopError, Result};

use super::helpers::*;
use super::types::*;
use super::*;

impl AppCoordinator {
    pub async fn activate_profile(&self, profile_id: &str) -> Result<RouteStateSnapshot> {
        let _route_guard = self.route_op_lock.lock().await;
        let (snap, old_xray) = self.activate_profile_with_prev_xray(profile_id).await?;
        if let Some(mut sup) = old_xray {
            let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
        }
        let cfg = self.snapshot_config();
        self.sync_service_dpi_and_dns_overrides(&cfg);
        if !cfg.service_route_overrides.is_empty() {
            let _ = self.apply_service_route_overrides_locked(&cfg).await;
            self.emit_route_state();
        }
        Ok(snap)
    }

    pub(super) async fn activate_profile_with_prev_xray(
        &self,
        profile_id: &str,
    ) -> Result<(RouteStateSnapshot, Option<XraySupervisor>)> {
        let cfg = self.snapshot_config();
        let profile = cfg
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| DesktopError::NotFound(format!("profile `{profile_id}` not found")))?;

        let (upstream, target_label, new_xray, dpi_for_bridge) = match &profile.kind {
            ProfileKind::Direct => (
                UpstreamTarget::Direct,
                "direct".to_string(),
                None,
                cfg.dpi_strategy.clone(),
            ),
            ProfileKind::SmartDnsOnly => (
                UpstreamTarget::SmartDnsDirect {
                    resolved_ips: Vec::new(),
                },
                "smart-dns".to_string(),
                None,
                cfg.dpi_strategy.clone(),
            ),
            ProfileKind::Http {
                host,
                port,
                tls,
                secret_ref,
            } => {
                let auth = load_secret_credentials(&self.secrets, secret_ref.as_deref())?;
                let scheme = if *tls { "https" } else { "http" };
                let up = if *tls {
                    UpstreamTarget::Https {
                        host: host.clone(),
                        port: *port,
                        sni: None,
                        auth,
                        allow_insecure: false,
                    }
                } else {
                    UpstreamTarget::Http {
                        host: host.clone(),
                        port: *port,
                        auth,
                    }
                };
                (
                    up,
                    format!("{scheme}://{host}:{port}"),
                    None,
                    DpiStrategy::Off,
                )
            }
            ProfileKind::Socks {
                version,
                host,
                port,
                secret_ref,
            } => {
                let auth = load_secret_credentials(&self.secrets, secret_ref.as_deref())?;
                let (scheme, up) = build_socks_upstream(*version, host, *port, auth);
                (
                    up,
                    format!("{scheme}://{host}:{port}"),
                    None,
                    DpiStrategy::Off,
                )
            }
            ProfileKind::Xray {
                raw_uri_secret_ref,
                summary,
                ..
            } => {
                let raw_uri = self.secrets.get(raw_uri_secret_ref)?.ok_or_else(|| {
                    DesktopError::NotFound("Xray profile URI secret missing".into())
                })?;
                let outbound = parse_share_uri(&raw_uri)?;
                let xray_bin = self.ensure_sidecar_ready(SidecarKind::Xray).await?;
                let logger = Arc::clone(&self.logger);
                let supervisor = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start(&xray_bin, &outbound, false, Some(logger))
                })
                .await
                .map_err(|e| {
                    DesktopError::InvalidInput(format!("Xray start task failed: {e}"))
                })??;
                let port = supervisor.socks_port();
                (
                    UpstreamTarget::Xray { socks_port: port },
                    format!("xray://{}:{}", summary.host, summary.port),
                    Some(supervisor),
                    DpiStrategy::Off,
                )
            }
            ProfileKind::AmneziaWg {
                raw_config_secret_ref,
                summary,
            } => {
                let raw_cfg = self.secrets.get(raw_config_secret_ref)?.ok_or_else(|| {
                    DesktopError::NotFound("AmneziaWG profile config secret missing".into())
                })?;
                let ImportedAmneziaPayload::AmneziaWg(parsed) =
                    parse_amnezia_or_wireguard(&raw_cfg)?
                else {
                    return Err(DesktopError::InvalidInput(
                        "stored AmneziaWG secret did not decode to WireGuard/AWG config".into(),
                    ));
                };
                let wp_bin = self.ensure_sidecar_ready(SidecarKind::Wireproxy).await?;
                let logger = Arc::clone(&self.logger);
                let supervisor = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start_wireproxy(
                        &wp_bin,
                        |port| parsed.to_wireproxy_ini(port),
                        false,
                        Some(logger),
                    )
                })
                .await
                .map_err(|e| {
                    DesktopError::InvalidInput(format!("AmneziaWG start task failed: {e}"))
                })??;
                let port = supervisor.socks_port();
                (
                    UpstreamTarget::Xray { socks_port: port },
                    format!("awg://{}:{}", summary.host, summary.port),
                    Some(supervisor),
                    DpiStrategy::Off,
                )
            }
            ProfileKind::BuiltInWarp => {
                if self.is_test {
                    (
                        UpstreamTarget::Direct,
                        "WARP MASQUE (test mode)".to_string(),
                        None,
                        DpiStrategy::Off,
                    )
                } else {
                    let outcome = self
                        .start_builtin_warp_with_masque_fallback(
                            AiService::Antigravity,
                            &cfg,
                            AUTO_ROUTE_PROBE_TIMEOUT,
                        )
                        .await?;
                    let port = outcome.supervisor.socks_port();
                    let label = format_warp_transport_label(&outcome);
                    (
                        UpstreamTarget::Xray { socks_port: port },
                        label,
                        Some(outcome.supervisor),
                        DpiStrategy::Off,
                    )
                }
            }
            ProfileKind::PublicPool => {
                let cache = TunnelCache::load(&self.paths.tunnel_cache_file()).unwrap_or_default();
                if let Some(best) = cache.ranked_fresh(1800).into_iter().next() {
                    let (up, _, _, _) = parse_proxy_uri_to_upstream(&best.uri)?;
                    let label = redact_secrets(&best.uri);
                    (up, label, None, DpiStrategy::Off)
                } else {
                    (
                        UpstreamTarget::Direct,
                        "public-pool (no cached tunnel; run auto-route)".to_string(),
                        None,
                        cfg.dpi_strategy.clone(),
                    )
                }
            }
        };

        self.bridge.swap_upstream(upstream);
        self.bridge.swap_dpi(dpi_for_bridge);
        self.bridge.disconnect_active_connections();
        let old_xray = {
            let mut guard = self.xray_slot.lock().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *guard, new_xray)
        };
        self.bridge.set_paused(false);

        let updated_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            if profile.id == "public-pool"
                || (c.route_pinned && c.active_profile_id.as_deref() != Some(profile.id.as_str()))
            {
                c.route_pinned = false;
            }
            c.active_profile_id = Some(profile.id.clone());
            c.clone()
        };
        self.persist_config(&updated_cfg)?;

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.bridge_paused = false;
            flags.route_verified = false;
            flags.effective_active_profile_id = Some(profile.id.clone());
            flags.target_label = target_label;
            flags.last_latency_ms = profile.last_latency_ms;
            flags.exit_country = profile.last_country.clone();
            flags.exit_ip = None;
        }
        self.sync_kill_switch_trip_from_state();

        let snap = self.route_state_snapshot();
        self.emit_event(EVENT_ROUTE_STATE_CHANGED, &snap);
        self.logger.push(
            LogLevel::Info,
            "Profiles",
            format!("Activated profile `{}` ({})", profile.name, profile.id),
        );
        Ok((snap, old_xray))
    }

    pub async fn set_route_pinned(&self, pinned: bool) -> Result<RouteStateSnapshot> {
        let _route_guard = self.route_op_lock.lock().await;
        let (prev_pinned, updated_cfg) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if pinned {
                let active_id = cfg
                    .active_profile_id
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("");
                if active_id.is_empty() || active_id == "public-pool" {
                    return Err(DesktopError::InvalidInput(
                        "Закрепить можно только конкретный выбранный профиль или Direct/SmartDNS (не публичный пул).".to_string(),
                    ));
                }
            }
            let prev = cfg.route_pinned;
            cfg.route_pinned = pinned;
            (prev, cfg.clone())
        };
        if let Err(err) = self.persist_config(&updated_cfg) {
            self.config
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .route_pinned = prev_pinned;
            return Err(err);
        }
        self.logger.push(
            LogLevel::Info,
            "Routing",
            if pinned {
                "Route pinned: auto-route failover disabled until unpinned"
            } else {
                "Route unpinned: auto-route switching re-enabled"
            },
        );
        self.emit_route_state();
        Ok(self.route_state_snapshot())
    }

    pub async fn run_auto_route(
        &self,
        service: AiService,
        public_pool_enabled: Option<bool>,
    ) -> Result<AutoRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        if self.snapshot_config().route_pinned {
            return Err(DesktopError::InvalidInput(
                "Маршрут закреплён. Снимите закрепление, чтобы выполнить автоподбор другого маршрута.".to_string(),
            ));
        }
        self.run_auto_route_locked(service, public_pool_enabled, false, true)
            .await
    }

    pub async fn run_auto_route_and_prepare(
        &self,
        service: AiService,
        public_pool_enabled: Option<bool>,
        auto_apply_launch: bool,
    ) -> Result<ActionRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        if self.snapshot_config().route_pinned {
            return Err(DesktopError::InvalidInput(
                "Маршрут закреплён. Снимите закрепление, чтобы выполнить автоподбор другого маршрута.".to_string(),
            ));
        }
        if !self.is_test {
            let _ = self.scan_external_vpn_proxies().await;
        }
        let res = self
            .run_auto_route_locked(service, public_pool_enabled, false, false)
            .await?;
        let launch_prep = if res.probe.ok && auto_apply_launch {
            Some(self.prepare_route_for_launch().await)
        } else {
            None
        };
        let route = self.route_state_snapshot();
        let summary_message =
            build_action_summary_message(&res.target_label, &res.probe, launch_prep.as_ref());
        Ok(ActionRouteResult {
            route,
            probe: res.probe,
            attempts: res.attempts,
            dpi_report: None,
            launch_prep,
            summary_message,
        })
    }

    pub async fn activate_and_verify_profile(
        &self,
        profile_id: &str,
        service: AiService,
        auto_apply_launch: bool,
    ) -> Result<ActionRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        let prev_cfg = self.snapshot_config();
        let profile = prev_cfg
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| DesktopError::NotFound(format!("profile `{profile_id}` not found")))?;

        let remote = profile_remote_endpoint(&profile.kind);
        let is_udp_tunnel = matches!(
            profile.kind,
            ProfileKind::AmneziaWg { .. } | ProfileKind::BuiltInWarp
        );
        // Fast TCP pre-check BEFORE mutating active route/bridge or downloading/starting Xray
        // (skip for UDP WireGuard/AmneziaWG profiles).
        if !is_udp_tunnel && let Some((host, port)) = &remote {
            let is_local = is_loopback_host(host);
            if !self.is_test || is_local {
                let tcp_start = std::time::Instant::now();
                if let Err(tcp_err) =
                    probe_tcp_endpoint(host, *port, Duration::from_millis(2500)).await
                {
                    let elapsed =
                        u32::try_from(tcp_start.elapsed().as_millis()).unwrap_or(u32::MAX);
                    let failure_msg = format!(
                        "Удалённый сервер {host}:{port} не отвечает ({tcp_err}) — узел недоступен или заблокирован"
                    );
                    let probe = ServiceProbeResult {
                        ok: false,
                        latency_ms: elapsed,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some(failure_msg.clone()),
                    };
                    self.record_profile_stability(profile_id, false);
                    let route = self.route_state_snapshot();
                    let summary_message = build_action_summary_message(&profile.name, &probe, None);
                    return Ok(ActionRouteResult {
                        route,
                        probe,
                        attempts: vec![AutoRouteAttempt {
                            tier: RouteTier::Current,
                            candidate_label: profile.name.clone(),
                            ok: false,
                            rolled_back: false,
                            detail: failure_msg,
                        }],
                        dpi_report: None,
                        launch_prep: None,
                        summary_message,
                    });
                }
            }
        }

        let prev_active_profile_id = prev_cfg.active_profile_id.clone();
        let prev_upstream = self.bridge.current_upstream();
        let prev_dpi = self.bridge.current_dpi();
        let prev_flags = self.flags.read().unwrap_or_else(|p| p.into_inner()).clone();

        let (_route_after_activate, prev_xray) =
            self.activate_profile_with_prev_xray(profile_id).await?;

        let probe = if let Some((host, _)) = &remote {
            let is_local = is_loopback_host(host);
            if !self.is_test {
                match self.run_service_diagnostics_unlocked(service).await {
                    Ok(p) => p,
                    Err(err) => ServiceProbeResult {
                        ok: false,
                        latency_ms: 0,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some(redact_secrets(&err.to_string())),
                    },
                }
            } else if is_local {
                ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some("Offline test mode: endpoint HTTP probe skipped".to_string()),
                }
            } else {
                ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some("Offline test mode: live probe skipped".to_string()),
                }
            }
        } else if !self.is_test {
            match self.run_service_diagnostics_unlocked(service).await {
                Ok(p) => p,
                Err(err) => ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some(redact_secrets(&err.to_string())),
                },
            }
        } else {
            ServiceProbeResult {
                ok: true,
                latency_ms: 1,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: None,
            }
        };

        if probe.ok {
            self.record_profile_stability(profile_id, true);
            if let Some(mut sup) = prev_xray {
                let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
            }
            let net_fp = if self.is_test {
                None
            } else {
                tokio::task::spawn_blocking(super::network_memory::detect_network_fingerprint)
                    .await
                    .ok()
                    .flatten()
            };
            let now_unix = unix_millis_u64() / 1000;
            let updated_cfg = {
                let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
                if let Some(p) = c.profiles.iter_mut().find(|p| p.id == profile_id) {
                    p.last_latency_ms = Some(probe.latency_ms);
                    p.last_country = probe.exit_country.clone();
                }
                if let Some(ref fp) = net_fp {
                    let dns_id = c.active_dns_id.clone();
                    c.remember_network_route(fp, Some(profile_id.to_string()), dns_id, now_unix);
                }
                c.clone()
            };
            self.persist_config(&updated_cfg)?;
            let _ = self
                .apply_service_route_overrides_locked(&updated_cfg)
                .await;

            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.route_verified = true;
                flags.exit_ip = probe.exit_ip.clone();
                flags.exit_country = probe.exit_country.clone();
                flags.last_latency_ms = Some(probe.latency_ms);
            }
            self.emit_route_state();

            let launch_prep = if auto_apply_launch {
                Some(self.prepare_route_for_launch().await)
            } else {
                None
            };
            let route = self.route_state_snapshot();
            let attempt = AutoRouteAttempt {
                tier: RouteTier::Current,
                candidate_label: profile.name.clone(),
                ok: true,
                rolled_back: false,
                detail: format!("Работает ({} мс)", probe.latency_ms),
            };
            let summary_message =
                build_action_summary_message(&profile.name, &probe, launch_prep.as_ref());
            return Ok(ActionRouteResult {
                route,
                probe,
                attempts: vec![attempt],
                dpi_report: None,
                launch_prep,
                summary_message,
            });
        }

        // Verification failed: record stability failure and restore prior upstream, DPI, Xray sidecar, active profile, and flags.
        self.record_profile_stability(profile_id, false);
        self.bridge.swap_upstream(prev_upstream);
        self.bridge.swap_dpi(prev_dpi);
        self.replace_xray_sidecar(prev_xray).await;

        let reverted_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            c.active_profile_id = prev_active_profile_id;
            if let Some(p) = c.profiles.iter_mut().find(|p| p.id == profile_id) {
                p.last_latency_ms = None;
                p.last_country = None;
            }
            c.clone()
        };
        let _ = self.persist_config(&reverted_cfg);

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            *flags = prev_flags;
        }
        self.sync_kill_switch_trip_from_state();
        self.emit_route_state();

        let reason = probe
            .failure
            .clone()
            .unwrap_or_else(|| "проверка не пройдена".to_string());
        let route = self.route_state_snapshot();
        let attempt = AutoRouteAttempt {
            tier: RouteTier::Current,
            candidate_label: profile.name.clone(),
            ok: false,
            rolled_back: true,
            detail: format!("Не прошёл проверку (откат): {reason}"),
        };
        let summary_message = build_action_summary_message(&profile.name, &probe, None);
        Ok(ActionRouteResult {
            route,
            probe,
            attempts: vec![attempt],
            dpi_report: None,
            launch_prep: None,
            summary_message,
        })
    }

    pub async fn apply_strategy_and_scan(
        &self,
        strategy: DpiStrategy,
        service: AiService,
        auto_apply_launch: bool,
    ) -> Result<ActionRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        let prev_strategy = self.snapshot_config().dpi_strategy;
        let applied = self.set_dpi_strategy_locked(strategy).await?;

        if self.is_test {
            let launch_prep = if auto_apply_launch {
                Some(self.prepare_route_for_launch().await)
            } else {
                None
            };
            let route = self.route_state_snapshot();
            let probe = ServiceProbeResult {
                ok: true,
                latency_ms: 1,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: None,
            };
            let summary_message =
                build_action_summary_message(&route.target_label, &probe, launch_prep.as_ref());
            return Ok(ActionRouteResult {
                route,
                probe,
                attempts: vec![AutoRouteAttempt {
                    tier: RouteTier::DirectDpi,
                    candidate_label: format!("{applied:?}"),
                    ok: true,
                    rolled_back: false,
                    detail: "Стратегия применена (test mode)".to_string(),
                }],
                dpi_report: None,
                launch_prep,
                summary_message,
            });
        }

        let res = match self.run_auto_route_locked(service, None, true, false).await {
            Ok(r) => r,
            Err(e) => {
                let _ = self.set_dpi_strategy_locked(prev_strategy).await;
                return Err(e);
            }
        };
        if !res.probe.ok {
            let _ = self.set_dpi_strategy_locked(prev_strategy).await;
        }
        let launch_prep = if res.probe.ok && auto_apply_launch {
            Some(self.prepare_route_for_launch().await)
        } else {
            None
        };
        let route = self.route_state_snapshot();
        let summary_message =
            build_action_summary_message(&res.target_label, &res.probe, launch_prep.as_ref());
        Ok(ActionRouteResult {
            route,
            probe: res.probe,
            attempts: res.attempts,
            dpi_report: None,
            launch_prep,
            summary_message,
        })
    }

    pub async fn probe_and_apply_dpi(
        &self,
        service: AiService,
        auto_apply_launch: bool,
    ) -> Result<ActionRouteResult> {
        let _route_guard = self.route_op_lock.lock().await;
        if self.is_test {
            let launch_prep = if auto_apply_launch {
                Some(self.prepare_route_for_launch().await)
            } else {
                None
            };
            let route = self.route_state_snapshot();
            let probe = ServiceProbeResult {
                ok: true,
                latency_ms: 1,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: None,
            };
            return Ok(ActionRouteResult {
                route,
                probe,
                attempts: Vec::new(),
                dpi_report: None,
                launch_prep,
                summary_message: "Подбор DPI завершён (test mode)".to_string(),
            });
        }

        let prev_strategy = self.snapshot_config().dpi_strategy;
        let target_host = primary_target_host(service).to_string();
        let dpi_report = self.probe_dpi_strategies(Some(target_host)).await.ok();
        let mut applied_best = false;
        if let Some(best) = dpi_report.as_ref().and_then(|r| r.best_strategy.clone()) {
            self.set_dpi_strategy_locked(best).await?;
            applied_best = true;
        }

        let res = match self
            .run_auto_route_locked(service, None, applied_best, false)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                if applied_best {
                    let _ = self.set_dpi_strategy_locked(prev_strategy).await;
                }
                return Err(e);
            }
        };
        if applied_best && !res.probe.ok {
            let _ = self.set_dpi_strategy_locked(prev_strategy).await;
        }
        let launch_prep = if res.probe.ok && auto_apply_launch {
            Some(self.prepare_route_for_launch().await)
        } else {
            None
        };
        let route = self.route_state_snapshot();
        let summary_message =
            build_action_summary_message(&res.target_label, &res.probe, launch_prep.as_ref());
        Ok(ActionRouteResult {
            route,
            probe: res.probe,
            attempts: res.attempts,
            dpi_report,
            launch_prep,
            summary_message,
        })
    }

    pub(super) async fn prepare_route_for_launch(&self) -> LaunchPrepSummary {
        let mut summary = LaunchPrepSummary::default();

        if self.is_test {
            summary.pac_enabled = self.toggle_windows_pac_locked(true).await.is_ok();
            // Do NOT auto-enable global OS Proxy ENV: launched AI apps receive isolated
            // per-process proxy variables via launcher/shim, while global Proxy ENV stays
            // opt-in so unrelated browsers and apps never enter the local proxy bridge.
            summary.proxy_env_enabled = self.route_state_snapshot().windows_proxy_env_enabled;
            summary.extension_synced = self.export_browser_extension_cmd(None).is_ok();
            let cfg = self.snapshot_config();
            if cfg.wintun_enabled {
                if self.route_state_snapshot().split_wintun_enabled {
                    summary.wintun_enabled = true;
                } else if let Ok(enabled) = self.toggle_split_wintun_locked(true).await {
                    summary.wintun_enabled = enabled;
                }
            }
            return summary;
        }

        match self.toggle_windows_pac_locked(true).await {
            Ok(enabled) => summary.pac_enabled = enabled,
            Err(err) => {
                summary.pac_enabled = self.route_state_snapshot().windows_pac_enabled;
                summary.pac_note = Some(redact_secrets(&err.to_string()));
            }
        }

        // Global HKCU\Environment Proxy ENV is intentionally opt-in: apps launched through
        // AgentAIProxy/shims already receive isolated per-process HTTP_PROXY/HTTPS_PROXY.
        summary.proxy_env_enabled = self.route_state_snapshot().windows_proxy_env_enabled;

        match self.export_browser_extension_cmd(None) {
            Ok(_) => summary.extension_synced = true,
            Err(err) => {
                self.logger.push(
                    LogLevel::Warn,
                    "Extension",
                    format!(
                        "Не удалось обновить расширение браузера: {}",
                        redact_secrets(&err.to_string())
                    ),
                );
            }
        }

        let cfg = self.snapshot_config();
        let split_active = self.route_state_snapshot().split_wintun_enabled;
        if cfg.wintun_enabled {
            if split_active {
                summary.wintun_enabled = true;
                self.sync_elevated_runtime_if_active().await;
            } else {
                match self.toggle_split_wintun_locked(true).await {
                    Ok(enabled) => summary.wintun_enabled = enabled,
                    Err(err) => {
                        let note = redact_secrets(&err.to_string());
                        summary.wintun_note = Some(note.clone());
                        self.logger.push(
                            LogLevel::Warn,
                            "Wintun",
                            format!("Split-Tunnel Wintun could not be auto-started: {note}"),
                        );
                    }
                }
            }
        } else {
            self.sync_elevated_runtime_if_active().await;
        }

        let apps = self.scan_apps().await.unwrap_or_default();
        let shim_res = self.resolve_shim_exe();
        let port = self.bridge.bound_port();
        let backup_dir = self.paths.app_backups_dir();

        let (configured_apps, failed_apps, running_app_warnings) =
            tokio::task::spawn_blocking(move || {
                let mut configured = Vec::new();
                let mut failed = Vec::new();
                let running = find_running_desktop_apps(&apps);

                let shim_exe = match shim_res {
                    Ok(p) => p,
                    Err(err) => {
                        if apps.iter().any(|app| app.installed && app.configured) {
                            failed.push(redact_secrets(&format!(
                                "Проверка уже настроенных ярлыков пропущена: {err}"
                            )));
                        }
                        return (configured, failed, running);
                    }
                };

                // Only verify/repair apps the user explicitly configured previously;
                // never auto-patch unconfigured installed apps.
                for app in &apps {
                    if !app.installed || !app.configured || app.exe_path.is_none() {
                        continue;
                    }
                    match verify_and_repair_app(app, &shim_exe, port, &backup_dir, true) {
                        Ok(rep) if rep.ok => {
                            if rep.repaired {
                                configured.push(app.display_name.clone());
                            }
                        }
                        Ok(_) | Err(_) => match setup_app(app, &shim_exe, port, &backup_dir) {
                            Ok(_) => configured.push(app.display_name.clone()),
                            Err(err) => failed.push(format!(
                                "{}: {}",
                                app.display_name,
                                redact_secrets(&err.to_string())
                            )),
                        },
                    }
                }

                (configured, failed, running)
            })
            .await
            .unwrap_or_default();

        summary.configured_apps = configured_apps;
        summary.failed_apps = failed_apps;
        summary.running_app_warnings = running_app_warnings;
        summary
    }

    pub(super) async fn run_auto_route_locked(
        &self,
        service: AiService,
        public_pool_enabled: Option<bool>,
        prefer_dpi_first: bool,
        fail_on_all_failed: bool,
    ) -> Result<AutoRouteResult> {
        self.clear_pause_state();
        let cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(flag) = public_pool_enabled {
                c.public_pool_enabled = flag;
            }
            c.clone()
        };
        if public_pool_enabled.is_some() {
            self.persist_config(&cfg)?;
        }

        let has_enabled_xray = cfg
            .profiles
            .iter()
            .any(|p| p.enabled && matches!(p.kind, ProfileKind::Xray { .. }));
        let has_enabled_awg = cfg
            .profiles
            .iter()
            .any(|p| p.enabled && matches!(p.kind, ProfileKind::AmneziaWg { .. }));
        let has_enabled_warp = cfg
            .profiles
            .iter()
            .any(|p| p.enabled && matches!(p.kind, ProfileKind::BuiltInWarp));
        let xray_bin = if (has_enabled_xray || has_enabled_warp) && !self.is_test {
            match self.ensure_sidecar_ready(SidecarKind::Xray).await {
                Ok(p) => Some(p),
                Err(err) => {
                    self.logger.push(
                        LogLevel::Warn,
                        "AutoRoute",
                        format!(
                            "Failed to prepare xray.exe sidecar; Xray/2-hop WARP profiles will be skipped: {err}"
                        ),
                    );
                    None
                }
            }
        } else {
            let p =
                self.paths
                    .local_bin_dir()
                    .join(if cfg!(windows) { "xray.exe" } else { "xray" });
            p.is_file().then_some(p)
        };
        if has_enabled_warp && !self.is_test {
            let _ = self.ensure_sidecar_ready(SidecarKind::Usque).await;
        }
        let wireproxy_bin = if (has_enabled_awg || has_enabled_warp) && !self.is_test {
            match self.ensure_sidecar_ready(SidecarKind::Wireproxy).await {
                Ok(p) => Some(p),
                Err(err) => {
                    self.logger.push(
                        LogLevel::Warn,
                        "AutoRoute",
                        format!(
                            "Failed to prepare wireproxy.exe sidecar; AmneziaWG/WARP profiles will be skipped: {err}"
                        ),
                    );
                    None
                }
            }
        } else {
            let p = self.paths.local_bin_dir().join(if cfg!(windows) {
                "wireproxy.exe"
            } else {
                "wireproxy"
            });
            p.is_file().then_some(p)
        };
        // Use a dedicated temporary slot so `AutoRouter` never drops an old `XraySupervisor`
        // while holding `self.xray_slot` on a Tokio worker thread.
        let temp_xray_slot: Arc<Mutex<Option<XraySupervisor>>> = Arc::new(Mutex::new(None));
        let (scoped_profiles, scoped_public_pool, scoped_prefer_dpi, scoped_strict_proxy) =
            if cfg.route_pinned {
                let pinned_id = cfg.active_profile_id.as_deref().unwrap_or("direct");
                let only_pinned: Vec<_> = cfg
                    .profiles
                    .iter()
                    .filter(|p| p.id == pinned_id)
                    .cloned()
                    .collect();
                let pinned_is_direct_like = only_pinned.first().is_some_and(|p| {
                    matches!(p.kind, ProfileKind::Direct | ProfileKind::SmartDnsOnly)
                });
                (
                    only_pinned,
                    false,
                    false,
                    cfg.kill_switch_enabled || !pinned_is_direct_like,
                )
            } else {
                (
                    cfg.profiles.clone(),
                    cfg.public_pool_enabled,
                    prefer_dpi_first,
                    cfg.kill_switch_enabled,
                )
            };
        let current_net_fp = if self.is_test {
            None
        } else {
            tokio::task::spawn_blocking(super::network_memory::detect_network_fingerprint)
                .await
                .ok()
                .flatten()
        };
        let preferred_current_id = if !cfg.route_pinned
            && let Some(ref fp) = current_net_fp
            && let Some(mem) = cfg.recall_network_route(fp)
            && let Some(ref mem_pid) = mem.last_profile_id
            && scoped_profiles
                .iter()
                .any(|p| p.id == *mem_pid && p.enabled)
        {
            self.logger.push(
                LogLevel::Info,
                "AutoRoute",
                format!(
                    "Память сети ({fp}): сначала проверяем последний рабочий профиль `{mem_pid}`"
                ),
            );
            Some(mem_pid.clone())
        } else {
            cfg.active_profile_id.clone()
        };

        let preferred_dns_id = current_net_fp
            .as_deref()
            .and_then(|fp| cfg.recall_network_route(fp))
            .and_then(|mem| mem.last_dns_id.clone())
            .filter(|id| cfg.dns_servers.iter().any(|s| &s.id == id))
            .or_else(|| cfg.active_dns_id.clone());

        let req = AutoRouteRequest {
            service,
            current_profile_id: preferred_current_id,
            profiles: scoped_profiles,
            dpi_strategy: cfg.dpi_strategy.clone(),
            blocked_countries: cfg.blocked_countries.clone(),
            public_pool_enabled: scoped_public_pool,
            public_sources: cfg.public_sources.clone(),
            cache_path: Some(self.paths.tunnel_cache_file()),
            cache_max_age_secs: 1800,
            probe_timeout: AUTO_ROUTE_PROBE_TIMEOUT,
            xray_bin,
            wireproxy_bin,
            allow_unpinned_xray: false,
            secrets: Some(Arc::clone(&self.secrets)),
            routing: Arc::clone(&self.routing),
            dns_lookup: Some(Arc::clone(&self.dns_lookup)),
            bridge: Some(Arc::clone(&self.bridge)),
            xray_slot: Some(Arc::clone(&temp_xray_slot)),
            prefer_dpi_first: scoped_prefer_dpi,
            strict_proxy_only: scoped_strict_proxy,
            dns_servers: cfg.dns_servers.clone(),
            preferred_dns_id,
            dns_candidate_resolver: (!self.is_test).then(|| {
                Arc::clone(&self.dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>
            }),
            node_stability_scores: self.node_stability_scores_24h(),
        };

        let app_handle = self.current_app_handle();
        let on_progress = move |progress: AutoRouteProgress| {
            if let Some(h) = &app_handle {
                let _ = h.emit(EVENT_AUTOROUTE_PROGRESS, &progress);
            }
        };
        let outcome = if fail_on_all_failed {
            AutoRouter::select_and_verify(req, on_progress).await
        } else {
            AutoRouter::select_and_verify_outcome(req, on_progress).await
        };
        let mut res = match outcome {
            Ok(r) => r,
            Err(err) => {
                let stale_xray = temp_xray_slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .take();
                if let Some(mut sup) = stale_xray {
                    let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
                }
                if !self.is_test && has_enabled_warp && !cfg.route_pinned {
                    if let Ok(warp_out) = self
                        .start_builtin_warp_with_masque_fallback(
                            service,
                            &cfg,
                            AUTO_ROUTE_PROBE_TIMEOUT,
                        )
                        .await
                    {
                        let port = warp_out.supervisor.socks_port();
                        let label = format_warp_transport_label(&warp_out);
                        self.bridge
                            .swap_upstream(UpstreamTarget::Xray { socks_port: port });
                        self.bridge.swap_dpi(DpiStrategy::Off);
                        *temp_xray_slot.lock().unwrap_or_else(|p| p.into_inner()) =
                            Some(warp_out.supervisor);
                        AutoRouteResult {
                            selected_profile_id: Some("builtin-warp".to_string()),
                            tier: RouteTier::BuiltInWarp,
                            target_label: label.clone(),
                            probe: warp_out.probe,
                            selected_tunnel: None,
                            selected_dns_id: None,
                            rolled_back: false,
                            attempts: vec![AutoRouteAttempt {
                                tier: RouteTier::BuiltInWarp,
                                candidate_label: label,
                                ok: true,
                                rolled_back: false,
                                detail: "WARP MASQUE HTTP/3 PQ verified".to_string(),
                            }],
                        }
                    } else {
                        self.sync_kill_switch_trip_from_state();
                        self.emit_route_state();
                        return Err(err.into());
                    }
                } else {
                    self.sync_kill_switch_trip_from_state();
                    self.emit_route_state();
                    return Err(err.into());
                }
            }
        };

        // If AutoRouter failed (non-error outcome) or fell back to PublicPool when BuiltInWarp
        // is enabled, give `usque` WARP MASQUE HTTP/3 PQ a fast rescue shot.
        if !self.is_test
            && has_enabled_warp
            && !cfg.route_pinned
            && (!res.probe.ok || res.tier == RouteTier::PublicPool)
            && let Ok(warp_out) = self
                .start_builtin_warp_with_masque_fallback(service, &cfg, AUTO_ROUTE_PROBE_TIMEOUT)
                .await
        {
            let port = warp_out.supervisor.socks_port();
            let label = format_warp_transport_label(&warp_out);
            self.bridge
                .swap_upstream(UpstreamTarget::Xray { socks_port: port });
            self.bridge.swap_dpi(DpiStrategy::Off);
            let old_temp = temp_xray_slot
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .replace(warp_out.supervisor);
            if let Some(mut sup) = old_temp {
                let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
            }
            res.attempts.push(AutoRouteAttempt {
                tier: RouteTier::BuiltInWarp,
                candidate_label: label.clone(),
                ok: true,
                rolled_back: false,
                detail: format!("{} ({} мс)", label, warp_out.probe.latency_ms),
            });
            res.selected_profile_id = Some("builtin-warp".to_string());
            res.tier = RouteTier::BuiltInWarp;
            res.target_label = label;
            res.probe = warp_out.probe;
            res.selected_tunnel = None;
            res.selected_dns_id = None;
            res.rolled_back = false;
        }

        if res.probe.ok {
            let new_xray = temp_xray_slot
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            self.replace_xray_sidecar(new_xray).await;

            if let Some(tunnel) = res.selected_tunnel.as_mut() {
                tunnel.uri = redact_secrets(&tunnel.uri);
            }

            let now_unix = unix_millis_u64() / 1000;
            let mut dns_switched_to: Option<String> = None;
            let updated_cfg = {
                let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
                if let Some(ref dns_id) = res.selected_dns_id
                    && c.dns_servers.iter().any(|s| &s.id == dns_id)
                    && c.active_dns_id.as_deref() != Some(dns_id.as_str())
                {
                    c.active_dns_id = Some(dns_id.clone());
                    dns_switched_to = Some(dns_id.clone());
                }
                if let Some(sel_id) = &res.selected_profile_id {
                    c.active_profile_id = Some(sel_id.clone());
                    if let Some(p) = c.profiles.iter_mut().find(|p| &p.id == sel_id) {
                        p.last_latency_ms = Some(res.probe.latency_ms);
                        p.last_country = res.probe.exit_country.clone();
                    }
                    if let Some(ref fp) = current_net_fp {
                        let dns_id = c.active_dns_id.clone();
                        c.remember_network_route(fp, Some(sel_id.clone()), dns_id, now_unix);
                    }
                }
                c.clone()
            };
            self.persist_config(&updated_cfg)?;
            if let Some(ref switched_dns) = dns_switched_to {
                self.dns_router.update_servers(
                    updated_cfg.dns_servers.clone(),
                    updated_cfg.active_dns_id.clone(),
                );
                self.logger.push(
                    LogLevel::Info,
                    "DNS",
                    format!("Автоподбор выбрал рабочий SmartDNS-сервер `{switched_dns}`"),
                );
                self.sync_elevated_runtime_if_active().await;
            }

            // Update `flags.effective_active_profile_id` BEFORE rebuilding service route overrides
            // (Section A.1) so overrides compare against the newly selected main profile.
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                if let Some(sel_id) = &res.selected_profile_id {
                    flags.effective_active_profile_id = Some(sel_id.clone());
                }
                flags.route_verified = true;
                flags.target_label = res.target_label.clone();
                flags.exit_ip = res.probe.exit_ip.clone();
                flags.exit_country = res.probe.exit_country.clone();
                flags.last_latency_ms = Some(res.probe.latency_ms);
            }
            if let Some(sel_id) = &res.selected_profile_id {
                self.record_profile_stability(sel_id, true);
            }
            let _ = self
                .apply_service_route_overrides_locked(&updated_cfg)
                .await;

            self.sync_kill_switch_trip_from_state();
            self.emit_route_state();
        } else {
            let stale_xray = temp_xray_slot
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take();
            if let Some(mut sup) = stale_xray {
                let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
            }
            if let Some(sel_id) = &res.selected_profile_id {
                self.record_profile_stability(sel_id, false);
            }
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.route_verified = false;
            }
            if self.bridge.kill_switch_enabled() {
                self.bridge.set_kill_switch_tripped(true);
            }
            self.emit_route_state();
        }
        Ok(res)
    }

    pub async fn scan_public_tunnels(
        &self,
        service: AiService,
        force_fresh: bool,
    ) -> Result<Vec<VerifiedTunnel>> {
        let cfg = self.snapshot_config();
        let sources = if cfg.public_sources.is_empty() {
            default_public_proxy_sources()
        } else {
            cfg.public_sources
        };
        let cache_path = self.paths.tunnel_cache_file();
        let mut cache = TunnelCache::load(&cache_path).unwrap_or_default();
        let app_handle = self.current_app_handle();

        let on_progress = move |progress: ScanProgress| {
            if let Some(h) = &app_handle {
                let _ = h.emit(EVENT_TUNNEL_SCAN_PROGRESS, &progress);
            }
        };

        let mut tunnels = if force_fresh {
            if self.is_test {
                TunnelFinder::scan_fresh(
                    &sources,
                    service,
                    &mut cache,
                    &cfg.blocked_countries,
                    on_progress,
                )
                .await?
            } else {
                TunnelFinder::scan_fresh_with_dns(
                    &sources,
                    service,
                    &mut cache,
                    &cfg.blocked_countries,
                    Some(self.dns_candidate_resolver.as_ref()),
                    &cfg.dpi_strategy,
                    on_progress,
                )
                .await?
            }
        } else {
            TunnelFinder::scan(
                &sources,
                service,
                &mut cache,
                &cfg.blocked_countries,
                on_progress,
            )
            .await?
        };
        let _ = cache.save_atomic(&cache_path);
        for t in &mut tunnels {
            t.uri = redact_secrets(&t.uri);
        }
        Ok(tunnels)
    }

    pub async fn set_dpi_strategy(&self, strategy: DpiStrategy) -> Result<DpiStrategy> {
        let _route_guard = self.route_op_lock.lock().await;
        self.set_dpi_strategy_locked(strategy).await
    }

    pub(super) async fn set_dpi_strategy_locked(
        &self,
        strategy: DpiStrategy,
    ) -> Result<DpiStrategy> {
        let current_cfg = self.snapshot_config();

        match &strategy {
            DpiStrategy::ExternalPacketEngine { preset } => {
                if self.is_test {
                    return Err(DesktopError::InvalidInput(
                        "ExternalPacketEngine requires elevated helper (unavailable in test mode)"
                            .to_string(),
                    ));
                }
                let hosts = collect_routing_domains(&current_cfg.routing);
                let resp = self
                    .send_elevated(HelperRequest::StartWinws {
                        preset: preset.clone(),
                        hosts,
                    })
                    .await?;
                ensure_helper_ok(resp)?;
                self.flags
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .winws_active = true;
            }
            _ => {
                let was_winws = self
                    .flags
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .winws_active;
                if was_winws && !self.is_test {
                    if let Some(resp) = self
                        .send_elevated_if_running(HelperRequest::StopWinws)
                        .await?
                    {
                        ensure_helper_ok(resp)?;
                    }
                    self.flags
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .winws_active = false;
                }
            }
        }

        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.dpi_strategy = strategy.clone();
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.bridge.swap_dpi(strategy.clone());
        self.dns_router.update_dpi(strategy.clone());
        self.sync_service_dpi_and_dns_overrides(&updated);
        self.sync_elevated_runtime_if_active().await;

        self.emit_route_state();
        Ok(strategy)
    }

    pub async fn probe_dpi_strategies(&self, host: Option<String>) -> Result<DpiProbeReportView> {
        let target_host = host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("cloudcode-pa.googleapis.com")
            .to_string();

        let ip = match self.dns_router.resolve_a(&target_host).await {
            Ok(ips) if !ips.is_empty() => ips[0],
            _ => tokio::net::lookup_host((target_host.as_str(), 443))
                .await
                .map_err(|e| {
                    DesktopError::InvalidInput(format!(
                        "failed to resolve `{target_host}` for DPI probe: {e}"
                    ))
                })?
                .next()
                .map(|a| a.ip())
                .ok_or_else(|| {
                    DesktopError::InvalidInput(format!(
                        "no IP addresses resolved for `{target_host}`"
                    ))
                })?,
        };

        let report = probe_userspace_strategies(&target_host, ip, DPI_PROBE_TIMEOUT).await;
        Ok(DpiProbeReportView::from(report))
    }

    pub async fn toggle_windows_pac(&self, enabled: bool) -> Result<bool> {
        let _route_guard = self.route_op_lock.lock().await;
        self.toggle_windows_pac_locked(enabled).await
    }

    pub(super) async fn toggle_windows_pac_locked(&self, enabled: bool) -> Result<bool> {
        if enabled {
            self.clear_pause_state();
        }
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .windows_pac_enabled = enabled;
            return Ok(enabled);
        }

        let port = self.bridge.bound_port();
        tokio::task::spawn_blocking(move || -> Result<()> {
            if enabled {
                windows_pac::enable_selective_pac(port)?;
            } else {
                let _ = windows_pac::disable_owned_pac()?;
            }
            Ok(())
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("PAC toggle task failed: {e}")))??;

        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .windows_pac_enabled = enabled;
        self.sync_boot_proxy_cleanup_guard();
        self.emit_route_state();
        Ok(enabled)
    }

    pub async fn toggle_windows_proxy_env(&self, enabled: bool) -> Result<bool> {
        let _route_guard = self.route_op_lock.lock().await;
        self.toggle_windows_proxy_env_locked(enabled).await
    }

    pub(super) async fn toggle_windows_proxy_env_locked(&self, enabled: bool) -> Result<bool> {
        if enabled {
            self.clear_pause_state();
        }
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .windows_proxy_env_enabled = enabled;
            return Ok(enabled);
        }

        let port = self.bridge.bound_port();
        tokio::task::spawn_blocking(move || -> Result<()> {
            if enabled {
                windows_pac::set_user_proxy_env(port)?;
            } else {
                let _ = windows_pac::clear_owned_proxy_env()?;
            }
            Ok(())
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("proxy env toggle task failed: {e}")))??;

        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .windows_proxy_env_enabled = enabled;
        self.sync_boot_proxy_cleanup_guard();
        self.emit_route_state();
        Ok(enabled)
    }

    pub async fn toggle_split_wintun(&self, enabled: bool) -> Result<bool> {
        let _route_guard = self.route_op_lock.lock().await;
        self.toggle_split_wintun_locked(enabled).await
    }

    pub(super) async fn toggle_split_wintun_locked(&self, enabled: bool) -> Result<bool> {
        if enabled {
            self.clear_pause_state();
        }
        if self.is_test {
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.wintun_enabled = enabled;
                cfg.clone()
            };
            self.persist_config(&updated)?;
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .split_wintun_enabled = enabled;
            return Ok(enabled);
        }

        if enabled {
            #[cfg(windows)]
            {
                let elevated_wintun = self.paths.elevated_bin_dir().join("wintun.dll");
                let expected_sha = pinned_artifacts()
                    .iter()
                    .find(|a| a.kind == SidecarKind::Wintun)
                    .map(|a| a.sha256);
                let staged_valid = if let Some(sha) = expected_sha {
                    let check_path = elevated_wintun.clone();
                    tokio::task::spawn_blocking(move || {
                        check_path.is_file()
                            && verify_file_sha256(&check_path, sha).unwrap_or(false)
                    })
                    .await
                    .unwrap_or(false)
                } else {
                    false
                };
                if !staged_valid {
                    let local_wintun = self.ensure_sidecar_ready(SidecarKind::Wintun).await?;
                    let stage_resp = self
                        .send_elevated(HelperRequest::StageBinary {
                            kind: SidecarKind::Wintun,
                            source_path: local_wintun,
                        })
                        .await?;
                    ensure_helper_ok(stage_resp)?;
                }
            }

            let cfg = self.snapshot_config();
            let domains = collect_routing_domains(&cfg.routing);
            let dns_servers = ordered_dns_servers_for_helper(&cfg);
            let resp = self
                .send_elevated(HelperRequest::StartSplitTun {
                    bridge_port: self.bridge.bound_port(),
                    domains,
                    dns_servers,
                    active_dns_id: cfg.active_dns_id.clone(),
                    routing: cfg.routing,
                    dpi: cfg.dpi_strategy,
                    allowed_exes: cfg.wintun_allowed_exes,
                })
                .await?;
            ensure_helper_ok(resp)?;
        } else {
            if let Some(resp) = self
                .send_elevated_if_running(HelperRequest::StopSplitTun)
                .await?
            {
                ensure_helper_ok(resp)?;
            }
            self.bridge.disconnect_active_connections();
            let _ = tokio::task::spawn_blocking(
                agent_ai_proxy_dns_engine::nrpt_native::flush_dns_resolver_cache_native,
            )
            .await;
        }

        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.wintun_enabled = enabled;
            cfg.clone()
        };
        self.persist_config(&updated)?;
        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.split_wintun_enabled = enabled;
            flags.system_nrpt_enabled = enabled;
        }
        self.emit_route_state();
        Ok(enabled)
    }

    pub fn export_browser_extension_cmd(&self, dest_dir: Option<String>) -> Result<PathBuf> {
        let target_dir = dest_dir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.paths.data_dir.join("browser-extension"));

        let routing = self
            .routing
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let kill_switch = self.snapshot_config().kill_switch_enabled;
        let port = self.bridge.bound_port();
        let pac_script = generate_pac(&routing, port, !kill_switch);
        export_browser_extension(&target_dir, port, &pac_script)?;
        self.logger.push(
            LogLevel::Info,
            "Extension",
            format!(
                "Exported browser extension bundle to {}",
                target_dir.display()
            ),
        );
        Ok(target_dir)
    }

    pub async fn save_routing_rules(
        &self,
        routing: RoutingConfig,
        public_sources: Option<Vec<String>>,
        blocked_countries: Option<Vec<String>>,
        wintun_allowed_exes: Option<Vec<String>>,
        public_pool_enabled: Option<bool>,
    ) -> Result<RoutingConfig> {
        let _route_guard = self.route_op_lock.lock().await;
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.routing = routing.clone();
            if let Some(sources) = public_sources {
                cfg.public_sources = sources;
            }
            if let Some(blocked) = blocked_countries {
                cfg.blocked_countries = blocked;
            }
            if let Some(allowed) = wintun_allowed_exes {
                let cleaned: Vec<String> = allowed
                    .into_iter()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                cfg.wintun_allowed_exes = if cleaned.is_empty() {
                    None
                } else {
                    Some(cleaned)
                };
            }
            if let Some(pool) = public_pool_enabled {
                cfg.public_pool_enabled = pool;
            }
            cfg.clone()
        };
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = routing.clone();
        self.dns_router.clear_cache();
        self.sync_service_dpi_and_dns_overrides(&updated);
        self.persist_config(&updated)?;
        let _ = self.export_browser_extension_cmd(None);
        self.sync_elevated_runtime_if_active().await;
        self.emit_route_state();
        Ok(routing)
    }

    pub async fn set_proxy_all_foreign(&self, enabled: bool) -> Result<RouteStateSnapshot> {
        let _route_guard = self.route_op_lock.lock().await;
        if enabled {
            self.clear_pause_state();
        }
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.routing.proxy_all_foreign = enabled;
            cfg.clone()
        };
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated.routing.clone();
        self.dns_router.clear_cache();
        if !enabled {
            self.bridge.disconnect_active_connections();
        }
        self.persist_config(&updated)?;
        let _ = self.export_browser_extension_cmd(None);

        // Enable Windows PAC when activating full foreign-site routing so Antigravity's
        // built-in browser / WebView2 / managed Chrome pick up `/proxy.pac` immediately,
        // and nudge WinINET cache refresh if PAC is already active.
        if !self.is_test {
            let pac_active = self.route_state_snapshot().windows_pac_enabled;
            if enabled || pac_active {
                let _ = self.toggle_windows_pac_locked(true).await;
            }
        } else if enabled {
            let _ = self.toggle_windows_pac_locked(true).await;
        }

        self.sync_elevated_runtime_if_active().await;
        self.logger.push(
            LogLevel::Info,
            "Routing",
            if enabled {
                "Enabled proxy routing for all foreign sites (including Antigravity built-in browser; .ru and local stay direct)"
            } else {
                "Restored selective AI-domain routing mode"
            },
        );
        self.emit_route_state();
        Ok(self.route_state_snapshot())
    }

    fn clear_pause_state(&self) {
        self.bridge.set_paused(false);
        let active_id = {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            let was_paused = flags.bridge_paused;
            flags.bridge_paused = false;
            was_paused
                .then(|| flags.effective_active_profile_id.clone())
                .flatten()
        };
        if let Some(id) = active_id {
            let cfg = self.snapshot_config();
            let label = Self::label_for_profile_id(&cfg, Some(&id));
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .target_label = label;
        }
    }

    /// Connects or disconnects bridge routing cleanly without stripping configured app patches
    /// or forgetting the user's Split-Tunnel Wintun preference.
    pub async fn set_bridge_connected(&self, connected: bool) -> Result<RouteStateSnapshot> {
        let _route_guard = self.route_op_lock.lock().await;
        if !connected {
            let kill_switch = self.bridge.kill_switch_enabled();
            self.bridge.set_full_proxy_mode(false);
            self.bridge.set_paused(true);
            self.bridge.clear_service_upstreams();
            self.bridge.clear_service_dpis();
            self.bridge.clear_service_dns_lookups();
            self.bridge.disconnect_active_connections();
            self.stop_secondary_xrays().await;
            self.stop_xray_sidecar().await;

            if kill_switch {
                // Keep PAC/ProxyENV/Wintun pointed at the local bridge so AI/foreign traffic
                // hits Kill Switch (503) instead of escaping directly to the open internet.
                {
                    let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                    flags.bridge_paused = true;
                    flags.route_verified = false;
                    flags.target_label = "Kill Switch (блок без утечки)".to_string();
                    flags.exit_ip = None;
                    flags.exit_country = None;
                    flags.last_latency_ms = None;
                }
                self.logger.push(
                    LogLevel::Info,
                    "Routing",
                    "Bridge paused with Kill Switch active: PAC/ProxyENV/Wintun kept pointed at bridge to block AI traffic fail-closed",
                );
                self.sync_kill_switch_trip_from_state();
                self.emit_route_state();
                return Ok(self.route_state_snapshot());
            }

            let _ = self.toggle_windows_pac_locked(false).await;
            let _ = self.toggle_windows_proxy_env_locked(false).await;

            if !self.is_test {
                let (was_winws, was_tun, was_nrpt) = {
                    let flags = self.flags.read().unwrap_or_else(|p| p.into_inner());
                    (
                        flags.winws_active,
                        flags.split_wintun_enabled,
                        flags.system_nrpt_enabled,
                    )
                };
                if was_winws {
                    let _ = self
                        .send_elevated_if_running(HelperRequest::StopWinws)
                        .await;
                }
                if was_tun || was_nrpt {
                    let _ = self
                        .send_elevated_if_running(HelperRequest::StopSplitTun)
                        .await;
                    let _ = tokio::task::spawn_blocking(
                        agent_ai_proxy_dns_engine::nrpt_native::flush_dns_resolver_cache_native,
                    )
                    .await;
                }
            }

            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.windows_pac_enabled = false;
                flags.windows_proxy_env_enabled = false;
                flags.split_wintun_enabled = false;
                flags.system_nrpt_enabled = false;
                flags.winws_active = false;
                flags.bridge_paused = true;
                flags.route_verified = false;
                flags.target_label = "отключён (напрямую)".to_string();
                flags.exit_ip = None;
                flags.exit_country = None;
                flags.last_latency_ms = None;
            }
            self.logger.push(
                LogLevel::Info,
                "Routing",
                "Bridge connection paused (PAC, Proxy ENV, Split-Tunnel Wintun stopped; all traffic routed direct)",
            );
            self.sync_kill_switch_trip_from_state();
            self.emit_route_state();
            return Ok(self.route_state_snapshot());
        }

        self.clear_pause_state();
        let cfg = self.snapshot_config();
        let active_id = cfg
            .active_profile_id
            .clone()
            .filter(|id| cfg.profiles.iter().any(|p| &p.id == id))
            .unwrap_or_else(|| "direct".to_string());
        let (_snap, old_xray) = self.activate_profile_with_prev_xray(&active_id).await?;
        if let Some(mut sup) = old_xray {
            let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
        }
        let resumed_cfg = self.snapshot_config();
        let _ = self
            .apply_service_route_overrides_locked(&resumed_cfg)
            .await;

        let verified_ok = if self.is_test {
            let has_prior_latency = self
                .flags
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .last_latency_ms
                .is_some();
            if has_prior_latency {
                self.flags
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .route_verified = true;
            }
            has_prior_latency
        } else {
            match self
                .run_service_diagnostics_unlocked(AiService::Antigravity)
                .await
            {
                Ok(probe) if probe.ok => {
                    let updated_cfg = {
                        let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
                        if let Some(p) = c.profiles.iter_mut().find(|p| p.id == active_id) {
                            p.last_latency_ms = Some(probe.latency_ms);
                            p.last_country = probe.exit_country.clone();
                        }
                        c.clone()
                    };
                    let _ = self.persist_config(&updated_cfg);
                    true
                }
                Ok(probe) => {
                    let reason = probe
                        .failure
                        .unwrap_or_else(|| "проверка не пройдена".to_string());
                    self.logger.push(
                        LogLevel::Warn,
                        "Routing",
                        format!(
                            "Bridge resumed on `{active_id}`, but live verification failed (launch remains blocked): {}",
                            redact_secrets(&reason)
                        ),
                    );
                    false
                }
                Err(err) => {
                    self.logger.push(
                        LogLevel::Warn,
                        "Routing",
                        format!(
                            "Bridge resumed on `{active_id}`, but verification errored (launch remains blocked): {}",
                            redact_secrets(&err.to_string())
                        ),
                    );
                    false
                }
            }
        };

        if verified_ok || self.is_test {
            let prep = self.prepare_route_for_launch().await;
            self.sync_kill_switch_trip_from_state();
            self.logger.push(
                LogLevel::Info,
                "Routing",
                format!(
                    "Bridge connection resumed (profile={active_id}, verified={verified_ok}, PAC={}, ProxyENV={}, Wintun={})",
                    prep.pac_enabled, prep.proxy_env_enabled, prep.wintun_enabled
                ),
            );
        } else {
            self.sync_kill_switch_trip_from_state();
            if self.bridge.kill_switch_enabled() {
                self.bridge.set_kill_switch_tripped(true);
            }
        }
        self.emit_route_state();
        Ok(self.route_state_snapshot())
    }

    pub(super) fn sync_kill_switch_trip_from_state(&self) {
        if !self.bridge.kill_switch_enabled() {
            self.bridge.set_kill_switch_tripped(false);
            return;
        }
        let is_paused = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .bridge_paused;
        let is_direct = matches!(
            self.bridge.current_upstream(),
            UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
        );
        self.bridge.set_kill_switch_tripped(is_paused || is_direct);
    }

    /// Enables or disables strict fail-closed Kill Switch protection without killing any app
    /// processes: AI/foreign traffic is blocked (`503`) whenever bypass connectivity is absent.
    pub async fn set_kill_switch(&self, enabled: bool) -> Result<RouteStateSnapshot> {
        let _route_guard = self.route_op_lock.lock().await;
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.kill_switch_enabled = enabled;
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.bridge.set_kill_switch(enabled);
        self.sync_kill_switch_trip_from_state();

        let _ = self.export_browser_extension_cmd(None);
        if !self.is_test && self.route_state_snapshot().windows_pac_enabled {
            let _ = self.toggle_windows_pac_locked(true).await;
        }
        self.logger.push(
            LogLevel::Info,
            "KillSwitch",
            if enabled {
                "Strict Kill Switch enabled (fail-closed without killing agent processes)"
            } else {
                "Strict Kill Switch disabled"
            },
        );
        self.emit_route_state();
        Ok(self.route_state_snapshot())
    }

    /// Checks live AI endpoint responses through the already-running local bridge
    /// WITHOUT reconnecting, restarting Xray, or modifying `self.flags`.
    ///
    /// When `service` is `None`, automatically probes the AI services corresponding to currently
    /// installed apps (falling back to `Antigravity` + `Codex` if none are detected).
    pub async fn check_model_response_live(
        &self,
        service: Option<AiService>,
    ) -> Result<ModelResponseCheckResult> {
        let targets: Vec<AiService> = match service {
            Some(svc) => vec![svc],
            None => {
                if self.is_test {
                    vec![AiService::Antigravity, AiService::Codex]
                } else {
                    let apps = self.scan_apps().await.unwrap_or_default();
                    installed_model_services(&apps)
                }
            }
        };
        let checked_at_ms = unix_millis_u64();

        if self.is_test {
            let items = targets
                .into_iter()
                .map(|svc| {
                    let label = model_service_label(svc).to_string();
                    ModelServiceCheckItem {
                        service: svc,
                        label: label.clone(),
                        ok: true,
                        http_status: Some(401),
                        latency_ms: 1,
                        geo_blocked: false,
                        summary_ru: format!("{label} отвечает (test mode)"),
                        technical_detail: "test mode: live proxy probe skipped".to_string(),
                    }
                })
                .collect();
            return Ok(ModelResponseCheckResult {
                ok: true,
                exit_ip: None,
                exit_country: None,
                checked_at_ms,
                items,
            });
        }

        let port = self.bridge.bound_port();
        if port == 0 {
            let items = targets
                .into_iter()
                .map(|svc| ModelServiceCheckItem {
                    service: svc,
                    label: model_service_label(svc).to_string(),
                    ok: false,
                    http_status: None,
                    latency_ms: 0,
                    geo_blocked: false,
                    summary_ru: "Локальный прокси-мост не запущен.".to_string(),
                    technical_detail: "bridge_port=0".to_string(),
                })
                .collect();
            return Ok(ModelResponseCheckResult {
                ok: false,
                exit_ip: None,
                exit_country: None,
                checked_at_ms,
                items,
            });
        }

        let blocked = self.snapshot_config().blocked_countries;
        let probe_timeout = Duration::from_secs(5);
        let mut set = tokio::task::JoinSet::new();
        for (idx, svc) in targets.into_iter().enumerate() {
            let blocked_ref = blocked.clone();
            set.spawn(async move {
                let mut probe =
                    verify_service_via_proxy(port, svc, &blocked_ref, probe_timeout).await;
                if should_retry_model_probe(svc, &probe, &blocked_ref) {
                    let retry =
                        verify_service_via_proxy(port, svc, &blocked_ref, probe_timeout).await;
                    let retry_improved = retry.ok
                        || (probe.details.is_empty() && !retry.details.is_empty())
                        || (probe.exit_country.is_none() && retry.exit_country.is_some());
                    if retry_improved {
                        probe = retry;
                    }
                }
                (idx, svc, probe)
            });
        }

        let mut results: Vec<(usize, AiService, ServiceProbeResult)> = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(entry) = joined {
                results.push(entry);
            }
        }
        results.sort_by_key(|(idx, _, _)| *idx);

        let mut exit_ip: Option<String> = None;
        let mut exit_country: Option<String> = None;
        let mut items = Vec::with_capacity(results.len());

        for (_, svc, probe) in results {
            if exit_ip.is_none() {
                exit_ip = probe.exit_ip.clone();
            }
            if exit_country.is_none() {
                exit_country = probe.exit_country.clone();
            }
            items.push(build_model_check_item(svc, &probe, &blocked));
        }

        let ok = !items.is_empty() && items.iter().all(|item| item.ok);
        Ok(ModelResponseCheckResult {
            ok,
            exit_ip,
            exit_country,
            checked_at_ms,
            items,
        })
    }

    // -------------------------------------------------------------------------
    // DNS (Tab 3)
    // -------------------------------------------------------------------------
}

fn installed_model_services(apps: &[AppEntry]) -> Vec<AiService> {
    let mut found = Vec::new();
    let mut push_unique = |svc: AiService| {
        if !found.contains(&svc) {
            found.push(svc);
        }
    };
    for svc in AiService::all() {
        let has_installed = apps.iter().any(|app| {
            app.installed
                && matches!(
                    (app.family, svc),
                    (AppFamily::Antigravity, AiService::Antigravity)
                        | (AppFamily::Gemini, AiService::Gemini)
                        | (AppFamily::Codex, AiService::Codex)
                        | (AppFamily::Claude, AiService::Claude)
                        | (AppFamily::Cursor, AiService::Cursor)
                )
        });
        if has_installed {
            push_unique(*svc);
        }
    }
    if found.is_empty() {
        vec![AiService::Antigravity, AiService::Codex]
    } else {
        found
    }
}

fn model_service_label(service: AiService) -> &'static str {
    match service {
        AiService::Antigravity => "Antigravity / Gemini",
        AiService::Gemini => "Gemini",
        AiService::Codex => "ChatGPT / Codex",
        AiService::Claude => "Claude",
        AiService::Cursor => "Cursor",
    }
}

fn codex_chatgpt_fallback_detail(
    service: AiService,
    probe: &ServiceProbeResult,
    geo_blocked: bool,
) -> Option<(
    &agent_ai_proxy_net_engine::probe::EndpointProbeDetail,
    Option<ProbeFailureKind>,
)> {
    if service != AiService::Codex || geo_blocked {
        return None;
    }
    let failed_api = probe.details.iter().find(|d| {
        !d.ok
            && d.host.eq_ignore_ascii_case("api.openai.com")
            && d.status.is_none()
            && matches!(
                d.failure_kind,
                Some(ProbeFailureKind::Timeout | ProbeFailureKind::ProxyTunnel)
            )
    })?;
    let chatgpt = probe
        .details
        .iter()
        .find(|d| d.host.eq_ignore_ascii_case("chatgpt.com") && d.ok)?;
    Some((chatgpt, failed_api.failure_kind))
}

fn should_retry_model_probe(
    service: AiService,
    probe: &ServiceProbeResult,
    blocked_countries: &[String],
) -> bool {
    if probe.ok {
        return false;
    }
    let country_blocked = probe.exit_country.as_deref().is_some_and(|c| {
        blocked_countries
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case(c))
    });
    let geo_blocked = country_blocked
        || probe.classify_failure() == Some(ProbeFailureKind::GeoBlocked)
        || probe
            .details
            .iter()
            .any(|d| d.failure_kind == Some(ProbeFailureKind::GeoBlocked));
    if geo_blocked || codex_chatgpt_fallback_detail(service, probe, geo_blocked).is_some() {
        return false;
    }
    let failed_req = probe.details.iter().find(|d| !d.ok && d.required);
    let has_http_status = failed_req.and_then(|d| d.status).is_some();
    if has_http_status {
        return false;
    }
    matches!(
        probe.classify_failure(),
        Some(
            ProbeFailureKind::Timeout
                | ProbeFailureKind::ProxyTunnel
                | ProbeFailureKind::Tls
                | ProbeFailureKind::Dns
                | ProbeFailureKind::Unknown
        )
    )
}

fn build_model_check_item(
    service: AiService,
    probe: &ServiceProbeResult,
    blocked_countries: &[String],
) -> ModelServiceCheckItem {
    let label = model_service_label(service).to_string();
    let primary_host = primary_target_host(service);

    let failed_req = probe.details.iter().find(|d| !d.ok && d.required);
    let country_blocked = probe.exit_country.as_deref().is_some_and(|c| {
        blocked_countries
            .iter()
            .any(|b| b.trim().eq_ignore_ascii_case(c))
    });
    let geo_blocked = country_blocked
        || probe.classify_failure() == Some(ProbeFailureKind::GeoBlocked)
        || probe
            .details
            .iter()
            .any(|d| d.failure_kind == Some(ProbeFailureKind::GeoBlocked))
        || probe
            .failure
            .as_deref()
            .is_some_and(|f| contains_geo_block_marker(f).is_some());

    // Codex Desktop (ChatGPT subscription) uses chatgpt.com / codex-cloud-backend.chatgpt.com,
    // not api.openai.com. If api.openai.com hits a transient transport failure with no geo-block,
    // while chatgpt.com responds cleanly (HTTP 2xx/401), treat Codex as reachable and mention the
    // slow/failing API endpoint transparently instead of showing a false failure.
    let codex_chatgpt_fallback = codex_chatgpt_fallback_detail(service, probe, geo_blocked);

    let ok = (probe.ok || codex_chatgpt_fallback.is_some()) && !geo_blocked;
    let effective_latency_ms = codex_chatgpt_fallback
        .map(|(d, _)| d.latency_ms)
        .unwrap_or(probe.latency_ms);

    let http_status = if let Some((fb, _)) = codex_chatgpt_fallback {
        fb.status
    } else if probe.ok {
        probe
            .details
            .iter()
            .find(|d| d.host.eq_ignore_ascii_case(primary_host))
            .and_then(|d| d.status)
            .or_else(|| probe.details.iter().find_map(|d| d.status))
    } else {
        failed_req
            .and_then(|d| d.status)
            .or_else(|| probe.details.iter().find(|d| !d.ok).and_then(|d| d.status))
    };

    let detail_parts: Vec<String> = probe
        .details
        .iter()
        .map(|d| match d.status {
            Some(code) => format!(
                "{} -> HTTP {code} ({} ms): {}",
                d.host, d.latency_ms, d.detail
            ),
            None => format!("{} ({} ms): {}", d.host, d.latency_ms, d.detail),
        })
        .collect();
    let raw_tech = if let Some(failure) = &probe.failure {
        if detail_parts.is_empty() {
            failure.clone()
        } else {
            format!("{failure} | {}", detail_parts.join("; "))
        }
    } else {
        detail_parts.join("; ")
    };
    let technical_detail = redact_secrets(&raw_tech);

    let summary_ru = if geo_blocked {
        if country_blocked && let Some(country) = &probe.exit_country {
            format!(
                "Гео-блок: выходной регион {country} не поддерживается для {label}. Выберите другой сервер или запустите автоподбор."
            )
        } else {
            format!(
                "Гео-блок: {label} отклонил запрос по региону. Выберите другой сервер или запустите автоподбор."
            )
        }
    } else if let Some((fb, api_failure)) = codex_chatgpt_fallback {
        let api_note = match api_failure {
            Some(ProbeFailureKind::ProxyTunnel) => "api.openai.com сбой туннеля",
            _ => "api.openai.com таймаут",
        };
        match fb.status {
            Some(code) => format!(
                "{label} отвечает (chatgpt.com HTTP {code}, {} мс; {api_note})",
                fb.latency_ms
            ),
            None => format!(
                "{label} отвечает (chatgpt.com {} мс; {api_note})",
                fb.latency_ms
            ),
        }
    } else if ok {
        match http_status {
            Some(code) => format!("{label} отвечает (HTTP {code}, {} мс)", probe.latency_ms),
            None => format!("{label} отвечает ({} мс)", probe.latency_ms),
        }
    } else {
        match probe.classify_failure() {
            Some(ProbeFailureKind::Timeout) => {
                format!("Таймаут ответа от {label} — узел перегружен или недоступен.")
            }
            Some(ProbeFailureKind::Dns) => {
                format!("Ошибка DNS при обращении к {label}.")
            }
            Some(ProbeFailureKind::Tls) => {
                format!("Ошибка TLS-соединения с {label} — возможна блокировка провайдером.")
            }
            Some(ProbeFailureKind::ProxyTunnel) => {
                format!("Сбой туннеля при подключении к {label} — проверьте выбранный сервер.")
            }
            Some(ProbeFailureKind::BotChallenge) => {
                format!("{label} вернул проверку от ботов (CAPTCHA/Cloudflare) для этого узла.")
            }
            _ => format!("Не удалось получить корректный ответ от {label}."),
        }
    };

    ModelServiceCheckItem {
        service,
        label,
        ok,
        http_status,
        latency_ms: effective_latency_ms,
        geo_blocked,
        summary_ru,
        technical_detail,
    }
}

#[cfg(test)]
mod model_probe_tests {
    use super::*;
    use agent_ai_proxy_net_engine::probe::EndpointProbeDetail;

    #[test]
    fn codex_succeeds_via_chatgpt_when_api_openai_times_out_without_geoblock() {
        let probe = ServiceProbeResult {
            ok: false,
            latency_ms: 2650,
            exit_ip: Some("203.0.113.5".to_string()),
            exit_country: Some("DE".to_string()),
            details: vec![
                EndpointProbeDetail::failed(
                    "api.openai.com",
                    None,
                    5000,
                    "request timed out: operation timed out",
                )
                .with_required(true)
                .with_failure_kind(ProbeFailureKind::Timeout),
                EndpointProbeDetail::ok("chatgpt.com", 200, 300).with_required(false),
            ],
            failure: Some("api.openai.com: request timed out: operation timed out".to_string()),
        };

        let blocked = vec!["RU".to_string()];
        // Since chatgpt.com already responded 200 without geo-block, Codex fallback applies
        // immediately and must NOT waste a second 5-second retry timeout.
        assert!(!should_retry_model_probe(
            AiService::Codex,
            &probe,
            &blocked
        ));

        let item = build_model_check_item(AiService::Codex, &probe, &blocked);
        assert!(item.ok);
        assert!(!item.geo_blocked);
        assert_eq!(item.http_status, Some(200));
        assert_eq!(item.latency_ms, 300);
        assert!(item.summary_ru.contains("chatgpt.com HTTP 200"));
        assert!(item.summary_ru.contains("api.openai.com таймаут"));
    }

    #[test]
    fn failed_codex_timeout_without_chatgpt_ok_reports_timeout_and_no_borrowed_status() {
        let probe = ServiceProbeResult {
            ok: false,
            latency_ms: 5000,
            exit_ip: Some("203.0.113.5".to_string()),
            exit_country: Some("DE".to_string()),
            details: vec![
                EndpointProbeDetail::failed(
                    "api.openai.com",
                    None,
                    5000,
                    "request timed out: operation timed out",
                )
                .with_required(true)
                .with_failure_kind(ProbeFailureKind::Timeout),
                EndpointProbeDetail::failed(
                    "chatgpt.com",
                    None,
                    5000,
                    "request timed out: operation timed out",
                )
                .with_required(false)
                .with_failure_kind(ProbeFailureKind::Timeout),
            ],
            failure: Some("api.openai.com: request timed out: operation timed out".to_string()),
        };

        let blocked = vec!["RU".to_string()];
        assert!(should_retry_model_probe(AiService::Codex, &probe, &blocked));
        let item = build_model_check_item(AiService::Codex, &probe, &blocked);
        assert!(!item.ok);
        assert_eq!(item.http_status, None);
        assert!(item.summary_ru.contains("Таймаут"));
    }

    #[test]
    fn geo_blocked_probe_is_never_retried() {
        let probe = ServiceProbeResult {
            ok: false,
            latency_ms: 120,
            exit_ip: Some("203.0.113.5".to_string()),
            exit_country: Some("DE".to_string()),
            details: vec![
                EndpointProbeDetail::failed(
                    "api.openai.com",
                    Some(403),
                    120,
                    "Geo-blocked response (unsupported_country)",
                )
                .with_required(true)
                .with_failure_kind(ProbeFailureKind::GeoBlocked),
            ],
            failure: Some("api.openai.com: Geo-blocked response".to_string()),
        };
        assert!(!should_retry_model_probe(
            AiService::Codex,
            &probe,
            &["RU".to_string()]
        ));
    }
}
