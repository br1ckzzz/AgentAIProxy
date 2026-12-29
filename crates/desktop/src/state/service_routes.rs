//! Per-provider independent route overrides over the single local proxy bridge port
//! (`127.0.0.1:18080` / `18081`), spawning up to 3 on-demand secondary Xray/Wireproxy sidecars
//! when different AI providers are assigned to different Xray/AmneziaWG profiles, plus
//! per-group live health tracking and isolated probing (`probe_service_route`, Section A.1 / B.3).

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use agent_ai_proxy_core::{
    AiService, AiServiceGroup, AppConfig, DnsRoutingScope, DnsServerConfig, DpiStrategy, LogLevel,
    ProfileKind, SidecarKind, redact_secrets,
};
use agent_ai_proxy_net_engine::amnezia::{ImportedAmneziaPayload, parse_amnezia_or_wireguard};
use agent_ai_proxy_net_engine::bridge::{
    AsyncDnsCandidateResolver, AsyncDomainLookup, LocalProxyBridge, ServerPinnedDnsLookup,
};
use agent_ai_proxy_net_engine::probe::{
    ProbeFailureKind, ProbeGeoMode, attest_smart_dns_proxy_ips, probe_routing_config,
    probe_tcp_endpoint, smart_dns_attestation_hosts, verify_service_via_proxy_with_mode,
};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use agent_ai_proxy_net_engine::xray_uri::parse_share_uri;
use tokio::task::JoinSet;

use crate::{DesktopError, Result};

use super::AppCoordinator;
use super::helpers::{
    build_socks_upstream, format_warp_transport_label, format_warp_transport_name,
    load_secret_credentials, profile_remote_endpoint, unix_millis_u64,
};
use super::types::{ServiceRouteHealthState, ServiceRouteStatusEntry};

const MAX_SECONDARY_SIDECARS: usize = 3;
const SERVICE_ROUTE_PROBE_TIMEOUT: Duration = Duration::from_secs(6);

pub(super) const ALL_SERVICE_GROUPS: [AiServiceGroup; 4] = [
    AiServiceGroup::Google,
    AiServiceGroup::OpenAi,
    AiServiceGroup::Anthropic,
    AiServiceGroup::Cursor,
];

pub(super) fn representative_service_for_group(group: AiServiceGroup) -> AiService {
    match group {
        AiServiceGroup::Google => AiService::Antigravity,
        AiServiceGroup::OpenAi => AiService::Codex,
        AiServiceGroup::Anthropic => AiService::Claude,
        AiServiceGroup::Cursor => AiService::Cursor,
    }
}

fn profile_display_name(cfg: &AppConfig, profile_id: Option<&str>) -> String {
    let Some(pid) = profile_id else {
        return "Как основной".to_string();
    };
    cfg.profiles
        .iter()
        .find(|p| p.id == pid)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| pid.to_string())
}

fn profile_display_name_for_group(
    cfg: &AppConfig,
    group: AiServiceGroup,
    profile_id: Option<&str>,
) -> String {
    let Some(pid) = profile_id else {
        return "Как основной".to_string();
    };
    if pid == "smart-dns-only"
        && let Some(dns_id) = cfg.routing.service_dns_overrides.get(&group)
    {
        let dns_name = cfg
            .dns_servers
            .iter()
            .find(|s| s.id == *dns_id)
            .map(|s| s.name.as_str())
            .unwrap_or(dns_id.as_str());
        return format!("Smart DNS · {dns_name}");
    }
    if pid == "builtin-warp" {
        return "WARP MASQUE (встроенный)".to_string();
    }
    profile_display_name(cfg, Some(pid))
}

fn smart_dns_priority_rank(server_id: &str) -> usize {
    const ORDER: [&str; 7] = [
        "lunemi-doh",
        "magicdns",
        "pereval",
        "geohide",
        "malwlink",
        "xboxdns",
        "comss",
    ];
    ORDER
        .iter()
        .position(|&id| id.eq_ignore_ascii_case(server_id))
        .unwrap_or(ORDER.len())
}

pub(super) fn ordered_smart_dns_servers(cfg: &AppConfig) -> Vec<DnsServerConfig> {
    let mut servers: Vec<DnsServerConfig> = cfg
        .dns_servers
        .iter()
        .filter(|s| s.routing_scope == DnsRoutingScope::GlobalAiDomains)
        .cloned()
        .collect();
    servers.sort_by_key(|s| (smart_dns_priority_rank(&s.id), s.id.clone()));
    servers
}

pub(super) type PrestartedServiceSidecar = (String, XraySupervisor, ServiceRouteStatusEntry);

impl AppCoordinator {
    /// Sets or clears an independent profile override for a single AI provider group
    /// (`google`, `open_ai`, `anthropic`, `cursor`). Passing `None` or empty resets the group
    /// back to following the main active profile.
    pub async fn set_service_route_override(
        &self,
        group: AiServiceGroup,
        profile_id: Option<String>,
    ) -> Result<BTreeMap<AiServiceGroup, String>> {
        let _route_guard = self.route_op_lock.lock().await;
        let cleaned = profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        if let Some(ref pid) = cleaned {
            let cfg = self.snapshot_config();
            let exists = cfg.profiles.iter().any(|p| p.id == *pid);
            if !exists {
                return Err(DesktopError::NotFound(format!("profile `{pid}` not found")));
            }
            if pid == "public-pool" {
                return Err(DesktopError::InvalidInput(
                    "Выберите конкретный профиль (не Public Pool) для маршрута сервиса".to_string(),
                ));
            }
        }

        let updated_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            match cleaned {
                Some(pid) => {
                    cfg.service_route_overrides.insert(group, pid);
                }
                None => {
                    cfg.service_route_overrides.remove(&group);
                    cfg.routing.service_dns_overrides.remove(&group);
                    cfg.routing.service_dpi_overrides.remove(&group);
                }
            }
            cfg.clone()
        };
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated_cfg.routing.clone();

        self.persist_config(&updated_cfg)?;
        // Clear isolated Kill Switch & cached probe state for this group before applying new override.
        self.bridge.clear_service_kill_switch(group);
        self.service_route_statuses
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&group);
        self.apply_service_route_overrides_locked(&updated_cfg)
            .await?;
        self.bridge.disconnect_active_connections();
        self.emit_route_state();
        Ok(updated_cfg.service_route_overrides)
    }

    /// Atomically updates per-service profile, Smart DNS server, and DPI strategy overrides for
    /// `group`, persists config, syncs `LocalProxyBridge` upstreams + DPIs + DNS lookups,
    /// starts/stops secondary sidecars (including `builtin-warp` via `usque`), and returns the
    /// refreshed `ServiceRouteStatusEntry` for `group`.
    pub async fn set_service_route_config(
        &self,
        group: AiServiceGroup,
        profile_id: Option<String>,
        dns_server_id: Option<String>,
        dpi_strategy: Option<DpiStrategy>,
    ) -> Result<ServiceRouteStatusEntry> {
        let _route_guard = self.route_op_lock.lock().await;
        let cleaned_pid = profile_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let cleaned_dns = dns_server_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        {
            let cfg = self.snapshot_config();
            if let Some(ref pid) = cleaned_pid {
                if !cfg.profiles.iter().any(|p| p.id == *pid) {
                    return Err(DesktopError::NotFound(format!("profile `{pid}` not found")));
                }
                if pid == "public-pool" {
                    return Err(DesktopError::InvalidInput(
                        "Выберите конкретный профиль (не Public Pool) для маршрута сервиса"
                            .to_string(),
                    ));
                }
            }
            if let Some(ref dns_id) = cleaned_dns
                && !cfg.dns_servers.iter().any(|s| s.id == *dns_id)
            {
                return Err(DesktopError::NotFound(format!(
                    "DNS server `{dns_id}` not found"
                )));
            }
        }

        let updated_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            match cleaned_pid {
                Some(pid) => {
                    cfg.service_route_overrides.insert(group, pid);
                    match cleaned_dns {
                        Some(dns_id) => {
                            cfg.routing.service_dns_overrides.insert(group, dns_id);
                        }
                        None => {
                            cfg.routing.service_dns_overrides.remove(&group);
                        }
                    }
                    match dpi_strategy {
                        Some(dpi) => {
                            cfg.routing.service_dpi_overrides.insert(group, dpi);
                        }
                        None => {
                            cfg.routing.service_dpi_overrides.remove(&group);
                        }
                    }
                }
                None => {
                    cfg.service_route_overrides.remove(&group);
                    cfg.routing.service_dns_overrides.remove(&group);
                    cfg.routing.service_dpi_overrides.remove(&group);
                }
            }
            cfg.clone()
        };

        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated_cfg.routing.clone();
        self.persist_config(&updated_cfg)?;
        self.bridge.clear_service_kill_switch(group);
        self.service_route_statuses
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&group);
        self.apply_service_route_overrides_locked(&updated_cfg)
            .await?;
        self.bridge.disconnect_active_connections();
        self.emit_route_state();

        let status = self
            .service_route_statuses_from_cfg(&updated_cfg)
            .into_iter()
            .find(|e| e.group == group)
            .unwrap_or_else(|| ServiceRouteStatusEntry {
                group,
                profile_id: updated_cfg.service_route_overrides.get(&group).cloned(),
                profile_name: profile_display_name_for_group(
                    &updated_cfg,
                    group,
                    updated_cfg
                        .service_route_overrides
                        .get(&group)
                        .map(String::as_str),
                ),
                state: ServiceRouteHealthState::FollowingMain,
                exit_country: None,
                exit_ip: None,
                latency_ms: None,
                detail: None,
                last_checked_ms: Some(unix_millis_u64()),
            });
        Ok(status)
    }

    /// Tests candidate routes specifically for `group` (installed personal profiles -> `builtin-warp`
    /// via `usque` MASQUE / WG -> built-in Smart DNS × DPI presets) without tearing down other
    /// groups' routes, applies the fastest working winner to `group`, syncs the bridge, and returns
    /// the updated `ServiceRouteStatusEntry`.
    pub async fn auto_route_service_group(
        &self,
        group: AiServiceGroup,
    ) -> Result<ServiceRouteStatusEntry> {
        let cfg = self.snapshot_config();
        let rep_service = representative_service_for_group(group);
        let checked_at = unix_millis_u64();

        if self.is_test {
            let personal = cfg.profiles.iter().find(|p| {
                p.enabled
                    && matches!(
                        p.kind,
                        ProfileKind::Http { .. }
                            | ProfileKind::Socks { .. }
                            | ProfileKind::Xray { .. }
                            | ProfileKind::AmneziaWg { .. }
                    )
            });
            let (win_pid, win_dns, win_dpi, win_name, win_state, win_detail) =
                if let Some(p) = personal {
                    (
                        p.id.clone(),
                        None,
                        None,
                        p.name.clone(),
                        ServiceRouteHealthState::Healthy,
                        Some("Подобрано автоматически (test mode)".to_string()),
                    )
                } else if group == AiServiceGroup::Google {
                    (
                        "builtin-warp".to_string(),
                        None,
                        None,
                        "WARP MASQUE (встроенный)".to_string(),
                        ServiceRouteHealthState::Healthy,
                        Some("WARP MASQUE (HTTP/3 PQ) · test mode".to_string()),
                    )
                } else {
                    let dns_id = cfg
                        .dns_servers
                        .iter()
                        .find(|s| s.id == "lunemi-doh")
                        .or_else(|| {
                            cfg.dns_servers
                                .iter()
                                .find(|s| s.routing_scope == DnsRoutingScope::GlobalAiDomains)
                        })
                        .map(|s| s.id.clone())
                        .unwrap_or_else(|| "lunemi-doh".to_string());
                    let dns_label = cfg
                        .dns_servers
                        .iter()
                        .find(|s| s.id == dns_id)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| dns_id.clone());
                    (
                        "smart-dns-only".to_string(),
                        Some(dns_id),
                        Some(DpiStrategy::TlsRecordSplit),
                        format!("Smart DNS · {dns_label}"),
                        ServiceRouteHealthState::SmartDns,
                        Some("Smart DNS + TLS Record Split (test mode)".to_string()),
                    )
                };

            let _route_guard = self.route_op_lock.lock().await;
            let updated_cfg = {
                let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
                c.service_route_overrides.insert(group, win_pid.clone());
                match &win_dns {
                    Some(dns_id) => {
                        c.routing
                            .service_dns_overrides
                            .insert(group, dns_id.clone());
                    }
                    None => {
                        c.routing.service_dns_overrides.remove(&group);
                    }
                }
                match &win_dpi {
                    Some(dpi) => {
                        c.routing.service_dpi_overrides.insert(group, dpi.clone());
                    }
                    None => {
                        c.routing.service_dpi_overrides.remove(&group);
                    }
                }
                c.clone()
            };
            *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated_cfg.routing.clone();
            self.persist_config(&updated_cfg)?;
            self.bridge.clear_service_kill_switch(group);
            let entry = ServiceRouteStatusEntry {
                group,
                profile_id: Some(win_pid),
                profile_name: win_name,
                state: win_state,
                exit_country: None,
                exit_ip: None,
                latency_ms: Some(1),
                detail: win_detail,
                last_checked_ms: Some(checked_at),
            };
            self.service_route_statuses
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(group, entry.clone());
            self.apply_service_route_overrides_locked(&updated_cfg)
                .await?;
            self.emit_route_state();
            return Ok(entry);
        }

        // Live mode: test candidates in priority order without disturbing other groups' routes.
        // 1. Personal profiles (Http / Socks / Xray / AmneziaWg)
        let mut personal_profiles: Vec<_> = cfg
            .profiles
            .iter()
            .filter(|p| {
                p.enabled
                    && matches!(
                        p.kind,
                        ProfileKind::Http { .. }
                            | ProfileKind::Socks { .. }
                            | ProfileKind::Xray { .. }
                            | ProfileKind::AmneziaWg { .. }
                    )
            })
            .cloned()
            .collect();
        personal_profiles.sort_by_key(|p| p.last_latency_ms.unwrap_or(u32::MAX));

        for profile in &personal_profiles {
            if let Some((sup_opt, probe)) = self
                .probe_personal_profile_isolated(profile, rep_service, &cfg, Duration::from_secs(4))
                .await
                && probe.ok
            {
                let entry = ServiceRouteStatusEntry {
                    group,
                    profile_id: Some(profile.id.clone()),
                    profile_name: profile.name.clone(),
                    state: ServiceRouteHealthState::Healthy,
                    exit_country: probe.exit_country.clone(),
                    exit_ip: probe.exit_ip.clone(),
                    latency_ms: Some(probe.latency_ms),
                    detail: Some(format!(
                        "Автоподбор: {} ({} мс)",
                        profile.name, probe.latency_ms
                    )),
                    last_checked_ms: Some(unix_millis_u64()),
                };
                self.record_profile_stability(&profile.id, true);
                return self
                    .commit_group_route_winner(
                        group,
                        profile.id.clone(),
                        None,
                        None,
                        entry,
                        sup_opt,
                    )
                    .await;
            }
        }

        // 2. Built-in WARP via `usque` MASQUE HTTP/3 PQ -> fallback WireGuard/AWG race
        if cfg
            .profiles
            .iter()
            .any(|p| p.enabled && matches!(p.kind, ProfileKind::BuiltInWarp))
            && let Ok(outcome) = self
                .start_builtin_warp_with_masque_fallback(rep_service, &cfg, Duration::from_secs(4))
                .await
        {
            let transport_name = format_warp_transport_name(outcome.transport);
            let transport_detail = format_warp_transport_label(&outcome);
            let entry = ServiceRouteStatusEntry {
                group,
                profile_id: Some("builtin-warp".to_string()),
                profile_name: format!("{transport_name} (встроенный)"),
                state: ServiceRouteHealthState::Healthy,
                exit_country: outcome.probe.exit_country.clone(),
                exit_ip: outcome.probe.exit_ip.clone(),
                latency_ms: Some(outcome.probe.latency_ms),
                detail: Some(transport_detail),
                last_checked_ms: Some(unix_millis_u64()),
            };
            self.record_profile_stability("builtin-warp", true);
            return self
                .commit_group_route_winner(
                    group,
                    "builtin-warp".to_string(),
                    None,
                    None,
                    entry,
                    Some(outcome.supervisor),
                )
                .await;
        }

        // 3. Built-in Smart DNS × DPI presets (parallel across SmartDNS servers)
        if let Some((server, dpi, latency_ms)) = self
            .probe_best_smart_dns_for_service(rep_service, &cfg)
            .await
        {
            let entry = ServiceRouteStatusEntry {
                group,
                profile_id: Some("smart-dns-only".to_string()),
                profile_name: format!("Smart DNS · {}", server.name),
                state: ServiceRouteHealthState::SmartDns,
                exit_country: None,
                exit_ip: None,
                latency_ms: Some(latency_ms),
                detail: Some(format!(
                    "Smart DNS ({}) + {:?} ({latency_ms} мс)",
                    server.name, dpi
                )),
                last_checked_ms: Some(unix_millis_u64()),
            };
            self.record_profile_stability("smart-dns-only", true);
            return self
                .commit_group_route_winner(
                    group,
                    "smart-dns-only".to_string(),
                    Some(server.id),
                    Some(dpi),
                    entry,
                    None,
                )
                .await;
        }

        let failed = ServiceRouteStatusEntry {
            group,
            profile_id: cfg.service_route_overrides.get(&group).cloned(),
            profile_name: profile_display_name_for_group(
                &cfg,
                group,
                cfg.service_route_overrides.get(&group).map(String::as_str),
            ),
            state: ServiceRouteHealthState::Failed,
            exit_country: None,
            exit_ip: None,
            latency_ms: None,
            detail: Some(
                "Ни один доступный маршрут (личные узлы, WARP MASQUE, Smart DNS) не разблокировал эту группу"
                    .to_string(),
            ),
            last_checked_ms: Some(unix_millis_u64()),
        };
        Ok(failed)
    }

    async fn commit_group_route_winner(
        &self,
        group: AiServiceGroup,
        profile_id: String,
        dns_server_id: Option<String>,
        dpi_strategy: Option<DpiStrategy>,
        entry: ServiceRouteStatusEntry,
        prestarted_sup: Option<XraySupervisor>,
    ) -> Result<ServiceRouteStatusEntry> {
        let _route_guard = self.route_op_lock.lock().await;
        let updated_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.service_route_overrides
                .insert(group, profile_id.clone());
            match dns_server_id {
                Some(dns_id) => {
                    cfg.routing.service_dns_overrides.insert(group, dns_id);
                }
                None => {
                    cfg.routing.service_dns_overrides.remove(&group);
                }
            }
            match dpi_strategy {
                Some(dpi) => {
                    cfg.routing.service_dpi_overrides.insert(group, dpi);
                }
                None => {
                    cfg.routing.service_dpi_overrides.remove(&group);
                }
            }
            cfg.clone()
        };
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated_cfg.routing.clone();
        self.persist_config(&updated_cfg)?;
        self.bridge.clear_service_kill_switch(group);
        self.service_route_statuses
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(group, entry.clone());

        let mut prestarted = HashMap::new();
        if let Some(sup) = prestarted_sup {
            prestarted.insert(group, (profile_id, sup, entry.clone()));
        }
        self.apply_service_route_overrides_with_prestarted_locked(&updated_cfg, prestarted)
            .await?;
        self.bridge.disconnect_active_connections();
        self.emit_route_state();
        Ok(entry)
    }

    pub(super) async fn probe_personal_profile_isolated(
        &self,
        profile: &agent_ai_proxy_core::ProxyProfile,
        service: AiService,
        cfg: &AppConfig,
        timeout: Duration,
    ) -> Option<(
        Option<XraySupervisor>,
        agent_ai_proxy_net_engine::probe::ServiceProbeResult,
    )> {
        if !matches!(profile.kind, ProfileKind::AmneziaWg { .. })
            && let Some((host, port)) = profile_remote_endpoint(&profile.kind)
            && probe_tcp_endpoint(&host, port, Duration::from_millis(2000))
                .await
                .is_err()
        {
            return None;
        }

        let (upstream, mut sup_opt): (UpstreamTarget, Option<XraySupervisor>) = match &profile.kind
        {
            ProfileKind::Http {
                host,
                port,
                tls,
                secret_ref,
            } => {
                let auth = load_secret_credentials(&self.secrets, secret_ref.as_deref())
                    .ok()
                    .flatten();
                let target = if *tls {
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
                (target, None)
            }
            ProfileKind::Socks {
                version,
                host,
                port,
                secret_ref,
            } => {
                let auth = load_secret_credentials(&self.secrets, secret_ref.as_deref())
                    .ok()
                    .flatten();
                let (_, target) = build_socks_upstream(*version, host, *port, auth);
                (target, None)
            }
            ProfileKind::Xray {
                raw_uri_secret_ref, ..
            } => {
                let raw_uri = self.secrets.get(raw_uri_secret_ref).ok().flatten()?;
                let outbound = parse_share_uri(&raw_uri).ok()?;
                let xray_bin = self.ensure_sidecar_ready(SidecarKind::Xray).await.ok()?;
                let logger = Arc::clone(&self.logger);
                let sup = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start(&xray_bin, &outbound, false, Some(logger))
                })
                .await
                .ok()?
                .ok()?;
                let port = sup.socks_port();
                (UpstreamTarget::Xray { socks_port: port }, Some(sup))
            }
            ProfileKind::AmneziaWg {
                raw_config_secret_ref,
                ..
            } => {
                let raw_cfg = self.secrets.get(raw_config_secret_ref).ok().flatten()?;
                let ImportedAmneziaPayload::AmneziaWg(parsed) =
                    parse_amnezia_or_wireguard(&raw_cfg).ok()?
                else {
                    return None;
                };
                let wp_bin = self
                    .ensure_sidecar_ready(SidecarKind::Wireproxy)
                    .await
                    .ok()?;
                let logger = Arc::clone(&self.logger);
                let sup = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start_wireproxy(
                        &wp_bin,
                        |port| parsed.to_wireproxy_ini(port),
                        false,
                        Some(logger),
                    )
                })
                .await
                .ok()?
                .ok()?;
                let port = sup.socks_port();
                (UpstreamTarget::Xray { socks_port: port }, Some(sup))
            }
            _ => return None,
        };

        let probe_routing = Arc::new(RwLock::new(probe_routing_config(&cfg.routing)));
        let Ok(temp_bridge) = LocalProxyBridge::start(
            0,
            None,
            upstream,
            probe_routing,
            DpiStrategy::Off,
            Some(Arc::clone(&self.dns_lookup)),
            None,
        )
        .await
        else {
            if let Some(mut sup) = sup_opt.take() {
                let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
            }
            return None;
        };

        let probe = verify_service_via_proxy_with_mode(
            temp_bridge.bound_port(),
            service,
            &cfg.blocked_countries,
            timeout,
            ProbeGeoMode::FullTunnel,
            None,
        )
        .await;
        temp_bridge.shutdown();

        if !probe.ok
            && let Some(mut sup) = sup_opt.take()
        {
            let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
        }
        Some((sup_opt, probe))
    }

    async fn probe_best_smart_dns_for_service(
        &self,
        service: AiService,
        cfg: &AppConfig,
    ) -> Option<(DnsServerConfig, DpiStrategy, u32)> {
        let servers = ordered_smart_dns_servers(cfg);
        if servers.is_empty() {
            return None;
        }

        // Phase 1: Parallel DNS attestation across SmartDNS servers (~2.5s budget).
        let mut resolve_set = JoinSet::new();
        for server in servers {
            let resolver =
                Arc::clone(&self.dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>;
            let blocked = cfg.blocked_countries.clone();
            resolve_set.spawn(async move {
                let hosts = smart_dns_attestation_hosts(service);
                let mut pairs = Vec::with_capacity(hosts.len());
                for &host in hosts {
                    let ips = tokio::time::timeout(
                        Duration::from_millis(2500),
                        resolver.resolve_with_server(&server, host, &DpiStrategy::AutoCombo),
                    )
                    .await
                    .ok()
                    .and_then(std::result::Result::ok)
                    .unwrap_or_default();
                    pairs.push((host.to_string(), ips));
                }
                let ok = attest_smart_dns_proxy_ips(service, &pairs, None, &blocked).is_ok();
                (server, pairs, ok)
            });
        }

        let mut attested = Vec::new();
        while let Some(joined) = resolve_set.join_next().await {
            if let Ok((server, pairs, true)) = joined {
                attested.push((server, pairs));
            }
        }
        attested.sort_by_key(|(s, _)| smart_dns_priority_rank(&s.id));

        // Phase 2: Parallel live verification across surviving servers with DPI strategies.
        let mut probe_set = JoinSet::new();
        for (server, pairs) in attested.into_iter().take(6) {
            let resolver =
                Arc::clone(&self.dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>;
            let routing = probe_routing_config(&cfg.routing);
            let blocked = cfg.blocked_countries.clone();
            probe_set.spawn(async move {
                for dpi in [DpiStrategy::AutoCombo, DpiStrategy::TlsRecordSplit] {
                    let lookup: Arc<dyn AsyncDomainLookup> = Arc::new(ServerPinnedDnsLookup::new(
                        Arc::clone(&resolver),
                        server.clone(),
                        dpi.clone(),
                    ));
                    let Ok(bridge) = LocalProxyBridge::start(
                        0,
                        None,
                        UpstreamTarget::SmartDnsDirect {
                            resolved_ips: Vec::new(),
                        },
                        Arc::new(RwLock::new(routing.clone())),
                        dpi.clone(),
                        Some(lookup),
                        None,
                    )
                    .await
                    else {
                        continue;
                    };
                    let probe = verify_service_via_proxy_with_mode(
                        bridge.bound_port(),
                        service,
                        &blocked,
                        Duration::from_millis(3500),
                        ProbeGeoMode::SmartDns,
                        Some(&pairs),
                    )
                    .await;
                    bridge.shutdown();
                    if probe.ok {
                        return Some((server, dpi, probe.latency_ms));
                    }
                }
                None
            });
        }

        let mut best: Option<(DnsServerConfig, DpiStrategy, u32)> = None;
        while let Some(joined) = probe_set.join_next().await {
            if let Ok(Some(cand)) = joined {
                let better = best.as_ref().is_none_or(|cur| cand.2 < cur.2);
                if better {
                    best = Some(cand);
                }
            }
        }
        best
    }

    /// Returns a deterministic status list covering all 4 AI provider groups for `AppStateSnapshot`
    /// and the system tray color indicator.
    pub fn service_route_statuses_snapshot(&self) -> Vec<ServiceRouteStatusEntry> {
        let cfg = self.snapshot_config();
        self.service_route_statuses_from_cfg(&cfg)
    }

    pub(super) fn service_route_statuses_from_cfg(
        &self,
        cfg: &AppConfig,
    ) -> Vec<ServiceRouteStatusEntry> {
        let flags = self.flags.read().unwrap_or_else(|p| p.into_inner());
        let is_paused = flags.bridge_paused;
        let main_active_id = flags
            .effective_active_profile_id
            .clone()
            .or_else(|| cfg.active_profile_id.clone());
        let main_profile_name = profile_display_name(cfg, main_active_id.as_deref());
        let main_country = flags.exit_country.clone();
        let main_ip = flags.exit_ip.clone();
        let main_latency = flags.last_latency_ms;
        drop(flags);

        let cached = self
            .service_route_statuses
            .read()
            .unwrap_or_else(|p| p.into_inner());
        let bridge_health = self.bridge.service_health_snapshot();

        ALL_SERVICE_GROUPS
            .iter()
            .map(|&group| {
                let override_pid = cfg.service_route_overrides.get(&group);
                let Some(pid) = override_pid else {
                    return ServiceRouteStatusEntry {
                        group,
                        profile_id: main_active_id.clone(),
                        profile_name: main_profile_name.clone(),
                        state: ServiceRouteHealthState::FollowingMain,
                        exit_country: main_country.clone(),
                        exit_ip: main_ip.clone(),
                        latency_ms: main_latency,
                        detail: None,
                        last_checked_ms: None,
                    };
                };

                if main_active_id.as_deref() == Some(pid.as_str()) {
                    return ServiceRouteStatusEntry {
                        group,
                        profile_id: Some(pid.clone()),
                        profile_name: profile_display_name(cfg, Some(pid.as_str())),
                        state: ServiceRouteHealthState::FollowingMain,
                        exit_country: main_country.clone(),
                        exit_ip: main_ip.clone(),
                        latency_ms: main_latency,
                        detail: None,
                        last_checked_ms: None,
                    };
                }

                let profile = cfg.profiles.iter().find(|p| p.id == *pid);
                let prof_name = profile_display_name_for_group(cfg, group, Some(pid.as_str()));

                if is_paused {
                    return ServiceRouteStatusEntry {
                        group,
                        profile_id: Some(pid.clone()),
                        profile_name: prof_name,
                        state: ServiceRouteHealthState::Paused,
                        exit_country: None,
                        exit_ip: None,
                        latency_ms: None,
                        detail: Some("Мост на паузе — включится при старте".to_string()),
                        last_checked_ms: None,
                    };
                }

                if let Some(entry) = cached.get(&group)
                    && entry.profile_id.as_deref() == Some(pid.as_str())
                {
                    let mut out = entry.clone();
                    if let Some(live) = bridge_health.get(&group)
                        && (live.kill_switch_tripped || live.consecutive_failures >= 2)
                        && !matches!(
                            out.state,
                            ServiceRouteHealthState::Failed | ServiceRouteHealthState::Degraded
                        )
                    {
                        out.state = if live.kill_switch_tripped {
                            ServiceRouteHealthState::Failed
                        } else {
                            ServiceRouteHealthState::Degraded
                        };
                        if let Some(ref err) = live.last_error {
                            out.detail = Some(err.clone());
                        }
                    }
                    return out;
                }

                let initial_state = match profile.map(|p| &p.kind) {
                    Some(ProfileKind::SmartDnsOnly) => ServiceRouteHealthState::SmartDns,
                    Some(_) => ServiceRouteHealthState::Starting,
                    None => ServiceRouteHealthState::Failed,
                };
                ServiceRouteStatusEntry {
                    group,
                    profile_id: Some(pid.clone()),
                    profile_name: prof_name,
                    state: initial_state,
                    exit_country: profile.and_then(|p| p.last_country.clone()),
                    exit_ip: None,
                    latency_ms: profile.and_then(|p| p.last_latency_ms),
                    detail: if profile.is_none() {
                        Some(format!("Профиль `{pid}` не найден"))
                    } else {
                        None
                    },
                    last_checked_ms: None,
                }
            })
            .collect()
    }

    /// Probes a single AI provider group's effective route directly (without mutating the main
    /// bridge upstream or tripping the main Kill Switch) and caches real exit country/latency.
    pub async fn probe_service_route(
        &self,
        group: AiServiceGroup,
    ) -> Result<ServiceRouteStatusEntry> {
        let cfg = self.snapshot_config();
        let flags = self.flags.read().unwrap_or_else(|p| p.into_inner()).clone();
        let main_active_id = flags
            .effective_active_profile_id
            .clone()
            .or_else(|| cfg.active_profile_id.clone());

        let override_pid = cfg.service_route_overrides.get(&group).cloned();
        let is_independent = override_pid
            .as_deref()
            .is_some_and(|pid| main_active_id.as_deref() != Some(pid));

        let checked_at = unix_millis_u64();

        if flags.bridge_paused {
            let pid = override_pid.or(main_active_id);
            let entry = ServiceRouteStatusEntry {
                group,
                profile_id: pid.clone(),
                profile_name: profile_display_name(&cfg, pid.as_deref()),
                state: ServiceRouteHealthState::Paused,
                exit_country: None,
                exit_ip: None,
                latency_ms: None,
                detail: Some("Мост на паузе — включится при старте".to_string()),
                last_checked_ms: Some(checked_at),
            };
            return Ok(entry);
        }

        if !is_independent {
            let entry = ServiceRouteStatusEntry {
                group,
                profile_id: main_active_id.clone(),
                profile_name: profile_display_name(&cfg, main_active_id.as_deref()),
                state: ServiceRouteHealthState::FollowingMain,
                exit_country: flags.exit_country,
                exit_ip: flags.exit_ip,
                latency_ms: flags.last_latency_ms,
                detail: None,
                last_checked_ms: Some(checked_at),
            };
            return Ok(entry);
        }

        let pid = override_pid.unwrap_or_default();
        let Some(profile) = cfg.profiles.iter().find(|p| p.id == pid).cloned() else {
            let entry = ServiceRouteStatusEntry {
                group,
                profile_id: Some(pid.clone()),
                profile_name: pid.clone(),
                state: ServiceRouteHealthState::Failed,
                exit_country: None,
                exit_ip: None,
                latency_ms: None,
                detail: Some(format!("Профиль `{pid}` не найден")),
                last_checked_ms: Some(checked_at),
            };
            self.service_route_statuses
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(group, entry.clone());
            self.emit_route_state();
            return Ok(entry);
        };

        let is_smart_dns = matches!(profile.kind, ProfileKind::SmartDnsOnly);

        if self.is_test {
            let entry = ServiceRouteStatusEntry {
                group,
                profile_id: Some(profile.id.clone()),
                profile_name: profile.name.clone(),
                state: if is_smart_dns {
                    ServiceRouteHealthState::SmartDns
                } else {
                    ServiceRouteHealthState::Healthy
                },
                exit_country: profile.last_country.clone(),
                exit_ip: None,
                latency_ms: Some(1),
                detail: Some("test mode probe".to_string()),
                last_checked_ms: Some(checked_at),
            };
            self.record_profile_stability(&profile.id, true);
            self.service_route_statuses
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(group, entry.clone());
            self.emit_route_state();
            return Ok(entry);
        }

        let active_upstream = self
            .secondary_upstreams
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&group)
            .cloned();

        let Some(upstream) = active_upstream else {
            let entry = ServiceRouteStatusEntry {
                group,
                profile_id: Some(profile.id.clone()),
                profile_name: profile.name.clone(),
                state: ServiceRouteHealthState::Failed,
                exit_country: None,
                exit_ip: None,
                latency_ms: None,
                detail: Some("Дополнительный туннель для этого сервиса не запущен".to_string()),
                last_checked_ms: Some(checked_at),
            };
            self.record_profile_stability(&profile.id, false);
            self.service_route_statuses
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .insert(group, entry.clone());
            self.emit_route_state();
            return Ok(entry);
        };

        // Mark starting while probing asynchronously.
        {
            let mut guard = self
                .service_route_statuses
                .write()
                .unwrap_or_else(|p| p.into_inner());
            guard.insert(
                group,
                ServiceRouteStatusEntry {
                    group,
                    profile_id: Some(profile.id.clone()),
                    profile_name: profile.name.clone(),
                    state: ServiceRouteHealthState::Starting,
                    exit_country: None,
                    exit_ip: None,
                    latency_ms: None,
                    detail: Some("Проверка маршрута сервиса…".to_string()),
                    last_checked_ms: Some(checked_at),
                },
            );
        }

        let probe_dpi = match upstream {
            UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. } => {
                let configured_dpi = cfg
                    .routing
                    .service_dpi_overrides
                    .get(&group)
                    .cloned()
                    .unwrap_or_else(|| cfg.dpi_strategy.clone());
                if matches!(configured_dpi, DpiStrategy::Off) {
                    DpiStrategy::AutoCombo
                } else {
                    configured_dpi
                }
            }
            _ => DpiStrategy::Off,
        };
        let group_dns_server = cfg
            .routing
            .service_dns_overrides
            .get(&group)
            .and_then(|id| cfg.dns_servers.iter().find(|s| s.id == *id))
            .cloned();
        let probe_dns_lookup: Arc<dyn AsyncDomainLookup> = match group_dns_server.clone() {
            Some(server) => Arc::new(ServerPinnedDnsLookup::new(
                Arc::clone(&self.dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>,
                server,
                probe_dpi.clone(),
            )),
            None => Arc::clone(&self.dns_lookup),
        };
        let probe_routing = Arc::new(RwLock::new(probe_routing_config(&cfg.routing)));
        let temp_bridge = LocalProxyBridge::start(
            0,
            None,
            upstream,
            probe_routing,
            probe_dpi.clone(),
            Some(Arc::clone(&probe_dns_lookup)),
            None,
        )
        .await?;

        let rep_service = representative_service_for_group(group);
        let probe = if is_smart_dns {
            let mut resolved_pairs = Vec::new();
            for &host in smart_dns_attestation_hosts(rep_service) {
                let ips = if let Some(ref server) = group_dns_server {
                    self.dns_candidate_resolver
                        .resolve_with_server(server, host, &probe_dpi)
                        .await
                        .unwrap_or_default()
                } else {
                    self.dns_router.resolve_a(host).await.unwrap_or_default()
                };
                resolved_pairs.push((host.to_string(), ips));
            }
            verify_service_via_proxy_with_mode(
                temp_bridge.bound_port(),
                rep_service,
                &cfg.blocked_countries,
                SERVICE_ROUTE_PROBE_TIMEOUT,
                ProbeGeoMode::SmartDns,
                Some(&resolved_pairs),
            )
            .await
        } else {
            verify_service_via_proxy_with_mode(
                temp_bridge.bound_port(),
                rep_service,
                &cfg.blocked_countries,
                SERVICE_ROUTE_PROBE_TIMEOUT,
                ProbeGeoMode::FullTunnel,
                None,
            )
            .await
        };
        temp_bridge.shutdown();

        let checked_done = unix_millis_u64();
        let entry = if probe.ok {
            self.bridge.clear_service_kill_switch(group);
            ServiceRouteStatusEntry {
                group,
                profile_id: Some(profile.id.clone()),
                profile_name: profile.name.clone(),
                state: if is_smart_dns {
                    ServiceRouteHealthState::SmartDns
                } else {
                    ServiceRouteHealthState::Healthy
                },
                exit_country: probe.exit_country.clone(),
                exit_ip: probe.exit_ip.clone(),
                latency_ms: Some(probe.latency_ms),
                detail: None,
                last_checked_ms: Some(checked_done),
            }
        } else {
            let failure_kind = probe.classify_failure();
            let state = match failure_kind {
                Some(ProbeFailureKind::GeoBlocked | ProbeFailureKind::Timeout) => {
                    ServiceRouteHealthState::Degraded
                }
                _ => ServiceRouteHealthState::Failed,
            };
            let detail = probe
                .failure
                .as_deref()
                .map(redact_secrets)
                .unwrap_or_else(|| "Проверка маршрута сервиса не пройдена".to_string());
            ServiceRouteStatusEntry {
                group,
                profile_id: Some(profile.id.clone()),
                profile_name: profile.name.clone(),
                state,
                exit_country: probe.exit_country.clone(),
                exit_ip: probe.exit_ip.clone(),
                latency_ms: (probe.latency_ms > 0).then_some(probe.latency_ms),
                detail: Some(detail),
                last_checked_ms: Some(checked_done),
            }
        };

        self.record_profile_stability(&profile.id, probe.ok);
        self.service_route_statuses
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(group, entry.clone());
        self.emit_route_state();
        Ok(entry)
    }

    /// Rebuilds the bridge's `service_upstreams`, `service_dpis`, and `service_dns_lookups`
    /// tables and secondary sidecars from `cfg.service_route_overrides` and `cfg.routing`.
    /// Caller MUST hold `route_op_lock` (or be in shutdown/init).
    pub(super) async fn apply_service_route_overrides_locked(&self, cfg: &AppConfig) -> Result<()> {
        self.apply_service_route_overrides_with_prestarted_locked(cfg, HashMap::new())
            .await
    }

    pub(super) async fn apply_service_route_overrides_with_prestarted_locked(
        &self,
        cfg: &AppConfig,
        mut prestarted: HashMap<AiServiceGroup, PrestartedServiceSidecar>,
    ) -> Result<()> {
        self.sync_service_dpi_and_dns_overrides(cfg);
        let is_paused = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .bridge_paused;
        if is_paused || cfg.service_route_overrides.is_empty() {
            if !prestarted.is_empty() {
                let _ = tokio::task::spawn_blocking(move || {
                    for (_, (_, mut sup, _)) in prestarted {
                        sup.stop();
                    }
                })
                .await;
            }
            self.bridge.clear_service_upstreams();
            self.secondary_upstreams
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            self.service_route_statuses
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .clear();
            self.stop_secondary_xrays().await;
            return Ok(());
        }

        let main_active_id = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .effective_active_profile_id
            .clone()
            .or_else(|| cfg.active_profile_id.clone());

        let mut next_upstreams: HashMap<AiServiceGroup, UpstreamTarget> = HashMap::new();
        let mut next_sidecars: HashMap<AiServiceGroup, XraySupervisor> = HashMap::new();
        let mut next_statuses: HashMap<AiServiceGroup, ServiceRouteStatusEntry> = HashMap::new();
        let prev_statuses = self
            .service_route_statuses
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        // Reuse one secondary sidecar if two service groups point to the same Xray/AWG profile.
        let mut profile_to_socks: HashMap<String, u16> = HashMap::new();

        for (&group, profile_id) in &cfg.service_route_overrides {
            // If override equals main active profile, no secondary upstream/sidecar needed.
            if main_active_id.as_deref() == Some(profile_id.as_str()) {
                continue;
            }
            let Some(profile) = cfg.profiles.iter().find(|p| p.id == *profile_id) else {
                next_statuses.insert(
                    group,
                    ServiceRouteStatusEntry {
                        group,
                        profile_id: Some(profile_id.clone()),
                        profile_name: profile_id.clone(),
                        state: ServiceRouteHealthState::Failed,
                        exit_country: None,
                        exit_ip: None,
                        latency_ms: None,
                        detail: Some(format!("Профиль `{profile_id}` не найден")),
                        last_checked_ms: None,
                    },
                );
                continue;
            };
            if let Some((pre_pid, sup, status_entry)) = prestarted.remove(&group)
                && pre_pid == *profile_id
            {
                let socks_port = sup.socks_port();
                profile_to_socks.insert(profile_id.clone(), socks_port);
                next_upstreams.insert(group, UpstreamTarget::Xray { socks_port });
                next_sidecars.insert(group, sup);
                next_statuses.insert(group, status_entry);
                continue;
            }

            let preserved_prev = prev_statuses
                .get(&group)
                .filter(|prev| prev.profile_id.as_deref() == Some(profile_id.as_str()))
                .cloned();

            match &profile.kind {
                ProfileKind::Direct => {
                    next_upstreams.insert(group, UpstreamTarget::Direct);
                    next_statuses.insert(
                        group,
                        preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                            group,
                            profile_id: Some(profile.id.clone()),
                            profile_name: profile.name.clone(),
                            state: ServiceRouteHealthState::Healthy,
                            exit_country: profile.last_country.clone(),
                            exit_ip: None,
                            latency_ms: profile.last_latency_ms,
                            detail: None,
                            last_checked_ms: None,
                        }),
                    );
                }
                ProfileKind::SmartDnsOnly => {
                    next_upstreams.insert(
                        group,
                        UpstreamTarget::SmartDnsDirect {
                            resolved_ips: Vec::new(),
                        },
                    );
                    next_statuses.insert(
                        group,
                        preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                            group,
                            profile_id: Some(profile.id.clone()),
                            profile_name: profile_display_name_for_group(
                                cfg,
                                group,
                                Some(profile.id.as_str()),
                            ),
                            state: ServiceRouteHealthState::SmartDns,
                            exit_country: profile.last_country.clone(),
                            exit_ip: None,
                            latency_ms: profile.last_latency_ms,
                            detail: None,
                            last_checked_ms: None,
                        }),
                    );
                }
                ProfileKind::Http {
                    host,
                    port,
                    tls,
                    secret_ref,
                } => {
                    let auth = load_secret_credentials(&self.secrets, secret_ref.as_deref())?;
                    let target = if *tls {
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
                    next_upstreams.insert(group, target);
                    next_statuses.insert(
                        group,
                        preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                            group,
                            profile_id: Some(profile.id.clone()),
                            profile_name: profile.name.clone(),
                            state: ServiceRouteHealthState::Starting,
                            exit_country: profile.last_country.clone(),
                            exit_ip: None,
                            latency_ms: profile.last_latency_ms,
                            detail: None,
                            last_checked_ms: None,
                        }),
                    );
                }
                ProfileKind::Socks {
                    version,
                    host,
                    port,
                    secret_ref,
                } => {
                    let auth = load_secret_credentials(&self.secrets, secret_ref.as_deref())?;
                    let (_, target) = build_socks_upstream(*version, host, *port, auth);
                    next_upstreams.insert(group, target);
                    next_statuses.insert(
                        group,
                        preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                            group,
                            profile_id: Some(profile.id.clone()),
                            profile_name: profile.name.clone(),
                            state: ServiceRouteHealthState::Starting,
                            exit_country: profile.last_country.clone(),
                            exit_ip: None,
                            latency_ms: profile.last_latency_ms,
                            detail: None,
                            last_checked_ms: None,
                        }),
                    );
                }
                ProfileKind::Xray {
                    raw_uri_secret_ref, ..
                } => {
                    if let Some(&existing_port) = profile_to_socks.get(profile_id) {
                        next_upstreams.insert(
                            group,
                            UpstreamTarget::Xray {
                                socks_port: existing_port,
                            },
                        );
                        next_statuses.insert(
                            group,
                            preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                                group,
                                profile_id: Some(profile.id.clone()),
                                profile_name: profile.name.clone(),
                                state: ServiceRouteHealthState::Starting,
                                exit_country: profile.last_country.clone(),
                                exit_ip: None,
                                latency_ms: profile.last_latency_ms,
                                detail: None,
                                last_checked_ms: None,
                            }),
                        );
                        continue;
                    }
                    if self.is_test {
                        continue;
                    }
                    if next_sidecars.len() >= MAX_SECONDARY_SIDECARS {
                        let msg = format!(
                            "Достигнут лимит доп. туннелей ({MAX_SECONDARY_SIDECARS}) — маршрут для `{group:?}` пропущен"
                        );
                        self.logger.push(LogLevel::Warn, "Routing", msg.clone());
                        next_statuses.insert(
                            group,
                            ServiceRouteStatusEntry {
                                group,
                                profile_id: Some(profile.id.clone()),
                                profile_name: profile.name.clone(),
                                state: ServiceRouteHealthState::Failed,
                                exit_country: None,
                                exit_ip: None,
                                latency_ms: None,
                                detail: Some(msg),
                                last_checked_ms: None,
                            },
                        );
                        continue;
                    }
                    let Some(raw_uri) = self.secrets.get(raw_uri_secret_ref)? else {
                        next_statuses.insert(
                            group,
                            ServiceRouteStatusEntry {
                                group,
                                profile_id: Some(profile.id.clone()),
                                profile_name: profile.name.clone(),
                                state: ServiceRouteHealthState::Failed,
                                exit_country: None,
                                exit_ip: None,
                                latency_ms: None,
                                detail: Some("Секрет Xray-профиля не найден".to_string()),
                                last_checked_ms: None,
                            },
                        );
                        continue;
                    };
                    let outbound = parse_share_uri(&raw_uri)?;
                    let xray_bin = self.ensure_sidecar_ready(SidecarKind::Xray).await?;
                    let logger = Arc::clone(&self.logger);
                    match tokio::task::spawn_blocking(move || {
                        XraySupervisor::start(&xray_bin, &outbound, false, Some(logger))
                    })
                    .await
                    {
                        Ok(Ok(sup)) => {
                            let socks_port = sup.socks_port();
                            profile_to_socks.insert(profile_id.clone(), socks_port);
                            next_upstreams.insert(group, UpstreamTarget::Xray { socks_port });
                            next_sidecars.insert(group, sup);
                            next_statuses.insert(
                                group,
                                preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                                    group,
                                    profile_id: Some(profile.id.clone()),
                                    profile_name: profile.name.clone(),
                                    state: ServiceRouteHealthState::Starting,
                                    exit_country: profile.last_country.clone(),
                                    exit_ip: None,
                                    latency_ms: profile.last_latency_ms,
                                    detail: None,
                                    last_checked_ms: None,
                                }),
                            );
                        }
                        Ok(Err(err)) => {
                            let redacted = redact_secrets(&err.to_string());
                            self.logger.push(
                                LogLevel::Warn,
                                "Routing",
                                format!("Failed to start secondary Xray for {group:?}: {redacted}"),
                            );
                            next_statuses.insert(
                                group,
                                ServiceRouteStatusEntry {
                                    group,
                                    profile_id: Some(profile.id.clone()),
                                    profile_name: profile.name.clone(),
                                    state: ServiceRouteHealthState::Failed,
                                    exit_country: None,
                                    exit_ip: None,
                                    latency_ms: None,
                                    detail: Some(redacted),
                                    last_checked_ms: None,
                                },
                            );
                        }
                        Err(err) => {
                            let msg = format!("Secondary Xray task failed for {group:?}: {err}");
                            self.logger.push(LogLevel::Warn, "Routing", msg.clone());
                            next_statuses.insert(
                                group,
                                ServiceRouteStatusEntry {
                                    group,
                                    profile_id: Some(profile.id.clone()),
                                    profile_name: profile.name.clone(),
                                    state: ServiceRouteHealthState::Failed,
                                    exit_country: None,
                                    exit_ip: None,
                                    latency_ms: None,
                                    detail: Some(msg),
                                    last_checked_ms: None,
                                },
                            );
                        }
                    }
                }
                ProfileKind::AmneziaWg {
                    raw_config_secret_ref,
                    ..
                } => {
                    if let Some(&existing_port) = profile_to_socks.get(profile_id) {
                        next_upstreams.insert(
                            group,
                            UpstreamTarget::Xray {
                                socks_port: existing_port,
                            },
                        );
                        next_statuses.insert(
                            group,
                            preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                                group,
                                profile_id: Some(profile.id.clone()),
                                profile_name: profile.name.clone(),
                                state: ServiceRouteHealthState::Starting,
                                exit_country: profile.last_country.clone(),
                                exit_ip: None,
                                latency_ms: profile.last_latency_ms,
                                detail: None,
                                last_checked_ms: None,
                            }),
                        );
                        continue;
                    }
                    if self.is_test || next_sidecars.len() >= MAX_SECONDARY_SIDECARS {
                        continue;
                    }
                    let Some(raw_cfg) = self.secrets.get(raw_config_secret_ref)? else {
                        next_statuses.insert(
                            group,
                            ServiceRouteStatusEntry {
                                group,
                                profile_id: Some(profile.id.clone()),
                                profile_name: profile.name.clone(),
                                state: ServiceRouteHealthState::Failed,
                                exit_country: None,
                                exit_ip: None,
                                latency_ms: None,
                                detail: Some("Секрет AmneziaWG-профиля не найден".to_string()),
                                last_checked_ms: None,
                            },
                        );
                        continue;
                    };
                    let ImportedAmneziaPayload::AmneziaWg(parsed) =
                        parse_amnezia_or_wireguard(&raw_cfg)?
                    else {
                        continue;
                    };
                    let wp_bin = self.ensure_sidecar_ready(SidecarKind::Wireproxy).await?;
                    let logger = Arc::clone(&self.logger);
                    match tokio::task::spawn_blocking(move || {
                        XraySupervisor::start_wireproxy(
                            &wp_bin,
                            |port| parsed.to_wireproxy_ini(port),
                            false,
                            Some(logger),
                        )
                    })
                    .await
                    {
                        Ok(Ok(sup)) => {
                            let socks_port = sup.socks_port();
                            profile_to_socks.insert(profile_id.clone(), socks_port);
                            next_upstreams.insert(group, UpstreamTarget::Xray { socks_port });
                            next_sidecars.insert(group, sup);
                            next_statuses.insert(
                                group,
                                preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                                    group,
                                    profile_id: Some(profile.id.clone()),
                                    profile_name: profile.name.clone(),
                                    state: ServiceRouteHealthState::Starting,
                                    exit_country: profile.last_country.clone(),
                                    exit_ip: None,
                                    latency_ms: profile.last_latency_ms,
                                    detail: None,
                                    last_checked_ms: None,
                                }),
                            );
                        }
                        Ok(Err(err)) => {
                            let redacted = redact_secrets(&err.to_string());
                            self.logger.push(
                                LogLevel::Warn,
                                "Routing",
                                format!(
                                    "Failed to start secondary wireproxy for {group:?}: {redacted}"
                                ),
                            );
                            next_statuses.insert(
                                group,
                                ServiceRouteStatusEntry {
                                    group,
                                    profile_id: Some(profile.id.clone()),
                                    profile_name: profile.name.clone(),
                                    state: ServiceRouteHealthState::Failed,
                                    exit_country: None,
                                    exit_ip: None,
                                    latency_ms: None,
                                    detail: Some(redacted),
                                    last_checked_ms: None,
                                },
                            );
                        }
                        Err(err) => {
                            let msg =
                                format!("Secondary wireproxy task failed for {group:?}: {err}");
                            self.logger.push(LogLevel::Warn, "Routing", msg.clone());
                            next_statuses.insert(
                                group,
                                ServiceRouteStatusEntry {
                                    group,
                                    profile_id: Some(profile.id.clone()),
                                    profile_name: profile.name.clone(),
                                    state: ServiceRouteHealthState::Failed,
                                    exit_country: None,
                                    exit_ip: None,
                                    latency_ms: None,
                                    detail: Some(msg),
                                    last_checked_ms: None,
                                },
                            );
                        }
                    }
                }
                ProfileKind::BuiltInWarp => {
                    if let Some(&existing_port) = profile_to_socks.get(profile_id) {
                        next_upstreams.insert(
                            group,
                            UpstreamTarget::Xray {
                                socks_port: existing_port,
                            },
                        );
                        next_statuses.insert(
                            group,
                            preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                                group,
                                profile_id: Some(profile.id.clone()),
                                profile_name: profile.name.clone(),
                                state: ServiceRouteHealthState::Starting,
                                exit_country: profile.last_country.clone(),
                                exit_ip: None,
                                latency_ms: profile.last_latency_ms,
                                detail: None,
                                last_checked_ms: None,
                            }),
                        );
                        continue;
                    }
                    if self.is_test {
                        next_upstreams.insert(group, UpstreamTarget::Direct);
                        next_statuses.insert(
                            group,
                            preserved_prev.unwrap_or(ServiceRouteStatusEntry {
                                group,
                                profile_id: Some(profile.id.clone()),
                                profile_name: profile.name.clone(),
                                state: ServiceRouteHealthState::Healthy,
                                exit_country: profile.last_country.clone(),
                                exit_ip: None,
                                latency_ms: profile.last_latency_ms,
                                detail: Some("test mode".to_string()),
                                last_checked_ms: None,
                            }),
                        );
                        continue;
                    }
                    if next_sidecars.len() >= MAX_SECONDARY_SIDECARS {
                        let msg = format!(
                            "Достигнут лимит доп. туннелей ({MAX_SECONDARY_SIDECARS}) — маршрут для `{group:?}` пропущен"
                        );
                        self.logger.push(LogLevel::Warn, "Routing", msg.clone());
                        next_statuses.insert(
                            group,
                            ServiceRouteStatusEntry {
                                group,
                                profile_id: Some(profile.id.clone()),
                                profile_name: profile.name.clone(),
                                state: ServiceRouteHealthState::Failed,
                                exit_country: None,
                                exit_ip: None,
                                latency_ms: None,
                                detail: Some(msg),
                                last_checked_ms: None,
                            },
                        );
                        continue;
                    }
                    match self
                        .start_builtin_warp_with_masque_fallback(
                            representative_service_for_group(group),
                            cfg,
                            SERVICE_ROUTE_PROBE_TIMEOUT,
                        )
                        .await
                    {
                        Ok(outcome) => {
                            let socks_port = outcome.supervisor.socks_port();
                            let transport_name = format_warp_transport_name(outcome.transport);
                            let transport_detail = format_warp_transport_label(&outcome);
                            profile_to_socks.insert(profile_id.clone(), socks_port);
                            next_upstreams.insert(group, UpstreamTarget::Xray { socks_port });
                            next_sidecars.insert(group, outcome.supervisor);
                            next_statuses.insert(
                                group,
                                ServiceRouteStatusEntry {
                                    group,
                                    profile_id: Some(profile.id.clone()),
                                    profile_name: format!("{transport_name} (встроенный)"),
                                    state: ServiceRouteHealthState::Healthy,
                                    exit_country: outcome.probe.exit_country,
                                    exit_ip: outcome.probe.exit_ip,
                                    latency_ms: Some(outcome.probe.latency_ms),
                                    detail: Some(transport_detail),
                                    last_checked_ms: Some(unix_millis_u64()),
                                },
                            );
                        }
                        Err(err) => {
                            let redacted = redact_secrets(&err.to_string());
                            self.logger.push(
                                LogLevel::Warn,
                                "Routing",
                                format!(
                                    "Failed to start secondary BuiltInWarp for {group:?}: {redacted}"
                                ),
                            );
                            next_statuses.insert(
                                group,
                                ServiceRouteStatusEntry {
                                    group,
                                    profile_id: Some(profile.id.clone()),
                                    profile_name: "WARP MASQUE (встроенный)".to_string(),
                                    state: ServiceRouteHealthState::Failed,
                                    exit_country: None,
                                    exit_ip: None,
                                    latency_ms: None,
                                    detail: Some(redacted),
                                    last_checked_ms: Some(unix_millis_u64()),
                                },
                            );
                        }
                    }
                }
                ProfileKind::PublicPool => {}
            }
        }

        // Swap bridge overrides FIRST, then update snapshots & stop previous secondary sidecars off async runtime.
        *self
            .secondary_upstreams
            .write()
            .unwrap_or_else(|p| p.into_inner()) = next_upstreams.clone();
        *self
            .service_route_statuses
            .write()
            .unwrap_or_else(|p| p.into_inner()) = next_statuses;

        if next_upstreams.is_empty() {
            self.bridge.clear_service_upstreams();
        } else {
            self.bridge.set_service_upstreams(next_upstreams);
        }

        if !prestarted.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for (_, (_, mut sup, _)) in prestarted {
                    sup.stop();
                }
            })
            .await;
        }
        let old_sidecars = {
            let mut guard = self
                .secondary_xrays
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *guard, next_sidecars)
        };
        if !old_sidecars.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for (_, mut sup) in old_sidecars {
                    sup.stop();
                }
            })
            .await;
        }
        Ok(())
    }

    /// Stops all secondary per-service Xray/Wireproxy sidecars cleanly.
    pub(super) async fn stop_secondary_xrays(&self) {
        let old = {
            let mut guard = self
                .secondary_xrays
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            std::mem::take(&mut *guard)
        };
        self.secondary_upstreams
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        if !old.is_empty() {
            let _ = tokio::task::spawn_blocking(move || {
                for (_, mut sup) in old {
                    sup.stop();
                }
            })
            .await;
        }
    }
}
