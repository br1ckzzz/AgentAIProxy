use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use agent_ai_proxy_app_manager::diagnostics::{
    ClientAuditItem, DiagnosticsReport, SystemConflictReport, run_client_audit,
    run_full_diagnostics, run_service_diagnostics, run_system_conflict_scan,
};
use agent_ai_proxy_core::{
    AiService, DnsServerConfig, LogEntry, LogLevel, ensure_builtin_dns_servers, redact_secrets,
};
use agent_ai_proxy_dns_engine::{DnsBenchRow, parse_mobileconfig, run_dns_benchmark, windows_dns};
use agent_ai_proxy_elevated_helper::{HelperRequest, HelperResponse};
use agent_ai_proxy_net_engine::TrafficEvent;
use agent_ai_proxy_net_engine::probe::{
    ProbeGeoMode, ServiceProbeResult, smart_dns_attestation_hosts,
    verify_service_via_proxy_with_mode,
};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use tauri::Emitter;

use crate::{DesktopError, Result};

use super::helpers::*;
use super::types::*;
use super::*;

impl AppCoordinator {
    pub fn list_dns_servers(&self) -> Vec<DnsServerConfig> {
        self.config
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .dns_servers
            .clone()
    }

    pub async fn save_custom_dns(&self, mut server: DnsServerConfig) -> Result<DnsServerConfig> {
        if server.name.trim().is_empty() {
            return Err(DesktopError::InvalidInput(
                "DNS server name must not be empty".to_string(),
            ));
        }
        if server.endpoint.trim().is_empty() {
            return Err(DesktopError::InvalidInput(
                "DNS server endpoint must not be empty".to_string(),
            ));
        }
        if server.id.trim().is_empty() {
            server.id = format!("custom-{}", slugify_identifier(&server.name));
        }
        server.built_in = false;

        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = cfg.dns_servers.iter_mut().find(|s| s.id == server.id) {
                if existing.built_in {
                    return Err(DesktopError::InvalidInput(format!(
                        "built-in DNS server `{}` cannot be overwritten",
                        server.id
                    )));
                }
                *existing = server.clone();
            } else {
                cfg.dns_servers.push(server.clone());
            }
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.dns_candidate_resolver
            .set_servers(updated.dns_servers.clone());
        self.dns_router
            .update_servers(updated.dns_servers.clone(), updated.active_dns_id.clone());
        self.sync_service_dpi_and_dns_overrides(&updated);
        self.sync_elevated_runtime_if_active().await;
        Ok(server)
    }

    pub async fn delete_custom_dns(&self, server_id: &str) -> Result<()> {
        let target = server_id.trim();
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let idx = cfg
                .dns_servers
                .iter()
                .position(|s| s.id == target)
                .ok_or_else(|| {
                    DesktopError::NotFound(format!("DNS server `{target}` not found"))
                })?;
            if cfg.dns_servers[idx].built_in {
                return Err(DesktopError::InvalidInput(format!(
                    "built-in DNS server `{target}` cannot be deleted"
                )));
            }
            cfg.dns_servers.remove(idx);
            ensure_builtin_dns_servers(&mut cfg.dns_servers);
            if cfg.active_dns_id.as_deref() == Some(target) {
                cfg.active_dns_id = cfg.dns_servers.first().map(|s| s.id.clone());
            }
            cfg.routing
                .service_dns_overrides
                .retain(|_, id| id != target);
            cfg.clone()
        };
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated.routing.clone();
        self.persist_config(&updated)?;
        self.dns_candidate_resolver
            .set_servers(updated.dns_servers.clone());
        self.dns_router
            .update_servers(updated.dns_servers.clone(), updated.active_dns_id.clone());
        self.sync_service_dpi_and_dns_overrides(&updated);
        self.sync_elevated_runtime_if_active().await;
        Ok(())
    }

    pub async fn import_mobileconfig_cmd(
        &self,
        path: Option<String>,
        content_base64: Option<String>,
    ) -> Result<Vec<DnsServerConfig>> {
        let bytes = if let Some(b64) = content_base64
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if b64.trim_start().starts_with("<?xml") || b64.trim_start().starts_with("<plist") {
                b64.as_bytes().to_vec()
            } else {
                base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(|e| {
                        DesktopError::InvalidInput(format!("invalid mobileconfig base64: {e}"))
                    })?
            }
        } else if let Some(p) = path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            std::fs::read(p)?
        } else {
            return Err(DesktopError::InvalidInput(
                "either `path` or `content_base64` is required for mobileconfig import".to_string(),
            ));
        };

        let parsed = parse_mobileconfig(&bytes)?;
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            for srv in &parsed {
                if let Some(existing) = cfg.dns_servers.iter_mut().find(|s| s.id == srv.id) {
                    if !existing.built_in {
                        *existing = srv.clone();
                    }
                } else {
                    cfg.dns_servers.push(srv.clone());
                }
            }
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.dns_candidate_resolver
            .set_servers(updated.dns_servers.clone());
        self.dns_router
            .update_servers(updated.dns_servers.clone(), updated.active_dns_id.clone());
        self.sync_service_dpi_and_dns_overrides(&updated);
        self.sync_elevated_runtime_if_active().await;
        Ok(parsed)
    }

    pub async fn select_active_dns(&self, server_id: &str) -> Result<String> {
        let target = server_id.trim();
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if !cfg.dns_servers.iter().any(|s| s.id == target) {
                return Err(DesktopError::NotFound(format!(
                    "DNS server `{target}` not found"
                )));
            }
            cfg.active_dns_id = Some(target.to_string());
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.dns_router
            .update_servers(updated.dns_servers, updated.active_dns_id);
        self.sync_elevated_runtime_if_active().await;
        Ok(target.to_string())
    }

    pub async fn run_dns_benchmark_cmd(
        &self,
        server_ids: Option<Vec<String>>,
        verify_api: bool,
    ) -> Result<Vec<DnsBenchRow>> {
        let cfg = self.snapshot_config();
        let servers: Vec<DnsServerConfig> = match server_ids {
            Some(ids) if !ids.is_empty() => cfg
                .dns_servers
                .into_iter()
                .filter(|s| ids.iter().any(|id| id == &s.id))
                .collect(),
            _ => cfg.dns_servers,
        };

        let app_handle = self.current_app_handle();
        let rows = run_dns_benchmark(&servers, &cfg.dpi_strategy, verify_api, move |row| {
            if let Some(h) = &app_handle {
                let _ = h.emit(EVENT_DNS_BENCH_PROGRESS, &row);
            }
        })
        .await;
        Ok(rows)
    }

    pub async fn toggle_system_nrpt(&self, enabled: bool) -> Result<bool> {
        let _route_guard = self.route_op_lock.lock().await;
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .system_nrpt_enabled = enabled;
            if !enabled {
                self.clear_split_wintun_state_if_active();
            }
            self.emit_route_state();
            return Ok(enabled);
        }

        if enabled {
            let cfg = self.snapshot_config();
            let domains = collect_routing_domains(&cfg.routing);
            let dns_servers = ordered_dns_servers_for_helper(&cfg);
            let resp = self
                .send_elevated(HelperRequest::EnableSessionNrpt {
                    domains,
                    dns_servers,
                    active_dns_id: cfg.active_dns_id.clone(),
                    routing: cfg.routing,
                    dpi: cfg.dpi_strategy,
                })
                .await?;
            ensure_helper_ok(resp)?;
        } else if let Some(resp) = self
            .send_elevated_if_running(HelperRequest::DisableSessionNrpt)
            .await?
        {
            ensure_helper_ok(resp)?;
        }

        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .system_nrpt_enabled = enabled;
        if !enabled {
            self.clear_split_wintun_state_if_active();
        }
        self.emit_route_state();
        Ok(enabled)
    }

    pub async fn apply_manual_adapter_dns_cmd(
        &self,
        adapters: Vec<String>,
        ipv4: Vec<String>,
        ipv6: Vec<String>,
    ) -> Result<ManualDnsApplyResult> {
        let _route_guard = self.route_op_lock.lock().await;
        let mut parsed_v4 = Vec::with_capacity(ipv4.len());
        for raw in &ipv4 {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip: Ipv4Addr = trimmed.parse().map_err(|_| {
                DesktopError::InvalidInput(format!("invalid IPv4 DNS address `{trimmed}`"))
            })?;
            parsed_v4.push(ip);
        }
        let mut parsed_v6 = Vec::with_capacity(ipv6.len());
        for raw in &ipv6 {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip: Ipv6Addr = trimmed.parse().map_err(|_| {
                DesktopError::InvalidInput(format!("invalid IPv6 DNS address `{trimmed}`"))
            })?;
            parsed_v6.push(ip);
        }
        windows_dns::validate_manual_adapter_ips(&parsed_v4, &parsed_v6)?;

        let mut cleaned_adapters = Vec::new();
        for raw in adapters {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            windows_dns::validate_adapter_name(trimmed)?;
            if !cleaned_adapters
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
            {
                cleaned_adapters.push(trimmed.to_string());
            }
        }

        let target_adapters = if cleaned_adapters.is_empty() {
            windows_dns::list_network_adapters()
                .await?
                .into_iter()
                .filter(|a| {
                    a.status.eq_ignore_ascii_case("Up") && !is_virtual_or_tunnel_adapter(&a.name)
                })
                .map(|a| a.name)
                .collect()
        } else {
            cleaned_adapters
        };
        if target_adapters.is_empty() {
            return Err(DesktopError::InvalidInput(
                "не найдено подходящих активных физических сетевых адаптеров".to_string(),
            ));
        }

        if self.is_test {
            return Ok(ManualDnsApplyResult {
                applied: true,
                applied_adapters: target_adapters,
                rolled_back: false,
                rollback_succeeded: None,
                rollback_error: None,
                message: "manual adapter DNS validated (test mode)".to_string(),
            });
        }

        let resp = self
            .send_elevated(HelperRequest::ApplyManualAdapterDns {
                adapters: target_adapters.clone(),
                v4: parsed_v4,
                v6: parsed_v6,
            })
            .await?;

        match resp {
            HelperResponse::Ok { message, data } => {
                let applied = data
                    .get("applied")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let applied_adapters = data
                    .get("applied_adapters")
                    .and_then(|v| serde_json::from_value::<Vec<String>>(v.clone()).ok())
                    .unwrap_or_else(|| {
                        if applied {
                            target_adapters.clone()
                        } else {
                            Vec::new()
                        }
                    });
                let rolled_back = data
                    .get("rolled_back")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let rollback_succeeded = data.get("rollback_succeeded").and_then(|v| v.as_bool());
                let rollback_error = data
                    .get("rollback_error")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                self.logger.push(
                    if applied {
                        LogLevel::Info
                    } else {
                        LogLevel::Warn
                    },
                    "DNS",
                    redact_secrets(&message),
                );
                Ok(ManualDnsApplyResult {
                    applied,
                    applied_adapters,
                    rolled_back,
                    rollback_succeeded,
                    rollback_error,
                    message,
                })
            }
            HelperResponse::Err { message } => Err(DesktopError::InvalidInput(format!(
                "elevated helper error: {message}"
            ))),
        }
    }

    pub async fn restore_system_dns(&self) -> Result<String> {
        let _route_guard = self.route_op_lock.lock().await;
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .system_nrpt_enabled = false;
            self.clear_split_wintun_state_if_active();
            self.emit_route_state();
            return Ok("system DNS restored (test mode)".to_string());
        }

        let resp = match self
            .send_elevated_if_running(HelperRequest::RestoreDns)
            .await
        {
            Ok(Some(resp)) => resp,
            Ok(None) => self.send_elevated(HelperRequest::RestoreDns).await?,
            Err(err) => {
                self.logger.push(
                    LogLevel::Warn,
                    "Elevated",
                    format!(
                        "Running elevated helper unreachable during RestoreDns ({err}); starting a fresh helper"
                    ),
                );
                self.send_elevated(HelperRequest::RestoreDns).await?
            }
        };
        let msg = ensure_helper_ok(resp)?;
        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .system_nrpt_enabled = false;
        self.clear_split_wintun_state_if_active();
        self.emit_route_state();
        Ok(msg)
    }

    pub async fn full_reset_dns_nrpt(&self) -> Result<String> {
        let _route_guard = self.route_op_lock.lock().await;
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .system_nrpt_enabled = false;
            self.clear_split_wintun_state_if_active();
            self.emit_route_state();
            return Ok("full DNS and NRPT reset (test mode)".to_string());
        }

        let resp = self.send_elevated(HelperRequest::FullResetDns).await?;
        let msg = ensure_helper_ok(resp)?;
        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .system_nrpt_enabled = false;
        self.clear_split_wintun_state_if_active();
        self.emit_route_state();
        Ok(msg)
    }

    // -------------------------------------------------------------------------
    // Logs (Tab 4)
    // -------------------------------------------------------------------------

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.logger.snapshot()
    }

    pub fn clear_logs(&self) {
        self.logger.clear();
    }

    pub fn get_traffic_events(&self) -> Vec<TrafficEvent> {
        self.bridge.recent_traffic()
    }

    pub fn clear_traffic_events(&self) -> bool {
        self.bridge.clear_traffic();
        true
    }

    pub fn export_redacted_logs(&self, dest_path: Option<PathBuf>) -> Result<String> {
        let entries = self.logger.snapshot();
        let mut text = String::new();
        for e in entries {
            let line = format!(
                "[{}] [{:?}] [{}] {}\n",
                e.timestamp_ms, e.level, e.subsystem, e.message
            );
            text.push_str(&redact_secrets(&line));
        }

        if let Some(path) = dest_path {
            let raw = path.to_string_lossy().into_owned();
            let validated =
                validate_user_path_input(Some(raw), "export path", false)?.ok_or_else(|| {
                    DesktopError::InvalidInput("export path must not be empty".to_string())
                })?;
            write_atomic_bytes(&validated, text.as_bytes())?;
        }
        Ok(text)
    }

    // -------------------------------------------------------------------------
    // Diagnostics (Tab 5)
    // -------------------------------------------------------------------------

    pub async fn run_service_diagnostics_cmd(
        &self,
        service: AiService,
    ) -> Result<ServiceProbeResult> {
        let _route_guard = self.route_op_lock.lock().await;
        self.run_service_diagnostics_unlocked(service).await
    }

    pub(super) async fn run_service_diagnostics_unlocked(
        &self,
        service: AiService,
    ) -> Result<ServiceProbeResult> {
        let blocked = self.snapshot_config().blocked_countries;
        let port = self.bridge.bound_port();
        let probe = if matches!(
            self.bridge.current_upstream(),
            UpstreamTarget::SmartDnsDirect { .. }
        ) {
            let mut resolved_pairs = Vec::new();
            for &host in smart_dns_attestation_hosts(service) {
                let ips = self.dns_router.resolve_a(host).await.unwrap_or_default();
                resolved_pairs.push((host.to_string(), ips));
            }
            verify_service_via_proxy_with_mode(
                port,
                service,
                &blocked,
                AUTO_ROUTE_PROBE_TIMEOUT,
                ProbeGeoMode::SmartDns,
                Some(&resolved_pairs),
            )
            .await
        } else {
            run_service_diagnostics(port, service, &blocked).await
        };
        let active_pid = {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            if probe.ok {
                flags.route_verified = true;
                flags.exit_ip = probe.exit_ip.clone();
                flags.exit_country = probe.exit_country.clone();
                flags.last_latency_ms = Some(probe.latency_ms);
            } else {
                flags.route_verified = false;
                flags.exit_ip = None;
                flags.exit_country = None;
                flags.last_latency_ms = None;
            }
            flags.effective_active_profile_id.clone()
        };
        if let Some(pid) = active_pid {
            self.record_profile_stability(&pid, probe.ok);
        }
        self.emit_route_state();
        Ok(probe)
    }

    pub async fn run_full_diagnostics_cmd(&self, service: AiService) -> Result<DiagnosticsReport> {
        let blocked = self.snapshot_config().blocked_countries;
        let port = self.bridge.bound_port();
        let apps = self.scan_apps().await?;
        let shim_exe = self.resolve_shim_exe()?;
        let backup_dir = self.paths.app_backups_dir();
        let report =
            run_full_diagnostics(port, service, &blocked, &apps, &shim_exe, &backup_dir).await;
        Ok(report)
    }

    pub async fn run_client_audit_cmd(&self) -> Result<Vec<ClientAuditItem>> {
        let apps = self.scan_apps().await?;
        let shim_exe = self.resolve_shim_exe()?;
        let port = self.bridge.bound_port();
        let backup_dir = self.paths.app_backups_dir();

        tokio::task::spawn_blocking(move || run_client_audit(&apps, &shim_exe, port, &backup_dir))
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("client audit task failed: {e}")))
    }

    pub async fn run_system_conflict_scan_cmd(&self) -> Result<SystemConflictReport> {
        let port = self.bridge.bound_port();
        tokio::task::spawn_blocking(move || run_system_conflict_scan(port))
            .await
            .map_err(|e| {
                DesktopError::InvalidInput(format!("system conflict scan task failed: {e}"))
            })
    }

    /// Checks whether Windows NRPT rules are present in the registry and actively redirecting
    /// `api.openai.com` into Fake-IP (`198.18.0.0/15`).
    pub async fn check_nrpt_effective(&self) -> Result<NrptHealthStatus> {
        const TEST_DOMAIN: &str = "api.openai.com";
        if self.is_test {
            return Ok(NrptHealthStatus {
                rules_present: false,
                effective: false,
                test_domain: TEST_DOMAIN.to_string(),
                resolved_ips: Vec::new(),
                summary_ru: "Проверка Windows NRPT пропущена (test mode).".to_string(),
                technical_detail: "test mode: registry and system DNS lookup skipped".to_string(),
            });
        }

        let (rules_present, policy_rules_count, reg_err) = match tokio::task::spawn_blocking(|| {
            let present = windows_dns::has_owned_nrpt_rules();
            let policies = windows_dns::count_policy_nrpt_rules();
            (present, policies)
        })
        .await
        {
            Ok((Ok(present), policies)) => (present, policies, None),
            Ok((Err(err), policies)) => (false, policies, Some(err.to_string())),
            Err(err) => (false, 0, Some(format!("NRPT check task failed: {err}"))),
        };
        let resolved_ips = windows_dns::resolve_system_ips(TEST_DOMAIN).await;
        let eval = windows_dns::evaluate_nrpt_health_with_policies(
            rules_present,
            policy_rules_count,
            TEST_DOMAIN,
            &resolved_ips,
        );
        let technical_detail = match reg_err {
            Some(err) => format!("{}; registry_error={}", eval.technical_detail, err),
            None => eval.technical_detail,
        };

        Ok(NrptHealthStatus {
            rules_present: eval.rules_present,
            effective: eval.effective,
            test_domain: eval.test_domain,
            resolved_ips: eval.resolved_ips,
            summary_ru: eval.summary_ru,
            technical_detail,
        })
    }

    // -------------------------------------------------------------------------
    // Lifecycle & Shutdown
    // -------------------------------------------------------------------------
}

fn is_virtual_or_tunnel_adapter(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "agentaiproxy",
        "wintun",
        "wireguard",
        "amnezia",
        "vethernet",
        "wsl",
        "docker",
        "vmware",
        "virtualbox",
        "bluetooth",
        "loopback",
        "tailscale",
        "zerotier",
        "cloudflare warp",
        "outline",
        "tun2socks",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}
