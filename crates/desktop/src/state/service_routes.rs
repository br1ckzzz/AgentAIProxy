//! Per-provider independent route overrides over the single local proxy bridge port
//! (`127.0.0.1:18080` / `18081`), spawning up to 3 on-demand secondary Xray/Wireproxy sidecars
//! when different AI providers are assigned to different Xray/AmneziaWG profiles.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use agent_ai_proxy_core::{AiServiceGroup, LogLevel, ProfileKind, SidecarKind, redact_secrets};
use agent_ai_proxy_net_engine::amnezia::{ImportedAmneziaPayload, parse_amnezia_or_wireguard};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use agent_ai_proxy_net_engine::xray_uri::parse_share_uri;

use crate::{DesktopError, Result};

use super::AppCoordinator;
use super::helpers::{build_socks_upstream, load_secret_credentials};

const MAX_SECONDARY_SIDECARS: usize = 3;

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
                }
            }
            cfg.clone()
        };

        self.persist_config(&updated_cfg)?;
        self.apply_service_route_overrides_locked(&updated_cfg)
            .await?;
        self.bridge.disconnect_active_connections();
        self.emit_route_state();
        Ok(updated_cfg.service_route_overrides)
    }

    /// Rebuilds the bridge's `service_upstreams` table and secondary sidecars from
    /// `cfg.service_route_overrides`. Caller MUST hold `route_op_lock` (or be in shutdown/init).
    pub(super) async fn apply_service_route_overrides_locked(
        &self,
        cfg: &agent_ai_proxy_core::AppConfig,
    ) -> Result<()> {
        let is_paused = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .bridge_paused;
        if is_paused || cfg.service_route_overrides.is_empty() {
            self.bridge.clear_service_upstreams();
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
        // Reuse one secondary sidecar if two service groups point to the same Xray/AWG profile.
        let mut profile_to_socks: HashMap<String, u16> = HashMap::new();

        for (&group, profile_id) in &cfg.service_route_overrides {
            // If override equals main active profile, no secondary upstream/sidecar needed.
            if main_active_id.as_deref() == Some(profile_id.as_str()) {
                continue;
            }
            let Some(profile) = cfg.profiles.iter().find(|p| p.id == *profile_id) else {
                continue;
            };
            match &profile.kind {
                ProfileKind::Direct => {
                    next_upstreams.insert(group, UpstreamTarget::Direct);
                }
                ProfileKind::SmartDnsOnly => {
                    next_upstreams.insert(
                        group,
                        UpstreamTarget::SmartDnsDirect {
                            resolved_ips: Vec::new(),
                        },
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
                        continue;
                    }
                    if self.is_test {
                        continue;
                    }
                    if next_sidecars.len() >= MAX_SECONDARY_SIDECARS {
                        self.logger.push(
                            LogLevel::Warn,
                            "Routing",
                            format!(
                                "Reached max {MAX_SECONDARY_SIDECARS} secondary tunnel sidecars; skipping extra override for `{group:?}`"
                            ),
                        );
                        continue;
                    }
                    let Some(raw_uri) = self.secrets.get(raw_uri_secret_ref)? else {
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
                        }
                        Ok(Err(err)) => {
                            self.logger.push(
                                LogLevel::Warn,
                                "Routing",
                                format!(
                                    "Failed to start secondary Xray for {group:?}: {}",
                                    redact_secrets(&err.to_string())
                                ),
                            );
                        }
                        Err(err) => {
                            self.logger.push(
                                LogLevel::Warn,
                                "Routing",
                                format!("Secondary Xray task failed for {group:?}: {err}"),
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
                        continue;
                    }
                    if self.is_test || next_sidecars.len() >= MAX_SECONDARY_SIDECARS {
                        continue;
                    }
                    let Some(raw_cfg) = self.secrets.get(raw_config_secret_ref)? else {
                        continue;
                    };
                    let ImportedAmneziaPayload::AmneziaWg(parsed) =
                        parse_amnezia_or_wireguard(&raw_cfg)?
                    else {
                        continue;
                    };
                    let wp_bin = self.ensure_sidecar_ready(SidecarKind::Wireproxy).await?;
                    let logger = Arc::clone(&self.logger);
                    if let Ok(Ok(sup)) = tokio::task::spawn_blocking(move || {
                        XraySupervisor::start_wireproxy(
                            &wp_bin,
                            |port| parsed.to_wireproxy_ini(port),
                            false,
                            Some(logger),
                        )
                    })
                    .await
                    {
                        let socks_port = sup.socks_port();
                        profile_to_socks.insert(profile_id.clone(), socks_port);
                        next_upstreams.insert(group, UpstreamTarget::Xray { socks_port });
                        next_sidecars.insert(group, sup);
                    }
                }
                ProfileKind::PublicPool => {}
            }
        }

        // Swap bridge overrides FIRST, then stop previous secondary sidecars off async runtime.
        if next_upstreams.is_empty() {
            self.bridge.clear_service_upstreams();
        } else {
            self.bridge.set_service_upstreams(next_upstreams);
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
