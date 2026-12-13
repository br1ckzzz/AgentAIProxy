use std::sync::Arc;
use std::time::Duration;

use agent_ai_proxy_app_manager::external_proxies::discover_external_proxies;
use agent_ai_proxy_core::{
    LogLevel, ProfileKind, ProfileSubscription, ProxyProfile, SocksVersion, redact_secrets,
};
use agent_ai_proxy_net_engine::amnezia::{
    ImportedAmneziaPayload, ParsedAmneziaWg, parse_amnezia_or_wireguard,
};
use agent_ai_proxy_net_engine::finder::parse_user_proxy_input;
use agent_ai_proxy_net_engine::probe::probe_tcp_endpoint;
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use agent_ai_proxy_net_engine::xray_uri::parse_share_uri;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::{DesktopError, Result};

use super::helpers::*;
use super::types::*;
use super::*;

impl AppCoordinator {
    pub fn list_profiles(&self) -> Vec<ProxyProfileView> {
        let cfg = self.snapshot_config();
        let active_id = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .effective_active_profile_id
            .clone();
        cfg.profiles
            .iter()
            .map(|p| profile_to_view(p, active_id.as_deref() == Some(p.id.as_str())))
            .collect()
    }

    pub async fn import_uri(&self, uri: &str) -> Result<String> {
        let trimmed = uri.trim();
        let profile = self.build_profile_from_uri(trimmed, None)?;
        let id = profile.id.clone();
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.profiles.push(profile);
            cfg.clone()
        };
        self.persist_config(&updated)?;
        self.emit_route_state();
        self.logger.push(
            LogLevel::Info,
            "Profiles",
            format!("Imported profile `{id}` ({})", redact_secrets(trimmed)),
        );
        Ok(id)
    }

    pub(super) fn build_profile_from_uri(
        &self,
        trimmed: &str,
        subscription_id: Option<&str>,
    ) -> Result<ProxyProfile> {
        if trimmed.is_empty() {
            return Err(DesktopError::InvalidInput(
                "profile URI must not be empty".to_string(),
            ));
        }

        let lower = trimmed.to_ascii_lowercase();
        let sub_id = subscription_id.map(str::to_string);
        let profile = if lower.starts_with("vpn://")
            || lower.starts_with("amneziawg://")
            || lower.starts_with("awg://")
            || lower.starts_with("wireguard://")
            || lower.starts_with("wg://")
            || (trimmed.contains("[Interface]") && trimmed.contains("[Peer]"))
        {
            match parse_amnezia_or_wireguard(trimmed)? {
                ImportedAmneziaPayload::XrayUri(uri) => {
                    self.build_xray_profile_from_uri(&uri, sub_id)?
                }
                ImportedAmneziaPayload::AmneziaWg(awg) => {
                    self.build_amneziawg_profile(*awg, sub_id)?
                }
            }
        } else if lower.starts_with("vless://")
            || lower.starts_with("vmess://")
            || lower.starts_with("trojan://")
            || lower.starts_with("ss://")
        {
            self.build_xray_profile_from_uri(trimmed, sub_id)?
        } else {
            let (without_frag, remark) = if trimmed.contains("://") {
                match trimmed.split_once('#') {
                    Some((head, frag)) => {
                        let dec = percent_decode_simple(frag);
                        let r = if dec.trim().is_empty() {
                            None
                        } else {
                            Some(dec)
                        };
                        (head.trim(), r)
                    }
                    None => (trimmed, None),
                }
            } else {
                // In schemeless `ip:port:user:pass`, `#` can appear inside the password;
                // only treat ` #label` (preceded by whitespace) as an optional remark.
                match trimmed.split_once(" #") {
                    Some((head, frag)) => {
                        let dec = percent_decode_simple(frag);
                        let r = if dec.trim().is_empty() {
                            None
                        } else {
                            Some(dec)
                        };
                        (head.trim(), r)
                    }
                    None => (trimmed, None),
                }
            };

            let (upstream, host, port, proto) = parse_user_proxy_input(without_frag)?;
            let id = generate_profile_id(&proto, remark.as_deref().unwrap_or(&host));
            let name =
                remark.unwrap_or_else(|| format!("{} {}:{}", proto.to_uppercase(), host, port));

            let secret_ref = match extract_upstream_credentials(&upstream) {
                Some(creds) => {
                    let key = format!("profile:{id}:creds");
                    let raw = format!("{}:{}", creds.username, creds.password);
                    self.secrets.put(&key, &raw)?;
                    Some(key)
                }
                None => None,
            };

            let kind = match proto.as_str() {
                "http" => ProfileKind::Http {
                    host,
                    port,
                    tls: false,
                    secret_ref,
                },
                "https" => ProfileKind::Http {
                    host,
                    port,
                    tls: true,
                    secret_ref,
                },
                "socks4" => ProfileKind::Socks {
                    version: SocksVersion::V4,
                    host,
                    port,
                    secret_ref,
                },
                "socks4a" => ProfileKind::Socks {
                    version: SocksVersion::V4a,
                    host,
                    port,
                    secret_ref,
                },
                "socks5" => ProfileKind::Socks {
                    version: SocksVersion::V5,
                    host,
                    port,
                    secret_ref,
                },
                "socks5h" => ProfileKind::Socks {
                    version: SocksVersion::V5h,
                    host,
                    port,
                    secret_ref,
                },
                "socks5s" => ProfileKind::Socks {
                    version: SocksVersion::V5s,
                    host,
                    port,
                    secret_ref,
                },
                other => {
                    return Err(DesktopError::InvalidInput(format!(
                        "unsupported proxy protocol `{other}`"
                    )));
                }
            };

            ProxyProfile {
                id,
                name,
                kind,
                enabled: true,
                last_latency_ms: None,
                last_country: None,
                subscription_id: sub_id,
            }
        };

        Ok(profile)
    }

    fn build_xray_profile_from_uri(
        &self,
        raw_uri: &str,
        sub_id: Option<String>,
    ) -> Result<ProxyProfile> {
        let parsed = parse_share_uri(raw_uri)?;
        let summary = parsed.summary();
        let id = generate_profile_id("xray", summary.remark.as_deref().unwrap_or(&summary.host));
        let secret_key = format!("profile:{id}:uri");
        self.secrets.put(&secret_key, raw_uri)?;
        let name = summary
            .remark
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{:?} {}:{}", parsed.protocol, summary.host, summary.port));

        Ok(ProxyProfile {
            id,
            name,
            kind: ProfileKind::Xray {
                protocol: parsed.protocol,
                raw_uri_secret_ref: secret_key,
                summary,
            },
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: sub_id,
        })
    }

    fn build_amneziawg_profile(
        &self,
        parsed: ParsedAmneziaWg,
        sub_id: Option<String>,
    ) -> Result<ProxyProfile> {
        let summary = parsed.summary();
        let id = generate_profile_id("awg", summary.remark.as_deref().unwrap_or(&summary.host));
        let secret_key = format!("profile:{id}:awg");
        let normalized_ini = parsed.to_normalized_ini();
        self.secrets.put(&secret_key, &normalized_ini)?;
        let proto_tag = if summary.obfuscated {
            "AmneziaWG"
        } else {
            "WireGuard"
        };
        let name = summary
            .remark
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("{proto_tag} {}:{}", summary.host, summary.port));

        Ok(ProxyProfile {
            id,
            name,
            kind: ProfileKind::AmneziaWg {
                raw_config_secret_ref: secret_key,
                summary,
            },
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: sub_id,
        })
    }

    pub async fn scan_external_vpn_proxies(&self) -> Result<ExternalProxyScanResult> {
        if self.is_test {
            return Ok(ExternalProxyScanResult {
                discovered: Vec::new(),
                added_count: 0,
                updated_count: 0,
                profiles: self.list_profiles(),
            });
        }

        let mut excluded_ports = vec![self.bridge.bound_port()];
        if let Some(socks_p) = self.bridge.socks_port() {
            excluded_ports.push(socks_p);
        }
        if let Ok(guard) = self.xray_slot.lock()
            && let Some(sup) = guard.as_ref()
        {
            excluded_ports.push(sup.socks_port());
        }
        let excluded_pids = vec![std::process::id()];

        let discovered = tokio::task::spawn_blocking(move || {
            discover_external_proxies(&excluded_ports, &excluded_pids)
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("external proxy scan failed: {e}")))?;

        let mut added_count = 0usize;
        let mut updated_count = 0usize;
        let updated_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            for item in &discovered {
                let id = format!("ext-{}-{}", item.client_id, item.port);
                let kind = if item.protocol == "socks5" {
                    ProfileKind::Socks {
                        version: SocksVersion::V5h,
                        host: item.host.clone(),
                        port: item.port,
                        secret_ref: None,
                    }
                } else {
                    ProfileKind::Http {
                        host: item.host.clone(),
                        port: item.port,
                        tls: false,
                        secret_ref: None,
                    }
                };
                if let Some(existing) = cfg.profiles.iter_mut().find(|p| p.id == id) {
                    if existing.name != item.display_name
                        || existing.kind != kind
                        || !existing.enabled
                    {
                        existing.name = item.display_name.clone();
                        existing.kind = kind;
                        existing.enabled = true;
                        updated_count += 1;
                    }
                } else {
                    cfg.profiles.push(ProxyProfile {
                        id,
                        name: item.display_name.clone(),
                        kind,
                        enabled: true,
                        last_latency_ms: None,
                        last_country: None,
                        subscription_id: None,
                    });
                    added_count += 1;
                }
            }
            if added_count > 0 || updated_count > 0 {
                Some(cfg.clone())
            } else {
                None
            }
        };

        if let Some(cfg) = updated_cfg {
            self.persist_config(&cfg)?;
            self.emit_route_state();
        }
        self.logger.push(
            LogLevel::Info,
            "Profiles",
            format!(
                "External VPN client scan found {} listener(s) (+{} added, {} updated)",
                discovered.len(),
                added_count,
                updated_count
            ),
        );

        Ok(ExternalProxyScanResult {
            discovered,
            added_count,
            updated_count,
            profiles: self.list_profiles(),
        })
    }

    pub async fn save_profile(&self, input: SaveProfileInput) -> Result<ProxyProfileView> {
        let name = input.name.trim();
        if name.is_empty() {
            return Err(DesktopError::InvalidInput(
                "profile name must not be empty".to_string(),
            ));
        }

        let proto = input.protocol.trim().to_ascii_lowercase();
        let enabled = input.enabled.unwrap_or(true);
        let existing_profile = input.id.as_deref().and_then(|id| {
            self.config
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .profiles
                .iter()
                .find(|p| p.id == id)
                .cloned()
        });

        let id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| generate_profile_id(&proto, name));

        if matches!(id.as_str(), "public-pool" | "smart-dns-only" | "direct") {
            return Err(DesktopError::InvalidInput(format!(
                "built-in profile `{id}` cannot be overwritten"
            )));
        }

        let kind = match proto.as_str() {
            "direct" => ProfileKind::Direct,
            "smart_dns_only" | "smart_dns" => ProfileKind::SmartDnsOnly,
            "public_pool" => ProfileKind::PublicPool,
            "vless" | "vmess" | "trojan" | "ss" | "shadowsocks" | "xray" => {
                if let Some(raw_uri) = input
                    .raw_uri
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let parsed = parse_share_uri(raw_uri)?;
                    let summary = parsed.summary();
                    let secret_key = format!("profile:{id}:uri");
                    self.secrets.put(&secret_key, raw_uri)?;
                    ProfileKind::Xray {
                        protocol: parsed.protocol,
                        raw_uri_secret_ref: secret_key,
                        summary,
                    }
                } else if let Some(ProfileKind::Xray {
                    protocol,
                    raw_uri_secret_ref,
                    mut summary,
                }) = existing_profile.as_ref().map(|p| p.kind.clone())
                {
                    if let Some(h) = input
                        .host
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        summary.host = h.to_string();
                    }
                    if let Some(p) = input.port.filter(|&p| p > 0) {
                        summary.port = p;
                    }
                    summary.remark = Some(name.to_string());
                    ProfileKind::Xray {
                        protocol,
                        raw_uri_secret_ref,
                        summary,
                    }
                } else {
                    return Err(DesktopError::InvalidInput(
                        "Xray profile requires `raw_uri`".to_string(),
                    ));
                }
            }
            "amneziawg" | "awg" | "wireguard" | "wg" => {
                if let Some(raw_cfg) = input
                    .raw_uri
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    match parse_amnezia_or_wireguard(raw_cfg)? {
                        ImportedAmneziaPayload::AmneziaWg(parsed) => {
                            let summary = parsed.summary();
                            let secret_key = format!("profile:{id}:awg");
                            self.secrets.put(&secret_key, &parsed.to_normalized_ini())?;
                            ProfileKind::AmneziaWg {
                                raw_config_secret_ref: secret_key,
                                summary,
                            }
                        }
                        ImportedAmneziaPayload::XrayUri(uri) => {
                            let parsed = parse_share_uri(&uri)?;
                            let summary = parsed.summary();
                            let secret_key = format!("profile:{id}:uri");
                            self.secrets.put(&secret_key, &uri)?;
                            ProfileKind::Xray {
                                protocol: parsed.protocol,
                                raw_uri_secret_ref: secret_key,
                                summary,
                            }
                        }
                    }
                } else if let Some(ProfileKind::AmneziaWg {
                    raw_config_secret_ref,
                    mut summary,
                }) = existing_profile.as_ref().map(|p| p.kind.clone())
                {
                    if let Some(h) = input
                        .host
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        summary.host = h.to_string();
                    }
                    if let Some(p) = input.port.filter(|&p| p > 0) {
                        summary.port = p;
                    }
                    summary.remark = Some(name.to_string());
                    ProfileKind::AmneziaWg {
                        raw_config_secret_ref,
                        summary,
                    }
                } else {
                    return Err(DesktopError::InvalidInput(
                        "AmneziaWG profile requires vpn:// link, amneziawg:// URI, or WireGuard .conf config"
                            .to_string(),
                    ));
                }
            }
            "http" | "https" => {
                let host = require_non_empty_host(input.host.as_deref())?;
                let port = require_port(input.port)?;
                let existing_ref = match existing_profile.as_ref().map(|p| &p.kind) {
                    Some(ProfileKind::Http { secret_ref, .. }) => secret_ref.clone(),
                    _ => None,
                };
                let secret_ref = self.update_profile_credentials(
                    &id,
                    input.username.as_deref(),
                    input.password.as_deref(),
                    existing_ref,
                )?;
                ProfileKind::Http {
                    host,
                    port,
                    tls: proto == "https",
                    secret_ref,
                }
            }
            "socks4" | "socks4a" | "socks5" | "socks5h" | "socks5s" => {
                let host = require_non_empty_host(input.host.as_deref())?;
                let port = require_port(input.port)?;
                let version = match proto.as_str() {
                    "socks4" => SocksVersion::V4,
                    "socks4a" => SocksVersion::V4a,
                    "socks5" => SocksVersion::V5,
                    "socks5h" => SocksVersion::V5h,
                    _ => SocksVersion::V5s,
                };
                let existing_ref = match existing_profile.as_ref().map(|p| &p.kind) {
                    Some(ProfileKind::Socks { secret_ref, .. }) => secret_ref.clone(),
                    _ => None,
                };
                let secret_ref = self.update_profile_credentials(
                    &id,
                    input.username.as_deref(),
                    input.password.as_deref(),
                    existing_ref,
                )?;
                ProfileKind::Socks {
                    version,
                    host,
                    port,
                    secret_ref,
                }
            }
            other => {
                return Err(DesktopError::InvalidInput(format!(
                    "unsupported profile protocol `{other}`"
                )));
            }
        };

        let profile = ProxyProfile {
            id: id.clone(),
            name: name.to_string(),
            kind,
            enabled,
            last_latency_ms: existing_profile.as_ref().and_then(|p| p.last_latency_ms),
            last_country: existing_profile
                .as_ref()
                .and_then(|p| p.last_country.clone()),
            subscription_id: existing_profile
                .as_ref()
                .and_then(|p| p.subscription_id.clone()),
        };

        let updated_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(slot) = cfg.profiles.iter_mut().find(|p| p.id == id) {
                *slot = profile.clone();
            } else {
                cfg.profiles.push(profile.clone());
            }
            cfg.clone()
        };
        self.persist_config(&updated_cfg)?;
        self.emit_route_state();
        let is_active = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .effective_active_profile_id
            .as_deref()
            == Some(id.as_str());

        Ok(profile_to_view(&profile, is_active))
    }

    pub async fn delete_profile(&self, profile_id: &str) -> Result<bool> {
        let _route_guard = self.route_op_lock.lock().await;
        let target = profile_id.trim();
        if matches!(target, "public-pool" | "smart-dns-only" | "direct") {
            return Err(DesktopError::InvalidInput(format!(
                "built-in profile `{target}` cannot be deleted"
            )));
        }

        let was_effective_active = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .effective_active_profile_id
            .as_deref()
            == Some(target);

        let (removed_profile, updated_cfg, was_active) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let idx = cfg.profiles.iter().position(|p| p.id == target);
            let Some(i) = idx else {
                return Ok(false);
            };
            let removed = cfg.profiles.remove(i);
            let was_config_active = cfg.active_profile_id.as_deref() == Some(target);
            if was_config_active {
                cfg.active_profile_id = Some("direct".to_string());
                cfg.route_pinned = false;
            }
            (
                removed,
                cfg.clone(),
                was_config_active || was_effective_active,
            )
        };

        if let Some(secret_ref) = profile_secret_ref(&removed_profile.kind) {
            let _ = self.secrets.delete(secret_ref);
        }
        self.persist_config(&updated_cfg)?;

        if was_active {
            self.stop_xray_sidecar().await;
            self.bridge.swap_upstream(UpstreamTarget::Direct);
            self.bridge.swap_dpi(updated_cfg.dpi_strategy.clone());
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.effective_active_profile_id = fallback_direct_id(&updated_cfg);
                flags.target_label = "direct".to_string();
                flags.exit_ip = None;
                flags.exit_country = None;
                flags.last_latency_ms = None;
            }
            self.sync_kill_switch_trip_from_state();
            self.emit_route_state();
        } else {
            self.emit_route_state();
        }
        Ok(true)
    }

    pub fn list_subscriptions(&self) -> Vec<SubscriptionView> {
        let cfg = self.snapshot_config();
        cfg.subscriptions
            .iter()
            .map(|sub| self.subscription_to_view(sub))
            .collect()
    }

    pub(super) fn subscription_to_view(&self, sub: &ProfileSubscription) -> SubscriptionView {
        let url_preview = self
            .secrets
            .get(&sub.url_secret_ref)
            .ok()
            .flatten()
            .map(|raw| redact_secrets(&raw))
            .unwrap_or_else(|| "[encrypted]".to_string());
        SubscriptionView {
            id: sub.id.clone(),
            name: sub.name.clone(),
            url_preview,
            enabled: sub.enabled,
            last_updated_unix: sub.last_updated_unix,
            last_node_count: sub.last_node_count,
            last_error: sub.last_error.clone(),
        }
    }

    pub(super) fn validate_subscription_url(&self, raw: &str) -> Result<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DesktopError::InvalidInput(
                "subscription URL must not be empty".to_string(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        let allowed_test_http = self.is_test
            && (lower.starts_with("http://127.0.0.1:")
                || lower.starts_with("http://127.0.0.1/")
                || lower.starts_with("http://localhost:")
                || lower.starts_with("http://localhost/"));
        if !lower.starts_with("https://") && !allowed_test_http {
            return Err(DesktopError::InvalidInput(
                "subscription URL must use https://".to_string(),
            ));
        }
        Ok(trimmed.to_string())
    }

    pub async fn add_subscription(
        &self,
        name: &str,
        url: &str,
    ) -> Result<SubscriptionRefreshResult> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            return Err(DesktopError::InvalidInput(
                "subscription name must not be empty".to_string(),
            ));
        }
        let validated_url = self.validate_subscription_url(url)?;
        let id = generate_profile_id("sub", clean_name);
        let url_secret_ref = format!("sub:{id}:url");
        self.secrets.put(&url_secret_ref, &validated_url)?;

        let sub = ProfileSubscription {
            id: id.clone(),
            name: clean_name.to_string(),
            url_secret_ref,
            enabled: true,
            last_updated_unix: None,
            last_node_count: 0,
            last_error: None,
        };
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.subscriptions.push(sub);
            cfg.clone()
        };
        self.persist_config(&updated)?;

        match self.refresh_subscription(&id).await {
            Ok(res) => Ok(res),
            Err(err) => {
                // Clean up freshly created subscription if initial fetch failed before importing anything.
                let _ = self.delete_subscription(&id, true).await;
                Err(err)
            }
        }
    }

    pub async fn refresh_subscription(
        &self,
        subscription_id: &str,
    ) -> Result<SubscriptionRefreshResult> {
        let sub_id = subscription_id.trim();
        let sub = self
            .snapshot_config()
            .subscriptions
            .into_iter()
            .find(|s| s.id == sub_id)
            .ok_or_else(|| DesktopError::NotFound(format!("subscription `{sub_id}` not found")))?;

        let raw_url = self
            .secrets
            .get(&sub.url_secret_ref)?
            .ok_or_else(|| DesktopError::NotFound("subscription URL secret missing".to_string()))?;
        let validated_url = self.validate_subscription_url(&raw_url)?;
        let now_unix = unix_millis_u64() / 1000;

        let body = match self.fetch_subscription_body(&validated_url).await {
            Ok(text) => text,
            Err(err) => {
                let redacted = redact_secrets(&err.to_string());
                let updated = {
                    let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                    if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                        slot.last_updated_unix = Some(now_unix);
                        slot.last_error = Some(redacted.clone());
                    }
                    cfg.clone()
                };
                let _ = self.persist_config(&updated);
                return Err(err);
            }
        };

        let _route_guard = self.route_op_lock.lock().await;
        let lines = parse_subscription_uris(&body);
        let mut new_profiles = Vec::new();
        let mut skipped_count = 0usize;
        for line in lines {
            if new_profiles.len() >= MAX_SUBSCRIPTION_NODES {
                skipped_count += 1;
                continue;
            }
            match self.build_profile_from_uri(&line, Some(sub_id)) {
                Ok(p) => new_profiles.push(p),
                Err(_) => skipped_count += 1,
            }
        }

        if new_profiles.is_empty() {
            let msg = "subscription returned zero supported proxy URIs".to_string();
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                    slot.last_updated_unix = Some(now_unix);
                    slot.last_error = Some(msg.clone());
                }
                cfg.clone()
            };
            let _ = self.persist_config(&updated);
            return Err(DesktopError::InvalidInput(msg));
        }

        let imported_count = new_profiles.len();
        let mut removed_profiles = Vec::new();
        let (updated_sub, updated_cfg, reset_active_to_direct) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let mut kept = Vec::with_capacity(cfg.profiles.len());
            for p in cfg.profiles.drain(..) {
                if p.subscription_id.as_deref() == Some(sub_id) {
                    removed_profiles.push(p);
                } else {
                    kept.push(p);
                }
            }
            cfg.profiles = kept;
            cfg.profiles.extend(new_profiles);

            let reset_active = cfg.active_profile_id.as_deref().is_some_and(|aid| {
                !matches!(aid, "public-pool" | "smart-dns-only" | "direct")
                    && removed_profiles.iter().any(|r| r.id == aid)
            });
            if reset_active {
                cfg.active_profile_id = Some("direct".to_string());
                cfg.route_pinned = false;
            }

            let mut sub_out = None;
            if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                slot.last_updated_unix = Some(now_unix);
                slot.last_node_count = imported_count;
                slot.last_error = None;
                sub_out = Some(slot.clone());
            }
            (sub_out.unwrap_or(sub), cfg.clone(), reset_active)
        };

        for old in &removed_profiles {
            if let Some(sref) = profile_secret_ref(&old.kind) {
                let _ = self.secrets.delete(sref);
            }
        }
        self.persist_config(&updated_cfg)?;

        if reset_active_to_direct {
            self.stop_xray_sidecar().await;
            self.bridge.swap_upstream(UpstreamTarget::Direct);
            self.bridge.swap_dpi(updated_cfg.dpi_strategy.clone());
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.effective_active_profile_id = fallback_direct_id(&updated_cfg);
                flags.target_label = "direct".to_string();
                flags.exit_ip = None;
                flags.exit_country = None;
                flags.last_latency_ms = None;
            }
            self.sync_kill_switch_trip_from_state();
        }
        self.emit_route_state();
        self.logger.push(
            LogLevel::Info,
            "Profiles",
            format!(
                "Refreshed subscription `{}` ({imported_count} nodes imported, {skipped_count} skipped)",
                updated_sub.name
            ),
        );

        Ok(SubscriptionRefreshResult {
            subscription: self.subscription_to_view(&updated_sub),
            imported_count,
            skipped_count,
        })
    }

    pub async fn delete_subscription(
        &self,
        subscription_id: &str,
        remove_profiles: bool,
    ) -> Result<bool> {
        let _route_guard = self.route_op_lock.lock().await;
        let sub_id = subscription_id.trim();
        let mut removed_profiles = Vec::new();
        let (removed_sub, updated_cfg, reset_active_to_direct) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            let Some(pos) = cfg.subscriptions.iter().position(|s| s.id == sub_id) else {
                return Ok(false);
            };
            let sub = cfg.subscriptions.remove(pos);
            let mut reset_active = false;
            if remove_profiles {
                let prev_active_id = cfg.active_profile_id.clone();
                let mut kept = Vec::with_capacity(cfg.profiles.len());
                for p in cfg.profiles.drain(..) {
                    if p.subscription_id.as_deref() == Some(sub_id) {
                        if prev_active_id.as_deref() == Some(p.id.as_str()) {
                            reset_active = true;
                        }
                        removed_profiles.push(p);
                    } else {
                        kept.push(p);
                    }
                }
                cfg.profiles = kept;
                if reset_active {
                    cfg.active_profile_id = Some("direct".to_string());
                    cfg.route_pinned = false;
                }
            } else {
                for p in &mut cfg.profiles {
                    if p.subscription_id.as_deref() == Some(sub_id) {
                        p.subscription_id = None;
                    }
                }
            }
            (sub, cfg.clone(), reset_active)
        };

        let _ = self.secrets.delete(&removed_sub.url_secret_ref);
        for old in &removed_profiles {
            if let Some(sref) = profile_secret_ref(&old.kind) {
                let _ = self.secrets.delete(sref);
            }
        }
        self.persist_config(&updated_cfg)?;

        if reset_active_to_direct {
            self.stop_xray_sidecar().await;
            self.bridge.swap_upstream(UpstreamTarget::Direct);
            self.bridge.swap_dpi(updated_cfg.dpi_strategy.clone());
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.effective_active_profile_id = fallback_direct_id(&updated_cfg);
                flags.target_label = "direct".to_string();
                flags.exit_ip = None;
                flags.exit_country = None;
                flags.last_latency_ms = None;
            }
            self.sync_kill_switch_trip_from_state();
        }
        self.emit_route_state();
        Ok(true)
    }

    pub(super) async fn fetch_subscription_body(&self, url: &str) -> Result<String> {
        let build_client =
            |proxy_port: Option<u16>| -> std::result::Result<reqwest::Client, reqwest::Error> {
                let mut builder = reqwest::Client::builder()
                    .timeout(SUBSCRIPTION_FETCH_TIMEOUT)
                    .redirect(reqwest::redirect::Policy::limited(5))
                    .user_agent(concat!("AgentAIProxy/", env!("CARGO_PKG_VERSION")));
                if let Some(port) = proxy_port
                    && let Ok(proxy) = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
                {
                    builder = builder.proxy(proxy);
                }
                builder.build()
            };

        let direct_client = build_client(None)
            .map_err(|e| DesktopError::InvalidInput(format!("HTTP client init failed: {e}")))?;
        let resp = match direct_client.get(url).send().await {
            Ok(r) if r.status().is_success() => r,
            direct_res => {
                if self.is_test {
                    match direct_res {
                        Ok(r) => {
                            return Err(DesktopError::InvalidInput(format!(
                                "subscription HTTP {}",
                                r.status()
                            )));
                        }
                        Err(e) => {
                            return Err(DesktopError::InvalidInput(format!(
                                "subscription fetch failed: {e}"
                            )));
                        }
                    }
                }
                let proxied = build_client(Some(self.bridge.bound_port()))
                    .map_err(|e| DesktopError::InvalidInput(format!("proxy client error: {e}")))?;
                let r2 = proxied.get(url).send().await.map_err(|e| {
                    DesktopError::InvalidInput(format!("subscription fetch failed: {e}"))
                })?;
                if !r2.status().is_success() {
                    return Err(DesktopError::InvalidInput(format!(
                        "subscription HTTP {}",
                        r2.status()
                    )));
                }
                r2
            }
        };

        let bytes = resp
            .bytes()
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("failed reading subscription: {e}")))?;
        if bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(DesktopError::InvalidInput(format!(
                "subscription exceeds {} bytes limit",
                MAX_SUBSCRIPTION_BYTES
            )));
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    pub async fn ping_all_profiles(&self) -> Result<Vec<ProfilePingResult>> {
        let cfg = self.snapshot_config();
        let mut results = Vec::new();
        let mut targets: Vec<(String, String, u16)> = Vec::new();
        for p in cfg.profiles.iter().filter(|p| p.enabled) {
            if matches!(p.kind, ProfileKind::AmneziaWg { .. }) {
                results.push(ProfilePingResult {
                    profile_id: p.id.clone(),
                    ok: true,
                    latency_ms: p.last_latency_ms,
                    detail: "UDP (AmneziaWG — проверяется при подключении)".to_string(),
                });
                continue;
            }
            if let Some((host, port)) = profile_remote_endpoint(&p.kind) {
                targets.push((p.id.clone(), host, port));
            }
        }

        let sem = Arc::new(Semaphore::new(12));
        let mut join_set = JoinSet::new();
        let is_test = self.is_test;

        for (id, host, port) in targets {
            let permit_sem = Arc::clone(&sem);
            join_set.spawn(async move {
                let _permit = permit_sem.acquire_owned().await;
                if is_test && !is_loopback_host(&host) {
                    return ProfilePingResult {
                        profile_id: id,
                        ok: false,
                        latency_ms: None,
                        detail: "Offline test mode".to_string(),
                    };
                }
                match probe_tcp_endpoint(&host, port, Duration::from_millis(2500)).await {
                    Ok(ms) => ProfilePingResult {
                        profile_id: id,
                        ok: true,
                        latency_ms: Some(ms),
                        detail: format!("{ms} мс"),
                    },
                    Err(err) => ProfilePingResult {
                        profile_id: id,
                        ok: false,
                        latency_ms: None,
                        detail: err,
                    },
                }
            });
        }

        while let Some(joined) = join_set.join_next().await {
            if let Ok(item) = joined {
                results.push(item);
            }
        }

        let updated_cfg = {
            let mut c = self.config.write().unwrap_or_else(|p| p.into_inner());
            for item in &results {
                if let Some(p) = c.profiles.iter_mut().find(|p| p.id == item.profile_id) {
                    p.last_latency_ms = item.latency_ms;
                }
            }
            c.clone()
        };
        self.persist_config(&updated_cfg)?;
        self.emit_route_state();
        Ok(results)
    }

    // -------------------------------------------------------------------------
    // Antigravity Accounts & Quotas
    // -------------------------------------------------------------------------

    pub(super) fn update_profile_credentials(
        &self,
        profile_id: &str,
        username: Option<&str>,
        password: Option<&str>,
        existing_ref: Option<String>,
    ) -> Result<Option<String>> {
        let user = username.map(str::trim).unwrap_or("");
        let pass = password.map(str::trim).unwrap_or("");
        if user.is_empty() && pass.is_empty() {
            return Ok(existing_ref);
        }
        let key = format!("profile:{profile_id}:creds");
        self.secrets.put(&key, &format!("{user}:{pass}"))?;
        Ok(Some(key))
    }
}
