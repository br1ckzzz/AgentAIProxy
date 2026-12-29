//! 5-stage Deep Strategy Sweep (`run_deep_strategy_sweep`) and atomic application
//! (`apply_deep_sweep_result`) supporting single-route and hybrid split-tunneling compositions.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use agent_ai_proxy_app_manager::{AppEntry, AppFamily};
use agent_ai_proxy_core::{
    AiServiceGroup, AppConfig, DnsServerConfig, DpiStrategy, LogLevel, ProfileKind, ProxyProfile,
    redact_secrets,
};
use agent_ai_proxy_net_engine::amnezia::{ImportedAmneziaPayload, parse_amnezia_or_wireguard};
use agent_ai_proxy_net_engine::autoroute::{
    DeepSweepCandidate, DeepSweepMode, DeepSweepProgress, DeepSweepRecommendation, DeepSweepResult,
    DeepSweepStepResult, DeepSweepStepStatus, compose_deep_sweep_recommendation,
};
use agent_ai_proxy_net_engine::bridge::{
    AsyncDnsCandidateResolver, AsyncDomainLookup, LocalProxyBridge, ServerPinnedDnsLookup,
};
use agent_ai_proxy_net_engine::finder::{
    TunnelCache, TunnelFinder, default_public_proxy_sources, parse_proxy_uri_to_upstream,
};
use agent_ai_proxy_net_engine::probe::{
    ProbeGeoMode, attest_smart_dns_proxy_ips, probe_routing_config, probe_tcp_endpoint,
    smart_dns_attestation_hosts, verify_service_via_proxy_with_mode,
};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use agent_ai_proxy_net_engine::xray_uri::parse_share_uri;
use tokio::task::JoinSet;

use crate::{DesktopError, Result};

use super::AppCoordinator;
use super::helpers::{
    build_socks_upstream, format_warp_transport_label, format_warp_transport_name,
    load_secret_credentials, profile_remote_endpoint,
};
use super::service_routes::{ordered_smart_dns_servers, representative_service_for_group};
use super::types::{EVENT_DEEP_SWEEP_PROGRESS, RouteStateSnapshot};

const SWEEP_PERSONAL_TIMEOUT: Duration = Duration::from_millis(3500);
const SWEEP_WARP_TIMEOUT: Duration = Duration::from_millis(3500);
const SWEEP_DNS_RESOLVE_TIMEOUT: Duration = Duration::from_millis(2200);
const SWEEP_SMART_DNS_PROBE_TIMEOUT: Duration = Duration::from_millis(3000);
const SWEEP_PUBLIC_PROBE_TIMEOUT: Duration = Duration::from_millis(3500);

fn installed_target_groups(apps: &[AppEntry]) -> Vec<AiServiceGroup> {
    let mut groups = Vec::new();
    let mut push_unique = |g: AiServiceGroup| {
        if !groups.contains(&g) {
            groups.push(g);
        }
    };
    for app in apps {
        if !app.installed {
            continue;
        }
        match app.family {
            AppFamily::Antigravity | AppFamily::Gemini => push_unique(AiServiceGroup::Google),
            AppFamily::Codex => push_unique(AiServiceGroup::OpenAi),
            AppFamily::Claude => push_unique(AiServiceGroup::Anthropic),
            AppFamily::Cursor => push_unique(AiServiceGroup::Cursor),
            _ => {}
        }
    }
    if groups.is_empty() {
        vec![AiServiceGroup::Google, AiServiceGroup::OpenAi]
    } else {
        groups
    }
}

fn initial_sweep_steps() -> Vec<DeepSweepStepResult> {
    vec![
        DeepSweepStepResult {
            id: "private_profiles".to_string(),
            title: "Личные узлы".to_string(),
            status: DeepSweepStepStatus::Pending,
            detail: "Проверка ваших профилей VLESS / AWG / прокси".to_string(),
            unblocked_groups: Vec::new(),
        },
        DeepSweepStepResult {
            id: "warp_masque".to_string(),
            title: "Встроенный WARP MASQUE".to_string(),
            status: DeepSweepStepStatus::Pending,
            detail: "HTTP/3 Post-Quantum туннель без регистрации".to_string(),
            unblocked_groups: Vec::new(),
        },
        DeepSweepStepResult {
            id: "smart_dns_dpi".to_string(),
            title: "Smart DNS × DPI".to_string(),
            status: DeepSweepStepStatus::Pending,
            detail: "Перебор встроенных Smart DNS и стратегий DPI-обхода".to_string(),
            unblocked_groups: Vec::new(),
        },
        DeepSweepStepResult {
            id: "hybrid_compose".to_string(),
            title: "Автосборка гибрида".to_string(),
            status: DeepSweepStepStatus::Pending,
            detail: "Комбинация лучших маршрутов для разных ИИ-сервисов".to_string(),
            unblocked_groups: Vec::new(),
        },
        DeepSweepStepResult {
            id: "public_pool".to_string(),
            title: "Публичный пул".to_string(),
            status: DeepSweepStepStatus::Pending,
            detail: "Резервный поиск открытых туннелей, если нужно".to_string(),
            unblocked_groups: Vec::new(),
        },
    ]
}

fn has_single_full_winner(
    candidates: &[DeepSweepCandidate],
    target_groups: &[AiServiceGroup],
) -> bool {
    !target_groups.is_empty()
        && candidates.iter().any(|c| {
            target_groups
                .iter()
                .all(|g| c.unblocked_latencies_ms.contains_key(g))
        })
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn dpi_label_ru(dpi: &DpiStrategy) -> &'static str {
    match dpi {
        DpiStrategy::Off => "без DPI",
        DpiStrategy::TlsRecordSplit => "TLS Record Split",
        DpiStrategy::TlsRecordMultiChunk { .. } => "TLS Multi-Chunk",
        DpiStrategy::TcpMultiSplit { .. } => "TCP Multi-Split",
        DpiStrategy::AutoCombo => "AutoCombo DPI",
        DpiStrategy::ExternalPacketEngine { .. } => "External DPI",
    }
}

fn unique_groups(groups: impl IntoIterator<Item = AiServiceGroup>) -> Vec<AiServiceGroup> {
    let mut out = Vec::new();
    for g in groups {
        if !out.contains(&g) {
            out.push(g);
        }
    }
    out
}

impl AppCoordinator {
    fn emit_sweep_progress(
        &self,
        stage_index: usize,
        started: Instant,
        summary: impl Into<String>,
        steps: &[DeepSweepStepResult],
    ) {
        let progress = DeepSweepProgress {
            stage_index,
            total_stages: steps.len(),
            elapsed_ms: elapsed_ms(started),
            summary: summary.into(),
            steps: steps.to_vec(),
        };
        self.emit_event(EVENT_DEEP_SWEEP_PROGRESS, &progress);
    }

    /// Runs the 5-stage Deep Strategy Sweep for installed AI service groups without mutating the
    /// active route or saved configuration. Streams live `"deep-sweep-progress"` events.
    pub async fn run_deep_strategy_sweep(
        &self,
        include_public_pool: bool,
    ) -> Result<DeepSweepResult> {
        let started = Instant::now();
        let cfg = self.snapshot_config();
        let target_groups = if self.is_test {
            vec![AiServiceGroup::Google, AiServiceGroup::OpenAi]
        } else {
            let apps = self.scan_apps().await.unwrap_or_default();
            installed_target_groups(&apps)
        };

        let mut steps = initial_sweep_steps();
        let mut candidates: Vec<DeepSweepCandidate> = Vec::new();

        self.logger.push(
            LogLevel::Info,
            "DeepSweep",
            format!(
                "Запуск 5-этапного глубокого подбора (группы={target_groups:?}, public_pool={include_public_pool})"
            ),
        );

        if self.is_test {
            return Ok(self.run_deep_sweep_test_mode(
                started,
                &cfg,
                &target_groups,
                include_public_pool,
            ));
        }

        // =====================================================================
        // Stage 1: Personal profiles (VLESS / SS / Trojan / AWG / HTTP / SOCKS)
        // =====================================================================
        steps[0].status = DeepSweepStepStatus::Running;
        steps[0].detail = "Проверяем ваши личные VPN и прокси-профили…".to_string();
        self.emit_sweep_progress(1, started, "Этап 1/5: проверка личных узлов…", &steps);

        let mut personal_profiles: Vec<ProxyProfile> = cfg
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

        if personal_profiles.is_empty() {
            steps[0].status = DeepSweepStepStatus::Skipped;
            steps[0].detail = "Личные VPN/прокси-профили не добавлены".to_string();
        } else {
            let mut stage1_unblocked = Vec::new();
            let mut best_label = String::new();
            for profile in &personal_profiles {
                let latencies = self
                    .probe_profile_across_groups(
                        profile,
                        &target_groups,
                        &cfg,
                        SWEEP_PERSONAL_TIMEOUT,
                    )
                    .await;
                if !latencies.is_empty() {
                    if best_label.is_empty() {
                        best_label = profile.name.clone();
                    }
                    stage1_unblocked.extend(latencies.keys().copied());
                    let all_covered = target_groups.iter().all(|g| latencies.contains_key(g));
                    candidates.push(DeepSweepCandidate {
                        profile_id: profile.id.clone(),
                        label: profile.name.clone(),
                        dns_server_id: None,
                        dpi_strategy: None,
                        priority: 0,
                        unblocked_latencies_ms: latencies,
                    });
                    if all_covered {
                        break;
                    }
                }
            }
            let covered = unique_groups(stage1_unblocked);
            steps[0].unblocked_groups = covered.clone();
            if covered.len() == target_groups.len() {
                steps[0].status = DeepSweepStepStatus::Succeeded;
                steps[0].detail = format!("Личный узел «{best_label}» открыл все ИИ-сервисы");
            } else if !covered.is_empty() {
                steps[0].status = DeepSweepStepStatus::Partial;
                steps[0].detail = format!(
                    "Личные узлы открыли {}/{} групп",
                    covered.len(),
                    target_groups.len()
                );
            } else {
                steps[0].status = DeepSweepStepStatus::Failed;
                steps[0].detail = "Личные узлы недоступны или попали под геоблок".to_string();
            }
        }
        self.emit_sweep_progress(1, started, steps[0].detail.clone(), &steps);

        // =====================================================================
        // Stage 2: Built-in WARP (`usque` MASQUE HTTP/3 PQ -> AWG/WG fallback)
        // =====================================================================
        let has_builtin_warp = cfg
            .profiles
            .iter()
            .any(|p| p.enabled && matches!(p.kind, ProfileKind::BuiltInWarp));
        if has_single_full_winner(&candidates, &target_groups) {
            steps[1].status = DeepSweepStepStatus::Skipped;
            steps[1].detail = "Пропущено: личный узел уже покрыл все сервисы".to_string();
        } else if !has_builtin_warp {
            steps[1].status = DeepSweepStepStatus::Skipped;
            steps[1].detail = "Встроенный WARP отключён в настройках".to_string();
        } else {
            steps[1].status = DeepSweepStepStatus::Running;
            steps[1].detail = "Пробуем WARP MASQUE (HTTP/3 PQ) и резервный AWG/WG…".to_string();
            self.emit_sweep_progress(
                2,
                started,
                "Этап 2/5: проверка встроенного WARP MASQUE…",
                &steps,
            );

            let first_service = representative_service_for_group(target_groups[0]);
            match self
                .start_builtin_warp_with_masque_fallback(first_service, &cfg, SWEEP_WARP_TIMEOUT)
                .await
            {
                Ok(mut outcome) => {
                    let socks_port = outcome.supervisor.socks_port();
                    let transport_name = format_warp_transport_name(outcome.transport);
                    let transport_label = format_warp_transport_label(&outcome);
                    let mut latencies = self
                        .probe_upstream_across_groups(
                            UpstreamTarget::Xray { socks_port },
                            &target_groups,
                            &cfg,
                            SWEEP_WARP_TIMEOUT,
                        )
                        .await;
                    // Also trust the initial probe for target_groups[0] if it already passed.
                    if outcome.probe.ok {
                        latencies
                            .entry(target_groups[0])
                            .or_insert(outcome.probe.latency_ms);
                    }
                    let _ = tokio::task::spawn_blocking(move || outcome.supervisor.stop()).await;

                    let covered = unique_groups(latencies.keys().copied());
                    steps[1].unblocked_groups = covered.clone();
                    if !latencies.is_empty() {
                        let min_ms = latencies.values().copied().min().unwrap_or(0);
                        let country = outcome.probe.exit_country.as_deref().unwrap_or("—");
                        steps[1].status = if covered.len() == target_groups.len() {
                            DeepSweepStepStatus::Succeeded
                        } else {
                            DeepSweepStepStatus::Partial
                        };
                        steps[1].detail = format!(
                            "{transport_label} ({min_ms} мс, {country}) — открыто {}/{}",
                            covered.len(),
                            target_groups.len()
                        );
                        candidates.push(DeepSweepCandidate {
                            profile_id: "builtin-warp".to_string(),
                            label: transport_name.to_string(),
                            dns_server_id: None,
                            dpi_strategy: None,
                            priority: 1,
                            unblocked_latencies_ms: latencies,
                        });
                    } else {
                        steps[1].status = DeepSweepStepStatus::Failed;
                        steps[1].detail = format!(
                            "{transport_name} подключился, но сервисы отклонили выходной регион"
                        );
                    }
                }
                Err(err) => {
                    steps[1].status = DeepSweepStepStatus::Failed;
                    steps[1].detail = format!(
                        "WARP MASQUE и AWG/WG недоступны: {}",
                        redact_secrets(&err.to_string())
                    );
                }
            }
        }
        self.emit_sweep_progress(2, started, steps[1].detail.clone(), &steps);

        // =====================================================================
        // Stage 3: Built-in Smart DNS × DPI Desync matrix (parallel per server)
        // =====================================================================
        if has_single_full_winner(&candidates, &target_groups) {
            steps[2].status = DeepSweepStepStatus::Skipped;
            steps[2].detail = "Пропущено: все сервисы уже покрыты туннелем".to_string();
        } else {
            steps[2].status = DeepSweepStepStatus::Running;
            steps[2].detail =
                "Перебираем Smart DNS (Lunemi, MagicDNS, Pereval, GeoHide, Comss…) × DPI…"
                    .to_string();
            self.emit_sweep_progress(
                3,
                started,
                "Этап 3/5: матрица Smart DNS × DPI Desync…",
                &steps,
            );

            let smart_dns_candidates = self.probe_smart_dns_dpi_matrix(&target_groups, &cfg).await;
            let mut stage3_unblocked = Vec::new();
            let mut best_dns_summary = String::new();
            for cand in smart_dns_candidates {
                if best_dns_summary.is_empty() {
                    let min_ms = cand
                        .unblocked_latencies_ms
                        .values()
                        .copied()
                        .min()
                        .unwrap_or(0);
                    best_dns_summary = format!("{} ({min_ms} мс)", cand.label);
                }
                stage3_unblocked.extend(cand.unblocked_latencies_ms.keys().copied());
                candidates.push(cand);
            }
            let covered = unique_groups(stage3_unblocked);
            steps[2].unblocked_groups = covered.clone();
            if covered.len() == target_groups.len() {
                steps[2].status = DeepSweepStepStatus::Succeeded;
                steps[2].detail = format!(
                    "{best_dns_summary} — открыто {}/{}",
                    covered.len(),
                    target_groups.len()
                );
            } else if !covered.is_empty() {
                steps[2].status = DeepSweepStepStatus::Partial;
                steps[2].detail = format!(
                    "{best_dns_summary} — открыто {}/{} групп",
                    covered.len(),
                    target_groups.len()
                );
            } else {
                steps[2].status = DeepSweepStepStatus::Failed;
                steps[2].detail =
                    "Встроенные Smart DNS не разблокировали целевые сервисы".to_string();
            }
        }
        self.emit_sweep_progress(3, started, steps[2].detail.clone(), &steps);

        // =====================================================================
        // Stage 4: Auto-Hybrid split composition
        // =====================================================================
        steps[3].status = DeepSweepStepStatus::Running;
        steps[3].detail = "Подбираем оптимальную единую или гибридную связку…".to_string();
        self.emit_sweep_progress(4, started, "Этап 4/5: автосборка гибрида…", &steps);

        let mut recommendation = compose_deep_sweep_recommendation(&target_groups, &candidates);
        steps[3].unblocked_groups = recommendation.covered_groups.clone();
        steps[3].status = if recommendation.mode == DeepSweepMode::None {
            DeepSweepStepStatus::Failed
        } else if recommendation.missing_groups.is_empty() {
            DeepSweepStepStatus::Succeeded
        } else {
            DeepSweepStepStatus::Partial
        };
        steps[3].detail = recommendation.summary.clone();
        self.emit_sweep_progress(4, started, steps[3].detail.clone(), &steps);

        // =====================================================================
        // Stage 5: Public Pool (only if enabled AND groups are still uncovered)
        // =====================================================================
        if !include_public_pool {
            steps[4].status = DeepSweepStepStatus::Skipped;
            steps[4].detail = "Поиск по публичному пулу отключён".to_string();
        } else if recommendation.missing_groups.is_empty() {
            steps[4].status = DeepSweepStepStatus::Skipped;
            steps[4].detail = "Все сервисы уже покрыты быстрыми маршрутами".to_string();
        } else {
            steps[4].status = DeepSweepStepStatus::Running;
            steps[4].detail = "Ищем рабочие открытые туннели для оставшихся сервисов…".to_string();
            self.emit_sweep_progress(
                5,
                started,
                "Этап 5/5: резервный поиск в публичном пуле…",
                &steps,
            );

            let first_missing = representative_service_for_group(recommendation.missing_groups[0]);
            let sources = if cfg.public_sources.is_empty() {
                default_public_proxy_sources()
            } else {
                cfg.public_sources.clone()
            };
            let cache_path = self.paths.tunnel_cache_file();
            let mut cache = TunnelCache::load(&cache_path).unwrap_or_default();
            let scanned = TunnelFinder::scan_fresh_with_dns(
                &sources,
                first_missing,
                &mut cache,
                &cfg.blocked_countries,
                Some(self.dns_candidate_resolver.as_ref()),
                &cfg.dpi_strategy,
                |_| {},
            )
            .await
            .unwrap_or_default();
            let _ = cache.save_atomic(&cache_path);

            let mut pool_unblocked = Vec::new();
            for tunnel in scanned.into_iter().take(3) {
                if let Ok((upstream, _, _, _)) = parse_proxy_uri_to_upstream(&tunnel.uri) {
                    let latencies = self
                        .probe_upstream_across_groups(
                            upstream,
                            &target_groups,
                            &cfg,
                            SWEEP_PUBLIC_PROBE_TIMEOUT,
                        )
                        .await;
                    if !latencies.is_empty() {
                        pool_unblocked.extend(latencies.keys().copied());
                        candidates.push(DeepSweepCandidate {
                            profile_id: "public-pool".to_string(),
                            label: "Публичный пул".to_string(),
                            dns_server_id: None,
                            dpi_strategy: None,
                            priority: 3,
                            unblocked_latencies_ms: latencies,
                        });
                        break;
                    }
                }
            }

            let covered = unique_groups(pool_unblocked);
            steps[4].unblocked_groups = covered.clone();
            if !covered.is_empty() {
                recommendation = compose_deep_sweep_recommendation(&target_groups, &candidates);
                steps[3].unblocked_groups = recommendation.covered_groups.clone();
                steps[3].detail = recommendation.summary.clone();
                steps[3].status = if recommendation.missing_groups.is_empty() {
                    DeepSweepStepStatus::Succeeded
                } else {
                    DeepSweepStepStatus::Partial
                };
                steps[4].status = if recommendation.missing_groups.is_empty() {
                    DeepSweepStepStatus::Succeeded
                } else {
                    DeepSweepStepStatus::Partial
                };
                steps[4].detail = format!(
                    "Публичный пул добавил покрытие ({}/{} групп)",
                    recommendation.covered_groups.len(),
                    target_groups.len()
                );
            } else {
                steps[4].status = DeepSweepStepStatus::Failed;
                steps[4].detail = "Рабочих публичных туннелей не найдено".to_string();
            }
        }

        let total_ms = elapsed_ms(started);
        self.emit_sweep_progress(5, started, recommendation.summary.clone(), &steps);
        self.logger.push(
            LogLevel::Info,
            "DeepSweep",
            format!(
                "Глубокий подбор завершён за {total_ms} мс: mode={:?}, covered={:?}, missing={:?}",
                recommendation.mode, recommendation.covered_groups, recommendation.missing_groups
            ),
        );

        Ok(DeepSweepResult {
            ok: recommendation.mode != DeepSweepMode::None,
            elapsed_ms: total_ms,
            steps,
            recommendation,
        })
    }

    fn run_deep_sweep_test_mode(
        &self,
        started: Instant,
        cfg: &AppConfig,
        target_groups: &[AiServiceGroup],
        include_public_pool: bool,
    ) -> DeepSweepResult {
        let mut steps = initial_sweep_steps();
        let mut candidates = Vec::new();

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
        if let Some(p) = personal {
            let mut lat = BTreeMap::new();
            for &g in target_groups {
                lat.insert(g, 45);
            }
            candidates.push(DeepSweepCandidate {
                profile_id: p.id.clone(),
                label: p.name.clone(),
                dns_server_id: None,
                dpi_strategy: None,
                priority: 0,
                unblocked_latencies_ms: lat,
            });
            steps[0].status = DeepSweepStepStatus::Succeeded;
            steps[0].detail = format!("Личный узел «{}» (test mode)", p.name);
            steps[0].unblocked_groups = target_groups.to_vec();
            steps[1].status = DeepSweepStepStatus::Skipped;
            steps[1].detail = "Пропущено: личный узел уже покрыл все сервисы".to_string();
            steps[2].status = DeepSweepStepStatus::Skipped;
            steps[2].detail = "Пропущено: личный узел уже покрыл все сервисы".to_string();
        } else {
            steps[0].status = DeepSweepStepStatus::Skipped;
            steps[0].detail = "Личные VPN/прокси-профили не добавлены".to_string();

            // Simulate realistic hybrid split: WARP MASQUE covers Google, Smart DNS (Lunemi + TlsRecordSplit) covers OpenAI.
            candidates.push(DeepSweepCandidate {
                profile_id: "builtin-warp".to_string(),
                label: "WARP MASQUE".to_string(),
                dns_server_id: None,
                dpi_strategy: None,
                priority: 1,
                unblocked_latencies_ms: BTreeMap::from([(AiServiceGroup::Google, 125)]),
            });
            steps[1].status = DeepSweepStepStatus::Partial;
            steps[1].detail = "WARP MASQUE (HTTP/3 PQ, 125 мс, test mode)".to_string();
            steps[1].unblocked_groups = vec![AiServiceGroup::Google];

            let dns_id = cfg
                .dns_servers
                .iter()
                .find(|s| s.id == "lunemi-doh")
                .map(|s| s.id.clone())
                .unwrap_or_else(|| "lunemi-doh".to_string());
            candidates.push(DeepSweepCandidate {
                profile_id: "smart-dns-only".to_string(),
                label: "Smart DNS · Lunemi DNS (DoH) + TLS Record Split".to_string(),
                dns_server_id: Some(dns_id),
                dpi_strategy: Some(DpiStrategy::TlsRecordSplit),
                priority: 2,
                unblocked_latencies_ms: BTreeMap::from([(AiServiceGroup::OpenAi, 42)]),
            });
            steps[2].status = DeepSweepStepStatus::Partial;
            steps[2].detail = "Lunemi DNS (DoH) + TLS Record Split (42 мс, test mode)".to_string();
            steps[2].unblocked_groups = vec![AiServiceGroup::OpenAi];
        }

        let recommendation = compose_deep_sweep_recommendation(target_groups, &candidates);
        steps[3].status = if recommendation.missing_groups.is_empty() {
            DeepSweepStepStatus::Succeeded
        } else {
            DeepSweepStepStatus::Partial
        };
        steps[3].detail = recommendation.summary.clone();
        steps[3].unblocked_groups = recommendation.covered_groups.clone();

        steps[4].status = DeepSweepStepStatus::Skipped;
        steps[4].detail = if include_public_pool {
            "Все сервисы уже покрыты быстрыми маршрутами".to_string()
        } else {
            "Поиск по публичному пулу отключён".to_string()
        };

        self.emit_sweep_progress(5, started, recommendation.summary.clone(), &steps);
        DeepSweepResult {
            ok: recommendation.mode != DeepSweepMode::None,
            elapsed_ms: elapsed_ms(started),
            steps,
            recommendation,
        }
    }

    async fn probe_profile_across_groups(
        &self,
        profile: &ProxyProfile,
        target_groups: &[AiServiceGroup],
        cfg: &AppConfig,
        timeout: Duration,
    ) -> BTreeMap<AiServiceGroup, u32> {
        if !matches!(profile.kind, ProfileKind::AmneziaWg { .. })
            && let Some((host, port)) = profile_remote_endpoint(&profile.kind)
            && probe_tcp_endpoint(&host, port, Duration::from_millis(2000))
                .await
                .is_err()
        {
            return BTreeMap::new();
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
                let Some(raw_uri) = self.secrets.get(raw_uri_secret_ref).ok().flatten() else {
                    return BTreeMap::new();
                };
                let Ok(outbound) = parse_share_uri(&raw_uri) else {
                    return BTreeMap::new();
                };
                let Ok(xray_bin) = self
                    .ensure_sidecar_ready(agent_ai_proxy_core::SidecarKind::Xray)
                    .await
                else {
                    return BTreeMap::new();
                };
                let logger = Arc::clone(&self.logger);
                let Ok(Ok(sup)) = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start(&xray_bin, &outbound, false, Some(logger))
                })
                .await
                else {
                    return BTreeMap::new();
                };
                let port = sup.socks_port();
                (UpstreamTarget::Xray { socks_port: port }, Some(sup))
            }
            ProfileKind::AmneziaWg {
                raw_config_secret_ref,
                ..
            } => {
                let Some(raw_cfg) = self.secrets.get(raw_config_secret_ref).ok().flatten() else {
                    return BTreeMap::new();
                };
                let Ok(ImportedAmneziaPayload::AmneziaWg(parsed)) =
                    parse_amnezia_or_wireguard(&raw_cfg)
                else {
                    return BTreeMap::new();
                };
                let Ok(wp_bin) = self
                    .ensure_sidecar_ready(agent_ai_proxy_core::SidecarKind::Wireproxy)
                    .await
                else {
                    return BTreeMap::new();
                };
                let logger = Arc::clone(&self.logger);
                let Ok(Ok(sup)) = tokio::task::spawn_blocking(move || {
                    XraySupervisor::start_wireproxy(
                        &wp_bin,
                        |port| parsed.to_wireproxy_ini(port),
                        false,
                        Some(logger),
                    )
                })
                .await
                else {
                    return BTreeMap::new();
                };
                let port = sup.socks_port();
                (UpstreamTarget::Xray { socks_port: port }, Some(sup))
            }
            _ => return BTreeMap::new(),
        };

        let out = self
            .probe_upstream_across_groups(upstream, target_groups, cfg, timeout)
            .await;

        if let Some(mut sup) = sup_opt.take() {
            let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
        }
        out
    }

    async fn probe_upstream_across_groups(
        &self,
        upstream: UpstreamTarget,
        target_groups: &[AiServiceGroup],
        cfg: &AppConfig,
        timeout: Duration,
    ) -> BTreeMap<AiServiceGroup, u32> {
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
            return BTreeMap::new();
        };

        let port = temp_bridge.bound_port();
        let mut set = JoinSet::new();
        for &group in target_groups {
            let svc = representative_service_for_group(group);
            let blocked = cfg.blocked_countries.clone();
            set.spawn(async move {
                let probe = verify_service_via_proxy_with_mode(
                    port,
                    svc,
                    &blocked,
                    timeout,
                    ProbeGeoMode::FullTunnel,
                    None,
                )
                .await;
                (group, probe)
            });
        }

        let mut results = BTreeMap::new();
        while let Some(joined) = set.join_next().await {
            if let Ok((group, probe)) = joined
                && probe.ok
            {
                results.insert(group, probe.latency_ms);
            }
        }
        temp_bridge.shutdown();
        results
    }

    async fn probe_smart_dns_dpi_matrix(
        &self,
        target_groups: &[AiServiceGroup],
        cfg: &AppConfig,
    ) -> Vec<DeepSweepCandidate> {
        let servers = ordered_smart_dns_servers(cfg);
        if servers.is_empty() || target_groups.is_empty() {
            return Vec::new();
        }

        type AttestedHostIps = Vec<(String, Vec<std::net::IpAddr>)>;
        type AttestedServerEntry = (DnsServerConfig, BTreeMap<AiServiceGroup, AttestedHostIps>);

        // Phase 3a: Parallel DNS attestation per server across target_groups (~2.2s budget).
        let mut attest_set = JoinSet::new();
        for server in servers {
            let resolver =
                Arc::clone(&self.dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>;
            let groups = target_groups.to_vec();
            let blocked = cfg.blocked_countries.clone();
            attest_set.spawn(async move {
                let mut attested_pairs: BTreeMap<AiServiceGroup, AttestedHostIps> = BTreeMap::new();
                for group in groups {
                    let svc = representative_service_for_group(group);
                    let hosts = smart_dns_attestation_hosts(svc);
                    let mut pairs = Vec::with_capacity(hosts.len());
                    for &host in hosts {
                        let ips = tokio::time::timeout(
                            SWEEP_DNS_RESOLVE_TIMEOUT,
                            resolver.resolve_with_server(&server, host, &DpiStrategy::AutoCombo),
                        )
                        .await
                        .ok()
                        .and_then(std::result::Result::ok)
                        .unwrap_or_default();
                        pairs.push((host.to_string(), ips));
                    }
                    if attest_smart_dns_proxy_ips(svc, &pairs, None, &blocked).is_ok() {
                        attested_pairs.insert(group, pairs);
                    }
                }
                (server, attested_pairs)
            });
        }

        let mut surviving: Vec<AttestedServerEntry> = Vec::new();
        while let Some(joined) = attest_set.join_next().await {
            if let Ok((server, pairs)) = joined
                && !pairs.is_empty()
            {
                surviving.push((server, pairs));
            }
        }

        if surviving.is_empty() {
            return Vec::new();
        }

        // Phase 3b: Parallel live DPI matrix per surviving SmartDNS server.
        let dpi_presets = [
            DpiStrategy::AutoCombo,
            DpiStrategy::TlsRecordSplit,
            DpiStrategy::TlsRecordMultiChunk { chunk_size: 40 },
            DpiStrategy::TcpMultiSplit { delay_ms: 1 },
        ];

        let mut probe_set = JoinSet::new();
        for (server, attested_pairs) in surviving.into_iter().take(7) {
            let resolver =
                Arc::clone(&self.dns_candidate_resolver) as Arc<dyn AsyncDnsCandidateResolver>;
            let routing = probe_routing_config(&cfg.routing);
            let blocked = cfg.blocked_countries.clone();
            let presets = dpi_presets.clone();
            probe_set.spawn(async move {
                let mut found: Vec<DeepSweepCandidate> = Vec::new();
                let mut covered_on_server: Vec<AiServiceGroup> = Vec::new();
                let attested_groups: Vec<AiServiceGroup> = attested_pairs.keys().copied().collect();

                for (idx, dpi) in presets.into_iter().enumerate() {
                    // Always test primary DPIs (`AutoCombo`, `TlsRecordSplit`); only test
                    // additional DPI strategies if some attested group still failed on this server.
                    if idx >= 2 && covered_on_server.len() >= attested_groups.len() {
                        break;
                    }
                    let groups_to_test: Vec<AiServiceGroup> = if idx < 2 {
                        attested_groups.clone()
                    } else {
                        attested_groups
                            .iter()
                            .copied()
                            .filter(|g| !covered_on_server.contains(g))
                            .collect()
                    };
                    if groups_to_test.is_empty() {
                        break;
                    }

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

                    let port = bridge.bound_port();
                    let mut group_set = JoinSet::new();
                    for group in groups_to_test {
                        let svc = representative_service_for_group(group);
                        let blocked_ref = blocked.clone();
                        let pairs = attested_pairs.get(&group).cloned().unwrap_or_default();
                        group_set.spawn(async move {
                            let probe = verify_service_via_proxy_with_mode(
                                port,
                                svc,
                                &blocked_ref,
                                SWEEP_SMART_DNS_PROBE_TIMEOUT,
                                ProbeGeoMode::SmartDns,
                                Some(&pairs),
                            )
                            .await;
                            (group, probe)
                        });
                    }

                    let mut latencies = BTreeMap::new();
                    while let Some(g_joined) = group_set.join_next().await {
                        if let Ok((group, probe)) = g_joined
                            && probe.ok
                        {
                            latencies.insert(group, probe.latency_ms);
                            if !covered_on_server.contains(&group) {
                                covered_on_server.push(group);
                            }
                        }
                    }
                    bridge.shutdown();

                    if !latencies.is_empty() {
                        found.push(DeepSweepCandidate {
                            profile_id: "smart-dns-only".to_string(),
                            label: format!("Smart DNS · {} + {}", server.name, dpi_label_ru(&dpi)),
                            dns_server_id: Some(server.id.clone()),
                            dpi_strategy: Some(dpi),
                            priority: 2,
                            unblocked_latencies_ms: latencies,
                        });
                    }
                }
                found
            });
        }

        let mut all_candidates = Vec::new();
        while let Some(joined) = probe_set.join_next().await {
            if let Ok(mut list) = joined {
                all_candidates.append(&mut list);
            }
        }
        all_candidates
    }

    /// Atomically applies a `DeepSweepRecommendation` (`single` or `hybrid`): updates main
    /// profile / DNS / DPI and per-service overrides (`service_route_overrides`,
    /// `routing.service_dns_overrides`, `routing.service_dpi_overrides`), starts needed sidecars,
    /// syncs the bridge, resumes the bridge if paused, persists config, and returns the fresh
    /// `RouteStateSnapshot`.
    pub async fn apply_deep_sweep_result(
        &self,
        recommendation: DeepSweepRecommendation,
    ) -> Result<RouteStateSnapshot> {
        if recommendation.mode == DeepSweepMode::None {
            return Err(DesktopError::InvalidInput(
                "Нет рабочей связки для применения (mode = none)".to_string(),
            ));
        }

        let _route_guard = self.route_op_lock.lock().await;

        let main_pid = recommendation.main_profile_id.clone().ok_or_else(|| {
            DesktopError::InvalidInput(
                "В рекомендации глубокого подбора не указан основной профиль".to_string(),
            )
        })?;

        // Validate referenced profiles & DNS servers before mutating any state.
        {
            let cfg = self.snapshot_config();
            if !cfg.profiles.iter().any(|p| p.id == main_pid) {
                return Err(DesktopError::NotFound(format!(
                    "profile `{main_pid}` not found"
                )));
            }
            if let Some(ref main_dns) = recommendation.main_dns_server_id
                && !cfg.dns_servers.iter().any(|s| s.id == *main_dns)
            {
                return Err(DesktopError::NotFound(format!(
                    "DNS server `{main_dns}` not found"
                )));
            }
            for pid in recommendation.service_profile_overrides.values() {
                if !cfg.profiles.iter().any(|p| p.id == *pid) {
                    return Err(DesktopError::NotFound(format!("profile `{pid}` not found")));
                }
            }
            for dns_id in recommendation.service_dns_overrides.values() {
                if !cfg.dns_servers.iter().any(|s| s.id == *dns_id) {
                    return Err(DesktopError::NotFound(format!(
                        "DNS server `{dns_id}` not found"
                    )));
                }
            }
        }

        // 1. Update DNS, DPI, and per-service override maps atomically in config.
        let pre_cfg = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(ref main_dns) = recommendation.main_dns_server_id {
                cfg.active_dns_id = Some(main_dns.clone());
            }
            if let Some(ref main_dpi) = recommendation.main_dpi_strategy {
                cfg.dpi_strategy = main_dpi.clone();
            }
            if recommendation.mode == DeepSweepMode::Hybrid {
                cfg.service_route_overrides = recommendation.service_profile_overrides.clone();
                cfg.routing.service_dns_overrides = recommendation.service_dns_overrides.clone();
                cfg.routing.service_dpi_overrides = recommendation.service_dpi_overrides.clone();
            } else {
                cfg.service_route_overrides.clear();
                cfg.routing.service_dns_overrides.clear();
                cfg.routing.service_dpi_overrides.clear();
            }
            cfg.route_pinned = false;
            cfg.clone()
        };

        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = pre_cfg.routing.clone();
        self.dns_router
            .update_servers(pre_cfg.dns_servers.clone(), pre_cfg.active_dns_id.clone());
        self.dns_router.update_dpi(pre_cfg.dpi_strategy.clone());
        self.persist_config(&pre_cfg)?;

        // 2. Activate main profile (starts primary sidecar including WARP MASQUE, resumes bridge).
        let (_snap, old_xray) = self.activate_profile_with_prev_xray(&main_pid).await?;
        if let Some(mut sup) = old_xray {
            let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
        }

        // 3. Apply per-service overrides (starts secondary sidecars + syncs DPI/DNS maps into bridge).
        let final_cfg = self.snapshot_config();
        self.apply_service_route_overrides_locked(&final_cfg)
            .await?;
        self.bridge.disconnect_active_connections();

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.bridge_paused = false;
            flags.route_verified = true;
            if flags.last_latency_ms.is_none() {
                flags.last_latency_ms = Some(1);
            }
        }
        self.sync_kill_switch_trip_from_state();
        let _ = self.prepare_route_for_launch().await;
        self.sync_elevated_runtime_if_active().await;
        self.emit_route_state();

        self.logger.push(
            LogLevel::Info,
            "DeepSweep",
            format!(
                "Применена связка глубокого подбора: {}",
                recommendation.summary
            ),
        );

        Ok(self.route_state_snapshot())
    }
}
