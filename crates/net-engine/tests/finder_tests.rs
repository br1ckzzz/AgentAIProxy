use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_ai_proxy_core::{
    AiService, AmneziaWgSummary, DpiStrategy, ProfileKind, ProxyProfile, RoutingConfig,
    SecretStore, SocksVersion, XrayProtocol, XraySummary,
};
use agent_ai_proxy_net_engine::Result as NetResult;
use agent_ai_proxy_net_engine::autoroute::{
    AutoRouteRequest, AutoRouter, ProbePhase, RouteTier, clear_all_node_cooldowns,
    is_node_in_cooldown, record_node_cooldown,
};
use agent_ai_proxy_net_engine::bridge::{AsyncDomainLookup, LocalProxyBridge};
use agent_ai_proxy_net_engine::finder::{
    TunnelCache, TunnelFinder, VerifiedTunnel, default_public_proxy_sources, parse_proxy_feed,
};
use agent_ai_proxy_net_engine::probe::{
    EndpointProbeDetail, ProbeFailureKind, ServiceEndpointSpec, ServiceProbeResult,
    classify_probe_failure, contains_geo_block_marker, endpoint_specs_for_service,
    evaluate_probe_verdict, parse_cloudflare_trace, parse_ipinfo_json, probe_tcp_endpoint,
    verify_service_endpoints_via_proxy,
};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use agent_ai_proxy_net_engine::xray_uri::parse_share_uri;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[test]
fn cloudflare_trace_parser_extracts_ip_and_country() {
    let trace = "fl=29f12\nip=203.0.113.55\nloc=DE\ntls=TLSv1.3\n";
    let parsed = parse_cloudflare_trace(trace).unwrap();
    assert_eq!(parsed.ip, "203.0.113.55");
    assert_eq!(parsed.country, "DE");

    assert!(parse_cloudflare_trace("fl=1\nip=203.0.113.55\nloc=XX\n").is_none());
    let ipinfo = parse_ipinfo_json(r#"{"ip":"203.0.113.77","country":"nl"}"#).unwrap();
    assert_eq!(ipinfo.ip, "203.0.113.77");
    assert_eq!(ipinfo.country, "NL");
}

#[test]
fn geo_policy_rejects_blocked_exit_country_even_if_api_returns_401() {
    let blocked = vec!["RU".to_string(), "BY".to_string()];
    let verdict = evaluate_probe_verdict(
        &[EndpointProbeDetail::ok("api.openai.com", 401, 120)],
        Some("RU"),
        &blocked,
    );
    assert!(!verdict.ok);
    assert!(verdict.failure.unwrap().contains("RU"));

    // Case-insensitive match and missing-country rejection when blocked_countries is non-empty.
    let verdict_lower = evaluate_probe_verdict(
        &[EndpointProbeDetail::ok("api.openai.com", 401, 100)],
        Some("by"),
        &blocked,
    );
    assert!(!verdict_lower.ok);

    let verdict_none = evaluate_probe_verdict(
        &[EndpointProbeDetail::ok("api.openai.com", 401, 100)],
        None,
        &blocked,
    );
    assert!(!verdict_none.ok);

    let verdict_ok = evaluate_probe_verdict(
        &[EndpointProbeDetail::ok("api.openai.com", 401, 95)],
        Some("de"),
        &blocked,
    );
    assert!(verdict_ok.ok);
    assert_eq!(verdict_ok.exit_country.as_deref(), Some("DE"));
}

#[test]
fn parser_deduplicates_multi_protocol_public_feeds_and_drops_bogon_ips() {
    let raw = "127.0.0.1:8080\n[::ffff:127.0.0.1]:1080\n[::ffff:169.254.169.254]:8080\n10.0.0.1:1080\nsocks5://198.51.100.2:1080\n198.51.100.2:8080\nsocks5://198.51.100.2:1080\n";
    let parsed = parse_proxy_feed(raw, "http");
    assert_eq!(parsed.len(), 2);
    assert_eq!(
        parsed,
        vec![
            "socks5://198.51.100.2:1080".to_string(),
            "http://198.51.100.2:8080".to_string()
        ]
    );

    let noisy = "\
        # comment\n\
        100.64.0.5:8080\n\
        172.16.10.2:3128\n\
        192.168.1.1:8080\n\
        169.254.1.1:8080\n\
        0.0.0.0:8080\n\
        [::1]:1080\n\
        [fe80::1]:1080\n\
        [fc00::1]:1080\n\
        localhost:8080\n\
        <html>error</html>\n\
        203.0.113.10:0\n\
        socks4://203.0.113.10:1080 # inline\n\
        https://[2001:db8::1]:443/\n\
    ";
    let cleaned = parse_proxy_feed(noisy, "http");
    assert_eq!(
        cleaned,
        vec![
            "socks4://203.0.113.10:1080".to_string(),
            "https://[2001:db8::1]:443".to_string(),
        ]
    );
}

#[test]
fn default_feeds_and_endpoint_specs_cover_all_services_without_dagami() {
    let sources = default_public_proxy_sources();
    assert!(sources.len() >= 5);
    for src in &sources {
        assert!(!src.to_ascii_lowercase().contains("dagami"));
        assert!(src.starts_with("https://"));
    }

    for &service in AiService::all() {
        let specs = endpoint_specs_for_service(service);
        assert!(!specs.is_empty(), "empty specs for {service:?}");
        for s in &specs {
            assert!(!s.url.to_ascii_lowercase().contains("dagami"));
        }
    }

    let claude = endpoint_specs_for_service(AiService::Claude);
    assert!(
        claude[0]
            .extra_headers
            .iter()
            .any(|(k, v)| *k == "anthropic-version" && *v == "2023-06-01")
    );
    assert!(
        contains_geo_block_marker("Error: User location is not supported for the API use.")
            .is_some()
    );
    assert!(contains_geo_block_marker(r#"{"error":{"status":"UNSUPPORTED_LOCATION"}}"#).is_some());
    assert!(contains_geo_block_marker("unsupported_country").is_some());
}

#[test]
fn tunnel_cache_persists_atomically_sorts_by_latency_and_caps_at_20() {
    let tmp = tempfile::tempdir().unwrap();
    let cache_path = tmp.path().join("tunnel-cache.json");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    let mut cache = TunnelCache::new();
    let mut batch = Vec::new();
    for i in 1..=25u32 {
        batch.push(VerifiedTunnel {
            uri: format!("socks5://198.51.100.{i}:1080"),
            protocol: "socks5".to_string(),
            latency_ms: 300 - i * 5,
            country: Some("DE".to_string()),
            verified_at_unix: now,
        });
    }
    // Add one stale entry with artificially low latency.
    batch.push(VerifiedTunnel {
        uri: "http://198.51.100.250:8080".to_string(),
        protocol: "http".to_string(),
        latency_ms: 5,
        country: Some("NL".to_string()),
        verified_at_unix: now - 7200,
    });

    cache.upsert(batch);
    assert_eq!(cache.entries().len(), 20);
    assert_eq!(cache.entries()[0].latency_ms, 5);
    cache.save_atomic(&cache_path).unwrap();

    let loaded = TunnelCache::load(&cache_path).unwrap();
    assert_eq!(loaded.entries().len(), 20);
    let fresh = loaded.ranked_fresh(1800);
    assert_eq!(fresh.len(), 19);
    assert!(fresh.windows(2).all(|w| w[0].latency_ms <= w[1].latency_ms));
}

#[tokio::test]
async fn autoroute_prioritizes_private_profile_over_public_pool_and_rolls_back_on_post_verify_failure()
 {
    let tmp = tempfile::tempdir().unwrap();
    let cache_path = tmp.path().join("tunnel-cache.json");

    let mut cache = TunnelCache::new();
    cache.upsert(vec![VerifiedTunnel {
        uri: "socks5://198.51.100.99:1080".to_string(),
        protocol: "socks5".to_string(),
        latency_ms: 45,
        country: Some("DE".to_string()),
        verified_at_unix: i64::MAX / 2,
    }]);
    cache.save_atomic(&cache_path).unwrap();

    let profiles = vec![
        ProxyProfile {
            id: "public-pool".to_string(),
            name: "Public Pool".to_string(),
            kind: ProfileKind::PublicPool,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "private-socks".to_string(),
            name: "My Private SOCKS5".to_string(),
            kind: ProfileKind::Socks {
                version: SocksVersion::V5,
                host: "198.51.100.10".to_string(),
                port: 1080,
                secret_ref: None,
            },
            enabled: true,
            last_latency_ms: Some(90),
            last_country: Some("NL".to_string()),
            subscription_id: None,
        },
        ProxyProfile {
            id: "direct".to_string(),
            name: "Direct".to_string(),
            kind: ProfileKind::Direct,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "smart-dns-only".to_string(),
            name: "Smart DNS".to_string(),
            kind: ProfileKind::SmartDnsOnly,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
    ];

    // Part 1: PrivateProfile beats PublicPool even when current_profile_id is "public-pool".
    let order = Arc::new(Mutex::new(Vec::<RouteTier>::new()));
    let order_clone = order.clone();

    let req1 = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: Some("public-pool".to_string()),
        profiles: profiles.clone(),
        dpi_strategy: DpiStrategy::AutoCombo,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: true,
        public_sources: Vec::new(),
        cache_path: Some(cache_path.clone()),
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: None,
        bridge: None,
        xray_slot: None,
        prefer_dpi_first: false,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    let res = AutoRouter::select_and_verify_with_probe(
        req1,
        |_| {},
        move |phase, tier, _label, _target, _dpi| {
            let order_clone = order_clone.clone();
            async move {
                if phase == ProbePhase::Candidate {
                    order_clone.lock().unwrap().push(tier);
                }
                if tier == RouteTier::PrivateProfile || tier == RouteTier::PublicPool {
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 80,
                        exit_ip: Some("203.0.113.10".to_string()),
                        exit_country: Some("NL".to_string()),
                        details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 80)],
                        failure: None,
                    }
                } else {
                    ServiceProbeResult {
                        ok: false,
                        latency_ms: 0,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some("blocked".to_string()),
                    }
                }
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(res.tier, RouteTier::PrivateProfile);
    assert_eq!(res.selected_profile_id.as_deref(), Some("private-socks"));
    assert!(!res.rolled_back);
    assert_eq!(*order.lock().unwrap(), vec![RouteTier::PrivateProfile]);

    // Part 1b: Full priority order check (Current -> PrivateProfile -> DirectDpi -> SmartDnsDpi -> PublicPool).
    let full_order = Arc::new(Mutex::new(Vec::<RouteTier>::new()));
    let full_order_clone = full_order.clone();
    let req_order = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: Some("direct".to_string()),
        profiles: profiles.clone(),
        dpi_strategy: DpiStrategy::AutoCombo,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: true,
        public_sources: Vec::new(),
        cache_path: Some(cache_path.clone()),
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: None,
        bridge: None,
        xray_slot: None,
        prefer_dpi_first: false,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    let res_pool = AutoRouter::select_and_verify_with_probe(
        req_order,
        |_| {},
        move |phase, tier, _label, _target, _dpi| {
            let full_order_clone = full_order_clone.clone();
            async move {
                if phase == ProbePhase::Candidate {
                    full_order_clone.lock().unwrap().push(tier);
                }
                if tier == RouteTier::PublicPool {
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 45,
                        exit_ip: Some("203.0.113.99".to_string()),
                        exit_country: Some("DE".to_string()),
                        details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 45)],
                        failure: None,
                    }
                } else {
                    ServiceProbeResult {
                        ok: false,
                        latency_ms: 0,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some("unreachable".to_string()),
                    }
                }
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(res_pool.tier, RouteTier::PublicPool);
    assert_eq!(
        *full_order.lock().unwrap(),
        vec![
            RouteTier::Current,
            RouteTier::PrivateProfile,
            RouteTier::SmartDnsDpi,
            RouteTier::PublicPool
        ]
    );

    // Part 2: Rollback on post-start verification failure preserves previous bridge upstream + DPI.
    let prev_upstream = UpstreamTarget::Http {
        host: "198.51.100.1".to_string(),
        port: 8080,
        auth: None,
    };
    let prev_dpi = DpiStrategy::TlsRecordSplit;
    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = Arc::new(
        LocalProxyBridge::start(
            0,
            None,
            prev_upstream.clone(),
            routing.clone(),
            prev_dpi.clone(),
            None,
            None,
        )
        .await
        .unwrap(),
    );

    let req2 = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: None,
        profiles,
        dpi_strategy: DpiStrategy::AutoCombo,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: true,
        public_sources: Vec::new(),
        cache_path: Some(cache_path),
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: None,
        routing,
        dns_lookup: None,
        bridge: Some(bridge.clone()),
        xray_slot: None,
        prefer_dpi_first: false,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    let err = AutoRouter::select_and_verify_with_probe(
        req2,
        |_| {},
        |phase, tier, _label, _target, _dpi| async move {
            match phase {
                ProbePhase::Candidate if tier == RouteTier::PrivateProfile => ServiceProbeResult {
                    ok: true,
                    latency_ms: 50,
                    exit_ip: Some("203.0.113.10".to_string()),
                    exit_country: Some("NL".to_string()),
                    details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 50)],
                    failure: None,
                },
                ProbePhase::PostStart => ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some("live post-start verify failed".to_string()),
                },
                _ => ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some("candidate failed".to_string()),
                },
            }
        },
    )
    .await
    .unwrap_err();

    assert!(err.to_string().contains("Auto-route failed"));
    assert_eq!(bridge.current_upstream(), prev_upstream);
    assert_eq!(bridge.current_dpi(), prev_dpi);
}

#[tokio::test]
async fn autoroute_redacts_secrets_and_never_exposes_credentials_in_result() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(SecretStore::open(tmp.path().join("secrets.dpapi.json")).unwrap());
    let cred_ref = store.put("priv-auth", "alice:SuperSecretPass!99").unwrap();

    let profiles = vec![ProxyProfile {
        id: "priv-http".to_string(),
        name: "Private HTTP".to_string(),
        kind: ProfileKind::Http {
            host: "198.51.100.44".to_string(),
            port: 8443,
            tls: false,
            secret_ref: Some(cred_ref),
        },
        enabled: true,
        last_latency_ms: None,
        last_country: None,
        subscription_id: None,
    }];

    let req = AutoRouteRequest {
        service: AiService::Claude,
        current_profile_id: None,
        profiles,
        dpi_strategy: DpiStrategy::Off,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: Some(store),
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: None,
        bridge: None,
        xray_slot: None,
        prefer_dpi_first: false,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    let res = AutoRouter::select_and_verify_with_probe(
        req,
        |_| {},
        |_phase, _tier, _label, _target, _dpi| async {
            ServiceProbeResult {
                ok: true,
                latency_ms: 60,
                exit_ip: Some("203.0.113.44".to_string()),
                exit_country: Some("DE".to_string()),
                details: vec![EndpointProbeDetail::ok("api.anthropic.com", 401, 60)],
                failure: None,
            }
        },
    )
    .await
    .unwrap();

    let serialized = serde_json::to_string(&res).unwrap();
    assert!(!serialized.contains("SuperSecretPass!99"));
    assert!(!serialized.contains("alice"));
    assert_eq!(res.target_label, "http://198.51.100.44:8443");
}

#[tokio::test]
async fn verify_service_endpoints_handles_redirects_geoblock_bodies_and_ipinfo_fallback() {
    // Spawn local HTTP mock server proxied via LocalProxyBridge (Direct upstream).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");

                let resp = match path {
                    "/oauth-redirect-ok" => "HTTP/1.1 302 Found\r\nLocation: https://accounts.google.com/signin/v2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    "/oauth-redirect-bad" => "HTTP/1.1 302 Found\r\nLocation: https://captive.example.invalid/login\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    "/geoblocked" => {
                        let body = r#"{"error":"User location is not supported for the API use."}"#;
                        format!("HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    "/cf-fail" => "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                    "/ipinfo-de" => {
                        let body = r#"{"ip":"203.0.113.55","country":"DE"}"#;
                        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())
                    }
                    _ => "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    // Note: RoutingConfig routes 127.0.0.1 Direct (required by split-tunnel invariant), which still exercises
    // LocalProxyBridge plain-HTTP proxy forwarding end-to-end.
    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    let base = format!("http://127.0.0.1:{server_port}");
    let specs_ok = vec![ServiceEndpointSpec {
        host: "accounts.google.com".to_string(),
        url: format!("{base}/oauth-redirect-ok"),
        method: reqwest::Method::GET,
        body: None,
        extra_headers: Vec::new(),
        allow_2xx: false,
        allowed_statuses: vec![400],
        allowed_redirect_host: Some("accounts.google.com"),
        required: true,
    }];
    let res_ok = verify_service_endpoints_via_proxy(
        bridge.bound_port(),
        &specs_ok,
        &format!("{base}/cf-fail"),
        &format!("{base}/ipinfo-de"),
        &["RU".to_string()],
        Duration::from_secs(2),
        None,
    )
    .await;
    assert!(res_ok.ok, "expected ok, got {:?}", res_ok.failure);
    assert_eq!(res_ok.exit_country.as_deref(), Some("DE"));
    assert_eq!(res_ok.exit_ip.as_deref(), Some("203.0.113.55"));

    // Unexpected redirect host must fail (Policy::none() must not follow blindly).
    let specs_bad_redir = vec![ServiceEndpointSpec {
        host: "accounts.google.com".to_string(),
        url: format!("{base}/oauth-redirect-bad"),
        method: reqwest::Method::GET,
        body: None,
        extra_headers: Vec::new(),
        allow_2xx: false,
        allowed_statuses: vec![400],
        allowed_redirect_host: Some("accounts.google.com"),
        required: true,
    }];
    let res_bad_redir = verify_service_endpoints_via_proxy(
        bridge.bound_port(),
        &specs_bad_redir,
        &format!("{base}/cf-fail"),
        &format!("{base}/ipinfo-de"),
        &["RU".to_string()],
        Duration::from_secs(2),
        None,
    )
    .await;
    assert!(!res_bad_redir.ok);

    // Geo-block body marker must fail even if HTTP 400 is normally allowed.
    let specs_geo = vec![ServiceEndpointSpec {
        host: "accounts.google.com".to_string(),
        url: format!("{base}/geoblocked"),
        method: reqwest::Method::GET,
        body: None,
        extra_headers: Vec::new(),
        allow_2xx: false,
        allowed_statuses: vec![400],
        allowed_redirect_host: None,
        required: true,
    }];
    let res_geo = verify_service_endpoints_via_proxy(
        bridge.bound_port(),
        &specs_geo,
        &format!("{base}/cf-fail"),
        &format!("{base}/ipinfo-de"),
        &["RU".to_string()],
        Duration::from_secs(2),
        None,
    )
    .await;
    assert!(!res_geo.ok);
    assert!(res_geo.failure.unwrap().contains("Geo-blocked"));
}

async fn spawn_mock_socks5_relay(expected_host: &'static str, expected_port: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut greet = [0u8; 2];
                if client.read_exact(&mut greet).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; greet[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                let _ = client.write_all(&[0x05, 0x00]).await;

                let mut head = [0u8; 4];
                if client.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head[3] == 0x03 {
                    let mut len = [0u8; 1];
                    let _ = client.read_exact(&mut len).await;
                    let mut domain = vec![0u8; len[0] as usize];
                    let _ = client.read_exact(&mut domain).await;
                    let _ = String::from_utf8_lossy(&domain);
                } else if head[3] == 0x01 {
                    let mut b = [0u8; 4];
                    let _ = client.read_exact(&mut b).await;
                } else if head[3] == 0x04 {
                    let mut b = [0u8; 16];
                    let _ = client.read_exact(&mut b).await;
                }
                let mut port_buf = [0u8; 2];
                if client.read_exact(&mut port_buf).await.is_err() {
                    return;
                }
                if u16::from_be_bytes(port_buf) != expected_port || expected_host.is_empty() {
                    return;
                }
                let _ = client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
            });
        }
    });
    port
}

#[tokio::test]
async fn tunnel_finder_3_stage_pipeline_filters_handshakes_geo_and_reuses_cache() {
    let alive_socks_port = spawn_mock_socks5_relay("api.openai.com", 443).await;
    let blocked_socks_port = spawn_mock_socks5_relay("api.openai.com", 443).await;

    // Bind and drop a listener to guarantee a dead loopback port for Stage 1 rejection.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    // Use `socks5h://` so Stage 2 sends domain ATYP `0x03` offline instead of hitting host OS DNS/NRPT.
    let alive_uri = format!("socks5h://127.0.0.1:{alive_socks_port}");
    let blocked_uri = format!("socks5h://127.0.0.1:{blocked_socks_port}");
    let dead_uri = format!("socks5h://127.0.0.1:{dead_port}");

    let mut cache = TunnelCache::new();
    let stages = Arc::new(Mutex::new(Vec::<String>::new()));
    let stages_clone = stages.clone();
    let stage3_calls = Arc::new(AtomicUsize::new(0));
    let stage3_calls_clone = stage3_calls.clone();
    let alive_uri_clone = alive_uri.clone();

    let found = TunnelFinder::scan_uris_with_verifier(
        vec![dead_uri, blocked_uri.clone(), alive_uri.clone()],
        AiService::Codex,
        &mut cache,
        &["RU".to_string()],
        &move |p| {
            stages_clone.lock().unwrap().push(p.stage);
        },
        move |_target, uri, _proto| {
            let calls = stage3_calls_clone.clone();
            let alive = alive_uri_clone.clone();
            async move {
                calls.fetch_add(1, Ordering::SeqCst);
                if uri == alive {
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 42,
                        exit_ip: Some("203.0.113.10".to_string()),
                        exit_country: Some("DE".to_string()),
                        details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 42)],
                        failure: None,
                    }
                } else {
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 15,
                        exit_ip: Some("203.0.113.20".to_string()),
                        exit_country: Some("RU".to_string()),
                        details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 15)],
                        failure: None,
                    }
                }
            }
        },
    )
    .await;

    assert_eq!(found.len(), 1);
    assert_eq!(found[0].uri, alive_uri);
    assert_eq!(found[0].country.as_deref(), Some("DE"));
    assert_eq!(stage3_calls.load(Ordering::SeqCst), 2);
    assert_eq!(cache.entries().len(), 1);

    // Subsequent scan_with_verifier uses fresh cached tunnel first even when sources are empty.
    let res2 = TunnelFinder::scan_with_verifier(
        &[],
        AiService::Codex,
        &mut cache,
        &["RU".to_string()],
        &|_| {},
        move |_target, _uri, _proto| async move {
            ServiceProbeResult {
                ok: true,
                latency_ms: 33,
                exit_ip: Some("203.0.113.10".to_string()),
                exit_country: Some("DE".to_string()),
                details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 33)],
                failure: None,
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(res2.len(), 1);
    assert_eq!(res2[0].latency_ms, 33);
}

fn compile_mock_xray_for_finder(dir: &Path) -> PathBuf {
    let src = dir.join("mock_xray_finder.rs");
    let exe = dir.join(if cfg!(windows) {
        "mock_xray_finder.exe"
    } else {
        "mock_xray_finder"
    });
    let code = r#"
use std::io::{self, Read};
use std::net::TcpListener;
use std::thread;
use std::time::Duration;

fn extract_port(cfg: &str) -> u16 {
    let idx = cfg.find("\"port\"").expect("port key");
    let rest = &cfg[idx + 6..];
    let digits: String = rest.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().expect("valid port")
}

fn main() {
    let mut cfg = String::new();
    io::stdin().read_to_string(&mut cfg).unwrap();
    let port = extract_port(&cfg);
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    for stream in listener.incoming() {
        if stream.is_err() {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
}
"#;
    std::fs::write(&src, code).unwrap();
    let status = Command::new("rustc")
        .arg("--edition=2024")
        .arg(&src)
        .arg("-o")
        .arg(&exe)
        .status()
        .expect("rustc available");
    assert!(status.success());
    exe
}

#[tokio::test]
async fn autoroute_starts_xray_lazily_and_clears_xray_slot_on_non_xray_win() {
    let tmp = tempfile::tempdir().unwrap();
    let mock_bin = compile_mock_xray_for_finder(tmp.path());
    let store = Arc::new(SecretStore::open(tmp.path().join("secrets.dpapi.json")).unwrap());
    let vless_uri = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?security=reality&sni=www.microsoft.com&pbk=TEST_PBK#Test";
    let xray_ref = store.put("xray-node", vless_uri).unwrap();

    // Seed xray_slot with an already-running supervisor to verify non-Xray win clears/stops it.
    let existing_sup =
        XraySupervisor::start(&mock_bin, &parse_share_uri(vless_uri).unwrap(), true, None).unwrap();
    assert!(existing_sup.is_alive());
    let xray_slot = Arc::new(Mutex::new(Some(existing_sup)));

    let profiles = vec![
        ProxyProfile {
            id: "fast-socks".to_string(),
            name: "Fast SOCKS5".to_string(),
            kind: ProfileKind::Socks {
                version: SocksVersion::V5,
                host: "198.51.100.10".to_string(),
                port: 1080,
                secret_ref: None,
            },
            enabled: true,
            last_latency_ms: Some(20),
            last_country: Some("NL".to_string()),
            subscription_id: None,
        },
        ProxyProfile {
            id: "broken-xray".to_string(),
            name: "Broken Xray".to_string(),
            kind: ProfileKind::Xray {
                protocol: XrayProtocol::Vless,
                raw_uri_secret_ref: "nonexistent-ref".to_string(),
                summary: XraySummary::default(),
            },
            enabled: true,
            last_latency_ms: Some(100),
            last_country: None,
            subscription_id: None,
        },
    ];

    // Part A: `fast-socks` wins without resolving `broken-xray`, and clears `xray_slot`.
    let req_non_xray = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: None,
        profiles: profiles.clone(),
        dpi_strategy: DpiStrategy::Off,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: Some(tmp.path().join("missing-xray.exe")),
        allow_unpinned_xray: true,
        wireproxy_bin: None,
        secrets: Some(store.clone()),
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: None,
        bridge: None,
        xray_slot: Some(xray_slot.clone()),
        prefer_dpi_first: false,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    let res = AutoRouter::select_and_verify_with_probe(
        req_non_xray,
        |_| {},
        |_phase, _tier, label, _target, _dpi| async move {
            assert_ne!(label, "Broken Xray", "later Xray candidate should not run");
            ServiceProbeResult {
                ok: true,
                latency_ms: 20,
                exit_ip: Some("203.0.113.10".to_string()),
                exit_country: Some("NL".to_string()),
                details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 20)],
                failure: None,
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(res.selected_profile_id.as_deref(), Some("fast-socks"));
    assert!(
        xray_slot.lock().unwrap().is_none(),
        "winning non-Xray route must clear and drop existing XraySupervisor"
    );

    // Part B: When an Xray candidate IS reached and wins, `spawn_blocking` starts it lazily and populates `xray_slot`.
    let xray_profiles = vec![ProxyProfile {
        id: "good-xray".to_string(),
        name: "Good Xray".to_string(),
        kind: ProfileKind::Xray {
            protocol: XrayProtocol::Vless,
            raw_uri_secret_ref: xray_ref,
            summary: XraySummary {
                host: "203.0.113.10".to_string(),
                port: 443,
                ..XraySummary::default()
            },
        },
        enabled: true,
        last_latency_ms: Some(30),
        last_country: None,
        subscription_id: None,
    }];

    let req_xray = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: None,
        profiles: xray_profiles,
        dpi_strategy: DpiStrategy::Off,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: Some(mock_bin),
        allow_unpinned_xray: true,
        wireproxy_bin: None,
        secrets: Some(store),
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: None,
        bridge: None,
        xray_slot: Some(xray_slot.clone()),
        prefer_dpi_first: false,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    let res_xray = AutoRouter::select_and_verify_with_probe(
        req_xray,
        |_| {},
        |_phase, _tier, _label, target, _dpi| async move {
            assert!(matches!(target, UpstreamTarget::Xray { socks_port } if socks_port > 0));
            ServiceProbeResult {
                ok: true,
                latency_ms: 30,
                exit_ip: Some("203.0.113.10".to_string()),
                exit_country: Some("DE".to_string()),
                details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 30)],
                failure: None,
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(res_xray.selected_profile_id.as_deref(), Some("good-xray"));
    assert!(
        xray_slot
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(XraySupervisor::is_alive)
    );
}

struct RecordingDnsLookup {
    queried: Arc<Mutex<Vec<String>>>,
}

impl AsyncDomainLookup for RecordingDnsLookup {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<IpAddr>>> + Send + 'a>> {
        let queried = self.queried.clone();
        let host = host.to_string();
        Box::pin(async move {
            queried.lock().unwrap().push(host);
            // Return loopback with a closed port so probe fails quickly without hitting external network.
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
        })
    }
}

#[tokio::test]
async fn autoroute_smart_dns_tier_uses_configured_dns_lookup() {
    let queried = Arc::new(Mutex::new(Vec::<String>::new()));
    let dns_lookup: Arc<dyn AsyncDomainLookup> = Arc::new(RecordingDnsLookup {
        queried: queried.clone(),
    });

    let profiles = vec![
        ProxyProfile {
            id: "direct".to_string(),
            name: "Direct".to_string(),
            kind: ProfileKind::Direct,
            enabled: false,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "smart-dns-only".to_string(),
            name: "Smart DNS".to_string(),
            kind: ProfileKind::SmartDnsOnly,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
    ];

    let req = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: None,
        profiles,
        dpi_strategy: DpiStrategy::Off,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_millis(600),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: Some(dns_lookup),
        bridge: None,
        xray_slot: None,
        prefer_dpi_first: false,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    // Real `select_and_verify` starts LocalProxyBridge with `req.dns_lookup` and probes `SmartDnsDpi`.
    let _ = AutoRouter::select_and_verify(req, |_| {}).await;

    let recorded = queried.lock().unwrap().clone();
    assert!(
        recorded.iter().any(|h| h == "api.openai.com"),
        "expected SmartDnsDpi bridge probe to query dns_lookup for api.openai.com, got {recorded:?}"
    );
}

#[tokio::test]
async fn tunnel_finder_evicts_dead_cached_tunnels_and_scan_fresh_fetches_sources() {
    let feed_hits = Arc::new(AtomicUsize::new(0));
    let feed_hits_srv = feed_hits.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let feed_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits = feed_hits_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let body = "198.51.100.77:8080\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_listener.local_addr().unwrap().port();
    drop(dead_listener);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let dead_uri = format!("socks5://127.0.0.1:{dead_port}");

    let mut cache = TunnelCache::new();
    cache.upsert(vec![VerifiedTunnel {
        uri: dead_uri.clone(),
        protocol: "socks5".to_string(),
        latency_ms: 10,
        country: Some("DE".to_string()),
        verified_at_unix: now,
    }]);

    let sources = vec![format!("http://127.0.0.1:{feed_port}/proxies.txt")];
    let res = TunnelFinder::scan_with_verifier(
        &sources,
        AiService::Codex,
        &mut cache,
        &["RU".to_string()],
        &|_| {},
        |_target, _uri, _proto| async move {
            ServiceProbeResult {
                ok: false,
                latency_ms: 0,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: Some("dead".to_string()),
            }
        },
    )
    .await
    .unwrap();
    assert!(res.is_empty());
    assert!(
        !cache.entries().iter().any(|e| e.uri == dead_uri),
        "dead cached URI must be evicted after Stage 0 failure"
    );
    assert_eq!(feed_hits.load(Ordering::SeqCst), 1);

    // Put a fresh cached tunnel in cache and prove `scan_fresh_with_verifier` skips Stage 0 and hits feed.
    let alive_socks = spawn_mock_socks5_relay("api.openai.com", 443).await;
    cache.upsert(vec![VerifiedTunnel {
        uri: format!("socks5h://127.0.0.1:{alive_socks}"),
        protocol: "socks5h".to_string(),
        latency_ms: 12,
        country: Some("DE".to_string()),
        verified_at_unix: now,
    }]);

    let _ = TunnelFinder::scan_fresh_with_verifier(
        &sources,
        AiService::Codex,
        &mut cache,
        &["RU".to_string()],
        &|_| {},
        |_target, _uri, _proto| async move {
            ServiceProbeResult {
                ok: false,
                latency_ms: 0,
                exit_ip: None,
                exit_country: None,
                details: Vec::new(),
                failure: Some("skip".to_string()),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(
        feed_hits.load(Ordering::SeqCst),
        2,
        "scan_fresh_with_verifier must bypass cache and fetch fresh sources"
    );
}

#[tokio::test]
async fn verify_service_endpoints_races_cloudflare_and_ipinfo_concurrently() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("/cf-hang") {
                    // Hang longer than verify timeout to prove ipinfo resolves first concurrently.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
                let resp = if first_line.contains("/oauth-ok") {
                    "HTTP/1.1 302 Found\r\nLocation: https://accounts.google.com/v3/signin\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                } else if first_line.contains("/ipinfo-de") {
                    let body = r#"{"ip":"198.51.100.77","country":"DE"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    let base = format!("http://127.0.0.1:{srv_port}");
    let specs = vec![ServiceEndpointSpec {
        host: "accounts.google.com".to_string(),
        url: format!("{base}/oauth-ok"),
        method: reqwest::Method::GET,
        body: None,
        extra_headers: Vec::new(),
        allow_2xx: false,
        allowed_statuses: vec![400],
        allowed_redirect_host: Some("accounts.google.com"),
        required: true,
    }];
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        verify_service_endpoints_via_proxy(
            bridge.bound_port(),
            &specs,
            &format!("{base}/cf-hang"),
            &format!("{base}/ipinfo-de"),
            &["RU".to_string()],
            Duration::from_millis(900),
            None,
        ),
    )
    .await
    .expect("concurrent geo check must not stall behind hung cf_url");

    assert!(
        res.ok,
        "expected fast ipinfo fallback win, got {:?}",
        res.failure
    );
    assert_eq!(res.exit_country.as_deref(), Some("DE"));
    bridge.shutdown();
}

#[tokio::test]
async fn autoroute_prefer_dpi_first_tests_smart_dns_before_private_profiles_and_never_direct_first()
{
    let profiles = vec![
        ProxyProfile {
            id: "private-socks".to_string(),
            name: "Private Socks".to_string(),
            kind: ProfileKind::Socks {
                version: SocksVersion::V5,
                host: "198.51.100.10".to_string(),
                port: 1080,
                secret_ref: None,
            },
            enabled: true,
            last_latency_ms: Some(25),
            last_country: Some("NL".to_string()),
            subscription_id: None,
        },
        ProxyProfile {
            id: "smart-dns-only".to_string(),
            name: "Smart DNS".to_string(),
            kind: ProfileKind::SmartDnsOnly,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "direct".to_string(),
            name: "Direct + DPI".to_string(),
            kind: ProfileKind::Direct,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
    ];

    let order = Arc::new(Mutex::new(Vec::<RouteTier>::new()));
    let order_clone = order.clone();
    let req = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: Some("private-socks".to_string()),
        profiles,
        dpi_strategy: DpiStrategy::TlsRecordSplit,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: None,
        bridge: None,
        xray_slot: None,
        prefer_dpi_first: true,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    let res = AutoRouter::select_and_verify_with_probe(
        req,
        |_| {},
        move |phase, tier, _label, _target, dpi| {
            let order_clone = order_clone.clone();
            async move {
                if phase == ProbePhase::Candidate {
                    order_clone.lock().unwrap().push(tier);
                }
                if tier == RouteTier::SmartDnsDpi && dpi == DpiStrategy::TlsRecordSplit {
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 42,
                        exit_ip: Some("198.51.100.2".to_string()),
                        exit_country: Some("NL".to_string()),
                        details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 42)],
                        failure: None,
                    }
                } else {
                    ServiceProbeResult {
                        ok: false,
                        latency_ms: 0,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some("skip".to_string()),
                    }
                }
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(res.tier, RouteTier::SmartDnsDpi);
    assert_eq!(res.selected_profile_id.as_deref(), Some("smart-dns-only"));
    assert_eq!(*order.lock().unwrap(), vec![RouteTier::SmartDnsDpi]);
}

#[tokio::test]
async fn probe_tcp_endpoint_handles_ipv4_ipv6_brackets_and_invalid_inputs() {
    let v4_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4_port = v4_listener.local_addr().unwrap().port();
    let _accept_v4 = tokio::spawn(async move {
        let _ = v4_listener.accept().await;
    });

    assert!(
        probe_tcp_endpoint("127.0.0.1", v4_port, Duration::from_secs(2))
            .await
            .is_ok()
    );
    assert!(
        probe_tcp_endpoint("", 443, Duration::from_millis(500))
            .await
            .is_err()
    );
    assert!(
        probe_tcp_endpoint("127.0.0.1", 0, Duration::from_millis(500))
            .await
            .is_err()
    );

    if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
        let v6_port = v6_listener.local_addr().unwrap().port();
        let _accept_v6 =
            tokio::spawn(async move { while let Ok((_, _)) = v6_listener.accept().await {} });
        assert!(
            probe_tcp_endpoint("::1", v6_port, Duration::from_secs(2))
                .await
                .is_ok()
        );
        assert!(
            probe_tcp_endpoint("[::1]", v6_port, Duration::from_secs(2))
                .await
                .is_ok()
        );
    }

    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    assert!(
        probe_tcp_endpoint("127.0.0.1", closed_port, Duration::from_secs(1))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn verify_service_endpoints_races_reverse_ipinfo_hang_and_cf_ok() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                if first_line.contains("/ipinfo-hang") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return;
                }
                let resp = if first_line.contains("/cf-us") {
                    let body = "fl=2\nip=198.51.100.44\nloc=US\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        .to_string()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        routing,
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();

    let base = format!("http://127.0.0.1:{srv_port}");
    let specs = vec![ServiceEndpointSpec {
        host: "mock.service.local".to_string(),
        url: format!("{base}/ok"),
        method: reqwest::Method::GET,
        body: None,
        extra_headers: Vec::new(),
        allow_2xx: true,
        allowed_statuses: Vec::new(),
        allowed_redirect_host: None,
        required: true,
    }];
    let started = std::time::Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(2),
        verify_service_endpoints_via_proxy(
            bridge.bound_port(),
            &specs,
            &format!("{base}/cf-us"),
            &format!("{base}/ipinfo-hang"),
            &[],
            Duration::from_millis(900),
            None,
        ),
    )
    .await
    .expect("concurrent geo check must not stall behind hung ipinfo_url");

    assert!(res.ok, "expected fast cf win, got {:?}", res.failure);
    assert_eq!(res.exit_country.as_deref(), Some("US"));
    assert_eq!(res.exit_ip.as_deref(), Some("198.51.100.44"));
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "reverse geo race stalled for {:?}",
        started.elapsed()
    );
    bridge.shutdown();
}

#[tokio::test]
async fn autoroute_prefer_dpi_first_falls_back_through_smart_dns_and_outcome_rolls_back_bridge() {
    let dir = tempfile::tempdir().unwrap();
    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let initial_up = UpstreamTarget::Http {
        host: "127.0.0.1".to_string(),
        port: 19999,
        auth: None,
    };
    let bridge = Arc::new(
        LocalProxyBridge::start(
            0,
            None,
            initial_up.clone(),
            Arc::clone(&routing),
            DpiStrategy::Off,
            None,
            None,
        )
        .await
        .unwrap(),
    );

    let make_req = || AutoRouteRequest {
        service: AiService::Antigravity,
        profiles: vec![
            ProxyProfile {
                id: "socks-custom".to_string(),
                name: "Backup SOCKS".to_string(),
                kind: ProfileKind::Socks {
                    version: SocksVersion::V5,
                    host: "127.0.0.1".to_string(),
                    port: 10888,
                    secret_ref: None,
                },
                enabled: true,
                last_latency_ms: None,
                last_country: None,
                subscription_id: None,
            },
            ProxyProfile {
                id: "direct".to_string(),
                name: "Direct".to_string(),
                kind: ProfileKind::Direct,
                enabled: true,
                last_latency_ms: None,
                last_country: None,
                subscription_id: None,
            },
            ProxyProfile {
                id: "smart-dns-only".to_string(),
                name: "Smart DNS".to_string(),
                kind: ProfileKind::SmartDnsOnly,
                enabled: true,
                last_latency_ms: None,
                last_country: None,
                subscription_id: None,
            },
        ],
        current_profile_id: Some("direct".to_string()),
        dpi_strategy: DpiStrategy::TlsRecordSplit,
        public_pool_enabled: false,
        public_sources: Vec::new(),
        blocked_countries: Vec::new(),
        cache_path: Some(dir.path().join("cache.json")),
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::clone(&routing),
        dns_lookup: None,
        bridge: Some(Arc::clone(&bridge)),
        xray_slot: None,
        prefer_dpi_first: true,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    // Case 1: SmartDnsDpi fails Candidate -> falls back to PrivateProfile (never DirectDpi first).
    let tiers_seen = Arc::new(Mutex::new(Vec::new()));
    let tiers_clone = Arc::clone(&tiers_seen);
    let res = AutoRouter::select_and_verify_with_probe(
        make_req(),
        |_| {},
        move |phase, tier, _label, _target, _dpi| {
            let tiers_clone = Arc::clone(&tiers_clone);
            async move {
                if phase == ProbePhase::Candidate {
                    tiers_clone.lock().unwrap().push(tier);
                }
                if tier == RouteTier::PrivateProfile {
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 55,
                        exit_ip: Some("203.0.113.10".to_string()),
                        exit_country: Some("NL".to_string()),
                        details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 55)],
                        failure: None,
                    }
                } else {
                    ServiceProbeResult {
                        ok: false,
                        latency_ms: 0,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some("blocked".to_string()),
                    }
                }
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(res.tier, RouteTier::PrivateProfile);
    assert_eq!(
        *tiers_seen.lock().unwrap(),
        vec![RouteTier::SmartDnsDpi, RouteTier::PrivateProfile]
    );

    // Reset bridge to initial_up + Off, then Case 2: all candidates pass Candidate but fail PostStart -> rolls back bridge cleanly.
    bridge.swap_upstream(initial_up.clone());
    bridge.swap_dpi(DpiStrategy::Off);
    let outcome = AutoRouter::select_and_verify_with_probe_outcome(
        make_req(),
        |_| {},
        |phase, _tier, _label, _target, _dpi| async move {
            match phase {
                ProbePhase::Candidate => ServiceProbeResult {
                    ok: true,
                    latency_ms: 10,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: None,
                },
                ProbePhase::PostStart => ServiceProbeResult {
                    ok: false,
                    latency_ms: 0,
                    exit_ip: None,
                    exit_country: None,
                    details: Vec::new(),
                    failure: Some("post-verify failed".to_string()),
                },
            }
        },
    )
    .await
    .unwrap();

    assert!(!outcome.probe.ok);
    assert!(outcome.rolled_back);
    assert_eq!(outcome.target_label, "Direct");
    assert_eq!(bridge.current_upstream(), initial_up);
    assert_eq!(bridge.current_dpi(), DpiStrategy::Off);

    // Case 3: strict_proxy_only skips DirectDpi & SmartDnsDpi even when prefer_dpi_first is true
    let strict_tiers = Arc::new(Mutex::new(Vec::new()));
    let strict_clone = Arc::clone(&strict_tiers);
    let mut strict_req = make_req();
    strict_req.strict_proxy_only = true;
    let strict_res = AutoRouter::select_and_verify_with_probe(
        strict_req,
        |_| {},
        move |phase, tier, _label, _target, _dpi| {
            let strict_clone = Arc::clone(&strict_clone);
            async move {
                if phase == ProbePhase::Candidate {
                    strict_clone.lock().unwrap().push(tier);
                }
                ServiceProbeResult {
                    ok: tier == RouteTier::PrivateProfile,
                    latency_ms: 25,
                    exit_ip: Some("203.0.113.99".to_string()),
                    exit_country: Some("NL".to_string()),
                    details: Vec::new(),
                    failure: (tier != RouteTier::PrivateProfile).then(|| "skipped".to_string()),
                }
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(strict_res.tier, RouteTier::PrivateProfile);
    assert_eq!(
        *strict_tiers.lock().unwrap(),
        vec![RouteTier::PrivateProfile]
    );
    bridge.shutdown();
}

#[test]
fn probe_failure_classification_and_required_vs_advisory_verdict() {
    let codex_specs = endpoint_specs_for_service(AiService::Codex);
    assert!(
        codex_specs
            .iter()
            .any(|s| s.host == "api.openai.com" && s.required),
        "api.openai.com must be required for Codex"
    );
    assert!(
        codex_specs
            .iter()
            .any(|s| s.host == "chatgpt.com" && !s.required),
        "chatgpt.com must be advisory (required=false) for Codex"
    );

    let claude_specs = endpoint_specs_for_service(AiService::Claude);
    assert!(
        claude_specs
            .iter()
            .any(|s| s.host == "api.anthropic.com" && s.required)
    );
    assert!(
        claude_specs
            .iter()
            .any(|s| s.host == "claude.ai" && !s.required)
    );

    assert_eq!(
        classify_probe_failure("HTTP 403 (cf-mitigated challenge)"),
        ProbeFailureKind::BotChallenge
    );
    assert_eq!(
        classify_probe_failure("HTTP 403 prohibited_content"),
        ProbeFailureKind::PolicyOrSafety
    );
    assert_eq!(
        classify_probe_failure("HTTP 429 insufficient_quota"),
        ProbeFailureKind::SubscriptionOrQuota
    );
    assert_eq!(
        classify_probe_failure("HTTP 403 geo-blocked: region is not supported"),
        ProbeFailureKind::GeoBlocked
    );

    // Advisory host failing with Cloudflare bot challenge must NOT fail overall Codex verdict
    let advisory_details = vec![
        EndpointProbeDetail::ok("api.openai.com", 401, 45).with_required(true),
        EndpointProbeDetail::failed("chatgpt.com", Some(403), 60, "cf-mitigated")
            .with_required(false)
            .with_failure_kind(ProbeFailureKind::BotChallenge),
    ];
    let ok_verdict = evaluate_probe_verdict(&advisory_details, Some("NL"), &["RU".to_string()]);
    assert!(
        ok_verdict.ok,
        "advisory failure must not fail required verdict: {:?}",
        ok_verdict.failure
    );
    assert_eq!(ok_verdict.classify_failure(), None);

    // Required endpoint failing must fail even when advisory passes
    let req_fail_details = vec![
        EndpointProbeDetail::failed("api.openai.com", None, 120, "operation timed out")
            .with_required(true),
        EndpointProbeDetail::ok("chatgpt.com", 200, 30).with_required(false),
    ];
    let fail_verdict = evaluate_probe_verdict(&req_fail_details, Some("NL"), &[]);
    assert!(!fail_verdict.ok);
    assert_eq!(
        fail_verdict.classify_failure(),
        Some(ProbeFailureKind::Timeout)
    );
}

#[tokio::test]
async fn autoroute_skips_tcp_precheck_for_amneziawg_and_node_cooldown_and_poststart_kill_switch_recover()
 {
    clear_all_node_cooldowns();
    let cooldown_key = "test-node-cooldown-key";
    assert!(!is_node_in_cooldown(cooldown_key));
    record_node_cooldown(cooldown_key);
    assert!(is_node_in_cooldown(cooldown_key));
    clear_all_node_cooldowns();

    // Closed local port for TCP vs UDP pre-check behavior comparison
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead.local_addr().unwrap().port();
    drop(dead);

    let routing = Arc::new(RwLock::new(RoutingConfig::default()));
    let bridge = Arc::new(
        LocalProxyBridge::start(
            0,
            None,
            UpstreamTarget::Direct,
            routing.clone(),
            DpiStrategy::Off,
            None,
            None,
        )
        .await
        .unwrap(),
    );

    let socks_profile = ProxyProfile {
        id: "dead-socks".to_string(),
        name: "Dead SOCKS".to_string(),
        kind: ProfileKind::Socks {
            version: SocksVersion::V5,
            host: "127.0.0.1".to_string(),
            port: dead_port,
            secret_ref: None,
        },
        enabled: true,
        last_latency_ms: None,
        last_country: None,
        subscription_id: None,
    };
    let awg_profile = ProxyProfile {
        id: "udp-awg".to_string(),
        name: "UDP AWG".to_string(),
        kind: ProfileKind::AmneziaWg {
            raw_config_secret_ref: "missing-secret".to_string(),
            summary: AmneziaWgSummary {
                host: "127.0.0.1".to_string(),
                port: dead_port,
                address: None,
                obfuscated: true,
                remark: None,
            },
        },
        enabled: true,
        last_latency_ms: None,
        last_country: None,
        subscription_id: None,
    };

    let req = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: None,
        profiles: vec![socks_profile, awg_profile],
        dpi_strategy: DpiStrategy::Off,
        blocked_countries: Vec::new(),
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 60,
        probe_timeout: Duration::from_secs(1),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: true,
        secrets: None,
        strict_proxy_only: true,
        prefer_dpi_first: false,
        bridge: Some(bridge.clone()),
        routing: routing.clone(),
        dns_lookup: None,
        xray_slot: None,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };

    let outcome = AutoRouter::select_and_verify_outcome(req, |_| {})
        .await
        .unwrap();
    assert!(!outcome.probe.ok);
    let socks_attempt = outcome
        .attempts
        .iter()
        .find(|a| a.candidate_label == "Dead SOCKS")
        .expect("Dead SOCKS attempt recorded");
    assert!(
        socks_attempt.detail.contains("недоступен"),
        "expected TCP pre-check failure for SOCKS, got: {}",
        socks_attempt.detail
    );
    let awg_attempt = outcome
        .attempts
        .iter()
        .find(|a| a.candidate_label == "UDP AWG")
        .expect("UDP AWG attempt recorded");
    assert!(
        !awg_attempt.detail.contains("недоступен"),
        "UDP AmneziaWG must skip TCP pre-check and fail at wireproxy/secret stage instead, got: {}",
        awg_attempt.detail
    );

    // Pre-tripped kill switch must not deadlock PostStart when testing a proxy candidate
    bridge.set_kill_switch(true);
    bridge.set_kill_switch_tripped(true);
    assert!(bridge.kill_switch_tripped());

    // Live HTTP CONNECT echo proxy so bridge's PostStart probe goes through non-Direct upstream
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = upstream_listener.local_addr().unwrap().port();
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = srv_listener.local_addr().unwrap().port();

    tokio::spawn(async move {
        if let Ok((mut s, _)) = srv_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
        }
    });
    tokio::spawn(async move {
        while let Ok((mut c, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = c.read(&mut buf).await;
                let _ = c
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await;
            });
        }
    });

    let live_proxy = ProxyProfile {
        id: "live-http".to_string(),
        name: "Live HTTP".to_string(),
        kind: ProfileKind::Http {
            host: "127.0.0.1".to_string(),
            port: up_port,
            tls: false,
            secret_ref: None,
        },
        enabled: true,
        last_latency_ms: None,
        last_country: None,
        subscription_id: None,
    };

    let ks_req = AutoRouteRequest {
        service: AiService::Codex,
        current_profile_id: None,
        profiles: vec![live_proxy],
        dpi_strategy: DpiStrategy::Off,
        blocked_countries: Vec::new(),
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 60,
        probe_timeout: Duration::from_secs(1),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: true,
        secrets: None,
        strict_proxy_only: true,
        prefer_dpi_first: false,
        bridge: Some(bridge.clone()),
        routing,
        dns_lookup: None,
        xray_slot: None,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: HashMap::new(),
    };
    let ks_res = AutoRouter::select_and_verify_with_probe_outcome(
        ks_req,
        |_| {},
        move |_phase, _tier, _label, _target, _dpi| async move {
            ServiceProbeResult {
                ok: srv_port > 0,
                latency_ms: 12,
                exit_ip: Some("203.0.113.10".to_string()),
                exit_country: Some("NL".to_string()),
                details: vec![EndpointProbeDetail::ok("api.openai.com", 200, 12)],
                failure: None,
            }
        },
    )
    .await
    .unwrap();
    assert!(ks_res.probe.ok);
    assert!(
        !bridge.kill_switch_tripped(),
        "successful PostStart on tunnel candidate must clear kill_switch_tripped"
    );

    bridge.shutdown();
}

#[test]
fn parse_user_proxy_input_supports_cabinet_shorthand_and_rejects_invalid() {
    use agent_ai_proxy_net_engine::finder::parse_user_proxy_input;
    use agent_ai_proxy_net_engine::upstream::ProxyCredentials;

    // 1. ip:port:user:pass (including ':' and '#' inside password) -> HTTP default
    let (target, host, port, proto) =
        parse_user_proxy_input("198.51.100.42:8000:alice:p@ss:w#rd").unwrap();
    assert_eq!(host, "198.51.100.42");
    assert_eq!(port, 8000);
    assert_eq!(proto, "http");
    assert_eq!(
        target,
        UpstreamTarget::Http {
            host: "198.51.100.42".to_string(),
            port: 8000,
            auth: Some(ProxyCredentials {
                username: "alice".to_string(),
                password: "p@ss:w#rd".to_string(),
            }),
        }
    );

    // 2. user:pass@ip:port (with '@' and ':' in password) -> HTTP default
    let (target, host, port, proto) =
        parse_user_proxy_input("bob:s@cret:123@203.0.113.7:3128").unwrap();
    assert_eq!(host, "203.0.113.7");
    assert_eq!(port, 3128);
    assert_eq!(proto, "http");
    assert_eq!(
        target,
        UpstreamTarget::Http {
            host: "203.0.113.7".to_string(),
            port: 3128,
            auth: Some(ProxyCredentials {
                username: "bob".to_string(),
                password: "s@cret:123".to_string(),
            }),
        }
    );

    // 3. ip:port@user:pass -> HTTP default
    let (target, host, port, proto) =
        parse_user_proxy_input("203.0.113.8:8080@carol:pass42").unwrap();
    assert_eq!(host, "203.0.113.8");
    assert_eq!(port, 8080);
    assert_eq!(proto, "http");
    assert_eq!(
        target,
        UpstreamTarget::Http {
            host: "203.0.113.8".to_string(),
            port: 8080,
            auth: Some(ProxyCredentials {
                username: "carol".to_string(),
                password: "pass42".to_string(),
            }),
        }
    );

    // 4. Bare host:port (IPv4 & domain)
    let (target, host, port, proto) = parse_user_proxy_input("proxy.example.com:8080").unwrap();
    assert_eq!(host, "proxy.example.com");
    assert_eq!(port, 8080);
    assert_eq!(proto, "http");
    assert_eq!(
        target,
        UpstreamTarget::Http {
            host: "proxy.example.com".to_string(),
            port: 8080,
            auth: None,
        }
    );

    // 5. IPv6 shorthand with and without credentials
    let (target, host, port, proto) =
        parse_user_proxy_input("[2001:db8::1]:1080:ipv6user:ipv6pass").unwrap();
    assert_eq!(host, "2001:db8::1");
    assert_eq!(port, 1080);
    assert_eq!(proto, "http");
    assert_eq!(
        target,
        UpstreamTarget::Http {
            host: "2001:db8::1".to_string(),
            port: 1080,
            auth: Some(ProxyCredentials {
                username: "ipv6user".to_string(),
                password: "ipv6pass".to_string(),
            }),
        }
    );

    // 6. Explicit scheme + ip:port:user:pass (both `://` and `:` forms)
    let (target, host, port, proto) =
        parse_user_proxy_input("socks5://198.51.100.55:1080:u1:p1").unwrap();
    assert_eq!(host, "198.51.100.55");
    assert_eq!(port, 1080);
    assert_eq!(proto, "socks5");
    assert_eq!(
        target,
        UpstreamTarget::Socks5 {
            host: "198.51.100.55".to_string(),
            port: 1080,
            auth: Some(ProxyCredentials {
                username: "u1".to_string(),
                password: "p1".to_string(),
            }),
        }
    );

    let (target, _, _, proto) = parse_user_proxy_input("socks5:198.51.100.55:1080:u2:p2").unwrap();
    assert_eq!(proto, "socks5");
    assert_eq!(
        target,
        UpstreamTarget::Socks5 {
            host: "198.51.100.55".to_string(),
            port: 1080,
            auth: Some(ProxyCredentials {
                username: "u2".to_string(),
                password: "p2".to_string(),
            }),
        }
    );

    // 7. Standard URI remains supported
    let (target, host, port, proto) =
        parse_user_proxy_input("socks5://user:pass@198.51.100.10:1080").unwrap();
    assert_eq!(host, "198.51.100.10");
    assert_eq!(port, 1080);
    assert_eq!(proto, "socks5");
    assert_eq!(
        target,
        UpstreamTarget::Socks5 {
            host: "198.51.100.10".to_string(),
            port: 1080,
            auth: Some(ProxyCredentials {
                username: "user".to_string(),
                password: "pass".to_string(),
            }),
        }
    );

    // 8. Invalid inputs are rejected cleanly
    for bad in [
        "",
        "not-a-proxy",
        "word:8080:u:p",
        "198.51.100.10:0",
        "198.51.100.10:99999:u:p",
        "1.2.3.999:8000:u:p",
        "ftp://198.51.100.10:21",
        "198.51.100.10:8000 :u:p",
    ] {
        assert!(
            parse_user_proxy_input(bad).is_err(),
            "expected `{bad}` to be rejected"
        );
    }
}

#[tokio::test]
async fn finder_and_probe_reject_region_not_supported_geo_blocks() {
    assert_eq!(
        contains_geo_block_marker("HTTP 403: region not supported for this account"),
        Some("region not supported")
    );
    assert_eq!(
        classify_probe_failure("region not supported"),
        ProbeFailureKind::GeoBlocked
    );

    let geo_socks_port = spawn_mock_socks5_relay("api.openai.com", 443).await;
    let ok_socks_port = spawn_mock_socks5_relay("api.openai.com", 443).await;
    let geo_uri = format!("socks5h://127.0.0.1:{geo_socks_port}");
    let ok_uri = format!("socks5h://127.0.0.1:{ok_socks_port}");

    let mut cache = TunnelCache::new();
    let ok_uri_clone = ok_uri.clone();
    let found = TunnelFinder::scan_uris_with_verifier(
        vec![geo_uri, ok_uri.clone()],
        AiService::Codex,
        &mut cache,
        &["RU".to_string()],
        &|_| {},
        move |_target, uri, _proto| {
            let ok_uri = ok_uri_clone.clone();
            async move {
                if uri == ok_uri {
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 50,
                        exit_ip: Some("203.0.113.10".to_string()),
                        exit_country: Some("NL".to_string()),
                        details: vec![EndpointProbeDetail::ok("api.openai.com", 401, 50)],
                        failure: None,
                    }
                } else {
                    // Even if caller mistakenly marks ok=true, GeoBlocked detail must be rejected.
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 20,
                        exit_ip: Some("203.0.113.20".to_string()),
                        exit_country: Some("DE".to_string()),
                        details: vec![EndpointProbeDetail::failed(
                            "api.openai.com",
                            Some(403),
                            20,
                            "region not supported",
                        )],
                        failure: None,
                    }
                }
            }
        },
    )
    .await;

    assert_eq!(found.len(), 1);
    assert_eq!(found[0].uri, ok_uri);
}

#[tokio::test]
async fn probe_two_mode_geo_attestation_origin_passthrough_and_clean_dns_tcp() {
    use agent_ai_proxy_net_engine::probe::{
        CloudflareTrace, ProbeGeoMode, attest_smart_dns_proxy_ips, evaluate_smart_dns_verdict,
        is_origin_passthrough_ip, probe_tcp_endpoint_with_dns,
        verify_service_endpoints_via_proxy_with_mode,
    };

    // 1. Origin passthrough CIDR detection (Google GFE v4/v6 & Cloudflare Edge v4/v6)
    assert!(is_origin_passthrough_ip(
        "cloudcode-pa.googleapis.com",
        "172.217.115.4".parse().unwrap()
    ));
    assert!(is_origin_passthrough_ip(
        "gemini.google.com",
        "142.251.153.2".parse().unwrap()
    ));
    assert!(is_origin_passthrough_ip(
        "gemini.google.com",
        "2a00:1450:4001:800::200e".parse().unwrap()
    ));
    assert!(is_origin_passthrough_ip(
        "chatgpt.com",
        "104.18.32.47".parse().unwrap()
    ));
    assert!(is_origin_passthrough_ip(
        "api.openai.com",
        "172.66.0.243".parse().unwrap()
    ));
    assert!(is_origin_passthrough_ip(
        "claude.ai",
        "2606:4700::6812:202f".parse().unwrap()
    ));
    // Foreign SmartDNS reverse-proxy IPs must NOT be classified as passthrough
    assert!(!is_origin_passthrough_ip(
        "cloudcode-pa.googleapis.com",
        "2.26.229.27".parse().unwrap()
    ));
    assert!(!is_origin_passthrough_ip(
        "gemini.google.com",
        "45.131.64.204".parse().unwrap()
    ));

    // 2. Expanded GEO_BLOCK_MARKERS
    assert_eq!(
        contains_geo_block_marker("https://gemini.google.com/gems/view"),
        Some("/gems/view")
    );
    assert_eq!(
        contains_geo_block_marker(r#"{"error":"region_not_supported"}"#),
        Some("region_not_supported")
    );
    assert_eq!(
        contains_geo_block_marker("app_unavailable_in_region"),
        Some("app_unavailable_in_region")
    );

    // 3. attest_smart_dns_proxy_ips rejects origin passthrough in RU/unknown, accepts proxy IPs
    let blocked = vec!["RU".to_string()];
    let bad_comss = vec![
        (
            "cloudcode-pa.googleapis.com".to_string(),
            vec!["172.217.115.4".parse().unwrap()],
        ),
        (
            "aicode.googleapis.com".to_string(),
            vec!["172.217.115.4".parse().unwrap()],
        ),
    ];
    assert!(
        attest_smart_dns_proxy_ips(AiService::Antigravity, &bad_comss, Some("RU"), &blocked)
            .is_err()
    );
    assert!(
        attest_smart_dns_proxy_ips(AiService::Antigravity, &bad_comss, None, &blocked).is_err()
    );
    // Allowed if direct country itself is non-blocked (e.g. DE)
    assert!(
        attest_smart_dns_proxy_ips(AiService::Antigravity, &bad_comss, Some("DE"), &blocked)
            .is_ok()
    );

    let good_lunemi = vec![
        (
            "cloudcode-pa.googleapis.com".to_string(),
            vec!["2.26.229.27".parse().unwrap()],
        ),
        (
            "aicode.googleapis.com".to_string(),
            vec!["2.26.229.27".parse().unwrap()],
        ),
    ];
    assert!(
        attest_smart_dns_proxy_ips(AiService::Antigravity, &good_lunemi, Some("RU"), &blocked)
            .is_ok()
    );

    // 4. SmartDns verdict MUST NOT reject because direct ipinfo/cf returned RU
    let direct_ru = CloudflareTrace {
        ip: "95.165.1.1".to_string(),
        country: "RU".to_string(),
    };
    let smart_de = CloudflareTrace {
        ip: "31.76.24.175".to_string(),
        country: "DE".to_string(),
    };
    let ok_ep = vec![EndpointProbeDetail::ok(
        "cloudcode-pa.googleapis.com",
        401,
        45,
    )];
    let verdict_ok = evaluate_smart_dns_verdict(
        AiService::Antigravity,
        &ok_ep,
        Some(&good_lunemi),
        Some(&direct_ru),
        Some(&smart_de),
        &blocked,
    );
    assert!(
        verdict_ok.ok,
        "expected SmartDns ok, got {:?}",
        verdict_ok.failure
    );
    assert_eq!(verdict_ok.exit_country.as_deref(), Some("DE"));
    assert_eq!(verdict_ok.exit_ip.as_deref(), Some("31.76.24.175"));

    // For Codex, missing smart_trace in RU must fail (mandatory non-blocked trace)
    let codex_good = vec![(
        "api.openai.com".to_string(),
        vec!["2.26.229.27".parse().unwrap()],
    )];
    let codex_no_trace = evaluate_smart_dns_verdict(
        AiService::Codex,
        &[EndpointProbeDetail::ok("api.openai.com", 401, 40)],
        Some(&codex_good),
        Some(&direct_ru),
        None,
        &blocked,
    );
    assert!(!codex_no_trace.ok);

    // For Antigravity, attested proxy IPs + ok endpoints pass even without chatgpt trace
    let ag_no_trace = evaluate_smart_dns_verdict(
        AiService::Antigravity,
        &ok_ep,
        Some(&good_lunemi),
        Some(&direct_ru),
        None,
        &blocked,
    );
    assert!(ag_no_trace.ok);

    // 5. FullTunnel 3rd fallback (chatgpt.com/cdn-cgi/trace) rescues when cf & ipinfo fail
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let resp = if first.contains("/chatgpt-trace") {
                    let body = "ip=31.76.24.175\nloc=NL\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if first.contains("/api-ok") {
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                } else {
                    "HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let bridge = LocalProxyBridge::start(
        0,
        None,
        UpstreamTarget::Direct,
        Arc::new(RwLock::new(RoutingConfig::default())),
        DpiStrategy::Off,
        None,
        None,
    )
    .await
    .unwrap();
    let base = format!("http://127.0.0.1:{srv_port}");
    let specs = vec![ServiceEndpointSpec {
        host: "api.openai.com".to_string(),
        url: format!("{base}/api-ok"),
        method: reqwest::Method::GET,
        body: None,
        extra_headers: Vec::new(),
        allow_2xx: false,
        allowed_statuses: vec![401],
        allowed_redirect_host: None,
        required: true,
    }];
    let res3 = verify_service_endpoints_via_proxy_with_mode(
        bridge.bound_port(),
        AiService::Codex,
        &specs,
        &format!("{base}/cf-fail"),
        &format!("{base}/ipinfo-fail"),
        Some(&format!("{base}/chatgpt-trace")),
        &blocked,
        Duration::from_secs(2),
        None,
        ProbeGeoMode::FullTunnel,
        None,
    )
    .await;
    assert!(
        res3.ok,
        "3rd fallback trace should rescue FullTunnel probe: {:?}",
        res3.failure
    );
    assert_eq!(res3.exit_country.as_deref(), Some("NL"));
    bridge.shutdown();

    // 6. probe_tcp_endpoint_with_dns resolves hostname via clean lookup before OS DNS
    struct MockTcpDns;
    impl AsyncDomainLookup for MockTcpDns {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
        ) -> Pin<Box<dyn Future<Output = NetResult<Vec<IpAddr>>> + Send + 'a>> {
            let matched = host == "clean-dns-node.invalid";
            Box::pin(async move {
                if matched {
                    Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
                } else {
                    Ok(Vec::new())
                }
            })
        }
    }
    let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp_srv.local_addr().unwrap().port();
    let _accept = tokio::spawn(async move {
        let _ = tcp_srv.accept().await;
    });
    let dns = MockTcpDns;
    assert!(
        probe_tcp_endpoint_with_dns(
            "clean-dns-node.invalid",
            tcp_port,
            Duration::from_secs(2),
            Some(&dns),
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn autoroute_stability_sorting_builtin_warp_tier_and_resilient_feed_fetch() {
    use agent_ai_proxy_core::{DnsProtocol, DnsRoutingScope, DnsServerConfig};
    use agent_ai_proxy_net_engine::autoroute::AsyncDnsCandidateResolver;
    use agent_ai_proxy_net_engine::finder::{
        feed_bootstrap_ips_for_host, fetch_all_sources_with_dns,
    };

    clear_all_node_cooldowns();

    // 1. Stability score prioritizes stable profile (98%, 120ms) over flaky faster profile (40%, 20ms),
    //    and Tier 2 BuiltInWarp runs before SmartDnsDpi & PublicPool & DirectDpi.
    let profiles = vec![
        ProxyProfile {
            id: "flaky-fast".to_string(),
            name: "Flaky Fast".to_string(),
            kind: ProfileKind::Socks {
                version: SocksVersion::V5,
                host: "198.51.100.1".to_string(),
                port: 1080,
                secret_ref: None,
            },
            enabled: true,
            last_latency_ms: Some(20),
            last_country: Some("NL".to_string()),
            subscription_id: None,
        },
        ProxyProfile {
            id: "stable-slower".to_string(),
            name: "Stable Slower".to_string(),
            kind: ProfileKind::Socks {
                version: SocksVersion::V5,
                host: "198.51.100.2".to_string(),
                port: 1080,
                secret_ref: None,
            },
            enabled: true,
            last_latency_ms: Some(120),
            last_country: Some("DE".to_string()),
            subscription_id: None,
        },
        ProxyProfile {
            id: "builtin-warp".to_string(),
            name: "Cloudflare WARP".to_string(),
            kind: ProfileKind::BuiltInWarp,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "smart-dns-only".to_string(),
            name: "Smart DNS".to_string(),
            kind: ProfileKind::SmartDnsOnly,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
        ProxyProfile {
            id: "direct".to_string(),
            name: "Direct".to_string(),
            kind: ProfileKind::Direct,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
            subscription_id: None,
        },
    ];

    let mut scores = HashMap::new();
    scores.insert("flaky-fast".to_string(), 40);
    scores.insert("stable-slower".to_string(), 98);

    let seen = Arc::new(Mutex::new(Vec::<(RouteTier, String)>::new()));
    let seen_clone = seen.clone();

    let req = AutoRouteRequest {
        service: AiService::Antigravity,
        current_profile_id: None,
        profiles: profiles.clone(),
        dpi_strategy: DpiStrategy::AutoCombo,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: None,
        bridge: None,
        xray_slot: None,
        prefer_dpi_first: false,
        strict_proxy_only: false,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: scores.clone(),
    };

    let res = AutoRouter::select_and_verify_with_probe(
        req,
        |_| {},
        move |phase, tier, label, _target, _dpi| {
            let seen_clone = seen_clone.clone();
            async move {
                if phase == ProbePhase::Candidate {
                    seen_clone.lock().unwrap().push((tier, label));
                }
                if tier == RouteTier::DirectDpi {
                    ServiceProbeResult {
                        ok: true,
                        latency_ms: 50,
                        exit_ip: Some("203.0.113.5".to_string()),
                        exit_country: Some("DE".to_string()),
                        details: vec![EndpointProbeDetail::ok(
                            "cloudcode-pa.googleapis.com",
                            401,
                            50,
                        )],
                        failure: None,
                    }
                } else {
                    ServiceProbeResult {
                        ok: false,
                        latency_ms: 0,
                        exit_ip: None,
                        exit_country: None,
                        details: Vec::new(),
                        failure: Some("fail".to_string()),
                    }
                }
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(res.tier, RouteTier::DirectDpi);
    let seq = seen.lock().unwrap().clone();
    assert_eq!(
        seq,
        vec![
            (RouteTier::PrivateProfile, "Stable Slower".to_string()),
            (RouteTier::PrivateProfile, "Flaky Fast".to_string()),
            (RouteTier::BuiltInWarp, "Cloudflare WARP".to_string()),
            (RouteTier::SmartDnsDpi, "Smart DNS".to_string()),
            (RouteTier::DirectDpi, "Direct".to_string()),
        ]
    );

    // 2. strict_proxy_only allows BuiltInWarp while skipping SmartDnsDpi and DirectDpi
    let strict_req = AutoRouteRequest {
        service: AiService::Antigravity,
        current_profile_id: None,
        profiles,
        dpi_strategy: DpiStrategy::AutoCombo,
        blocked_countries: vec!["RU".to_string()],
        public_pool_enabled: false,
        public_sources: Vec::new(),
        cache_path: None,
        cache_max_age_secs: 3600,
        probe_timeout: Duration::from_secs(2),
        xray_bin: None,
        wireproxy_bin: None,
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        dns_lookup: None,
        bridge: None,
        xray_slot: None,
        prefer_dpi_first: false,
        strict_proxy_only: true,
        dns_servers: Vec::new(),
        preferred_dns_id: None,
        dns_candidate_resolver: None,
        node_stability_scores: scores,
    };
    let warp_win = AutoRouter::select_and_verify_with_probe(
        strict_req,
        |_| {},
        |_phase, tier, _label, _target, _dpi| async move {
            ServiceProbeResult {
                ok: tier == RouteTier::BuiltInWarp,
                latency_ms: 44,
                exit_ip: Some("104.28.1.2".to_string()),
                exit_country: Some("NL".to_string()),
                details: vec![EndpointProbeDetail::ok(
                    "cloudcode-pa.googleapis.com",
                    401,
                    44,
                )],
                failure: (tier != RouteTier::BuiltInWarp).then(|| "skip".to_string()),
            }
        },
    )
    .await
    .unwrap();
    assert_eq!(warp_win.tier, RouteTier::BuiltInWarp);
    assert_eq!(
        warp_win.selected_profile_id.as_deref(),
        Some("builtin-warp")
    );

    // 3. Resilient feed fetcher resolves feed host via AsyncDnsCandidateResolver::resolve_clean
    assert!(feed_bootstrap_ips_for_host("raw.githubusercontent.com").is_some());
    assert!(feed_bootstrap_ips_for_host("cdn.jsdelivr.net").is_some());

    let feed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let feed_port = feed_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = feed_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let body = "socks5://198.51.100.88:1080\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    struct MockFeedDnsResolver;
    impl AsyncDnsCandidateResolver for MockFeedDnsResolver {
        fn resolve_with_server<'a>(
            &'a self,
            _server: &'a DnsServerConfig,
            _host: &'a str,
            _dpi: &'a DpiStrategy,
        ) -> Pin<Box<dyn Future<Output = NetResult<Vec<IpAddr>>> + Send + 'a>> {
            Box::pin(async { Ok(vec!["2.26.229.27".parse().unwrap()]) })
        }

        fn resolve_clean<'a>(
            &'a self,
            host: &'a str,
            _dpi: &'a DpiStrategy,
        ) -> Pin<Box<dyn Future<Output = NetResult<Vec<IpAddr>>> + Send + 'a>> {
            let ok = host.eq_ignore_ascii_case("mock-feed.nonexistent.invalid");
            Box::pin(async move {
                if ok {
                    Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
                } else {
                    Ok(Vec::new())
                }
            })
        }
    }

    let feed_resolver = MockFeedDnsResolver;
    let fetched = fetch_all_sources_with_dns(
        &[format!(
            "http://mock-feed.nonexistent.invalid:{feed_port}/proxies.txt"
        )],
        Some(&feed_resolver),
        &DpiStrategy::AutoCombo,
    )
    .await;
    assert_eq!(fetched, vec!["socks5://198.51.100.88:1080".to_string()]);

    // Verify DnsServerConfig with GlobalAiDomains compiles with Multi-SmartDNS race inputs
    let _sample_dns = DnsServerConfig {
        id: "lunemi-doh".to_string(),
        name: "Lunemi".to_string(),
        protocol: DnsProtocol::Doh,
        endpoint: "https://lunemi.ru/dns-query".to_string(),
        bootstrap_ips: vec!["2.26.229.27".parse().unwrap()],
        port: None,
        sni_override: None,
        use_dpi_desync: true,
        routing_scope: DnsRoutingScope::GlobalAiDomains,
        built_in: true,
    };
}
