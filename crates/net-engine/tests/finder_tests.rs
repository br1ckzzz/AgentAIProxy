use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agent_ai_proxy_core::{
    AiService, DpiStrategy, ProfileKind, ProxyProfile, RoutingConfig, SecretStore, SocksVersion,
};
use agent_ai_proxy_net_engine::autoroute::{AutoRouteRequest, AutoRouter, ProbePhase, RouteTier};
use agent_ai_proxy_net_engine::bridge::LocalProxyBridge;
use agent_ai_proxy_net_engine::finder::{
    TunnelCache, TunnelFinder, VerifiedTunnel, default_public_proxy_sources, parse_proxy_feed,
};
use agent_ai_proxy_net_engine::probe::{
    EndpointProbeDetail, ServiceEndpointSpec, ServiceProbeResult, contains_geo_block_marker,
    endpoint_specs_for_service, evaluate_probe_verdict, parse_cloudflare_trace, parse_ipinfo_json,
    verify_service_endpoints_via_proxy,
};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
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
    let raw = "127.0.0.1:8080\n10.0.0.1:1080\nsocks5://198.51.100.2:1080\n198.51.100.2:8080\nsocks5://198.51.100.2:1080\n";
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
        },
        ProxyProfile {
            id: "direct".to_string(),
            name: "Direct".to_string(),
            kind: ProfileKind::Direct,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
        },
        ProxyProfile {
            id: "smart-dns-only".to_string(),
            name: "Smart DNS".to_string(),
            kind: ProfileKind::SmartDnsOnly,
            enabled: true,
            last_latency_ms: None,
            last_country: None,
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
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        bridge: None,
        xray_slot: None,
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
        allow_unpinned_xray: false,
        secrets: None,
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        bridge: None,
        xray_slot: None,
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
        allow_unpinned_xray: false,
        secrets: None,
        routing,
        bridge: Some(bridge.clone()),
        xray_slot: None,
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
        allow_unpinned_xray: false,
        secrets: Some(store),
        routing: Arc::new(RwLock::new(RoutingConfig::default())),
        bridge: None,
        xray_slot: None,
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

    let alive_uri = format!("socks5://127.0.0.1:{alive_socks_port}");
    let blocked_uri = format!("socks5://127.0.0.1:{blocked_socks_port}");
    let dead_uri = format!("socks5://127.0.0.1:{dead_port}");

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
