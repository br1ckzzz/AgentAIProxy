use agent_ai_proxy_core::{
    AppConfig, AppPaths, ConfigStore, DnsProtocol, DnsRoutingScope, DnsServerConfig, DomainRule,
    KillOnDropJob, LogLevel, LogRingBuffer, RedactingLogLayer, RouteAction, RoutingConfig,
    SecretStore, pinned_artifacts, redact_secrets, verify_file_sha256,
};
use std::path::PathBuf;
use tracing_subscriber::layer::SubscriberExt;

#[test]
fn routing_keeps_ru_and_loopback_direct_and_routes_ai_domains() {
    let routing = RoutingConfig::default();
    assert_eq!(routing.classify("sberbank.ru"), RouteAction::Direct);
    assert_eq!(routing.classify("localhost"), RouteAction::Direct);
    assert_eq!(routing.classify("127.0.0.1"), RouteAction::Direct);
    assert_eq!(
        routing.classify("cloudcode-pa.googleapis.com"),
        RouteAction::Proxy
    );
    assert_eq!(
        routing.classify("alkalimakersuite-pa.googleapis.com"),
        RouteAction::Proxy
    );
    assert_eq!(routing.classify("accounts.google.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("labs.google"), RouteAction::Proxy);
    assert_eq!(routing.classify("flow.google"), RouteAction::Proxy);
    assert_eq!(routing.classify("flow.google.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("flowmusic.app"), RouteAction::Proxy);
    assert_eq!(routing.classify("www.flowmusic.app"), RouteAction::Proxy);
    assert_eq!(routing.classify("ogs.google.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("myaccount.google.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("accounts.youtube.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("gds.google.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("consent.google.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("apis.google.com"), RouteAction::Proxy);
    assert_eq!(
        routing.classify("geminiweb-pa.clients6.google.com"),
        RouteAction::Proxy
    );
    assert_eq!(
        routing.classify("developers.google.com"),
        RouteAction::Proxy
    );
    assert_eq!(routing.classify("api.openai.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("api.anthropic.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("api2.cursor.sh"), RouteAction::Proxy);
    assert_eq!(
        routing.classify("oaisidekickupdates.blob.core.windows.net"),
        RouteAction::Proxy
    );
    // Representative checks across all 5 expanded AI domain categories
    assert_eq!(routing.classify("idx.google.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("firebase.studio"), RouteAction::Proxy);
    assert_eq!(routing.classify("anthropic.auth0.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("statsigapi.net"), RouteAction::Proxy);
    assert_eq!(routing.classify("lovable.dev"), RouteAction::Proxy);
    assert_eq!(routing.classify("augmentcode.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("huggingface.co"), RouteAction::Proxy);
    assert_eq!(routing.classify("lmarena.ai"), RouteAction::Proxy);
    assert_eq!(routing.classify("suno.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("runwayml.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("ideogram.ai"), RouteAction::Proxy);
    assert_eq!(routing.classify("gamma.app"), RouteAction::Proxy);
    assert_eq!(
        routing.classify("antigravity-hub-auto-updater-974169037036.us-central1.run.app"),
        RouteAction::Proxy
    );
    assert_eq!(
        routing.classify("antigravity-ide-auto-updater-974169037036.us-central1.run.app"),
        RouteAction::Proxy
    );
    assert_eq!(
        routing.classify("alkalimakersuite-pa.clients6.google.com"),
        RouteAction::Proxy
    );
    assert_eq!(
        routing.classify("webchannel-alkalimakersuite-pa.clients6.google.com"),
        RouteAction::Proxy
    );
    assert_eq!(
        routing.classify("antigravity-pa.googleapis.com"),
        RouteAction::Proxy
    );
    assert_eq!(
        routing.classify("jetski-webchannel.googleapis.com"),
        RouteAction::Proxy
    );
    assert_eq!(routing.classify("ai.studio"), RouteAction::Proxy);
    assert_eq!(
        routing.classify("generativelanguage.googleapis.com"),
        RouteAction::Proxy
    );
    assert_eq!(
        routing.classify("oauth2.googleapis.com"),
        RouteAction::Proxy
    );
    assert_eq!(routing.classify("www.googleapis.com"), RouteAction::Proxy);

    let default_cfg = AppConfig::default();
    assert!(default_cfg.dns_servers.iter().any(|s| s.id == "pereval"));
    assert!(
        default_cfg
            .dns_servers
            .iter()
            .any(|s| s.id == "magicdns-alt")
    );

    // Heavy non-AI Google / browser hosts must stay Direct so they never congest the AI tunnel
    for non_ai_host in [
        "storage.googleapis.com",
        "youtube.googleapis.com",
        "youtubei.googleapis.com",
        "fonts.googleapis.com",
        "safebrowsing.googleapis.com",
        "update.googleapis.com",
        "drive.googleapis.com",
        "maps.googleapis.com",
        "clients6.google.com",
        "play.googleapis.com",
    ] {
        assert_eq!(
            routing.classify(non_ai_host),
            RouteAction::Direct,
            "expected non-AI host `{non_ai_host}` to remain Direct"
        );
    }
}

#[test]
fn config_store_migrates_legacy_blanket_googleapis_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::new(tmp.path().to_path_buf());
    let mut cfg = AppConfig::default();
    cfg.routing.ai_domains = vec![
        DomainRule::suffix("googleapis.com"),
        DomainRule::suffix("clients6.google.com"),
        DomainRule::suffix("openai.com"),
    ];
    store.save_atomic(&cfg).unwrap();

    let loaded = store.load_or_default().unwrap();
    assert_eq!(
        loaded.routing.classify("storage.googleapis.com"),
        RouteAction::Direct
    );
    assert_eq!(
        loaded.routing.classify("youtube.googleapis.com"),
        RouteAction::Direct
    );
    assert_eq!(
        loaded.routing.classify("clients6.google.com"),
        RouteAction::Direct
    );
    assert_eq!(
        loaded.routing.classify("cloudcode-pa.googleapis.com"),
        RouteAction::Proxy
    );
    assert_eq!(
        loaded
            .routing
            .classify("alkalimakersuite-pa.clients6.google.com"),
        RouteAction::Proxy
    );
    assert_eq!(
        loaded.routing.classify("api.openai.com"),
        RouteAction::Proxy
    );
}

#[test]
fn default_ai_domains_contain_no_duplicates() {
    let routing = RoutingConfig::default();
    let mut seen = std::collections::HashSet::new();
    for rule in &routing.ai_domains {
        let normalized = rule.pattern.trim().to_ascii_lowercase();
        assert!(
            seen.insert(normalized.clone()),
            "duplicate AI domain rule found: {normalized}"
        );
    }
    assert!(seen.contains("oaisidekickupdates.blob.core.windows.net"));
    assert!(seen.contains("flow.google.com"));
    assert!(seen.contains("flowmusic.app"));
    assert!(seen.contains("aistudio.google.com"));
}

#[test]
fn corrupt_config_is_quarantined_and_returns_defaults() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("config.v1.json"), "{ invalid json").unwrap();
    let store = ConfigStore::new(tmp.path().to_path_buf());
    let cfg = store.load_or_default().unwrap();
    assert_eq!(cfg.version, 1);
    assert!(std::fs::read_dir(tmp.path()).unwrap().any(|e| {
        e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("config.v1.corrupt-")
    }));
}

#[test]
fn dpapi_secret_store_roundtrips_without_plaintext_on_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("secrets.dpapi.json");
    let store = SecretStore::open(path.clone()).unwrap();
    let secret = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?pbk=SECRET_PBK";
    let key = store.put("p1", secret).unwrap();
    assert_eq!(store.get(&key).unwrap().as_deref(), Some(secret));
    let on_disk = std::fs::read_to_string(&path).unwrap();
    assert!(!on_disk.contains("SECRET_PBK"));
    assert!(!on_disk.contains("11111111-2222"));

    // Verify persistence across a fresh re-open from disk (put & delete).
    let reopened = SecretStore::open(path.clone()).unwrap();
    assert_eq!(reopened.get(&key).unwrap().as_deref(), Some(secret));
    reopened.delete(&key).unwrap();

    let after_delete = SecretStore::open(path).unwrap();
    assert_eq!(after_delete.get(&key).unwrap(), None);
}

#[test]
fn redact_secrets_masks_urls_uuids_headers_and_tokens() {
    let raw = "dial http://alice:s3cr3t@1.2.3.4:8080 vless://11111111-2222-3333-4444-555555555555@h:443?pbk=AbCdEf12345&sid=deadbeef Proxy-Authorization: Basic YWJjZA== ghp_1234567890abcdef1234567890abcdef1234 vpn://00012345SecretBlob PrivateKey = secretPrivKey123== PresharedKey=secretPsk456==";
    let clean = redact_secrets(raw);
    assert!(!clean.contains("s3cr3t"));
    assert!(!clean.contains("11111111-2222"));
    assert!(!clean.contains("AbCdEf12345"));
    assert!(!clean.contains("YWJjZA=="));
    assert!(!clean.contains("ghp_123456"));
    assert!(!clean.contains("SecretBlob"));
    assert!(!clean.contains("secretPrivKey123=="));
    assert!(!clean.contains("secretPsk456=="));
}

#[test]
fn pinned_sidecars_contain_expected_xray_and_wintun_hashes() {
    let artifacts = pinned_artifacts();
    #[cfg(windows)]
    {
        assert_eq!(artifacts.len(), 3);
        let xray = artifacts.iter().find(|a| a.id == "xray-core").unwrap();
        assert_eq!(
            xray.sha256,
            "1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185"
        );
        let wintun = artifacts.iter().find(|a| a.id == "wintun").unwrap();
        assert_eq!(
            wintun.sha256,
            "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
        );
        let wireproxy = artifacts.iter().find(|a| a.id == "awg-wireproxy").unwrap();
        assert_eq!(
            wireproxy.sha256,
            "c5890fedddc63a97ad123e2d490edbf5fd2a0edfccbc7db99b1c53c72efcb2f3"
        );
    }
    #[cfg(not(windows))]
    {
        assert_eq!(artifacts.len(), 2);
        let xray = artifacts.iter().find(|a| a.id == "xray-core").unwrap();
        assert_eq!(
            xray.sha256,
            "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"
        );
        let wireproxy = artifacts.iter().find(|a| a.id == "awg-wireproxy").unwrap();
        assert_eq!(
            wireproxy.sha256,
            "619f3e7b4aa6e9f6af38a826f30578d0e2eca9f932e93f518220884e9b7e10a6"
        );
    }

    let tmp = tempfile::tempdir().unwrap();
    let sample = tmp.path().join("hello.bin");
    std::fs::write(&sample, b"hello").unwrap();
    // SHA-256("hello") = 2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824
    assert!(
        verify_file_sha256(
            &sample,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        )
        .unwrap()
    );
    assert!(
        !verify_file_sha256(
            &sample,
            "0000000000000000000000000000000000000000000000000000000000000000"
        )
        .unwrap()
    );
}

#[test]
fn log_ring_buffer_bounds_capacity_and_redacts_entries() {
    let ring = LogRingBuffer::new(2);
    let mut rx = ring.subscribe();
    ring.push(LogLevel::Info, "Proxy", "http://u:p@1.2.3.4:8080");
    ring.push(LogLevel::Warn, "Xray", "pbk=SECRET_KEY");
    ring.push(
        LogLevel::Error,
        "DNS",
        "ghp_1234567890abcdef1234567890abcdef1234",
    );
    let snap = ring.snapshot();
    assert_eq!(snap.len(), 2);
    assert!(!snap[0].message.contains("SECRET_KEY"));
    assert!(!snap[1].message.contains("ghp_123456"));
    let first_rx = rx.try_recv().unwrap();
    assert!(!first_rx.message.contains(":p@"));
    ring.clear();
    assert!(ring.snapshot().is_empty());
}

#[test]
fn kill_on_drop_job_terminates_assigned_child_and_rejects_invalid_pid() {
    let job = KillOnDropJob::new().unwrap();
    assert!(job.assign_pid(0).is_err());
    assert!(job.assign_pid(u32::MAX).is_err());

    let mut child = if cfg!(windows) {
        std::process::Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    } else {
        std::process::Command::new("sleep")
            .arg("30")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    job.assign_pid(child.id()).unwrap();
    assert!(
        child.try_wait().unwrap().is_none(),
        "child should still be running while KillOnDropJob is alive"
    );

    drop(job);

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "child did not terminate after KillOnDropJob drop"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
fn config_save_atomic_roundtrips_and_dns_defaults_contain_no_dagami() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ConfigStore::new(tmp.path().to_path_buf());
    let mut cfg = AppConfig {
        wintun_enabled: true,
        ..AppConfig::default()
    };
    cfg.routing
        .custom_proxy_domains
        .push(DomainRule::exact("custom-ai.example.org"));
    store.save_atomic(&cfg).unwrap();

    let loaded = store.load_or_default().unwrap();
    assert_eq!(loaded, cfg);
    assert!(loaded.dns_servers.len() >= 9);
    for dns in &loaded.dns_servers {
        assert!(!dns.endpoint.to_ascii_lowercase().contains("dagami"));
        assert!(!dns.name.to_ascii_lowercase().contains("dagami"));
    }
}

#[test]
fn routing_handles_ports_ipv6_private_ips_suffix_boundaries_and_updaters() {
    let mut routing = RoutingConfig::default();
    assert_eq!(routing.classify("[::1]:443"), RouteAction::Direct);
    assert_eq!(routing.classify("192.168.1.10:8080"), RouteAction::Direct);
    assert_eq!(routing.classify("10.0.0.5"), RouteAction::Direct);
    assert_eq!(routing.classify("gov.рф"), RouteAction::Direct);
    assert_eq!(routing.classify("example.com"), RouteAction::Direct);
    // Must not match fake prefix like `notopenai.com`
    assert_eq!(routing.classify("notopenai.com"), RouteAction::Direct);
    assert_eq!(routing.classify("API.OPENAI.COM:443."), RouteAction::Proxy);

    routing.block_updater_domains = true;
    assert_eq!(
        routing.classify("update.code.visualstudio.com"),
        RouteAction::BlockUpdater
    );
}

#[test]
fn dpapi_secret_store_delete_and_missing_key() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("secrets.dpapi.json");
    let store = SecretStore::open(path).unwrap();
    assert_eq!(store.get("missing").unwrap(), None);
    let key = store.put("pat", "ghp_secret_value").unwrap();
    assert_eq!(
        store.get(&key).unwrap().as_deref(),
        Some("ghp_secret_value")
    );
    store.delete(&key).unwrap();
    assert_eq!(store.get(&key).unwrap(), None);
}

#[test]
fn dpapi_secret_store_does_not_mutate_memory_if_persist_fails() {
    let tmp = tempfile::tempdir().unwrap();
    // Create a file where the parent directory would need to be, so persist fails.
    let blocking_file = tmp.path().join("not-a-dir");
    std::fs::write(&blocking_file, b"x").unwrap();
    let store = SecretStore::open(blocking_file.join("secrets.dpapi.json")).unwrap();
    assert!(store.put("p1", "secret").is_err());
    assert_eq!(store.get("p1").unwrap(), None);
}

#[test]
fn app_paths_and_redacting_tracing_layer_work() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_roots(
        tmp.path().join("roaming"),
        tmp.path().join("local"),
        PathBuf::from(r"C:\ProgramData\AgentAIProxy"),
    );
    paths.ensure_user_dirs().unwrap();
    assert!(paths.logs_dir().is_dir());
    assert!(paths.shims_dir().is_dir());

    let ring = LogRingBuffer::new(16);
    let layer = RedactingLogLayer::new(ring.clone(), Some(paths.logs_dir()));
    let subscriber = tracing_subscriber::registry().with(layer);
    tracing::subscriber::with_default(subscriber, || {
        tracing::trace!(target: "h2::codec", "noisy trace frame");
        tracing::debug!(target: "hyper_util::client", "noisy debug pool message");
        tracing::warn!(target: "rustls::conn", "tls warning still kept");
        tracing::info!(
            subsystem = "Proxy",
            "connecting http://user:topsecret@1.2.3.4:8080"
        );
    });

    let snap = ring.snapshot();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].level, LogLevel::Warn);
    assert_eq!(snap[1].subsystem, "Proxy");
    assert!(!snap[1].message.contains("topsecret"));
    assert!(
        std::fs::read_dir(paths.logs_dir()).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".log"))
    );
}

#[test]
fn redact_secrets_masks_at_in_password_bare_ss_and_oauth_query_tokens() {
    let raw = "socks5://alice:p@ss@host:1080 ss://YWVzLTI1Ni1nY206c2VjcmV0QDEuMi4zLjQ6ODM4OA https://example.com/cb?access_token=abc123&client_secret=xyz987";
    let clean = redact_secrets(raw);
    assert!(!clean.contains("alice"));
    assert!(!clean.contains("p@ss"));
    assert!(!clean.contains("YWVzLTI1Ni1nY206c2VjcmV0"));
    assert!(!clean.contains("abc123"));
    assert!(!clean.contains("xyz987"));
    assert!(clean.contains("socks5://[REDACTED]@host:1080"));
    assert!(clean.contains("ss://[REDACTED]"));
    assert!(clean.contains("access_token=[REDACTED]"));
    assert!(clean.contains("client_secret=[REDACTED]"));
}

#[test]
fn routing_treats_ipv4_mapped_ipv6_loopback_and_link_local_as_direct() {
    let mut routing = RoutingConfig::default();
    routing
        .ai_domains
        .push(DomainRule::exact("::ffff:127.0.0.1"));
    routing
        .ai_domains
        .push(DomainRule::exact("::ffff:169.254.169.254"));
    assert_eq!(routing.classify("::ffff:127.0.0.1"), RouteAction::Direct);
    assert_eq!(
        routing.classify("[::ffff:169.254.169.254]:80"),
        RouteAction::Direct
    );
}

#[test]
fn routing_proxy_all_foreign_proxies_non_ai_foreign_sites_and_keeps_ru_local_direct() {
    let mut routing = RoutingConfig {
        proxy_all_foreign: true,
        ..RoutingConfig::default()
    };
    routing
        .direct_bypass_domains
        .push(DomainRule::suffix("internal.company.com"));

    assert_eq!(routing.classify("x.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("medium.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("api.openai.com"), RouteAction::Proxy);
    assert_eq!(routing.classify("ya.ru"), RouteAction::Direct);
    assert_eq!(
        routing.classify("xn--d1acpjx3f.xn--p1ai"),
        RouteAction::Direct
    );
    assert_eq!(routing.classify("localhost"), RouteAction::Direct);
    assert_eq!(routing.classify("192.168.1.50"), RouteAction::Direct);
    assert_eq!(
        routing.classify("git.internal.company.com"),
        RouteAction::Direct
    );
}

#[test]
fn config_legacy_json_without_route_pinned_loads_and_sanitize_clears_invalid_pin() {
    let tmp = tempfile::tempdir().unwrap();
    let legacy_json = serde_json::json!({
        "version": 1,
        "active_profile_id": "direct"
    });
    std::fs::write(
        tmp.path().join("config.v1.json"),
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let store = ConfigStore::new(tmp.path().to_path_buf());
    let cfg = store.load_or_default().unwrap();
    assert!(!cfg.route_pinned);

    let mut invalid_pin = AppConfig {
        active_profile_id: Some("public-pool".to_string()),
        route_pinned: true,
        ..AppConfig::default()
    };
    invalid_pin.sanitize();
    assert!(!invalid_pin.route_pinned);

    let mut missing_pin = AppConfig {
        active_profile_id: Some("nonexistent-id".to_string()),
        route_pinned: true,
        ..AppConfig::default()
    };
    missing_pin.sanitize();
    assert!(!missing_pin.route_pinned);
}

#[test]
fn lunemi_dns_defaults_and_legacy_config_migration_deduplicate_canonical_endpoints() {
    let default_cfg = AppConfig::default();
    let doh = default_cfg
        .dns_servers
        .iter()
        .find(|s| s.id == "lunemi-doh")
        .expect("lunemi-doh in defaults");
    assert_eq!(doh.protocol, DnsProtocol::Doh);
    assert_eq!(doh.endpoint, "https://lunemi.ru/dns-query");
    assert_eq!(doh.port, Some(443));

    let dot = default_cfg
        .dns_servers
        .iter()
        .find(|s| s.id == "lunemi-dot")
        .expect("lunemi-dot in defaults");
    assert_eq!(dot.protocol, DnsProtocol::Dot);
    assert_eq!(dot.endpoint, "tls://lunemi.ru:853");
    assert_eq!(dot.port, Some(853));
    assert_eq!(dot.sni_override.as_deref(), Some("lunemi.ru"));

    let doq = default_cfg
        .dns_servers
        .iter()
        .find(|s| s.id == "lunemi-doq")
        .expect("lunemi-doq in defaults");
    assert_eq!(doq.protocol, DnsProtocol::Doq);
    assert_eq!(doq.endpoint, "quic://lunemi.ru:853");
    assert_eq!(doq.port, Some(853));
    assert_eq!(doq.sni_override.as_deref(), Some("lunemi.ru"));
    assert!(!doq.use_dpi_desync);

    // 1. Legacy config without any Lunemi entries receives all 3 on load
    let tmp_empty = tempfile::tempdir().unwrap();
    let legacy_json = serde_json::json!({
        "version": 1,
        "active_profile_id": "direct",
        "dns_servers": [
            {
                "id": "comss",
                "name": "Comss.one DNS",
                "protocol": "doh",
                "endpoint": "https://dns.comss.one/dns-query",
                "bootstrap_ips": [],
                "port": 443,
                "sni_override": null,
                "use_dpi_desync": true,
                "routing_scope": { "scope": "global_ai_domains" },
                "built_in": true
            }
        ]
    });
    std::fs::write(
        tmp_empty.path().join("config.v1.json"),
        serde_json::to_string_pretty(&legacy_json).unwrap(),
    )
    .unwrap();
    let loaded_empty = ConfigStore::new(tmp_empty.path().to_path_buf())
        .load_or_default()
        .unwrap();
    assert!(
        loaded_empty
            .dns_servers
            .iter()
            .any(|s| s.id == "lunemi-doh")
    );
    assert!(
        loaded_empty
            .dns_servers
            .iter()
            .any(|s| s.id == "lunemi-dot")
    );
    assert!(
        loaded_empty
            .dns_servers
            .iter()
            .any(|s| s.id == "lunemi-doq")
    );

    // 2. Existing config where user already added manual DoH `https://lunemi.ru/dns-query`
    //    must NOT duplicate DoH, while still adding DoT and DoQ.
    let tmp_custom = tempfile::tempdir().unwrap();
    let custom_cfg = AppConfig {
        dns_servers: vec![DnsServerConfig {
            id: "custom-lunemi".to_string(),
            name: "My Lunemi DoH".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://lunemi.ru/dns-query".to_string(),
            bootstrap_ips: Vec::new(),
            port: Some(443),
            sni_override: None,
            use_dpi_desync: true,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        }],
        ..AppConfig::default()
    };
    let custom_store = ConfigStore::new(tmp_custom.path().to_path_buf());
    custom_store.save_atomic(&custom_cfg).unwrap();
    let loaded_custom = custom_store.load_or_default().unwrap();

    let lunemi_doh_matches: Vec<_> = loaded_custom
        .dns_servers
        .iter()
        .filter(|s| {
            s.protocol == DnsProtocol::Doh
                && s.endpoint
                    .to_ascii_lowercase()
                    .contains("lunemi.ru/dns-query")
        })
        .collect();
    assert_eq!(lunemi_doh_matches.len(), 1);
    assert_eq!(lunemi_doh_matches[0].id, "custom-lunemi");
    assert!(
        loaded_custom
            .dns_servers
            .iter()
            .any(|s| s.id == "lunemi-dot")
    );
    assert!(
        loaded_custom
            .dns_servers
            .iter()
            .any(|s| s.id == "lunemi-doq")
    );
}

#[test]
fn redacting_layer_strips_log_bridge_build_paths_and_promotes_log_target() {
    let ring = LogRingBuffer::new(16);
    let layer = RedactingLogLayer::new(ring.clone(), None);
    let subscriber = tracing_subscriber::registry().with(layer);
    tracing::subscriber::with_default(subscriber, || {
        tracing::event!(
            target: "log",
            tracing::Level::ERROR,
            reason = "NotValidForName",
            log.target = "rustls_platform_verifier::verification::windows",
            log.module_path = "rustls_platform_verifier::verification::windows",
            log.file = r"C:\Users\dev\.cargo\registry\src\index.crates.io\rustls-platform-verifier\src\verification\windows.rs",
            log.line = 673u32,
            "failed to verify TLS certificate"
        );
    });

    let snap = ring.snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap[0].level, LogLevel::Error);
    assert_eq!(
        snap[0].subsystem,
        "rustls_platform_verifier::verification::windows"
    );
    assert!(snap[0].message.contains("failed to verify TLS certificate"));
    assert!(snap[0].message.contains("reason=NotValidForName"));
    assert!(!snap[0].message.contains(".cargo"));
    assert!(!snap[0].message.contains(r"C:\Users"));
    assert!(!snap[0].message.contains("log.file"));
    assert!(!snap[0].message.contains("log.line"));
    assert!(!snap[0].message.contains("log.module_path"));
    assert!(!snap[0].message.contains("log.target"));
}
