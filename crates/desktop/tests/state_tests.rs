use std::net::IpAddr;
use std::time::Duration;

use agent_ai_proxy_app_manager::updater::UpdateStatus;
use agent_ai_proxy_core::{
    AppConfig, ConfigStore, DnsProtocol, DnsRoutingScope, DnsServerConfig, DpiStrategy, ThemeMode,
};
use agent_ai_proxy_desktop::state::{
    CustomAppInput, ordered_dns_servers_for_helper, run_cli_recover,
};
use agent_ai_proxy_desktop::{AppCoordinator, CliCommand, parse_cli_args};

const TEST_TIMEOUT: Duration = Duration::from_secs(20);

#[tokio::test]
async fn backend_coordinator_starts_bridge_switches_profiles_and_shuts_down_cleanly() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();
        assert!(coord.bridge_port() > 0);
        let id = coord
            .import_uri("socks5://127.0.0.1:19999#LocalTest")
            .await
            .unwrap();
        assert!(coord.list_profiles().iter().any(|p| p.id == id));
        let route = coord.activate_profile(&id).await.unwrap();
        assert_eq!(route.active_profile_id.as_deref(), Some(id.as_str()));
        assert_eq!(route.bridge_port, coord.bridge_port());
        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn vless_uri_import_stores_secret_in_dpapi_and_never_leaks_in_views() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let uuid = "12345678-1234-1234-1234-123456789abc";
        let pbk = "SuperSecretRealityPublicKeyValue123456";
        let uri = format!(
            "vless://{uuid}@edge.example.com:443?type=xhttp&security=reality&sni=www.cloudflare.com&pbk={pbk}&sid=abcd#MyVlessNode"
        );
        let id = coord.import_uri(&uri).await.unwrap();

        let profiles = coord.list_profiles();
        let view = profiles.iter().find(|p| p.id == id).expect("profile view");
        assert_eq!(view.name, "MyVlessNode");
        assert!(view.has_secret);
        assert_eq!(view.transport.as_deref(), Some("xhttp"));
        assert_eq!(view.security.as_deref(), Some("reality"));

        let serialized_views = serde_json::to_string(&profiles).unwrap();
        assert!(!serialized_views.contains(uuid));
        assert!(!serialized_views.contains(pbk));

        // On-disk config must never contain raw VLESS UUID or Reality pbk
        let cfg_raw = std::fs::read_to_string(tmp.path().join("config").join("config.v1.json"))
            .expect("persisted config.v1.json");
        assert!(!cfg_raw.contains(uuid));
        assert!(!cfg_raw.contains(pbk));

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn custom_dns_crud_and_theme_persistence_roundtrip() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let custom_dns = DnsServerConfig {
            id: "my-custom-doh".to_string(),
            name: "My Custom DoH".to_string(),
            protocol: DnsProtocol::Doh,
            endpoint: "https://dns.example.net/dns-query".to_string(),
            bootstrap_ips: vec!["1.1.1.1".parse::<IpAddr>().unwrap()],
            port: Some(443),
            sni_override: None,
            use_dpi_desync: false,
            routing_scope: DnsRoutingScope::GlobalAiDomains,
            built_in: false,
        };
        let saved = coord.save_custom_dns(custom_dns).unwrap();
        assert_eq!(saved.id, "my-custom-doh");
        assert!(
            coord
                .list_dns_servers()
                .iter()
                .any(|s| s.id == "my-custom-doh")
        );

        let selected = coord.select_active_dns("my-custom-doh").unwrap();
        assert_eq!(selected, "my-custom-doh");

        coord.delete_custom_dns("my-custom-doh").unwrap();
        assert!(
            !coord
                .list_dns_servers()
                .iter()
                .any(|s| s.id == "my-custom-doh")
        );

        let theme = coord.set_theme(ThemeMode::Dark).unwrap();
        assert_eq!(theme, ThemeMode::Dark);
        assert_eq!(coord.theme(), ThemeMode::Dark);

        coord.shutdown().await;

        // Re-open on same dir and confirm persisted theme
        let coord2 = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();
        assert_eq!(coord2.theme(), ThemeMode::Dark);
        coord2.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn logs_redacted_export_clear_and_custom_apps_crud() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        coord.push_log(
            "Test",
            "connecting via http://alice:topsecretpass@1.2.3.4:8080 token=ghp_1234567890abcdefghijklmnop",
        );
        let logs = coord.get_logs();
        assert!(!logs.is_empty());
        let joined = serde_json::to_string(&logs).unwrap();
        assert!(!joined.contains("topsecretpass"));
        assert!(!joined.contains("ghp_1234567890abcdefghijklmnop"));

        let export_path = tmp.path().join("exported.log");
        let exported = coord.export_redacted_logs(Some(export_path.clone())).unwrap();
        assert!(!exported.contains("topsecretpass"));
        assert!(export_path.is_file());

        coord.clear_logs();
        assert!(coord.get_logs().is_empty());

        let dummy_exe = tmp.path().join("my-tool.exe");
        std::fs::write(&dummy_exe, b"stub").unwrap();
        let added = coord
            .add_custom_app(CustomAppInput {
                id: None,
                display_name: "My Custom Tool".to_string(),
                family: None,
                exe_path: dummy_exe.to_string_lossy().into_owned(),
                config_path: None,
                is_cli: true,
            })
            .unwrap();
        assert!(added.custom);
        assert!(coord.list_custom_apps().iter().any(|a| a.id == added.id));
        assert!(coord.remove_custom_app(&added.id).unwrap());
        assert!(!coord.list_custom_apps().iter().any(|a| a.id == added.id));

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[test]
fn cli_flag_parser_and_recover_dry_run_helper_work_offline() {
    assert_eq!(
        parse_cli_args(&[]).unwrap(),
        CliCommand::RunGui { minimized: false }
    );
    assert_eq!(
        parse_cli_args(&["--minimized".to_string()]).unwrap(),
        CliCommand::RunGui { minimized: true }
    );
    assert_eq!(
        parse_cli_args(&["--recover".to_string(), "--dry-run".to_string()]).unwrap(),
        CliCommand::Recover { dry_run: true }
    );
    assert_eq!(
        parse_cli_args(&["--recover".to_string()]).unwrap(),
        CliCommand::Recover { dry_run: false }
    );
    assert!(parse_cli_args(&["--invalid-flag".to_string()]).is_err());

    let report = run_cli_recover(true);
    assert!(report.dry_run);
    assert!(report.succeeded);
}

#[tokio::test]
async fn github_pat_stored_in_dpapi_never_returned_raw_and_extension_export_works() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        assert!(!coord.get_app_state().await.github_pat_configured);
        let secret_pat = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        assert!(coord.save_github_pat(Some(secret_pat.to_string())).unwrap());

        let state = coord.get_app_state().await;
        assert!(state.github_pat_configured);
        let state_json = serde_json::to_string(&state).unwrap();
        assert!(!state_json.contains(secret_pat));

        // Clear PAT cleanly
        assert!(!coord.save_github_pat(None).unwrap());
        assert!(!coord.get_app_state().await.github_pat_configured);

        // Toggle block updaters & export browser extension
        assert!(coord.set_block_updaters(true).unwrap());
        assert!(coord.get_app_state().await.routing.block_updater_domains);

        let ext_dir = tmp.path().join("ext-out");
        let exported_dir = coord
            .export_browser_extension_cmd(Some(ext_dir.to_string_lossy().into_owned()))
            .unwrap();
        assert!(exported_dir.join("manifest.json").is_file());
        assert!(exported_dir.join("config.js").is_file());

        // Delete profile cleans up non-builtin profile and rejects built-in deletion
        let pid = coord
            .import_uri("http://user:pass@127.0.0.1:18888#TempHttp")
            .await
            .unwrap();
        assert!(coord.delete_profile(&pid).await.unwrap());
        assert!(!coord.list_profiles().iter().any(|p| p.id == pid));
        assert!(coord.delete_profile("direct").await.is_err());

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn download_and_apply_update_rejects_arbitrary_attacker_urls() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        // 1. Cold cache: attacker-supplied arbitrary URLs must be rejected immediately.
        let err = coord
            .download_and_apply_update(
                Some("https://evil.example/evil.zip".to_string()),
                Some("https://evil.example/SHA256SUMS.txt".to_string()),
                Some("v9.9.9".to_string()),
            )
            .await
            .expect_err("attacker URLs must be rejected");
        assert!(
            err.to_string().contains("untrusted"),
            "unexpected error for cold-cache attacker URLs: {err}"
        );

        // 2. Warm authoritative cache: attacker URLs or non-matching URLs must still be rejected.
        coord.seed_update_status_for_test(UpdateStatus {
            current_version: "0.1.0".to_string(),
            latest_version: Some("v0.2.0".to_string()),
            update_available: true,
            release_url: Some(
                "https://github.com/br1ckzzz/AgentAIProxy/releases/tag/v0.2.0".to_string(),
            ),
            asset_url: Some(
                "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.2.0/AgentAIProxy-v0.2.0-windows-x64.zip"
                    .to_string(),
            ),
            asset_name: Some("AgentAIProxy-v0.2.0-windows-x64.zip".to_string()),
            checksums_url: Some(
                "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.2.0/SHA256SUMS.txt"
                    .to_string(),
            ),
            release_notes: None,
            checked_at_unix: 0,
            error: None,
        });

        let err_mismatch = coord
            .download_and_apply_update(
                Some("https://evil.example/evil.zip".to_string()),
                Some("https://evil.example/SHA256SUMS.txt".to_string()),
                Some("v0.2.0".to_string()),
            )
            .await
            .expect_err("mismatched attacker URLs must be rejected against cached release");
        assert!(
            err_mismatch.to_string().contains("does not match"),
            "unexpected error for warm-cache mismatch: {err_mismatch}"
        );

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn startup_reports_direct_honestly_when_persisted_xray_cannot_start() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let uri = "vless://12345678-1234-1234-1234-123456789abc@edge.example.com:443?type=xhttp&security=reality&sni=www.cloudflare.com&pbk=PublicKeyValue123456&sid=abcd#PersistedXray";
        let xray_id = coord.import_uri(uri).await.unwrap();
        coord.shutdown().await;

        // Persist the Xray profile as `active_profile_id` on disk.
        let store = ConfigStore::new(tmp.path().join("config"));
        let mut cfg = store.load_or_default().unwrap();
        cfg.active_profile_id = Some(xray_id.clone());
        store.save_atomic(&cfg).unwrap();

        // Re-initialize coordinator: Xray cannot start (test mode / missing sidecar),
        // so runtime state must honestly report `direct`, never falsely claiming Xray is active.
        let coord2 = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();
        let state = coord2.get_app_state().await;
        assert_eq!(state.route.active_profile_id.as_deref(), Some("direct"));
        assert_eq!(state.route.active_profile_name, "Direct + DPI Desync");
        assert_eq!(state.route.target_label, "direct");

        let profiles = coord2.list_profiles();
        let xray_view = profiles
            .iter()
            .find(|p| p.id == xray_id)
            .expect("xray profile should still exist");
        assert!(!xray_view.active, "unstarted Xray profile must not be marked active");
        let direct_view = profiles
            .iter()
            .find(|p| p.id == "direct")
            .expect("direct profile should exist");
        assert!(direct_view.active, "direct fallback must be marked active");

        coord2.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[test]
fn ordered_dns_servers_for_helper_moves_selected_first_and_promotes_fallback_scope() {
    let mut cfg = AppConfig::default();
    let fallback_server = DnsServerConfig {
        id: "selected-fallback".to_string(),
        name: "Selected Fallback DoH".to_string(),
        protocol: DnsProtocol::Doh,
        endpoint: "https://dns.selected.example/dns-query".to_string(),
        bootstrap_ips: vec!["9.9.9.9".parse::<IpAddr>().unwrap()],
        port: Some(443),
        sni_override: None,
        use_dpi_desync: false,
        routing_scope: DnsRoutingScope::FallbackOnly,
        built_in: false,
    };
    cfg.dns_servers.push(fallback_server);
    cfg.active_dns_id = Some("selected-fallback".to_string());

    let ordered = ordered_dns_servers_for_helper(&cfg);
    assert!(!ordered.is_empty());
    assert_eq!(ordered[0].id, "selected-fallback");
    assert_eq!(ordered[0].routing_scope, DnsRoutingScope::GlobalAiDomains);

    // Original config must remain unmodified.
    let original = cfg
        .dns_servers
        .iter()
        .find(|s| s.id == "selected-fallback")
        .unwrap();
    assert_eq!(original.routing_scope, DnsRoutingScope::FallbackOnly);
}

#[tokio::test]
async fn set_dpi_strategy_external_packet_engine_failure_leaves_config_unchanged() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let previous = coord
            .set_dpi_strategy(DpiStrategy::TlsRecordSplit)
            .await
            .unwrap();
        assert_eq!(previous, DpiStrategy::TlsRecordSplit);

        let err = coord
            .set_dpi_strategy(DpiStrategy::ExternalPacketEngine {
                preset: "default".to_string(),
            })
            .await
            .expect_err("ExternalPacketEngine must fail in test/unprivileged mode");
        assert!(
            err.to_string().contains("ExternalPacketEngine"),
            "unexpected error: {err}"
        );

        // In-memory state must still reflect previous DPI strategy.
        let state = coord.get_app_state().await;
        assert_eq!(state.route.dpi_strategy, DpiStrategy::TlsRecordSplit);

        // On-disk config must also remain unchanged.
        let store = ConfigStore::new(tmp.path().join("config"));
        let persisted = store.load_or_default().unwrap();
        assert_eq!(persisted.dpi_strategy, DpiStrategy::TlsRecordSplit);

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn save_routing_rules_sets_preserves_and_clears_wintun_allowed_exes() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let routing = coord.get_app_state().await.routing;
        assert_eq!(coord.get_app_state().await.wintun_allowed_exes, None);

        // 1. Setting non-empty allowlist trims and filters empty entries.
        coord
            .save_routing_rules(
                routing.clone(),
                None,
                None,
                Some(vec![
                    " codex.exe ".to_string(),
                    "   ".to_string(),
                    "claude.exe".to_string(),
                ]),
                None,
            )
            .unwrap();
        assert_eq!(
            coord.get_app_state().await.wintun_allowed_exes,
            Some(vec!["codex.exe".to_string(), "claude.exe".to_string()])
        );

        // 2. Passing None preserves existing allowlist unchanged.
        coord
            .save_routing_rules(routing.clone(), None, None, None, Some(false))
            .unwrap();
        assert_eq!(
            coord.get_app_state().await.wintun_allowed_exes,
            Some(vec!["codex.exe".to_string(), "claude.exe".to_string()])
        );

        // 3. Passing Some(vec![]) clears wintun_allowed_exes back to None.
        coord
            .save_routing_rules(routing, None, None, Some(vec![]), None)
            .unwrap();
        assert_eq!(coord.get_app_state().await.wintun_allowed_exes, None);

        let store = ConfigStore::new(tmp.path().join("config"));
        let persisted = store.load_or_default().unwrap();
        assert_eq!(persisted.wintun_allowed_exes, None);

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}
