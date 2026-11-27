use std::net::IpAddr;
use std::time::Duration;

use agent_ai_proxy_core::{DnsProtocol, DnsRoutingScope, DnsServerConfig, ThemeMode};
use agent_ai_proxy_desktop::state::{CustomAppInput, run_cli_recover};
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

        assert!(!coord.get_app_state().github_pat_configured);
        let secret_pat = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        assert!(coord.save_github_pat(Some(secret_pat.to_string())).unwrap());

        let state = coord.get_app_state();
        assert!(state.github_pat_configured);
        let state_json = serde_json::to_string(&state).unwrap();
        assert!(!state_json.contains(secret_pat));

        // Clear PAT cleanly
        assert!(!coord.save_github_pat(None).unwrap());
        assert!(!coord.get_app_state().github_pat_configured);

        // Toggle block updaters & export browser extension
        assert!(coord.set_block_updaters(true).unwrap());
        assert!(coord.get_app_state().routing.block_updater_domains);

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
