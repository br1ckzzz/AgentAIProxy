use std::net::IpAddr;
use std::time::Duration;

use agent_ai_proxy_app_manager::updater::UpdateStatus;
use agent_ai_proxy_core::{
    AppConfig, AutostartBypassMode, ConfigStore, DnsProtocol, DnsRoutingScope, DnsServerConfig,
    DpiStrategy, ThemeMode,
};
use agent_ai_proxy_desktop::state::{
    CustomAppInput, SaveProfileInput, derive_release_asset_name, is_trusted_release_url,
    ordered_dns_servers_for_helper, run_cli_recover, should_run_background_update_check,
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
        let saved = coord.save_custom_dns(custom_dns).await.unwrap();
        assert_eq!(saved.id, "my-custom-doh");
        assert!(
            coord
                .list_dns_servers()
                .iter()
                .any(|s| s.id == "my-custom-doh")
        );

        let selected = coord.select_active_dns("my-custom-doh").await.unwrap();
        assert_eq!(selected, "my-custom-doh");

        coord.delete_custom_dns("my-custom-doh").await.unwrap();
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
        CliCommand::RunGui {
            minimized: false,
            autostart: false
        }
    );
    assert_eq!(
        parse_cli_args(&["--minimized".to_string()]).unwrap(),
        CliCommand::RunGui {
            minimized: true,
            autostart: false
        }
    );
    assert_eq!(
        parse_cli_args(&["--autostart".to_string()]).unwrap(),
        CliCommand::RunGui {
            minimized: false,
            autostart: true
        }
    );
    assert_eq!(
        parse_cli_args(&["--autostart".to_string(), "--minimized".to_string()]).unwrap(),
        CliCommand::RunGui {
            minimized: true,
            autostart: true
        }
    );
    assert_eq!(
        parse_cli_args(&["--recover".to_string(), "--dry-run".to_string()]).unwrap(),
        CliCommand::Recover { dry_run: true }
    );
    assert_eq!(
        parse_cli_args(&["--recover".to_string()]).unwrap(),
        CliCommand::Recover { dry_run: false }
    );
    assert_eq!(
        parse_cli_args(&["--recover-proxy-on-boot".to_string()]).unwrap(),
        CliCommand::RecoverProxyOnBoot
    );
    assert!(
        parse_cli_args(&[
            "--recover-proxy-on-boot".to_string(),
            "--minimized".to_string()
        ])
        .is_err()
    );
    assert!(parse_cli_args(&["--autostart".to_string(), "--recover".to_string()]).is_err());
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
        assert!(coord.set_block_updaters(true).await.unwrap());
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
            .await
            .unwrap();
        assert_eq!(
            coord.get_app_state().await.wintun_allowed_exes,
            Some(vec!["codex.exe".to_string(), "claude.exe".to_string()])
        );

        // 2. Passing None preserves existing allowlist unchanged.
        coord
            .save_routing_rules(routing.clone(), None, None, None, Some(false))
            .await
            .unwrap();
        assert_eq!(
            coord.get_app_state().await.wintun_allowed_exes,
            Some(vec!["codex.exe".to_string(), "claude.exe".to_string()])
        );

        // 3. Passing Some(vec![]) clears wintun_allowed_exes back to None.
        coord
            .save_routing_rules(routing, None, None, Some(vec![]), None)
            .await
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

#[tokio::test]
async fn save_profile_rejects_builtin_ids_and_save_github_pat_clears_cached_update() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        for builtin_id in ["public-pool", "smart-dns-only", "direct"] {
            let err = coord
                .save_profile(SaveProfileInput {
                    id: Some(builtin_id.to_string()),
                    name: "Attempted Overwrite".to_string(),
                    protocol: "http".to_string(),
                    host: Some("127.0.0.1".to_string()),
                    port: Some(8080),
                    username: None,
                    password: None,
                    raw_uri: None,
                    enabled: Some(true),
                })
                .await
                .expect_err("built-in profile ID must be rejected by save_profile");
            assert!(
                err.to_string().contains("built-in profile"),
                "unexpected error for {builtin_id}: {err}"
            );
        }

        // Seeding an error UpdateStatus must be cleared when saving or clearing GitHub PAT.
        coord.seed_update_status_for_test(UpdateStatus {
            current_version: "0.1.0".to_string(),
            latest_version: None,
            update_available: false,
            release_url: None,
            asset_url: None,
            asset_name: None,
            checksums_url: None,
            release_notes: None,
            checked_at_unix: 1,
            error: Some("GitHub API returned HTTP 403".to_string()),
        });
        assert!(coord.get_app_state().await.latest_update.is_some());

        coord
            .save_github_pat(Some("ghp_freshpatvalue1234567890".to_string()))
            .unwrap();
        assert!(
            coord.get_app_state().await.latest_update.is_none(),
            "save_github_pat must clear stale cached latest_update"
        );

        // Disabling NRPT or resetting DNS clears active split_wintun_enabled state too.
        assert!(coord.toggle_split_wintun(true).await.unwrap());
        assert!(coord.get_app_state().await.route.split_wintun_enabled);
        assert!(!coord.toggle_system_nrpt(false).await.unwrap());
        assert!(!coord.get_app_state().await.route.split_wintun_enabled);

        assert!(coord.toggle_split_wintun(true).await.unwrap());
        coord.restore_system_dns().await.unwrap();
        assert!(!coord.get_app_state().await.route.split_wintun_enabled);

        assert!(coord.toggle_split_wintun(true).await.unwrap());
        coord.full_reset_dns_nrpt().await.unwrap();
        assert!(!coord.get_app_state().await.route.split_wintun_enabled);

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[test]
fn trusted_release_url_rejects_custom_port_and_userinfo_and_asset_name_derivation_works() {
    assert!(is_trusted_release_url(
        "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.2.0/AgentAIProxy-v0.2.0-windows-x64.zip"
    ));
    assert!(is_trusted_release_url(
        "https://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/assets/12345"
    ));
    assert!(!is_trusted_release_url(
        "https://github.com:8443/br1ckzzz/AgentAIProxy/releases/download/v0.2.0/app.zip"
    ));
    assert!(!is_trusted_release_url(
        "https://api.github.com:8443/repos/br1ckzzz/AgentAIProxy/releases/assets/12345"
    ));
    assert!(!is_trusted_release_url(
        "https://user:pass@github.com/br1ckzzz/AgentAIProxy/releases/download/v0.2.0/app.zip"
    ));
    assert!(!is_trusted_release_url(
        "https://user@api.github.com/repos/br1ckzzz/AgentAIProxy/releases/assets/12345"
    ));

    assert_eq!(
        derive_release_asset_name(
            Some("AgentAIProxy-v0.2.0-windows-x64.zip"),
            Some("v0.2.0"),
            "https://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/assets/999"
        ),
        "AgentAIProxy-v0.2.0-windows-x64.zip"
    );
    let expected_arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x64"
    };
    assert_eq!(
        derive_release_asset_name(
            Some("../evil.zip"),
            Some("v0.3.0"),
            "https://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/assets/999"
        ),
        if cfg!(windows) {
            format!("AgentAIProxy-v0.3.0-windows-{expected_arch}.zip")
        } else {
            format!("AgentAIProxy-v0.3.0-linux-{expected_arch}.tar.gz")
        }
    );
    assert_eq!(
        derive_release_asset_name(
            None,
            None,
            "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.4.0/AgentAIProxy-v0.4.0-windows-x64.zip?download=1"
        ),
        "AgentAIProxy-v0.4.0-windows-x64.zip"
    );
    assert_eq!(
        derive_release_asset_name(
            None,
            None,
            "https://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/assets/999"
        ),
        if cfg!(windows) {
            format!("AgentAIProxy-windows-{expected_arch}.zip")
        } else {
            format!("AgentAIProxy-linux-{expected_arch}.tar.gz")
        }
    );
}

#[tokio::test]
async fn update_app_paths_persists_overrides_and_resets_cleanly() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        // Unknown app_id must fail without writing `app-overrides.json`.
        let unknown_err = coord
            .update_app_paths("nonexistent-app-id", None, None, true)
            .await
            .expect_err("unknown app_id must fail");
        assert!(unknown_err.to_string().contains("not found"));
        assert!(!tmp.path().join("config").join("app-overrides.json").exists());

        let fake_exe = tmp.path().join("MyAntigravity").join("Antigravity.exe");
        let fake_cfg = tmp.path().join("MyAntigravity").join("settings.json");
        std::fs::create_dir_all(fake_exe.parent().unwrap()).unwrap();
        std::fs::write(&fake_exe, b"exe").unwrap();
        std::fs::write(&fake_cfg, b"{}").unwrap();

        let updated = coord
            .update_app_paths(
                "google-antigravity",
                Some(fake_exe.to_string_lossy().into_owned()),
                Some(fake_cfg.to_string_lossy().into_owned()),
                false,
            )
            .await
            .unwrap();
        assert!(updated.installed);
        assert_eq!(updated.exe_path.as_deref(), Some(fake_exe.as_path()));
        assert_eq!(updated.config_path.as_deref(), Some(fake_cfg.as_path()));

        // Validation rejects relative paths, quotes, missing exe, and directories.
        assert!(
            coord
                .update_app_paths(
                    "google-antigravity",
                    Some("relative\\Antigravity.exe".to_string()),
                    None,
                    false
                )
                .await
                .is_err()
        );
        assert!(
            coord
                .update_app_paths(
                    "google-antigravity",
                    Some(format!("\"{}\"", fake_exe.display())),
                    None,
                    false
                )
                .await
                .is_err()
        );
        assert!(
            coord
                .update_app_paths(
                    "google-antigravity",
                    Some(tmp.path().join("MyAntigravity").to_string_lossy().into_owned()),
                    None,
                    false
                )
                .await
                .is_err()
        );
        assert!(
            coord
                .update_app_paths(
                    "google-antigravity",
                    Some(tmp.path().join("missing.exe").to_string_lossy().into_owned()),
                    None,
                    false
                )
                .await
                .is_err()
        );

        // Reload via scan_apps() confirms override is persisted
        let scanned = coord.scan_apps().await.unwrap();
        let ag = scanned
            .iter()
            .find(|a| a.id == "google-antigravity")
            .unwrap();
        assert!(ag.installed);
        assert_eq!(ag.exe_path.as_deref(), Some(fake_exe.as_path()));

        // Clearing only config_path removes config_path while keeping exe_path
        let cleared_cfg = coord
            .update_app_paths(
                "google-antigravity",
                Some(fake_exe.to_string_lossy().into_owned()),
                None,
                false,
            )
            .await
            .unwrap();
        assert_eq!(cleared_cfg.exe_path.as_deref(), Some(fake_exe.as_path()));
        assert_eq!(cleared_cfg.config_path, None);

        // Setup on a custom app with backup, then verify update_app_paths refuses edits until rolled back
        let custom_exe = tmp.path().join("MyCustom").join("tool.exe");
        let custom_cfg = tmp.path().join("MyCustom").join("settings.json");
        std::fs::create_dir_all(custom_exe.parent().unwrap()).unwrap();
        std::fs::write(&custom_exe, b"exe").unwrap();
        std::fs::write(&custom_cfg, b"{}").unwrap();
        let custom_app = coord
            .add_custom_app(CustomAppInput {
                id: Some("custom-lock-test".to_string()),
                display_name: "Custom Lock Test".to_string(),
                family: None,
                exe_path: custom_exe.to_string_lossy().into_owned(),
                config_path: Some(custom_cfg.to_string_lossy().into_owned()),
                is_cli: false,
            })
            .unwrap();
        let shim_name = if cfg!(windows) {
            "agent-ai-shim.exe"
        } else {
            "agent-ai-shim"
        };
        let shim_err = coord
            .setup_app_cmd(&custom_app.id)
            .await
            .expect_err("missing agent-ai-shim must fail cleanly instead of writing broken shims");
        assert!(shim_err.to_string().contains(shim_name));

        // Stage a test agent-ai-shim in isolated local/bin so setup & rollback can proceed
        let test_shim = tmp.path().join("local").join("bin").join(shim_name);
        std::fs::create_dir_all(test_shim.parent().unwrap()).unwrap();
        std::fs::write(&test_shim, b"MZ-test-shim").unwrap();

        coord.setup_app_cmd(&custom_app.id).await.unwrap();
        let locked_err = coord
            .update_app_paths(
                &custom_app.id,
                Some(custom_exe.to_string_lossy().into_owned()),
                None,
                false,
            )
            .await
            .expect_err("configured app must reject path modification until rolled back");
        assert!(locked_err.to_string().contains("configured"));
        coord.rollback_app_cmd(&custom_app.id).await.unwrap();

        // Reset restores automatic scan without error
        let _reset = coord
            .update_app_paths("google-antigravity", None, None, true)
            .await
            .unwrap();

        // Missing xray binary in test mode still fails cleanly without hitting external network
        let xray_id = coord
            .import_uri(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=www.microsoft.com&pbk=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE&type=xhttp#XhttpTest",
            )
            .await
            .unwrap();
        let act_err = coord
            .activate_profile(&xray_id)
            .await
            .expect_err("missing xray binary should error in offline test mode");
        assert!(
            act_err.to_string().contains("xray"),
            "unexpected error: {act_err}"
        );

        // Activate a clean working profile first so we can verify dead/failing profiles never corrupt it
        let baseline = coord.activate_profile("smart-dns-only").await.unwrap();
        assert_eq!(
            baseline.active_profile_id.as_deref(),
            Some("smart-dns-only")
        );

        // activate_and_verify_profile catches unreachable dead loopback proxy at TCP pre-check without mutating baseline
        let dead_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = dead_tcp.local_addr().unwrap().port();
        drop(dead_tcp);
        let dead_proxy_id = coord
            .import_uri(&format!("socks5://127.0.0.1:{dead_port}#DeadSocks"))
            .await
            .unwrap();
        let act_verify = coord
            .activate_and_verify_profile(
                &dead_proxy_id,
                agent_ai_proxy_core::AiService::Antigravity,
                true,
            )
            .await
            .unwrap();
        assert!(!act_verify.probe.ok);
        assert!(act_verify.launch_prep.is_none());
        assert_eq!(act_verify.attempts.len(), 1);
        assert!(!act_verify.attempts[0].rolled_back);
        assert_eq!(
            act_verify.route.active_profile_id.as_deref(),
            Some("smart-dns-only")
        );
        assert!(
            act_verify.summary_message.contains("не отвечает"),
            "expected clear TCP failure message, got: {}",
            act_verify.summary_message
        );

        // activate_and_verify_profile on a live loopback port where service verification fails rolls back cleanly
        let live_tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = live_tcp.local_addr().unwrap().port();
        let live_proxy_id = coord
            .import_uri(&format!("socks5://127.0.0.1:{live_port}#LivePortFailsProbe"))
            .await
            .unwrap();
        let rollback_res = coord
            .activate_and_verify_profile(
                &live_proxy_id,
                agent_ai_proxy_core::AiService::Antigravity,
                true,
            )
            .await
            .unwrap();
        drop(live_tcp);
        assert!(!rollback_res.probe.ok);
        assert!(rollback_res.launch_prep.is_none());
        assert!(rollback_res.attempts[0].rolled_back);
        assert_eq!(
            rollback_res.route.active_profile_id.as_deref(),
            Some("smart-dns-only")
        );
        assert_eq!(rollback_res.route.target_label, "smart-dns");

        // find_running_desktop_apps returns safely on empty list
        assert!(agent_ai_proxy_app_manager::find_running_desktop_apps(&[]).is_empty());

        // apply_strategy_and_scan persists chosen DPI strategy and prepares system routing
        // (PAC, proxy env, browser extension sync) without auto-patching unconfigured apps
        let configured_before: std::collections::HashSet<String> = coord
            .scan_apps()
            .await
            .unwrap()
            .into_iter()
            .filter(|app| app.configured)
            .map(|app| app.id)
            .collect();
        let strat_res = coord
            .apply_strategy_and_scan(
                DpiStrategy::TlsRecordSplit,
                agent_ai_proxy_core::AiService::Antigravity,
                true,
            )
            .await
            .unwrap();
        assert!(strat_res.probe.ok);
        assert_eq!(strat_res.route.dpi_strategy, DpiStrategy::TlsRecordSplit);
        let lp = strat_res
            .launch_prep
            .expect("launch_prep expected when auto_apply_launch=true");
        assert!(lp.pac_enabled);
        assert!(!lp.proxy_env_enabled);
        assert!(lp.extension_synced);
        assert!(lp.configured_apps.is_empty());
        assert!(
            tmp.path()
                .join("local")
                .join("browser-extension")
                .join("config.js")
                .is_file()
        );
        let configured_after: std::collections::HashSet<String> = coord
            .scan_apps()
            .await
            .unwrap()
            .into_iter()
            .filter(|app| app.configured)
            .map(|app| app.id)
            .collect();
        assert_eq!(
            configured_after, configured_before,
            "auto-route preparation must not auto-patch unconfigured apps"
        );

        // set_proxy_all_foreign toggles global foreign-site routing & PAC cleanly
        let full_snap = coord.set_proxy_all_foreign(true).await.unwrap();
        assert!(full_snap.proxy_all_foreign);
        assert!(full_snap.windows_pac_enabled);
        let st_full = coord.get_app_state().await;
        assert!(st_full.routing.proxy_all_foreign);
        assert_eq!(
            st_full.routing.classify("medium.com"),
            agent_ai_proxy_core::RouteAction::Proxy
        );
        assert_eq!(
            st_full.routing.classify("yandex.ru"),
            agent_ai_proxy_core::RouteAction::Direct
        );
        let sel_snap = coord.set_proxy_all_foreign(false).await.unwrap();
        assert!(!sel_snap.proxy_all_foreign);
        assert_eq!(
            coord.get_app_state().await.routing.classify("medium.com"),
            agent_ai_proxy_core::RouteAction::Direct
        );

        // Soft disconnect (`set_bridge_connected(false)`) stops active layers while remembering
        // Wintun preference; reconnecting or running auto-route brings them all back online.
        assert!(coord.toggle_split_wintun(true).await.unwrap());
        let paused_snap = coord.set_bridge_connected(false).await.unwrap();
        assert!(paused_snap.bridge_paused);
        assert!(!paused_snap.windows_pac_enabled);
        assert!(!paused_snap.windows_proxy_env_enabled);
        assert!(!paused_snap.split_wintun_enabled);

        let resumed_snap = coord.set_bridge_connected(true).await.unwrap();
        assert!(!resumed_snap.bridge_paused);
        assert!(resumed_snap.windows_pac_enabled);
        assert!(!resumed_snap.windows_proxy_env_enabled);
        assert!(resumed_snap.split_wintun_enabled);

        // Disconnecting again and running apply_strategy_and_scan(..., true) auto-resumes bridge & Wintun
        let paused_again = coord.set_bridge_connected(false).await.unwrap();
        assert!(paused_again.bridge_paused);
        let auto_restarted = coord
            .apply_strategy_and_scan(
                DpiStrategy::AutoCombo,
                agent_ai_proxy_core::AiService::Antigravity,
                true,
            )
            .await
            .unwrap();
        assert!(!auto_restarted.route.bridge_paused);
        assert!(auto_restarted.route.windows_pac_enabled);
        assert!(!auto_restarted.route.windows_proxy_env_enabled);
        assert!(auto_restarted.route.split_wintun_enabled);
        let lp_resumed = auto_restarted.launch_prep.unwrap();
        assert!(lp_resumed.wintun_enabled);

        assert!(!coord.toggle_split_wintun(false).await.unwrap());

        // Kill Switch trips when active route is Direct/SmartDns or bridge is paused,
        // clears when a proxy upstream is active, and exports strict extension PAC without `; DIRECT`.
        let ks_direct = coord.set_kill_switch(true).await.unwrap();
        assert!(ks_direct.kill_switch_enabled);
        assert!(
            ks_direct.kill_switch_tripped,
            "Direct profile must keep Kill Switch tripped"
        );
        let ext_cfg = std::fs::read_to_string(
            tmp.path()
                .join("local")
                .join("browser-extension")
                .join("config.js"),
        )
        .unwrap();
        assert!(!ext_cfg.contains("; DIRECT"), "got: {ext_cfg}");

        let ks_socks_id = coord
            .import_uri("socks5://127.0.0.1:10899#KillSwitchTestSocks")
            .await
            .unwrap();
        let ks_socks_snap = coord.activate_profile(&ks_socks_id).await.unwrap();
        assert!(ks_socks_snap.kill_switch_enabled);
        assert!(
            !ks_socks_snap.kill_switch_tripped,
            "Proxy upstream must clear Kill Switch trip"
        );
        let ks_paused = coord.set_bridge_connected(false).await.unwrap();
        assert!(ks_paused.bridge_paused);
        assert!(ks_paused.kill_switch_tripped);
        assert!(
            ks_paused.windows_pac_enabled,
            "Kill Switch must keep PAC pointed at bridge when disconnecting"
        );
        let ks_resumed = coord.set_bridge_connected(true).await.unwrap();
        assert!(!ks_resumed.bridge_paused);
        assert!(!ks_resumed.kill_switch_tripped);
        let ks_off = coord.set_kill_switch(false).await.unwrap();
        assert!(!ks_off.kill_switch_enabled);
        assert!(!ks_off.kill_switch_tripped);
        coord.delete_profile(&ks_socks_id).await.unwrap();
        let _ = coord.activate_profile("direct").await.unwrap();

        // probe_and_apply_dpi works cleanly in offline test mode
        let probe_res = coord
            .probe_and_apply_dpi(agent_ai_proxy_core::AiService::Antigravity, false)
            .await
            .unwrap();
        assert!(probe_res.probe.ok);
        assert!(probe_res.launch_prep.is_none());

        // save_bridge_ports validates port bounds / distinctness and persists valid preferred ports
        assert!(coord.save_bridge_ports(Some(80), Some(18081)).await.is_err());
        assert!(coord.save_bridge_ports(Some(19000), Some(19000)).await.is_err());
        let saved_ports = coord
            .save_bridge_ports(Some(19080), Some(19081))
            .await
            .unwrap();
        assert_eq!(saved_ports.preferred_bridge_port, Some(19080));
        assert_eq!(saved_ports.preferred_socks_port, Some(19081));

        // set_app_launch_options persists chromium_flag_only without losing custom exe_path overrides
        let custom_opt_exe = tmp.path().join("CodexFlag").join("ChatGPT.exe");
        std::fs::create_dir_all(custom_opt_exe.parent().unwrap()).unwrap();
        std::fs::write(&custom_opt_exe, b"exe").unwrap();
        let flag_app = coord
            .update_app_paths(
                "google-antigravity",
                Some(custom_opt_exe.to_string_lossy().into_owned()),
                None,
                false,
            )
            .await
            .unwrap();
        assert!(!flag_app.chromium_flag_only);
        let toggled_app = coord
            .set_app_launch_options("google-antigravity", true)
            .await
            .unwrap();
        assert!(toggled_app.chromium_flag_only);
        assert_eq!(
            toggled_app.exe_path.as_deref(),
            Some(custom_opt_exe.as_path())
        );

        // ping_all_profiles measures live loopback latency and reports dead loopback ports cleanly
        let ping_live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ping_live_port = ping_live.local_addr().unwrap().port();
        let ping_live_id = coord
            .import_uri(&format!("socks5://127.0.0.1:{ping_live_port}#PingLive"))
            .await
            .unwrap();
        let _accept_once = tokio::spawn(async move {
            let _ = ping_live.accept().await;
        });
        let pings = coord.ping_all_profiles().await.unwrap();
        let live_res = pings
            .iter()
            .find(|r| r.profile_id == ping_live_id)
            .expect("live loopback profile should be in ping results");
        assert!(live_res.ok && live_res.latency_ms.is_some());
        let dead_res = pings
            .iter()
            .find(|r| r.profile_id == dead_proxy_id)
            .expect("dead loopback profile should be in ping results");
        assert!(!dead_res.ok && dead_res.latency_ms.is_none());

        // Subscription CRUD + refresh against local mock base64 HTTP feed
        let payload = "socks5://127.0.0.1:10891#SubNode1\nsocks5://127.0.0.1:10892#SubNode2\n";
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(payload.as_bytes());
        let sub_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sub_port = sub_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            for _ in 0..2 {
                if let Ok((mut sock, _)) = sub_srv.accept().await {
                    let mut buf = [0u8; 512];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{encoded}",
                        encoded.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            }
        });
        let sub_res = coord
            .add_subscription("TestSub", &format!("http://127.0.0.1:{sub_port}/sub"))
            .await
            .unwrap();
        assert_eq!(sub_res.imported_count, 2);
        assert_eq!(coord.list_subscriptions().len(), 1);
        assert!(
            coord
                .list_profiles()
                .iter()
                .any(|p| p.name == "SubNode1" || p.name == "SubNode2")
        );
        let refreshed = coord
            .refresh_subscription(&sub_res.subscription.id)
            .await
            .unwrap();
        assert_eq!(refreshed.imported_count, 2);
        assert!(
            coord
                .delete_subscription(&sub_res.subscription.id, true)
                .await
                .unwrap()
        );
        assert!(coord.list_subscriptions().is_empty());

        // Live traffic events getter/clear
        let _ = coord.get_traffic_events();
        assert!(coord.clear_traffic_events());
        assert!(coord.get_traffic_events().is_empty());

        // Antigravity accounts import: tokens stay ONLY in DPAPI SecretStore, never in config.v1.json
        let ag_dir = tmp.path().join("antigravity_tools_accounts");
        std::fs::create_dir_all(&ag_dir).unwrap();
        std::fs::write(
            ag_dir.join("acc.json"),
            serde_json::json!({
                "email": "dpapi-check@example.com",
                "name": "DPAPI Check",
                "token": {
                    "access_token": "ya29.super-secret-access-token",
                    "refresh_token": "1//super-secret-refresh-token",
                    "token_type": "Bearer",
                    "expiry_timestamp": 1800000000,
                    "project_id": "proj-dpapi"
                },
                "quota": {
                    "subscription_tier": "FREE",
                    "last_updated": 1796000000,
                    "models": [
                        {
                            "name": "gemini-3-pro",
                            "display_name": "Gemini 3 Pro",
                            "percentage": 90,
                            "reset_time": "2026-12-04T00:00:00Z"
                        }
                    ]
                }
            })
            .to_string(),
        )
        .unwrap();

        let imported = coord
            .import_antigravity_tools_accounts_from_dir(&ag_dir)
            .await
            .unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].email, "dpapi-check@example.com");

        let config_json = std::fs::read_to_string(tmp.path().join("config").join("config.v1.json"))
            .unwrap();
        assert!(!config_json.contains("ya29.super-secret-access-token"));
        assert!(!config_json.contains("1//super-secret-refresh-token"));

        let sw = coord
            .switch_antigravity_account(&imported[0].id, "classic", false)
            .await
            .unwrap();
        assert_eq!(sw.email, "dpapi-check@example.com");
        assert!(
            coord
                .delete_antigravity_account(&imported[0].id)
                .await
                .unwrap()
        );
        assert!(coord.list_antigravity_accounts().await.is_empty());

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn shutdown_resets_pac_proxy_env_wintun_and_nrpt_flags() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        assert!(coord.toggle_windows_pac(true).await.unwrap());
        assert!(coord.toggle_windows_proxy_env(true).await.unwrap());
        assert!(coord.toggle_split_wintun(true).await.unwrap());
        assert!(coord.toggle_system_nrpt(true).await.unwrap());

        let active = coord.route_state_snapshot();
        assert!(active.windows_pac_enabled);
        assert!(active.windows_proxy_env_enabled);
        assert!(active.split_wintun_enabled);
        assert!(active.system_nrpt_enabled);

        coord.shutdown().await;

        let after = coord.route_state_snapshot();
        assert!(!after.windows_pac_enabled);
        assert!(!after.windows_proxy_env_enabled);
        assert!(!after.split_wintun_enabled);
        assert!(!after.system_nrpt_enabled);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn launch_app_requires_ready_route() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let initial = coord.route_state_snapshot();
        assert!(!initial.route_ready);

        let blocked = coord
            .launch_app("nonexistent-app")
            .await
            .expect_err("launch_app must reject when no route is selected/verified");
        assert!(blocked.to_string().contains("маршрут"));

        let socks_id = coord
            .import_uri("socks5://127.0.0.1:10899#ReadyRouteTest")
            .await
            .unwrap();
        let unverified = coord.activate_profile(&socks_id).await.unwrap();
        assert!(
            !unverified.route_ready,
            "unverified profile with gray status must keep launch blocked"
        );
        let blocked_unverified = coord
            .launch_app("nonexistent-app")
            .await
            .expect_err("launch_app must reject unverified profile");
        assert!(blocked_unverified.to_string().contains("маршрут"));

        let verified_res = coord
            .activate_and_verify_profile(
                "direct",
                agent_ai_proxy_core::AiService::Antigravity,
                false,
            )
            .await
            .unwrap();
        assert!(verified_res.probe.ok);
        assert!(verified_res.route.route_ready);

        let paused = coord.set_bridge_connected(false).await.unwrap();
        assert!(!paused.route_ready);
        let blocked_paused = coord
            .launch_app("nonexistent-app")
            .await
            .expect_err("launch_app must reject while bridge is paused");
        assert!(blocked_paused.to_string().contains("маршрут"));

        let resumed = coord.set_bridge_connected(true).await.unwrap();
        assert!(resumed.route_ready);
        let not_found_after_ready = coord
            .launch_app("nonexistent-app")
            .await
            .expect_err("once route is ready, app resolution proceeds and fails on unknown id");
        assert!(!not_found_after_ready.to_string().contains("маршрут"));

        // Fool-proof launch guard: activating a profile (even one with stale persisted latency)
        // must NOT unlock launch until it is live-verified in the current session.
        let reactivated = coord.activate_profile("direct").await.unwrap();
        assert!(
            !reactivated.route_ready,
            "activate_profile with stale last_latency_ms must keep route_ready=false"
        );
        let blocked_stale = coord
            .launch_app("nonexistent-app")
            .await
            .expect_err("launch_app must reject unverified reactivated profile");
        assert!(blocked_stale.to_string().contains("маршрут"));

        // Importing AmneziaWG URI & INI stores normalized config encrypted via DPAPI (never plaintext in config)
        let awg_id = coord
            .import_uri("amneziawg://superSecretWgPrivKey%3D@awg.example.net:51820?publicKey=pubKey999%3D&address=10.8.1.5/32&jc=4&s1=15&s2=25&h1=111&h2=222&h3=333&h4=444#FriendAWG")
            .await
            .unwrap();
        let profiles = coord.list_profiles();
        let awg_view = profiles.iter().find(|p| p.id == awg_id).unwrap();
        assert_eq!(awg_view.kind_label, "amneziawg");
        assert_eq!(awg_view.host.as_deref(), Some("awg.example.net"));
        assert_eq!(awg_view.port, Some(51820));
        assert!(awg_view.has_secret);

        let cfg_raw =
            std::fs::read_to_string(tmp.path().join("config").join("config.v1.json")).unwrap();
        assert!(!cfg_raw.contains("superSecretWgPrivKey"));

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn route_pinning_blocks_autoroute_until_unpinned_and_custom_app_requires_rollback_before_remove()
 {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let socks_id = coord
            .import_uri("socks5://127.0.0.1:19988#PinnedProfile")
            .await
            .unwrap();
        coord.activate_profile(&socks_id).await.unwrap();
        let pinned = coord.set_route_pinned(true).await.unwrap();
        assert!(pinned.route_pinned);

        // AutoRoute must refuse to override a pinned route
        let ar_err = coord
            .run_auto_route(agent_ai_proxy_core::AiService::Codex, Some(true))
            .await
            .expect_err("pinned route must block auto_route");
        assert!(ar_err.to_string().contains("закрепл"));

        // Deleting the active pinned profile clears route_pinned automatically
        coord.delete_profile(&socks_id).await.unwrap();
        assert!(!coord.route_state_snapshot().route_pinned);

        // Structured ManualDnsApplyResult in test mode
        let dns_res = coord
            .apply_manual_adapter_dns_cmd(
                vec!["Ethernet".to_string()],
                vec!["1.1.1.1".to_string()],
                Vec::new(),
            )
            .await
            .unwrap();
        assert!(dns_res.applied);
        assert_eq!(dns_res.applied_adapters, vec!["Ethernet".to_string()]);
        assert!(!dns_res.rolled_back);

        // Configured custom app cannot be removed until rolled back
        let custom_exe = tmp.path().join("CustomPin").join("tool.exe");
        let custom_cfg = tmp.path().join("CustomPin").join("settings.json");
        std::fs::create_dir_all(custom_exe.parent().unwrap()).unwrap();
        std::fs::write(&custom_exe, b"exe").unwrap();
        std::fs::write(&custom_cfg, b"{}").unwrap();
        let test_shim = tmp.path().join("local").join("bin").join(if cfg!(windows) {
            "agent-ai-shim.exe"
        } else {
            "agent-ai-shim"
        });
        std::fs::create_dir_all(test_shim.parent().unwrap()).unwrap();
        std::fs::write(&test_shim, b"MZ-test-shim").unwrap();

        let app = coord
            .add_custom_app(CustomAppInput {
                id: Some("custom-pin-remove".to_string()),
                display_name: "Custom Pin Remove".to_string(),
                family: None,
                exe_path: custom_exe.to_string_lossy().into_owned(),
                config_path: Some(custom_cfg.to_string_lossy().into_owned()),
                is_cli: false,
            })
            .unwrap();
        coord.setup_app_cmd(&app.id).await.unwrap();

        let rm_err = coord
            .remove_custom_app(&app.id)
            .expect_err("remove_custom_app must block deletion while configured");
        assert!(rm_err.to_string().contains("Отменить настройку"));

        coord.rollback_app_cmd(&app.id).await.unwrap();
        assert!(coord.remove_custom_app(&app.id).unwrap());

        // Autostart settings persist cleanly via coordinator without mutating host Registry in tests
        let initial_state = coord.get_app_state().await;
        assert!(!initial_state.autostart_enabled);
        assert_eq!(
            initial_state.autostart_bypass_mode,
            AutostartBypassMode::WithoutBypass
        );
        assert!(initial_state.autostart_minimized);

        let updated_auto = coord
            .set_autostart_settings(true, AutostartBypassMode::WithBypass, false)
            .unwrap();
        assert!(updated_auto.enabled);
        assert_eq!(updated_auto.bypass_mode, AutostartBypassMode::WithBypass);
        assert!(!updated_auto.minimized);

        let after_state = coord.get_app_state().await;
        assert!(after_state.autostart_enabled);
        assert_eq!(
            after_state.autostart_bypass_mode,
            AutostartBypassMode::WithBypass
        );
        assert!(!after_state.autostart_minimized);

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn deleting_shadowing_custom_dns_restores_builtin_immediately() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("config");
        std::fs::create_dir_all(&config_dir).unwrap();

        let custom_cfg = AppConfig {
            dns_servers: vec![DnsServerConfig {
                id: "custom-lunemi-doh".to_string(),
                name: "Manual Lunemi DoH".to_string(),
                protocol: DnsProtocol::Doh,
                endpoint: "https://lunemi.ru/dns-query".to_string(),
                bootstrap_ips: Vec::new(),
                port: Some(443),
                sni_override: None,
                use_dpi_desync: true,
                routing_scope: DnsRoutingScope::GlobalAiDomains,
                built_in: false,
            }],
            active_dns_id: Some("custom-lunemi-doh".to_string()),
            ..AppConfig::default()
        };
        ConfigStore::new(config_dir)
            .save_atomic(&custom_cfg)
            .unwrap();

        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let before = coord.list_dns_servers();
        assert!(before.iter().any(|s| s.id == "custom-lunemi-doh"));
        assert!(
            !before.iter().any(|s| s.id == "lunemi-doh"),
            "built-in lunemi-doh should be shadowed by custom duplicate before deletion"
        );

        coord.delete_custom_dns("custom-lunemi-doh").await.unwrap();

        let after = coord.list_dns_servers();
        assert!(!after.iter().any(|s| s.id == "custom-lunemi-doh"));
        assert!(
            after.iter().any(|s| s.id == "lunemi-doh" && s.built_in),
            "built-in lunemi-doh must be restored immediately after deleting shadowing custom entry"
        );

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn settings_bundle_export_respects_include_secrets_and_roundtrips_import() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp_src = tempfile::tempdir().unwrap();
        let coord_src = AppCoordinator::new_for_test(tmp_src.path().to_path_buf())
            .await
            .unwrap();

        let uuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
        let pbk = "BundleTestRealityPublicKey1234567890";
        let vless_uri = format!(
            "vless://{uuid}@bundle.example.com:443?type=tcp&security=reality&sni=example.com&pbk={pbk}&sid=0102#BundleVless"
        );
        let vless_id = coord_src.import_uri(&vless_uri).await.unwrap();
        let http_id = coord_src
            .import_uri("http://bundleuser:bundlepass@proxy.example.net:8080#BundleHttp")
            .await
            .unwrap();

        // Mutate routing and dpi_strategy on source
        let mut routing = coord_src.get_app_state().await.routing;
        routing
            .custom_proxy_domains
            .push(agent_ai_proxy_core::DomainRule::suffix(
                "custom-bundle.example.org",
            ));
        coord_src
            .save_routing_rules(routing, None, None, None, None)
            .await
            .unwrap();
        coord_src
            .set_dpi_strategy(DpiStrategy::TlsRecordSplit)
            .await
            .unwrap();

        // 1. Export WITHOUT secrets
        let safe_path = tmp_src.path().join("safe-bundle.json");
        let exported_safe_path = coord_src
            .export_settings_bundle(false, Some(safe_path.clone()))
            .unwrap();
        assert_eq!(exported_safe_path, safe_path.to_string_lossy());
        let safe_json = std::fs::read_to_string(&safe_path).unwrap();
        let safe_val: serde_json::Value = serde_json::from_str(&safe_json).unwrap();
        assert_eq!(safe_val["schema"], "agentaiproxy.bundle.v1");
        assert_eq!(safe_val["contains_secrets"], false);
        assert!(!safe_json.contains(uuid));
        assert!(!safe_json.contains(pbk));
        assert!(!safe_json.contains("bundlepass"));
        assert!(!safe_json.contains("secret_ref"));

        // 2. Export WITH secrets
        let secret_path = tmp_src.path().join("secret-bundle.json");
        coord_src
            .export_settings_bundle(true, Some(secret_path.clone()))
            .unwrap();
        let secret_json = std::fs::read_to_string(&secret_path).unwrap();
        let secret_val: serde_json::Value = serde_json::from_str(&secret_json).unwrap();
        assert_eq!(secret_val["schema"], "agentaiproxy.bundle.v1");
        assert_eq!(secret_val["contains_secrets"], true);
        assert!(secret_json.contains(uuid));
        assert!(secret_json.contains("bundlepass"));

        // 3. Default destination (dest_path = None) writes inside config_dir
        let default_exported = coord_src.export_settings_bundle(false, None).unwrap();
        assert!(std::path::Path::new(&default_exported).is_file());
        assert!(default_exported.contains("agentaiproxy-export-"));

        coord_src.shutdown().await;

        // 4. Import WITH secrets into a fresh coordinator
        let tmp_dst = tempfile::tempdir().unwrap();
        let coord_dst = AppCoordinator::new_for_test(tmp_dst.path().to_path_buf())
            .await
            .unwrap();

        let report = coord_dst
            .import_settings_bundle(&secret_path.to_string_lossy())
            .unwrap();
        assert_eq!(report.imported_profiles, 2);
        assert_eq!(report.updated_profiles, 0);
        assert!(report.imported_domains >= 1);
        assert!(report.included_secrets);

        let dst_profiles = coord_dst.list_profiles();
        assert!(dst_profiles.iter().any(|p| p.id == vless_id && p.has_secret));
        assert!(dst_profiles.iter().any(|p| p.id == http_id && p.has_secret));
        let dst_state = coord_dst.get_app_state().await;
        assert_eq!(dst_state.route.dpi_strategy, DpiStrategy::TlsRecordSplit);
        assert!(
            dst_state
                .routing
                .custom_proxy_domains
                .iter()
                .any(|d| d.pattern == "custom-bundle.example.org")
        );

        // Secrets stay in DPAPI store, never plaintext in config.v1.json
        let dst_cfg_raw =
            std::fs::read_to_string(tmp_dst.path().join("config").join("config.v1.json")).unwrap();
        assert!(!dst_cfg_raw.contains(uuid));
        assert!(!dst_cfg_raw.contains("bundlepass"));

        // 5. Re-importing updates existing profiles without duplicating domains
        let report2 = coord_dst
            .import_settings_bundle(&secret_path.to_string_lossy())
            .unwrap();
        assert_eq!(report2.imported_profiles, 0);
        assert_eq!(report2.updated_profiles, 2);
        assert_eq!(report2.imported_domains, 0);

        // 6. Wrong schema is rejected
        let bad_path = tmp_dst.path().join("bad-bundle.json");
        std::fs::write(&bad_path, r#"{"schema":"wrong.v9","exported_at_ms":1,"contains_secrets":false,"profiles":[]}"#).unwrap();
        assert!(
            coord_dst
                .import_settings_bundle(&bad_path.to_string_lossy())
                .is_err()
        );

        coord_dst.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn window_size_persists_per_mode_clamps_suppresses_and_roundtrips_bundle() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let tmp = tempfile::TempDir::new().unwrap();
        let coord = std::sync::Arc::new(
            AppCoordinator::new_for_test(tmp.path().to_path_buf())
                .await
                .unwrap(),
        );

        // Defaults for Simple and Extended modes.
        assert_eq!(
            coord.window_size_for_mode(agent_ai_proxy_core::UiMode::Simple),
            agent_ai_proxy_core::WindowSize {
                width: 800,
                height: 610
            }
        );
        assert_eq!(
            coord.window_size_for_mode(agent_ai_proxy_core::UiMode::Extended),
            agent_ai_proxy_core::WindowSize {
                width: 980,
                height: 660
            }
        );

        // User resize saves for Simple mode and ignores tiny sizes.
        coord.on_user_window_resized(500, 400);
        assert_eq!(
            coord.window_size_for_mode(agent_ai_proxy_core::UiMode::Simple),
            agent_ai_proxy_core::WindowSize {
                width: 800,
                height: 610
            }
        );
        coord.on_user_window_resized(860, 640);
        assert_eq!(
            coord.window_size_for_mode(agent_ai_proxy_core::UiMode::Simple),
            agent_ai_proxy_core::WindowSize {
                width: 860,
                height: 640
            }
        );

        // Suppressed programmatic resize is ignored.
        coord.suppress_window_resize_tracking(Duration::from_secs(5));
        coord.on_user_window_resized(920, 700);
        assert_eq!(
            coord.window_size_for_mode(agent_ai_proxy_core::UiMode::Simple),
            agent_ai_proxy_core::WindowSize {
                width: 860,
                height: 640
            }
        );

        // Switch to Extended mode, clear suppression, and save a separate clamped size.
        coord.suppress_window_resize_tracking(Duration::ZERO);
        coord
            .set_ui_mode(agent_ai_proxy_core::UiMode::Extended)
            .unwrap();
        coord.on_user_window_resized(5000, 3000);
        assert_eq!(
            coord.window_size_for_mode(agent_ai_proxy_core::UiMode::Extended),
            agent_ai_proxy_core::WindowSize {
                width: 3840,
                height: 2160
            }
        );
        // Simple size stays independent.
        assert_eq!(
            coord.window_size_for_mode(agent_ai_proxy_core::UiMode::Simple),
            agent_ai_proxy_core::WindowSize {
                width: 860,
                height: 640
            }
        );

        // Export and import into a fresh coordinator preserves both window sizes.
        let bundle_path = tmp.path().join("window-size-bundle.json");
        coord
            .export_settings_bundle(false, Some(bundle_path.clone()))
            .unwrap();
        coord.shutdown().await;

        let tmp_dst = tempfile::TempDir::new().unwrap();
        let coord_dst = AppCoordinator::new_for_test(tmp_dst.path().to_path_buf())
            .await
            .unwrap();
        coord_dst
            .import_settings_bundle(&bundle_path.to_string_lossy())
            .unwrap();
        assert_eq!(
            coord_dst.window_size_for_mode(agent_ai_proxy_core::UiMode::Simple),
            agent_ai_proxy_core::WindowSize {
                width: 860,
                height: 640
            }
        );
        assert_eq!(
            coord_dst.window_size_for_mode(agent_ai_proxy_core::UiMode::Extended),
            agent_ai_proxy_core::WindowSize {
                width: 3840,
                height: 2160
            }
        );
        coord_dst.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn recover_internet_pauses_bridge_and_resets_full_foreign_mode() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::TempDir::new().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let _ = coord.set_proxy_all_foreign(true).await.unwrap();
        let _ = coord.set_kill_switch(true).await.unwrap();
        let before = coord.get_app_state().await;
        assert!(before.route.proxy_all_foreign);
        assert!(before.route.kill_switch_enabled);
        assert!(!before.route.bridge_paused);

        let report = coord.recover_internet_cmd(false).await.unwrap();
        assert!(!report.dry_run);

        let after = coord.get_app_state().await;
        assert!(
            after.route.bridge_paused,
            "recover_internet must pause the local bridge so /proxy.pac serves DIRECT"
        );
        assert!(!after.route.proxy_all_foreign);
        assert!(!after.routing.proxy_all_foreign);
        assert!(!after.route.kill_switch_enabled);
        assert!(!after.route.windows_pac_enabled);
        assert!(!after.route.windows_proxy_env_enabled);
        assert!(!after.route.split_wintun_enabled);
        assert!(!after.route.route_ready);

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn background_update_check_respects_cooldown_and_test_isolation() {
    assert!(should_run_background_update_check(None, 1_000, 1_800));
    assert!(should_run_background_update_check(Some(0), 1_000, 1_800));
    assert!(!should_run_background_update_check(
        Some(1_000),
        1_500,
        1_800
    ));
    assert!(should_run_background_update_check(
        Some(1_000),
        2_800,
        1_800
    ));
    assert!(should_run_background_update_check(
        Some(5_000),
        1_000,
        1_800
    ));

    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::TempDir::new().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        // Test coordinator must never perform network calls in background update checks.
        assert!(coord.check_updates_background().await.is_none());
        assert_eq!(coord.available_update_version(), None);

        coord.seed_update_status_for_test(UpdateStatus {
            current_version: "0.6.2".to_string(),
            latest_version: Some("v0.6.3".to_string()),
            update_available: true,
            release_url: Some(
                "https://github.com/br1ckzzz/AgentAIProxy/releases/tag/v0.6.3".to_string(),
            ),
            asset_url: None,
            asset_name: None,
            checksums_url: None,
            release_notes: None,
            checked_at_unix: 1_700_000_000,
            error: None,
        });
        assert_eq!(coord.available_update_version().as_deref(), Some("v0.6.3"));

        // Errored status must not be surfaced as an available update.
        coord.seed_update_status_for_test(UpdateStatus {
            current_version: "0.6.2".to_string(),
            latest_version: Some("v0.6.3".to_string()),
            update_available: true,
            release_url: None,
            asset_url: None,
            asset_name: None,
            checksums_url: None,
            release_notes: None,
            checked_at_unix: 1_700_000_100,
            error: Some("offline".to_string()),
        });
        assert_eq!(coord.available_update_version(), None);

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn service_route_statuses_and_probe_track_overrides_and_stability() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let state = coord.get_app_state().await;
        assert_eq!(state.service_route_statuses.len(), 4);
        assert!(state.service_route_statuses.iter().all(|s| {
            s.state == agent_ai_proxy_desktop::ServiceRouteHealthState::FollowingMain
        }));

        // Override OpenAi to SmartDNS and probe it.
        coord
            .set_service_route_override(
                agent_ai_proxy_core::AiServiceGroup::OpenAi,
                Some("smart-dns-only".to_string()),
            )
            .await
            .unwrap();

        let probed = coord
            .probe_service_route(agent_ai_proxy_core::AiServiceGroup::OpenAi)
            .await
            .unwrap();
        assert_eq!(
            probed.state,
            agent_ai_proxy_desktop::ServiceRouteHealthState::SmartDns
        );
        assert_eq!(probed.profile_id.as_deref(), Some("smart-dns-only"));
        assert!(probed.last_checked_ms.is_some());

        // Stability sample was recorded and persisted.
        let state2 = coord.get_app_state().await;
        let stab = state2
            .node_stability
            .iter()
            .find(|e| e.profile_id == "smart-dns-only")
            .expect("smart-dns-only stability recorded");
        assert_eq!(stab.samples_1h, 1);
        assert_eq!(stab.uptime_1h_pct, Some(100));
        assert_eq!(stab.samples_24h, 1);
        assert_eq!(stab.uptime_24h_pct, Some(100));

        // Pausing the bridge marks overridden service routes as Paused.
        coord.set_bridge_connected(false).await.unwrap();
        let paused_probe = coord
            .probe_service_route(agent_ai_proxy_core::AiServiceGroup::OpenAi)
            .await
            .unwrap();
        assert_eq!(
            paused_probe.state,
            agent_ai_proxy_desktop::ServiceRouteHealthState::Paused
        );

        coord.shutdown().await;

        // Restart coordinator on same dir: node_stability survives reload.
        let coord2 = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();
        let state3 = coord2.get_app_state().await;
        let persisted_stab = state3
            .node_stability
            .iter()
            .find(|e| e.profile_id == "smart-dns-only")
            .expect("persisted stability loaded on restart");
        assert_eq!(persisted_stab.samples_24h, 1);
        assert_eq!(persisted_stab.uptime_24h_pct, Some(100));
        coord2.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn brand_new_config_defaults_to_light_sand_theme_and_exposes_usque_sidecar() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let state = coord.get_app_state().await;
        assert_eq!(state.theme, ThemeMode::Light);

        let usque = state
            .sidecars
            .iter()
            .find(|s| s.kind == agent_ai_proxy_core::SidecarKind::Usque)
            .expect("usque sidecar must be exposed in AppStateSnapshot.sidecars");
        assert_eq!(usque.id, "usque");
        assert_eq!(usque.version, "v5.0.0");
        assert_eq!(
            usque.file_name,
            if cfg!(windows) { "usque.exe" } else { "usque" }
        );
        assert!(!usque.installed);

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn set_service_route_config_and_auto_route_service_group_isolate_per_service_settings() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        use agent_ai_proxy_core::AiServiceGroup;

        // 1. Apply per-service Smart DNS + DPI override for OpenAi.
        let status = coord
            .set_service_route_config(
                AiServiceGroup::OpenAi,
                Some("smart-dns-only".to_string()),
                Some("lunemi-doh".to_string()),
                Some(DpiStrategy::TlsRecordSplit),
            )
            .await
            .unwrap();
        assert_eq!(status.group, AiServiceGroup::OpenAi);
        assert_eq!(status.profile_id.as_deref(), Some("smart-dns-only"));
        assert_eq!(
            status.state,
            agent_ai_proxy_desktop::ServiceRouteHealthState::SmartDns
        );
        assert!(
            status.profile_name.contains("Lunemi"),
            "expected Lunemi in profile_name, got `{}`",
            status.profile_name
        );

        let snap = coord.get_app_state().await;
        assert_eq!(
            snap.service_route_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("smart-dns-only")
        );
        assert_eq!(
            snap.routing
                .service_dns_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("lunemi-doh")
        );
        assert_eq!(
            snap.routing
                .service_dpi_overrides
                .get(&AiServiceGroup::OpenAi),
            Some(&DpiStrategy::TlsRecordSplit)
        );

        // 2. Reject invalid profile ID, public-pool, or unknown DNS server ID.
        assert!(
            coord
                .set_service_route_config(
                    AiServiceGroup::Google,
                    Some("nonexistent".to_string()),
                    None,
                    None,
                )
                .await
                .is_err()
        );
        assert!(
            coord
                .set_service_route_config(
                    AiServiceGroup::Google,
                    Some("public-pool".to_string()),
                    None,
                    None,
                )
                .await
                .is_err()
        );
        assert!(
            coord
                .set_service_route_config(
                    AiServiceGroup::Google,
                    Some("smart-dns-only".to_string()),
                    Some("nonexistent-dns".to_string()),
                    None,
                )
                .await
                .is_err()
        );

        // 3. Auto-route Google without disturbing OpenAi's override.
        let google_auto = coord
            .auto_route_service_group(AiServiceGroup::Google)
            .await
            .unwrap();
        assert_eq!(google_auto.group, AiServiceGroup::Google);
        assert_eq!(google_auto.profile_id.as_deref(), Some("builtin-warp"));
        assert!(google_auto.profile_name.contains("WARP MASQUE"));

        let snap2 = coord.get_app_state().await;
        assert_eq!(
            snap2
                .service_route_overrides
                .get(&AiServiceGroup::Google)
                .map(String::as_str),
            Some("builtin-warp")
        );
        assert_eq!(
            snap2
                .service_route_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("smart-dns-only")
        );
        assert_eq!(
            snap2
                .routing
                .service_dns_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("lunemi-doh")
        );

        // 4. Clearing OpenAi resets all three maps for OpenAi while leaving Google intact.
        let cleared = coord
            .set_service_route_config(AiServiceGroup::OpenAi, None, None, None)
            .await
            .unwrap();
        assert_eq!(
            cleared.state,
            agent_ai_proxy_desktop::ServiceRouteHealthState::FollowingMain
        );
        let snap3 = coord.get_app_state().await;
        assert!(
            !snap3
                .service_route_overrides
                .contains_key(&AiServiceGroup::OpenAi)
        );
        assert!(
            !snap3
                .routing
                .service_dns_overrides
                .contains_key(&AiServiceGroup::OpenAi)
        );
        assert!(
            !snap3
                .routing
                .service_dpi_overrides
                .contains_key(&AiServiceGroup::OpenAi)
        );
        assert_eq!(
            snap3
                .service_route_overrides
                .get(&AiServiceGroup::Google)
                .map(String::as_str),
            Some("builtin-warp")
        );

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn deep_strategy_sweep_is_non_mutating_and_apply_deep_sweep_result_applies_hybrid_atomically()
{
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        use agent_ai_proxy_core::AiServiceGroup;
        use agent_ai_proxy_net_engine::autoroute::{DeepSweepMode, DeepSweepRecommendation};

        // Pause bridge beforehand to confirm sweep does not resume or mutate it.
        coord.set_bridge_connected(false).await.unwrap();
        let before = coord.get_app_state().await;
        assert!(before.route.bridge_paused);
        assert!(before.service_route_overrides.is_empty());

        let sweep = coord.run_deep_strategy_sweep(true).await.unwrap();
        assert!(sweep.ok);
        assert_eq!(sweep.steps.len(), 5);
        assert_eq!(sweep.steps[0].id, "private_profiles");
        assert_eq!(sweep.steps[1].id, "warp_masque");
        assert_eq!(sweep.steps[2].id, "smart_dns_dpi");
        assert_eq!(sweep.steps[3].id, "hybrid_compose");
        assert_eq!(sweep.steps[4].id, "public_pool");
        assert_eq!(sweep.recommendation.mode, DeepSweepMode::Hybrid);
        assert_eq!(
            sweep.recommendation.main_profile_id.as_deref(),
            Some("builtin-warp")
        );
        assert_eq!(
            sweep
                .recommendation
                .service_profile_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("smart-dns-only")
        );
        assert_eq!(
            sweep
                .recommendation
                .service_dns_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("lunemi-doh")
        );
        assert_eq!(
            sweep
                .recommendation
                .service_dpi_overrides
                .get(&AiServiceGroup::OpenAi),
            Some(&DpiStrategy::TlsRecordSplit)
        );

        // Active route/config must still be untouched before Apply!
        let after_sweep = coord.get_app_state().await;
        assert!(after_sweep.route.bridge_paused);
        assert!(after_sweep.service_route_overrides.is_empty());

        // Reject mode=None cleanly.
        let empty_rec = DeepSweepRecommendation {
            mode: DeepSweepMode::None,
            summary: "none".to_string(),
            main_profile_id: None,
            main_dns_server_id: None,
            main_dpi_strategy: None,
            service_profile_overrides: Default::default(),
            service_dns_overrides: Default::default(),
            service_dpi_overrides: Default::default(),
            covered_groups: Vec::new(),
            missing_groups: vec![AiServiceGroup::Google],
        };
        assert!(coord.apply_deep_sweep_result(empty_rec).await.is_err());

        // Apply hybrid recommendation: resumes bridge, activates main profile, applies per-service overrides.
        let applied_route = coord
            .apply_deep_sweep_result(sweep.recommendation.clone())
            .await
            .unwrap();
        assert!(!applied_route.bridge_paused);
        assert!(applied_route.route_ready);
        assert_eq!(
            applied_route.active_profile_id.as_deref(),
            Some("builtin-warp")
        );

        let after_apply = coord.get_app_state().await;
        assert_eq!(
            after_apply
                .service_route_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("smart-dns-only")
        );
        assert_eq!(
            after_apply
                .routing
                .service_dns_overrides
                .get(&AiServiceGroup::OpenAi)
                .map(String::as_str),
            Some("lunemi-doh")
        );
        assert_eq!(
            after_apply
                .routing
                .service_dpi_overrides
                .get(&AiServiceGroup::OpenAi),
            Some(&DpiStrategy::TlsRecordSplit)
        );

        // Applying a Single recommendation clears previous hybrid per-service overrides.
        let single_rec = DeepSweepRecommendation {
            mode: DeepSweepMode::Single,
            summary: "Single Smart DNS".to_string(),
            main_profile_id: Some("smart-dns-only".to_string()),
            main_dns_server_id: Some("comss".to_string()),
            main_dpi_strategy: Some(DpiStrategy::AutoCombo),
            service_profile_overrides: Default::default(),
            service_dns_overrides: Default::default(),
            service_dpi_overrides: Default::default(),
            covered_groups: vec![AiServiceGroup::Google, AiServiceGroup::OpenAi],
            missing_groups: Vec::new(),
        };
        let applied_single = coord.apply_deep_sweep_result(single_rec).await.unwrap();
        assert_eq!(
            applied_single.active_profile_id.as_deref(),
            Some("smart-dns-only")
        );
        let after_single = coord.get_app_state().await;
        assert_eq!(after_single.active_dns_id.as_deref(), Some("comss"));
        assert!(after_single.service_route_overrides.is_empty());
        assert!(after_single.routing.service_dns_overrides.is_empty());
        assert!(after_single.routing.service_dpi_overrides.is_empty());

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn launch_app_rejects_unconfigured_client() {
    tokio::time::timeout(TEST_TIMEOUT, async {
        let tmp = tempfile::tempdir().unwrap();
        let coord = AppCoordinator::new_for_test(tmp.path().to_path_buf())
            .await
            .unwrap();

        let verified_res = coord
            .activate_and_verify_profile(
                "direct",
                agent_ai_proxy_core::AiService::Antigravity,
                false,
            )
            .await
            .unwrap();
        assert!(verified_res.probe.ok);
        assert!(verified_res.route.route_ready);

        let dummy_exe = tmp.path().join("my-unconfigured-client.exe");
        std::fs::write(&dummy_exe, b"stub").unwrap();
        let added = coord
            .add_custom_app(CustomAppInput {
                id: Some("custom-unconfigured-test".to_string()),
                display_name: "My Unconfigured Client".to_string(),
                family: None,
                exe_path: dummy_exe.to_string_lossy().into_owned(),
                config_path: None,
                is_cli: false,
            })
            .unwrap();
        assert!(!added.configured);

        let err = coord
            .launch_app(&added.id)
            .await
            .expect_err("launch_app must reject an unconfigured client");
        let msg = err.to_string();
        assert!(
            msg.contains("My Unconfigured Client") && msg.contains("Настроить запуск"),
            "unexpected error for unconfigured launch: {msg}"
        );

        coord.shutdown().await;
    })
    .await
    .expect("test timed out");
}
