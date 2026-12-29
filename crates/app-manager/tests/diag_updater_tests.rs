use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agent_ai_proxy_app_manager::configurator::setup_app_with_paths;
use agent_ai_proxy_app_manager::diagnostics::{
    self, ClientAuditItem, DiagnosticsReport, SystemConflictReport,
};
use agent_ai_proxy_app_manager::updater;
use agent_ai_proxy_app_manager::{AppEntry, AppFamily, VerifyReport};
use agent_ai_proxy_core::AiService;
use agent_ai_proxy_net_engine::probe::{EndpointProbeDetail, ServiceProbeResult};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_diag_with_secret_url() -> DiagnosticsReport {
    DiagnosticsReport {
        service: AiService::Claude,
        service_probe: ServiceProbeResult {
            ok: false,
            latency_ms: 42,
            exit_ip: Some("203.0.113.10".to_string()),
            exit_country: Some("NL".to_string()),
            details: vec![EndpointProbeDetail::failed(
                "api.anthropic.com",
                None,
                42,
                "upstream vless://user@1.2.3.4:443?pbk=supersecretpass&sid=abcd failed; Authorization: Bearer ghp_1234567890abcdef123456",
            )],
            failure: Some("http://user:supersecretpass@127.0.0.1:8888/proxy.pac".to_string()),
        },
        client_audits: vec![ClientAuditItem {
            app_id: "vscode".to_string(),
            display_name: "VS Code".to_string(),
            report: VerifyReport {
                app_id: "vscode".to_string(),
                ok: true,
                drifted_items: Vec::new(),
                repaired: false,
            },
        }],
        system_conflicts: SystemConflictReport {
            port_53_in_use_by: Some("dnscrypt-proxy.exe (PID 999)".to_string()),
            active_vpn_adapters: vec!["WireGuard Tunnel".to_string()],
            has_fake_ip_dns: true,
            proxy_loop_detected: false,
            browser_doh_notes: vec!["Chrome: DoH mode is 'secure'".to_string()],
            summary: "password=supersecretpass detected".to_string(),
            ..SystemConflictReport::default()
        },
        formatted_text: String::new(),
    }
}

#[test]
fn semver_comparison_handles_v_prefix_and_prereleases() {
    assert!(updater::is_newer_version("0.1.0", "v0.1.1"));
    assert!(updater::is_newer_version("0.1.0-beta.1", "v0.1.0"));
    assert!(updater::is_newer_version("0.1.0-alpha.2", "0.1.0-alpha.10"));
    assert!(updater::is_newer_version("0.1.0-alpha.1", "0.1.0-beta.1"));
    assert!(!updater::is_newer_version("0.2.0", "v0.1.9"));
    assert!(!updater::is_newer_version("v0.2.0", "0.2.0"));
    assert!(!updater::is_newer_version("0.2.0", "0.2.0-rc.1"));
}

#[test]
fn sha256sums_parser_matches_target_asset_and_rejects_mismatch() {
    let sums = "deadbeef00000000000000000000000000000000000000000000000000000000  AgentAIProxy-v0.2.0-windows-x64.zip\n\
                CAFEBABE11111111111111111111111111111111111111111111111111111111 *./AgentAIProxy-v0.2.0-arm64.zip\n";
    assert_eq!(
        updater::lookup_checksum(sums, "AgentAIProxy-v0.2.0-windows-x64.zip").as_deref(),
        Some("deadbeef00000000000000000000000000000000000000000000000000000000")
    );
    assert_eq!(
        updater::lookup_checksum(sums, "AgentAIProxy-v0.2.0-arm64.zip").as_deref(),
        Some("cafebabe11111111111111111111111111111111111111111111111111111111")
    );
    assert!(updater::lookup_checksum(sums, "other.zip").is_none());
    assert!(updater::lookup_checksum("not_a_hash  other.zip\n", "other.zip").is_none());

    let bom_sums = "\u{feff}deadbeef00000000000000000000000000000000000000000000000000000000  AgentAIProxy-v0.2.0-windows-x64.zip\r\n";
    assert_eq!(
        updater::lookup_checksum(bom_sums, "AgentAIProxy-v0.2.0-windows-x64.zip").as_deref(),
        Some("deadbeef00000000000000000000000000000000000000000000000000000000")
    );
}

#[test]
fn github_auth_host_allows_only_trusted_https_github_and_loopback() {
    assert!(updater::is_github_auth_host(
        "https://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/latest"
    ));
    assert!(updater::is_github_auth_host(
        "https://API.GITHUB.COM/repos/br1ckzzz/AgentAIProxy/releases/assets/1"
    ));
    assert!(updater::is_github_auth_host(
        "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.2.0/app.zip"
    ));
    assert!(updater::is_github_auth_host(
        "http://127.0.0.1:18080/dl/asset.zip"
    ));
    assert!(updater::is_github_auth_host(
        "http://localhost:8080/dl/asset.zip"
    ));
    assert!(updater::is_github_auth_host(
        "http://[::1]:8080/dl/asset.zip"
    ));

    assert!(!updater::is_github_auth_host(
        "https://objects.githubusercontent.com/github-production-release-asset/foo.zip"
    ));
    assert!(!updater::is_github_auth_host(
        "https://s3.amazonaws.com/bucket/asset.zip?X-Amz-Signature=deadbeef"
    ));
    assert!(!updater::is_github_auth_host(
        "http://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/latest"
    ));
    assert!(!updater::is_github_auth_host(
        "http://github.com/br1ckzzz/AgentAIProxy"
    ));
    assert!(!updater::is_github_auth_host(
        "https://evil-github.com/repos/a/b"
    ));
    assert!(!updater::is_github_auth_host(
        "https://api.github.com:8443/repos/br1ckzzz/AgentAIProxy/releases/latest"
    ));
    assert!(!updater::is_github_auth_host(
        "https://github.com:8443/br1ckzzz/AgentAIProxy/releases/download/v0.2.0/app.zip"
    ));
    assert!(!updater::is_github_auth_host(
        "https://user:pass@github.com/br1ckzzz/AgentAIProxy/releases/download/v0.2.0/app.zip"
    ));
    assert!(!updater::is_github_auth_host(
        "https://user@api.github.com/repos/br1ckzzz/AgentAIProxy/releases/latest"
    ));
    assert!(!updater::is_github_auth_host("ftp://127.0.0.1/asset.zip"));
}

#[test]
fn diagnostics_report_redacts_secrets_and_formats_copyable_text() {
    let report = diagnostics::format_copyable_report(&sample_diag_with_secret_url());
    assert!(!report.contains("supersecretpass"));
    assert!(!report.contains("ghp_1234567890abcdef123456"));
    assert!(report.contains("Claude"));
    assert!(report.contains("api.anthropic.com"));
    assert!(report.contains("VS Code"));
    assert!(report.contains("dnscrypt-proxy.exe"));
}

#[test]
fn conflict_detectors_identify_vpn_fake_ip_doh_and_proxy_loops() {
    assert!(diagnostics::is_fake_ip_dns("198.18.0.2"));
    assert!(diagnostics::is_fake_ip_dns("198.19.255.1"));
    assert!(!diagnostics::is_fake_ip_dns("1.1.1.1"));

    assert!(diagnostics::is_vpn_adapter_name(
        "WireGuard",
        "WireGuard Tunnel"
    ));
    assert!(diagnostics::is_vpn_adapter_name(
        "Clash",
        "Meta Wintun Adapter"
    ));
    assert!(diagnostics::is_vpn_adapter_name("wg0", ""));
    assert!(diagnostics::is_vpn_adapter_name("tun0", ""));
    assert!(diagnostics::is_vpn_adapter_name("sing-tun", ""));
    assert!(diagnostics::is_vpn_adapter_name("tailscale0", ""));
    assert!(!diagnostics::is_vpn_adapter_name("agentaiproxy0", ""));
    assert!(!diagnostics::is_vpn_adapter_name("eth0", ""));
    assert!(!diagnostics::is_vpn_adapter_name(
        "Wi-Fi",
        "Intel(R) Wi-Fi 6 AX200"
    ));
    assert!(!diagnostics::is_vpn_adapter_name(
        "AgentAIProxy",
        "Wintun Userspace Tunnel"
    ));

    let mut running_hypr: std::collections::HashSet<String> = std::collections::HashSet::new();
    assert!(!diagnostics::has_running_polkit_agent(&running_hypr));
    running_hypr.insert("hyprpolkitagent".to_string());
    assert!(diagnostics::has_running_polkit_agent(&running_hypr));
    let mut running_kde: std::collections::HashSet<String> = std::collections::HashSet::new();
    running_kde.insert("plasmashell".to_string());
    assert!(diagnostics::has_running_polkit_agent(&running_kde));

    // ProxyEnable=1 pointing directly to bridge_port -> loop
    assert!(diagnostics::detect_wininet_proxy_loop(
        Some(1),
        Some("127.0.0.1:18080"),
        None,
        18080,
        |_| true,
    ));
    // ProxyEnable=1 pointing to dead loopback port -> dead proxy / loop
    assert!(diagnostics::detect_wininet_proxy_loop(
        Some(1),
        Some("http=127.0.0.1:29999;https=127.0.0.1:29999"),
        None,
        18080,
        |_| false,
    ));
    // Active selective PAC pointing to live bridge_port is normal
    assert!(!diagnostics::detect_wininet_proxy_loop(
        Some(0),
        None,
        Some("http://127.0.0.1:18080/proxy.pac"),
        18080,
        |p| p == 18080,
    ));
    // Dead PAC URL
    assert!(diagnostics::detect_wininet_proxy_loop(
        Some(0),
        None,
        Some("http://127.0.0.1:18080/proxy.pac"),
        18080,
        |_| false,
    ));
    // PAC URL with query parameter containing '=' must still parse host:port
    assert!(!diagnostics::detect_wininet_proxy_loop(
        Some(0),
        None,
        Some("http://127.0.0.1:18080/proxy.pac?t=12345"),
        18080,
        |p| p == 18080,
    ));
    assert!(diagnostics::detect_wininet_proxy_loop(
        Some(0),
        None,
        Some("http://127.0.0.1:18080/proxy.pac?t=12345"),
        18080,
        |_| false,
    ));
    // WinINET proto=host:port pairs alongside PAC query params
    assert!(!diagnostics::detect_wininet_proxy_loop(
        Some(1),
        Some("http=127.0.0.1:7890;https=127.0.0.1:7890"),
        Some("http://127.0.0.1:18080/proxy.pac?t=12345"),
        18080,
        |p| p == 7890 || p == 18080,
    ));
    assert!(diagnostics::detect_wininet_proxy_loop(
        Some(1),
        Some("http=127.0.0.1:7890;https=127.0.0.1:7890"),
        Some("http://127.0.0.1:18080/proxy.pac?t=12345"),
        18080,
        |p| p == 18080,
    ));

    let local_state = r#"{
        "dns_over_https": {
            "mode": "secure",
            "templates": "https://dns.google/dns-query{?dns}"
        }
    }"#;
    let note = diagnostics::inspect_browser_local_state_json("Chrome", local_state)
        .expect("should report active DoH");
    assert!(note.contains("Chrome"));
    assert!(note.contains("secure"));

    let off_state = r#"{"dns_over_https": {"mode": "off"}}"#;
    assert!(diagnostics::inspect_browser_local_state_json("Edge", off_state).is_none());
}

#[test]
fn live_system_conflict_scan_completes_with_summary() {
    let report = diagnostics::run_system_conflict_scan(18080);
    assert!(!report.summary.is_empty());
}

#[test]
fn foreign_nrpt_assessment_detects_dead_alive_and_group_policy_rules() {
    use agent_ai_proxy_dns_engine::nrpt_native::{ForeignNrptRule, nrpt_namespace_overlaps_domain};

    assert!(nrpt_namespace_overlaps_domain(
        ".",
        "cloudcode-pa.googleapis.com"
    ));
    assert!(nrpt_namespace_overlaps_domain(
        ".googleapis.com",
        "cloudcode-pa.googleapis.com"
    ));
    assert!(!nrpt_namespace_overlaps_domain(
        ".googleapis.com",
        "notgoogleapis.com"
    ));
    assert!(nrpt_namespace_overlaps_domain(
        "api.openai.com",
        "api.openai.com"
    ));
    assert!(!nrpt_namespace_overlaps_domain(
        "api.openai.com",
        "sub.api.openai.com"
    ));

    let rules = vec![
        ForeignNrptRule {
            key_name: "{DEAD-RULE}".to_string(),
            comment: Some("OldVPN".to_string()),
            namespaces: vec![".googleapis.com".to_string()],
            dns_servers: vec!["198.51.100.1".to_string()],
            is_group_policy: false,
        },
        ForeignNrptRule {
            key_name: "{ALIVE-RULE}".to_string(),
            comment: Some("CustomDNS".to_string()),
            namespaces: vec!["api.openai.com".to_string()],
            dns_servers: vec!["1.1.1.1".to_string()],
            is_group_policy: false,
        },
        ForeignNrptRule {
            key_name: "{GPO-RULE}".to_string(),
            comment: None,
            namespaces: vec![".".to_string()],
            dns_servers: vec!["10.0.0.53".to_string()],
            is_group_policy: true,
        },
        ForeignNrptRule {
            key_name: "{UNRELATED}".to_string(),
            comment: Some("CorpIntranet".to_string()),
            namespaces: vec![".corp.local".to_string()],
            dns_servers: vec!["10.0.0.1".to_string()],
            is_group_policy: false,
        },
    ];

    let warnings = diagnostics::assess_foreign_nrpt_rules(&rules, |srv| srv == "1.1.1.1");
    assert_eq!(warnings.len(), 3);
    assert!(warnings[0].contains("OldVPN") && warnings[0].contains("не отвечают"));
    assert!(warnings[1].contains("CustomDNS") && warnings[1].contains("перенаправляет"));
    assert!(warnings[2].contains("Group Policy NRPT"));
}

#[test]
fn client_audit_reports_clean_and_drifted_apps() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("settings.json");
    std::fs::write(&cfg_path, "{}").unwrap();
    let backup_dir = dir.path().join("backups");
    let shim_exe = dir.path().join("agent-ai-proxy-shim.exe");
    std::fs::write(&shim_exe, b"shim").unwrap();

    let app = AppEntry {
        id: "vscode".to_string(),
        display_name: "VS Code".to_string(),
        family: AppFamily::VsCode,
        exe_path: None,
        config_path: Some(cfg_path.clone()),
        is_cli: false,
        is_msix: false,
        installed: true,
        configured: true,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    setup_app_with_paths(&app, &shim_exe, 18080, &backup_dir, None, &[]).unwrap();

    let clean =
        diagnostics::run_client_audit(std::slice::from_ref(&app), &shim_exe, 18080, &backup_dir);
    assert_eq!(clean.len(), 1);
    assert!(clean[0].report.ok);

    // Mutate config externally to create drift.
    std::fs::write(&cfg_path, r#"{"http.proxy": "http://127.0.0.1:9999"}"#).unwrap();
    let drifted = diagnostics::run_client_audit(&[app], &shim_exe, 18080, &backup_dir);
    assert_eq!(drifted.len(), 1);
    assert!(!drifted[0].report.ok);
    assert!(!drifted[0].report.drifted_items.is_empty());
}

#[derive(Clone)]
struct MockResponse {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
}

async fn spawn_mock_github_server(
    routes: Vec<(&'static str, MockResponse)>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded_requests = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = recorded_requests.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let routes = routes.clone();
            let recorded = recorded_clone.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                                break;
                            }
                        }
                    }
                }

                let req_text = String::from_utf8_lossy(&buf).into_owned();
                if let Ok(mut guard) = recorded.lock() {
                    guard.push(req_text.clone());
                }
                let path = req_text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");

                let resp = routes
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, r)| r.clone())
                    .unwrap_or(MockResponse {
                        status: 404,
                        content_type: "text/plain",
                        body: b"not found".to_vec(),
                    });

                let reason = match resp.status {
                    200 => "OK",
                    404 => "Not Found",
                    _ => "Error",
                };
                let head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp.status,
                    reason,
                    resp.content_type,
                    resp.body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&resp.body).await;
            });
        }
    });

    (format!("http://{addr}"), recorded_requests)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn github_release_check_supports_pat_prereleases_and_verified_download() {
    let (stable_asset, rc_asset) = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        (
            "AgentAIProxy-v0.1.5-linux-arm64.tar.gz",
            "AgentAIProxy-v0.2.0-rc.1-linux-arm64.tar.gz",
        )
    } else if cfg!(target_os = "linux") {
        (
            "AgentAIProxy-v0.1.5-linux-x64.tar.gz",
            "AgentAIProxy-v0.2.0-rc.1-linux-x64.tar.gz",
        )
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        (
            "AgentAIProxy-v0.1.5-macos-arm64.dmg",
            "AgentAIProxy-v0.2.0-rc.1-macos-arm64.dmg",
        )
    } else if cfg!(target_os = "macos") {
        (
            "AgentAIProxy-v0.1.5-macos-x64.dmg",
            "AgentAIProxy-v0.2.0-rc.1-macos-x64.dmg",
        )
    } else if cfg!(all(target_os = "windows", target_arch = "aarch64")) {
        (
            "AgentAIProxy-v0.1.5-windows-arm64.zip",
            "AgentAIProxy-v0.2.0-rc.1-windows-arm64.zip",
        )
    } else {
        (
            "AgentAIProxy-v0.1.5-windows-x64.zip",
            "AgentAIProxy-v0.2.0-rc.1-windows-x64.zip",
        )
    };
    let payload = b"fake-zip-release-payload-bytes".to_vec();
    let digest = hex_sha256(&payload);
    let checksums_body = format!("{digest}  {rc_asset}\n");

    // We need the base URL inside the JSON response, so bind first or use a two-step placeholder:
    // Actually we can bind a listener, format base_url, and populate routes before spawning!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let latest_json = serde_json::json!({
        "tag_name": "v0.1.5",
        "prerelease": false,
        "draft": false,
        "html_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/tag/v0.1.5",
        "body": "Stable release",
        "assets": [
            {
                "name": stable_asset,
                "browser_download_url": format!("{base_url}/dl/stable.zip"),
                "url": format!("{base_url}/repos/br1ckzzz/AgentAIProxy/releases/assets/1001")
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": format!("{base_url}/dl/SHA256SUMS.txt"),
                "url": format!("{base_url}/repos/br1ckzzz/AgentAIProxy/releases/assets/1002")
            }
        ]
    })
    .to_string();

    let list_json = serde_json::json!([
        {
            "tag_name": "v0.2.0-rc.1",
            "prerelease": true,
            "draft": false,
            "html_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/tag/v0.2.0-rc.1",
            "body": "Release candidate",
            "assets": [
                {
                    "name": rc_asset,
                    "browser_download_url": format!("{base_url}/dl/rc.zip")
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("{base_url}/dl/SHA256SUMS.txt")
                }
            ]
        }
    ])
    .to_string();

    let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
    let recorded_clone = recorded.clone();
    let routes = vec![
        (
            "/repos/br1ckzzz/AgentAIProxy/releases/latest",
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: latest_json.into_bytes(),
            },
        ),
        (
            "/repos/br1ckzzz/AgentAIProxy/releases?per_page=10",
            MockResponse {
                status: 200,
                content_type: "application/json",
                body: list_json.into_bytes(),
            },
        ),
        (
            "/dl/rc.zip",
            MockResponse {
                status: 200,
                content_type: "application/octet-stream",
                body: payload.clone(),
            },
        ),
        (
            "/dl/SHA256SUMS.txt",
            MockResponse {
                status: 200,
                content_type: "text/plain",
                body: checksums_body.into_bytes(),
            },
        ),
    ];

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let routes = routes.clone();
            let rec = recorded_clone.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                                break;
                            }
                        }
                    }
                }
                let req_text = String::from_utf8_lossy(&buf).into_owned();
                if let Ok(mut guard) = rec.lock() {
                    guard.push(req_text.clone());
                }
                let path = req_text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = routes
                    .iter()
                    .find(|(p, _)| *p == path)
                    .map(|(_, r)| r.clone())
                    .unwrap_or(MockResponse {
                        status: 404,
                        content_type: "text/plain",
                        body: b"not found".to_vec(),
                    });
                let head = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp.status,
                    resp.content_type,
                    resp.body.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&resp.body).await;
            });
        }
    });

    tokio::time::timeout(Duration::from_secs(10), async {
        // 1a. Stable check without PAT (public browser_download_url)
        let stable_public = updater::check_github_release_with_base(
            &base_url,
            "br1ckzzz/AgentAIProxy",
            "0.1.0",
            false,
            None,
        )
        .await;
        assert!(
            stable_public.error.is_none(),
            "unexpected error: {:?}",
            stable_public.error
        );
        assert!(stable_public.update_available);
        assert_eq!(stable_public.latest_version.as_deref(), Some("v0.1.5"));
        assert_eq!(
            stable_public.asset_url.as_deref(),
            Some(format!("{base_url}/dl/stable.zip").as_str())
        );
        assert_eq!(stable_public.asset_name.as_deref(), Some(stable_asset));

        // 1b. Stable check with PAT (opaque GitHub API asset URL still preserves asset_name)
        let stable = updater::check_github_release_with_base(
            &base_url,
            "br1ckzzz/AgentAIProxy",
            "0.1.0",
            false,
            Some("ghp_test_token_value"),
        )
        .await;
        assert!(
            stable.error.is_none(),
            "unexpected error: {:?}",
            stable.error
        );
        assert!(stable.update_available);
        assert_eq!(stable.latest_version.as_deref(), Some("v0.1.5"));
        assert_eq!(
            stable.asset_url.as_deref(),
            Some(format!("{base_url}/repos/br1ckzzz/AgentAIProxy/releases/assets/1001").as_str())
        );
        assert_eq!(stable.asset_name.as_deref(), Some(stable_asset));

        // 2. Prerelease check
        let pre = updater::check_github_release_with_base(
            &base_url,
            "br1ckzzz/AgentAIProxy",
            "0.1.5",
            true,
            Some("ghp_test_token_value"),
        )
        .await;
        assert!(pre.error.is_none(), "unexpected error: {:?}", pre.error);
        assert!(pre.update_available);
        assert_eq!(pre.latest_version.as_deref(), Some("v0.2.0-rc.1"));
        assert_eq!(pre.asset_name.as_deref(), Some(rc_asset));

        // Verify Authorization header was sent
        let reqs = recorded.lock().unwrap().clone();
        assert!(reqs.iter().any(|r| {
            r.to_ascii_lowercase()
                .contains("authorization: bearer ghp_test_token_value")
        }));

        // 3. Verified download succeeds
        let dir = TempDir::new().unwrap();
        let downloaded = updater::download_and_verify_release(
            pre.asset_url.as_deref().unwrap(),
            pre.checksums_url.as_deref().unwrap(),
            rc_asset,
            dir.path(),
            Some("ghp_test_token_value"),
        )
        .await
        .expect("verified download should succeed");
        assert_eq!(std::fs::read(&downloaded).unwrap(), payload);
    })
    .await
    .expect("test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_and_verify_release_rejects_checksum_mismatch() {
    let (base_url, _rec) = spawn_mock_github_server(vec![
        (
            "/dl/bad.zip",
            MockResponse {
                status: 200,
                content_type: "application/octet-stream",
                body: b"tampered-payload".to_vec(),
            },
        ),
        (
            "/dl/SHA256SUMS.txt",
            MockResponse {
                status: 200,
                content_type: "text/plain",
                body:
                    b"0000000000000000000000000000000000000000000000000000000000000000  bad.zip\n"
                        .to_vec(),
            },
        ),
    ])
    .await;

    tokio::time::timeout(Duration::from_secs(10), async {
        let dir = TempDir::new().unwrap();
        let res = updater::download_and_verify_release(
            &format!("{base_url}/dl/bad.zip"),
            &format!("{base_url}/dl/SHA256SUMS.txt"),
            "bad.zip",
            dir.path(),
            None,
        )
        .await;
        let err = res.expect_err("checksum mismatch must fail");
        assert!(
            err.to_string().contains("checksum mismatch"),
            "unexpected error: {err}"
        );
        let target_path: PathBuf = dir.path().join("bad.zip");
        assert!(
            !target_path.exists(),
            "tampered file must not remain at target path"
        );
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            leftovers.iter().all(|name| !name.contains(".part.")),
            "leftover .part.* files must be cleaned up on checksum mismatch: {leftovers:?}"
        );

        // Traversal asset_name must be rejected before any download occurs.
        let trav_err = updater::download_and_verify_release(
            &format!("{base_url}/dl/bad.zip"),
            &format!("{base_url}/dl/SHA256SUMS.txt"),
            "../evil.zip",
            dir.path(),
            None,
        )
        .await
        .expect_err("traversal asset_name must be rejected");
        assert!(
            trav_err.to_string().contains("invalid release asset name"),
            "unexpected traversal error: {trav_err}"
        );
    })
    .await
    .expect("test timed out");
}

#[derive(Clone)]
struct RedirectMockResponse {
    status: u16,
    content_type: &'static str,
    location: Option<String>,
    body: Vec<u8>,
}

async fn spawn_redirect_mock_server(
    routes: Vec<(String, RedirectMockResponse)>,
) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded_requests = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = recorded_requests.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let routes = routes.clone();
            let recorded = recorded_clone.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                                break;
                            }
                        }
                    }
                }

                let req_text = String::from_utf8_lossy(&buf).into_owned();
                if let Ok(mut guard) = recorded.lock() {
                    guard.push(req_text.clone());
                }
                let path = req_text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");

                let resp = routes
                    .iter()
                    .find(|(p, _)| p == path)
                    .map(|(_, r)| r.clone())
                    .unwrap_or(RedirectMockResponse {
                        status: 404,
                        content_type: "text/plain",
                        location: None,
                        body: b"not found".to_vec(),
                    });

                let reason = match resp.status {
                    200 => "OK",
                    302 => "Found",
                    404 => "Not Found",
                    _ => "Error",
                };
                let mut head = format!(
                    "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
                    resp.status,
                    reason,
                    resp.content_type,
                    resp.body.len()
                );
                if let Some(loc) = &resp.location {
                    head.push_str(&format!("Location: {loc}\r\n"));
                }
                head.push_str("Connection: close\r\n\r\n");
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&resp.body).await;
            });
        }
    });

    (format!("http://{addr}"), recorded_requests)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asset_redirect_strips_authorization_on_cross_origin_and_blocks_insecure_downgrade() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let payload = b"redirected-release-zip-bytes".to_vec();
        let digest = hex_sha256(&payload);
        let sums = format!("{digest}  AgentAIProxy-v0.2.0-windows-x64.zip\n");
        let secret_pat = "ghp_redirect_secret_token_12345";

        // Server B (port B): acts as object-storage redirect target
        let (server_b_base, server_b_reqs) = spawn_redirect_mock_server(vec![(
            "/objects/release.zip".to_string(),
            RedirectMockResponse {
                status: 200,
                content_type: "application/octet-stream",
                location: None,
                body: payload.clone(),
            },
        )])
        .await;

        // Server A (port A): acts as GitHub API endpoint returning 302 to Server B,
        // plus a route that tries to downgrade redirect to non-loopback http://
        let (server_a_base, server_a_reqs) = spawn_redirect_mock_server(vec![
            (
                "/dl/SHA256SUMS.txt".to_string(),
                RedirectMockResponse {
                    status: 200,
                    content_type: "text/plain",
                    location: None,
                    body: sums.into_bytes(),
                },
            ),
            (
                "/dl/asset.zip".to_string(),
                RedirectMockResponse {
                    status: 302,
                    content_type: "text/plain",
                    location: Some(format!("{server_b_base}/objects/release.zip")),
                    body: Vec::new(),
                },
            ),
            (
                "/dl/downgrade.zip".to_string(),
                RedirectMockResponse {
                    status: 302,
                    content_type: "text/plain",
                    location: Some("http://example.com/downgrade.zip".to_string()),
                    body: Vec::new(),
                },
            ),
        ])
        .await;

        let dir = TempDir::new().unwrap();
        let downloaded = updater::download_and_verify_release(
            &format!("{server_a_base}/dl/asset.zip"),
            &format!("{server_a_base}/dl/SHA256SUMS.txt"),
            "AgentAIProxy-v0.2.0-windows-x64.zip",
            dir.path(),
            Some(secret_pat),
        )
        .await
        .expect("redirected release download should succeed");
        assert_eq!(std::fs::read(&downloaded).unwrap(), payload);

        // Server A must receive Authorization: Bearer <pat>
        let reqs_a = server_a_reqs.lock().unwrap().clone();
        let asset_req_a = reqs_a
            .iter()
            .find(|r| r.starts_with("GET /dl/asset.zip "))
            .expect("server A should have received /dl/asset.zip");
        assert!(
            asset_req_a
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {secret_pat}")),
            "server A did not receive Bearer auth: {asset_req_a}"
        );

        // Server B (different origin/port) must NOT receive any Authorization header
        let reqs_b = server_b_reqs.lock().unwrap().clone();
        assert_eq!(reqs_b.len(), 1, "server B should receive exactly 1 request");
        let lower_b = reqs_b[0].to_ascii_lowercase();
        assert!(
            !lower_b.contains("authorization:"),
            "server B must NOT receive Authorization header on redirect: {}",
            reqs_b[0]
        );
        assert!(
            !reqs_b[0].contains(secret_pat),
            "server B must NOT receive PAT token"
        );

        // Redirect to non-loopback http:// must be rejected by redirect policy
        let dir2 = TempDir::new().unwrap();
        let downgrade_err = updater::download_and_verify_release(
            &format!("{server_a_base}/dl/downgrade.zip"),
            &format!("{server_a_base}/dl/SHA256SUMS.txt"),
            "AgentAIProxy-v0.2.0-windows-x64.zip",
            dir2.path(),
            Some(secret_pat),
        )
        .await
        .expect_err("non-loopback http redirect must be rejected");
        assert!(
            downgrade_err.to_string().contains("insecure HTTP"),
            "unexpected downgrade error (expected 'insecure HTTP'): {downgrade_err}"
        );
    })
    .await
    .expect("test timed out");
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[tokio::test]
async fn updater_ignores_non_zip_assets_and_prefers_windows_zip() {
    let only_msi_json = serde_json::json!({
        "tag_name": "v9.9.9",
        "prerelease": false,
        "draft": false,
        "html_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/tag/v9.9.9",
        "assets": [
            {
                "name": "AgentAIProxy-v9.9.9-setup.msi",
                "browser_download_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v9.9.9/setup.msi",
                "url": "https://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/assets/1"
            },
            {
                "name": "AgentAIProxy-v9.9.9-browser-extension.zip",
                "browser_download_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v9.9.9/AgentAIProxy-v9.9.9-browser-extension.zip",
                "url": "https://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/assets/3"
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v9.9.9/SHA256SUMS.txt",
                "url": "https://api.github.com/repos/br1ckzzz/AgentAIProxy/releases/assets/2"
            }
        ]
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let body = only_msi_json.to_string();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let status = updater::check_github_release_with_base(
        &format!("http://{addr}"),
        "br1ckzzz/AgentAIProxy",
        "0.5.0",
        false,
        None,
    )
    .await;
    assert!(status.update_available);
    assert!(status.asset_url.is_none());
    assert!(status.asset_name.is_none());
}

#[test]
fn system_conflict_report_deserializes_legacy_json_with_defaults() {
    let legacy = r#"{
        "port_53_in_use_by": "dnscrypt-proxy",
        "active_vpn_adapters": ["WireGuard"],
        "has_fake_ip_dns": false,
        "proxy_loop_detected": false,
        "browser_doh_notes": [],
        "summary": "ok"
    }"#;
    let parsed: SystemConflictReport = serde_json::from_str(legacy).unwrap();
    assert_eq!(parsed.port_53_in_use_by.as_deref(), Some("dnscrypt-proxy"));
    assert!(parsed.scan_warnings.is_empty());
    assert!(parsed.dead_loopback_proxies.is_empty());
    assert!(parsed.fake_ip_adapters.is_empty());
}

#[test]
fn inspect_hosts_file_distinguishes_clean_extra_and_missing() {
    let dir = TempDir::new().unwrap();

    let missing = dir.path().join("missing-hosts");
    assert_eq!(
        diagnostics::inspect_hosts_file(&missing),
        diagnostics::HostsStatus::Clean
    );

    let clean = dir.path().join("clean-hosts");
    std::fs::write(
        &clean,
        "# Default Windows hosts\r\n\
         127.0.0.1 localhost\r\n\
         ::1 localhost\r\n\
         127.0.0.1 localhost.localdomain localhost\r\n",
    )
    .unwrap();
    assert_eq!(
        diagnostics::inspect_hosts_file(&clean),
        diagnostics::HostsStatus::Clean
    );

    let extra = dir.path().join("extra-hosts");
    std::fs::write(
        &extra,
        "127.0.0.1 localhost # comment\n\
         104.18.32.7 api.openai.com\n\
         1.2.3.4 gemini.google.com # injected\n",
    )
    .unwrap();
    assert_eq!(
        diagnostics::inspect_hosts_file(&extra),
        diagnostics::HostsStatus::ExtraEntries(2)
    );

    // Passing a directory triggers an unreadable I/O error cleanly without panicking.
    assert!(matches!(
        diagnostics::inspect_hosts_file(dir.path()),
        diagnostics::HostsStatus::Unreadable(_)
    ));
}

#[test]
fn updater_target_matrix_strictly_filters_os_and_arch() {
    use updater::score_release_asset_for_target as score;

    // Windows x86_64 accepts windows x64 zip, strictly rejects arm64 & non-Windows archives.
    assert!(score("AgentAIProxy-v0.6.5-windows-x64.zip", "windows", "x86_64") > 0);
    assert!(score("AgentAIProxy-v0.6.5-win64.zip", "windows", "x86_64") > 0);
    assert!(
        score("AgentAIProxy-v0.6.5-windows-x64.zip", "windows", "x86_64")
            > score("AgentAIProxy-v0.6.5-windows.zip", "windows", "x86_64")
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-arm64.zip", "windows", "x86_64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-windows-aarch64.zip",
            "windows",
            "x86_64"
        ),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-linux-x64.tar.gz", "windows", "x86_64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-linux-x86_64.AppImage",
            "windows",
            "x86_64"
        ),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-macos-x64.dmg", "windows", "x86_64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-browser-extension.zip",
            "windows",
            "x86_64"
        ),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-x64.msi", "windows", "x86_64"),
        0
    );

    // Windows aarch64 accepts windows arm64/aarch64 zip, strictly rejects x64/amd64/x86_64.
    assert!(
        score(
            "AgentAIProxy-v0.6.5-windows-arm64.zip",
            "windows",
            "aarch64"
        ) > 0
    );
    assert!(
        score(
            "AgentAIProxy-v0.6.5-windows-aarch64.zip",
            "windows",
            "aarch64"
        ) > 0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-x64.zip", "windows", "aarch64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-windows-amd64.zip",
            "windows",
            "aarch64"
        ),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-windows-x86_64.zip",
            "windows",
            "aarch64"
        ),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows.zip", "windows", "aarch64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-linux-aarch64.tar.gz",
            "windows",
            "aarch64"
        ),
        0
    );

    // Linux x86_64 accepts linux x64/amd64/x86_64 tar.gz/AppImage, rejects arm64 & windows zip.
    assert!(score("AgentAIProxy-v0.6.5-linux-x64.tar.gz", "linux", "x86_64") > 0);
    assert!(score("AgentAIProxy-v0.6.5-linux-amd64.tar.gz", "linux", "x86_64") > 0);
    assert!(
        score(
            "AgentAIProxy-v0.6.5-linux-x86_64.AppImage",
            "linux",
            "x86_64"
        ) > 0
    );
    assert!(
        score("AgentAIProxy-v0.6.5-linux-x64.tar.gz", "linux", "x86_64")
            > score(
                "AgentAIProxy-v0.6.5-linux-x86_64.AppImage",
                "linux",
                "x86_64"
            )
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-linux-arm64.tar.gz", "linux", "x86_64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-linux-aarch64.AppImage",
            "linux",
            "x86_64"
        ),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-x64.zip", "linux", "x86_64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-macos-x64.dmg", "linux", "x86_64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-browser-extension.zip",
            "linux",
            "x86_64"
        ),
        0
    );

    // Linux aarch64 accepts linux arm64/aarch64 tar.gz/AppImage, strictly rejects x64/amd64/x86_64.
    assert!(
        score(
            "AgentAIProxy-v0.6.5-linux-aarch64.tar.gz",
            "linux",
            "aarch64"
        ) > 0
    );
    assert!(
        score(
            "AgentAIProxy-v0.6.5-linux-arm64.AppImage",
            "linux",
            "aarch64"
        ) > 0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-linux-x64.tar.gz", "linux", "aarch64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-linux-amd64.tar.gz", "linux", "aarch64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-linux-x86_64.tar.gz",
            "linux",
            "aarch64"
        ),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-arm64.zip", "linux", "aarch64"),
        0
    );

    // macOS x86_64 & aarch64: accepts matching arch or universal, rejects windows zip & wrong arch.
    assert!(score("AgentAIProxy-v0.6.5-macos-aarch64.dmg", "macos", "aarch64") > 0);
    assert!(score("AgentAIProxy-v0.6.5-macos-arm64.tar.gz", "macos", "aarch64") > 0);
    assert!(
        score(
            "AgentAIProxy-v0.6.5-macos-universal.dmg",
            "macos",
            "aarch64"
        ) > 0
    );
    assert!(
        score("AgentAIProxy-v0.6.5-macos-aarch64.dmg", "macos", "aarch64")
            > score(
                "AgentAIProxy-v0.6.5-macos-universal.dmg",
                "macos",
                "aarch64"
            )
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-macos-x64.dmg", "macos", "aarch64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-x64.zip", "macos", "aarch64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-arm64.zip", "macos", "aarch64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-linux-aarch64.tar.gz",
            "macos",
            "aarch64"
        ),
        0
    );

    assert!(score("AgentAIProxy-v0.6.5-macos-x86_64.dmg", "macos", "x86_64") > 0);
    assert!(score("AgentAIProxy-v0.6.5-darwin-x64.tar.gz", "macos", "x86_64") > 0);
    assert!(score("AgentAIProxy-v0.6.5-macos-universal.dmg", "macos", "x86_64") > 0);
    assert_eq!(
        score("AgentAIProxy-v0.6.5-macos-arm64.dmg", "macos", "x86_64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-x64.zip", "macos", "x86_64"),
        0
    );

    // Unsupported OS / arch / 32-bit x86 are always rejected.
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-x86.zip", "windows", "x86_64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.6.5-windows-x64.zip", "freebsd", "x86_64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.6.5-linux-riscv64.tar.gz",
            "linux",
            "riscv64"
        ),
        0
    );

    // v0.7.0 multi-platform release asset names: strict (os, arch) matching and no .zip on Linux.
    let v070_assets = [
        "AgentAIProxy-v0.7.0-windows-x64.zip",
        "AgentAIProxy-v0.7.0-linux-x64.tar.gz",
        "AgentAIProxy-v0.7.0-linux-arm64.tar.gz",
        "AgentAIProxy-v0.7.0-linux-x64.zip",
        "AgentAIProxy-v0.7.0-linux-arm64.zip",
        "AgentAIProxy-v0.7.0-linux.tar.gz",
        "AgentAIProxy-v0.7.0-browser-extension.zip",
        "SHA256SUMS.txt",
    ];
    let best_for = |os: &str, arch: &str| {
        v070_assets
            .iter()
            .copied()
            .filter(|a| score(a, os, arch) > 0)
            .max_by_key(|a| score(a, os, arch))
    };
    assert_eq!(
        best_for("linux", "x86_64"),
        Some("AgentAIProxy-v0.7.0-linux-x64.tar.gz")
    );
    assert_eq!(
        best_for("linux", "aarch64"),
        Some("AgentAIProxy-v0.7.0-linux-arm64.tar.gz")
    );
    assert_eq!(
        best_for("windows", "x86_64"),
        Some("AgentAIProxy-v0.7.0-windows-x64.zip")
    );

    // Linux must never select .zip archives, wrong arch, or archless tarball on arm64.
    assert_eq!(
        score("AgentAIProxy-v0.7.0-linux-x64.zip", "linux", "x86_64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.7.0-linux-arm64.zip", "linux", "aarch64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.7.0-linux-x64.tar.gz", "linux", "aarch64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.7.0-linux-arm64.tar.gz", "linux", "x86_64"),
        0
    );
    assert_eq!(
        score("AgentAIProxy-v0.7.0-linux.tar.gz", "linux", "aarch64"),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.7.0-linux-x64-arm64.tar.gz",
            "linux",
            "x86_64"
        ),
        0
    );
    assert_eq!(
        score(
            "AgentAIProxy-v0.7.0-linux-x64-arm64.tar.gz",
            "linux",
            "aarch64"
        ),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn updater_v070_multi_asset_release_picks_exact_host_target() {
    let release_json = serde_json::json!({
        "tag_name": "v0.7.0",
        "prerelease": false,
        "draft": false,
        "html_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/tag/v0.7.0",
        "body": "v0.7.0 multi-platform release",
        "assets": [
            {
                "name": "AgentAIProxy-v0.7.0-browser-extension.zip",
                "browser_download_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.7.0/AgentAIProxy-v0.7.0-browser-extension.zip"
            },
            {
                "name": "AgentAIProxy-v0.7.0-windows-x64.zip",
                "browser_download_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.7.0/AgentAIProxy-v0.7.0-windows-x64.zip"
            },
            {
                "name": "AgentAIProxy-v0.7.0-linux-x64.tar.gz",
                "browser_download_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.7.0/AgentAIProxy-v0.7.0-linux-x64.tar.gz"
            },
            {
                "name": "AgentAIProxy-v0.7.0-linux-arm64.tar.gz",
                "browser_download_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.7.0/AgentAIProxy-v0.7.0-linux-arm64.tar.gz"
            },
            {
                "name": "SHA256SUMS.txt",
                "browser_download_url": "https://github.com/br1ckzzz/AgentAIProxy/releases/download/v0.7.0/SHA256SUMS.txt"
            }
        ]
    });

    let (base_url, _rec) = spawn_mock_github_server(vec![(
        "/repos/br1ckzzz/AgentAIProxy/releases/latest",
        MockResponse {
            status: 200,
            content_type: "application/json",
            body: release_json.to_string().into_bytes(),
        },
    )])
    .await;

    let status = updater::check_github_release_with_base(
        &base_url,
        "br1ckzzz/AgentAIProxy",
        "0.6.4",
        false,
        None,
    )
    .await;

    assert!(
        status.error.is_none(),
        "unexpected error: {:?}",
        status.error
    );
    assert!(status.update_available);
    assert_eq!(status.latest_version.as_deref(), Some("v0.7.0"));

    let expected_asset = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("AgentAIProxy-v0.7.0-linux-x64.tar.gz")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some("AgentAIProxy-v0.7.0-linux-arm64.tar.gz")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("AgentAIProxy-v0.7.0-windows-x64.zip")
    } else {
        None
    };
    assert_eq!(status.asset_name.as_deref(), expected_asset);
}

#[test]
fn app_entry_serde_preserves_backward_compatibility_for_icon_data_url() {
    let legacy_json = r#"{
        "id": "vscode",
        "display_name": "VS Code",
        "family": "vs_code",
        "exe_path": null,
        "config_path": null,
        "is_cli": false,
        "is_msix": false,
        "installed": true,
        "configured": false,
        "custom": false
    }"#;
    let parsed: AppEntry = serde_json::from_str(legacy_json).expect("legacy AppEntry JSON");
    assert_eq!(parsed.icon_data_url, None);
    let serialized = serde_json::to_string(&parsed).unwrap();
    assert!(
        !serialized.contains("icon_data_url"),
        "None icon_data_url must be omitted from JSON"
    );

    let mut with_icon = parsed;
    with_icon.icon_data_url = Some("data:image/png;base64,AAAA".to_string());
    let serialized_with = serde_json::to_string(&with_icon).unwrap();
    assert!(serialized_with.contains("\"icon_data_url\":\"data:image/png;base64,AAAA\""));
}
