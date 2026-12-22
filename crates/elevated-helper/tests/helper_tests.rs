use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use std::time::Duration;

use agent_ai_proxy_core::{DpiStrategy, RoutingConfig, SidecarKind};
#[cfg(windows)]
use agent_ai_proxy_elevated_helper::rpc::serve_acl_pipe_loop;
#[cfg(windows)]
use agent_ai_proxy_elevated_helper::winws::WinwsManager;
#[cfg(windows)]
use agent_ai_proxy_elevated_helper::{ElevatedClient, pipe_acl, pipe_name, spawn_parent_watchdog};
use agent_ai_proxy_elevated_helper::{HelperRequest, HelperResponse, staging};
#[cfg(windows)]
use tokio::sync::{Notify, watch};
#[cfg(windows)]
use tokio::time::timeout;

#[test]
fn staging_rejects_unpinned_or_tampered_elevated_binary() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_dll = tmp.path().join("wintun.dll");
    std::fs::write(&fake_dll, b"not-real-wintun").unwrap();
    let dest_dir = tmp.path().join("staged");
    let res = staging::verify_and_stage_elevated(SidecarKind::Wintun, &fake_dll, &dest_dir);
    assert!(res.is_err());
    assert!(!dest_dir.join("wintun.dll").exists());
}

#[cfg(windows)]
#[test]
fn staging_rejects_unprivileged_xray_and_missing_files() {
    let tmp = tempfile::tempdir().unwrap();
    let fake_xray = tmp.path().join("xray.exe");
    std::fs::write(&fake_xray, b"not-elevated").unwrap();
    let dest_dir = tmp.path().join("staged");

    let err = staging::verify_and_stage_elevated(SidecarKind::Xray, &fake_xray, &dest_dir)
        .expect_err("SidecarKind::Xray must be rejected from elevated staging");
    assert!(err.to_string().contains("unprivileged"));

    let missing = tmp.path().join("missing-wintun.dll");
    let err2 = staging::verify_and_stage_elevated(SidecarKind::Wintun, &missing, &dest_dir)
        .expect_err("missing source must be rejected");
    assert!(err2.to_string().contains("does not exist"));

    let err3 = staging::verify_staged_wintun(&dest_dir)
        .expect_err("missing staged wintun.dll must fail verification");
    assert!(err3.to_string().contains("not found"));
}

#[cfg(windows)]
#[tokio::test]
async fn parent_watchdog_triggers_full_teardown_callback_when_parent_exits() {
    let mut child = Command::new("ping.exe")
        .args(["-n", "30", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dummy child process");

    let child_pid = child.id();
    let fired = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());

    let fired_cb = Arc::clone(&fired);
    let notify_cb = Arc::clone(&notify);
    spawn_parent_watchdog(child_pid, move || {
        fired_cb.store(true, Ordering::SeqCst);
        notify_cb.notify_one();
    })
    .expect("attach parent watchdog");

    assert!(!fired.load(Ordering::SeqCst));
    let _ = child.kill();
    let _ = child.wait();

    timeout(Duration::from_secs(2), notify.notified())
        .await
        .expect("teardown callback should fire within 2 seconds after parent exits");
    assert!(fired.load(Ordering::SeqCst));
}

#[test]
fn rpc_request_response_roundtrips_json_lines() {
    let reqs = vec![
        HelperRequest::Ping,
        HelperRequest::StageBinary {
            kind: SidecarKind::Wintun,
            source_path: PathBuf::from(r"C:\tmp\wintun.dll"),
        },
        HelperRequest::EnableSessionNrpt {
            domains: vec!["api.openai.com".into()],
            dns_servers: Vec::new(),
            active_dns_id: Some("cloudflare-doh".into()),
            routing: RoutingConfig::default(),
            dpi: DpiStrategy::AutoCombo,
        },
        HelperRequest::DisableSessionNrpt,
        HelperRequest::ApplyManualAdapterDns {
            adapters: vec!["Ethernet".into()],
            v4: vec![Ipv4Addr::new(1, 1, 1, 1)],
            v6: vec![Ipv6Addr::LOCALHOST],
        },
        HelperRequest::RestoreDns,
        HelperRequest::FullResetDns,
        HelperRequest::StartSplitTun {
            bridge_port: 10808,
            domains: vec!["claude.ai".into()],
            dns_servers: Vec::new(),
            active_dns_id: Some("google-doh".into()),
            routing: RoutingConfig::default(),
            dpi: DpiStrategy::TlsRecordSplit,
            allowed_exes: Some(vec!["codex.exe".into()]),
        },
        HelperRequest::StopSplitTun,
        HelperRequest::StartWinws {
            preset: "multisplit".into(),
            hosts: vec!["api.openai.com".into()],
        },
        HelperRequest::StopWinws,
        HelperRequest::Shutdown,
    ];

    for req in reqs {
        let line = serde_json::to_string(&req).unwrap();
        let back: HelperRequest = serde_json::from_str(&line).unwrap();
        assert_eq!(req, back);
    }

    // Legacy JSON payloads omitting `active_dns_id` must deserialize cleanly via #[serde(default)].
    let legacy_nrpt: HelperRequest = serde_json::from_str(
        r#"{"op":"enable_session_nrpt","domains":["api.openai.com"],"dns_servers":[],"routing":{"ai_domains":[],"custom_proxy_domains":[],"smart_dns_domains":[],"direct_bypass_domains":[],"block_updater_domains":false},"dpi":{"mode":"off"}}"#,
    )
    .unwrap();
    assert!(matches!(
        legacy_nrpt,
        HelperRequest::EnableSessionNrpt {
            active_dns_id: None,
            ..
        }
    ));

    let resp = HelperResponse::Ok {
        message: "pong".to_string(),
        data: serde_json::json!({ "pid": 42 }),
    };
    let resp_line = serde_json::to_string(&resp).unwrap();
    let resp_back: HelperResponse = serde_json::from_str(&resp_line).unwrap();
    assert_eq!(resp, resp_back);
}

#[cfg(windows)]
#[test]
fn pipe_acl_sddl_contains_system_admins_and_caller_sid_only() {
    let sid = pipe_acl::current_user_sid_string().expect("resolve current user SID");
    assert!(sid.starts_with("S-1-"));
    let sddl = pipe_acl::build_pipe_sddl(&sid).expect("build SDDL");
    assert_eq!(sddl, format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})"));
    assert!(pipe_acl::build_pipe_sddl("S-1-5-18)(A;;GA;;;WD").is_err());
    assert!(pipe_acl::build_pipe_sddl("").is_err());
    assert!(pipe_acl::build_pipe_sddl("S-1-").is_err());
}

#[cfg(windows)]
#[test]
fn winws_rejects_invalid_preset_and_unpinned_binaries() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mgr = WinwsManager::default();
    let err = mgr
        .start(
            tmp.path(),
            "unknown_preset",
            &["api.openai.com".to_string()],
        )
        .unwrap_err();
    assert!(err.to_string().contains("preset") || err.to_string().contains("invalid"));

    std::fs::write(tmp.path().join("winws.exe"), b"fake").unwrap();
    std::fs::write(tmp.path().join("WinDivert64.sys"), b"fake").unwrap();
    let err2 = mgr
        .start(tmp.path(), "multisplit", &["api.openai.com".to_string()])
        .unwrap_err();
    assert!(
        err2.to_string().contains("pinned") || err2.to_string().contains("Verification"),
        "unexpected error: {err2}"
    );
}

#[cfg(windows)]
#[test]
fn system32_executables_resolve_to_explicit_system32_paths() {
    let icacls = staging::system32_exe("icacls.exe").expect("resolve icacls.exe");
    let sc = staging::system32_exe("sc.exe").expect("resolve sc.exe");

    assert!(icacls.is_absolute());
    assert!(sc.is_absolute());
    assert!(
        icacls
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\system32\icacls.exe")
    );
    assert!(
        sc.to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(r"\system32\sc.exe")
    );
    assert!(icacls.is_file(), "expected {} to exist", icacls.display());
    assert!(sc.is_file(), "expected {} to exist", sc.display());
    assert!(staging::system32_exe(r"..\evil.exe").is_err());
}

#[cfg(windows)]
#[tokio::test]
async fn acl_named_pipe_roundtrips_ping_and_shutdown_via_elevated_client() {
    let test_pid = std::process::id().wrapping_add(900_000);
    let addr = pipe_name(test_pid);
    let sid = pipe_acl::current_user_sid_string().expect("current user SID");

    let server = pipe_acl::create_acl_named_pipe_server(&addr, &sid, true)
        .expect("create ACL named pipe server");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let srv_addr = addr.clone();
    let srv_sid = sid.clone();
    let srv_task = tokio::spawn(async move {
        serve_acl_pipe_loop(
            server,
            srv_addr,
            srv_sid,
            shutdown_tx,
            shutdown_rx,
            |req| async move {
                match req {
                    HelperRequest::Ping => {
                        HelperResponse::ok_data("pong", serde_json::json!({ "ok": true }))
                    }
                    HelperRequest::Shutdown => HelperResponse::ok("bye"),
                    other => HelperResponse::err(format!("unexpected test op: {other:?}")),
                }
            },
        )
        .await
    });

    let client = timeout(
        Duration::from_secs(5),
        ElevatedClient::connect_existing(test_pid),
    )
    .await
    .expect("connect timeout")
    .expect("connect to ACL named pipe");
    assert!(client.is_alive());

    let resp = timeout(Duration::from_secs(5), client.send(HelperRequest::Ping))
        .await
        .expect("ping timeout")
        .expect("ping response");
    assert!(matches!(resp, HelperResponse::Ok { ref message, .. } if message == "pong"));

    timeout(Duration::from_secs(5), client.shutdown())
        .await
        .expect("shutdown timeout")
        .expect("shutdown succeeds");
    assert!(!client.is_alive());

    timeout(Duration::from_secs(5), srv_task)
        .await
        .expect("server task timeout")
        .expect("server task join")
        .expect("server task result");
}
