use std::path::{Path, PathBuf};

use agent_ai_proxy_app_manager::configurator::setup_app_with_paths;
use agent_ai_proxy_app_manager::scanner::{
    ScanRoots, parse_appx_manifest_metadata, parse_jetbrains_product_info, scan_installed_apps_in,
};
#[cfg(windows)]
use agent_ai_proxy_app_manager::windows_pac;
use agent_ai_proxy_app_manager::{
    AppEntry, AppFamily, RecoveryOptions, build_launch_spec, export_browser_extension,
    recover_internet, rollback_app, setup_app, uses_chromium_proxy_flag, verify_and_repair_app,
};

fn fake_vscode_app(settings_path: &std::path::Path) -> AppEntry {
    AppEntry {
        id: "vscode-test".to_string(),
        display_name: "VS Code Test".to_string(),
        family: AppFamily::VsCode,
        exe_path: None,
        config_path: Some(settings_path.to_path_buf()),
        is_cli: false,
        is_msix: false,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

fn fake_jetbrains_app(proxy_xml: &std::path::Path) -> AppEntry {
    AppEntry {
        id: "jetbrains-idea-test".to_string(),
        display_name: "IntelliJ IDEA Test".to_string(),
        family: AppFamily::JetBrains,
        exe_path: None,
        config_path: Some(proxy_xml.to_path_buf()),
        is_cli: false,
        is_msix: false,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    }
}

#[test]
fn vscode_settings_setup_and_rollback_preserves_later_user_edits() {
    let tmp = tempfile::tempdir().unwrap();
    let settings = tmp.path().join("settings.json");
    std::fs::write(&settings, r#"{"editor.fontSize": 14}"#).unwrap();
    let backup_dir = tmp.path().join("backups");
    let app = fake_vscode_app(&settings);

    setup_app(
        &app,
        &tmp.path().join("agent-ai-shim.exe"),
        18080,
        &backup_dir,
    )
    .unwrap();
    let after_setup: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(after_setup["http.proxy"], "http://127.0.0.1:18080");

    let mut edited = after_setup;
    edited["editor.tabSize"] = serde_json::json!(2);
    std::fs::write(&settings, serde_json::to_string_pretty(&edited).unwrap()).unwrap();

    rollback_app(&app, &backup_dir).unwrap();
    let restored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert!(restored.get("http.proxy").is_none());
    assert_eq!(restored["editor.fontSize"], 14);
    assert_eq!(restored["editor.tabSize"], 2);
}

#[test]
fn rollback_refuses_corrupted_backup_manifest_sha256() {
    let tmp = tempfile::tempdir().unwrap();
    let settings = tmp.path().join("settings.json");
    std::fs::write(&settings, r#"{"editor.fontSize": 14}"#).unwrap();
    let backup_dir = tmp.path().join("backups");
    let app = fake_vscode_app(&settings);
    setup_app(
        &app,
        &tmp.path().join("agent-ai-shim.exe"),
        18080,
        &backup_dir,
    )
    .unwrap();
    let bak = backup_dir.join(&app.id).join("settings.json.bak");
    std::fs::write(&bak, b"corrupted").unwrap();
    assert!(rollback_app(&app, &backup_dir).is_err());
}

#[test]
fn jetbrains_proxy_xml_roundtrips_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let proxy_xml = tmp.path().join("options").join("proxy.settings.xml");
    let backup_dir = tmp.path().join("backups");
    let app = fake_jetbrains_app(&proxy_xml);

    setup_app(
        &app,
        &tmp.path().join("agent-ai-shim.exe"),
        18080,
        &backup_dir,
    )
    .unwrap();
    let content = std::fs::read_to_string(&proxy_xml).unwrap();
    assert!(content.contains("USE_HTTP_PROXY"));
    assert!(content.contains("127.0.0.1"));
    assert!(content.contains("18080"));

    rollback_app(&app, &backup_dir).unwrap();
    assert!(!proxy_xml.exists());

    // Now test updating an existing proxy.settings.xml and rolling back to exact original bytes
    std::fs::create_dir_all(proxy_xml.parent().unwrap()).unwrap();
    let original = "<application>\n  <component name=\"HttpConfigurable\">\n    <option name=\"USE_HTTP_PROXY\" value=\"false\" />\n  </component>\n</application>\n";
    std::fs::write(&proxy_xml, original).unwrap();
    setup_app(
        &app,
        &tmp.path().join("agent-ai-shim.exe"),
        19090,
        &backup_dir,
    )
    .unwrap();
    let updated = std::fs::read_to_string(&proxy_xml).unwrap();
    assert!(updated.contains("19090"));
    assert!(updated.contains("value=\"true\""));

    rollback_app(&app, &backup_dir).unwrap();
    assert_eq!(std::fs::read_to_string(&proxy_xml).unwrap(), original);
}

#[test]
fn browser_extension_export_writes_manifest_and_config_js_atomically() {
    let tmp = tempfile::tempdir().unwrap();
    export_browser_extension(
        tmp.path(),
        18080,
        "function FindProxyForURL(){return 'DIRECT';}",
    )
    .unwrap();
    let manifest_raw = std::fs::read_to_string(tmp.path().join("manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(
        manifest["host_permissions"],
        serde_json::json!([
            "http://127.0.0.1/*",
            "https://flow.google.com/*",
            "https://flowmusic.app/*",
            "https://www.flowmusic.app/*",
            "https://aistudio.google.com/*"
        ])
    );
    assert!(
        manifest["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "scripting")
    );
    assert!(tmp.path().join("unlock-hook.js").is_file());
    assert!(tmp.path().join("unlock-status.js").is_file());
    assert!(
        std::fs::read_to_string(tmp.path().join("config.js"))
            .unwrap()
            .contains("18080")
    );
    for icon_name in ["icon16.png", "icon32.png", "icon48.png", "icon128.png"] {
        let icon_path = tmp.path().join("icons").join(icon_name);
        assert!(
            icon_path.is_file(),
            "missing exported icon {}",
            icon_path.display()
        );
    }
    assert!(manifest["icons"]["128"].is_string());
}

#[test]
fn vscode_settings_jsonc_preserves_utf8_cyrillic_comments_and_non_ascii_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let settings = tmp.path().join("settings.json");
    let jsonc = "{\n  // Комментарий на русском: настройки редактора\n  \"terminal.integrated.cwd\": \"C:\\\\Users\\\\Пользователь\\\\Проекты\",\n  \"editor.fontSize\": 15,\n}\n";
    std::fs::write(&settings, jsonc).unwrap();
    let backup_dir = tmp.path().join("backups");
    let app = fake_vscode_app(&settings);

    setup_app(
        &app,
        &tmp.path().join("agent-ai-shim.exe"),
        18080,
        &backup_dir,
    )
    .unwrap();

    let after_setup: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(after_setup["http.proxy"], "http://127.0.0.1:18080");
    assert_eq!(
        after_setup["terminal.integrated.cwd"],
        r"C:\Users\Пользователь\Проекты"
    );
    assert_eq!(after_setup["editor.fontSize"], 15);

    rollback_app(&app, &backup_dir).unwrap();
    let restored: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert!(restored.get("http.proxy").is_none());
    assert_eq!(
        restored["terminal.integrated.cwd"],
        r"C:\Users\Пользователь\Проекты"
    );
    assert_eq!(restored["editor.fontSize"], 15);
}

#[test]
fn verify_and_repair_detects_and_fixes_settings_drift() {
    let tmp = tempfile::tempdir().unwrap();
    let settings = tmp.path().join("settings.json");
    std::fs::write(&settings, r#"{"editor.fontSize": 14}"#).unwrap();
    let backup_dir = tmp.path().join("backups");
    let shim_exe = tmp.path().join("agent-ai-shim.exe");
    let app = fake_vscode_app(&settings);

    setup_app(&app, &shim_exe, 18080, &backup_dir).unwrap();
    let ok_report = verify_and_repair_app(&app, &shim_exe, 18080, &backup_dir, false).unwrap();
    assert!(ok_report.ok);

    // Drift port
    std::fs::write(
        &settings,
        r#"{"editor.fontSize": 14, "http.proxy": "http://127.0.0.1:9999"}"#,
    )
    .unwrap();
    let drift_report = verify_and_repair_app(&app, &shim_exe, 18080, &backup_dir, false).unwrap();
    assert!(!drift_report.ok);
    assert!(!drift_report.drifted_items.is_empty());

    let repair_report = verify_and_repair_app(&app, &shim_exe, 18080, &backup_dir, true).unwrap();
    assert!(repair_report.repaired);
    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(after["http.proxy"], "http://127.0.0.1:18080");
}

#[test]
fn recovery_dry_run_makes_no_changes_and_reports_planned_actions() {
    let tmp = tempfile::tempdir().unwrap();
    let settings = tmp.path().join("settings.json");
    std::fs::write(&settings, r#"{"editor.fontSize": 14}"#).unwrap();
    let backup_dir = tmp.path().join("backups");
    let app = fake_vscode_app(&settings);
    setup_app(
        &app,
        &tmp.path().join("agent-ai-shim.exe"),
        18080,
        &backup_dir,
    )
    .unwrap();

    let before = std::fs::read_to_string(&settings).unwrap();
    let report = recover_internet(RecoveryOptions {
        dry_run: true,
        gui_pid: None,
        backup_dir,
        app_entries: vec![AppEntry {
            configured: true,
            ..app
        }],
    });
    assert!(report.dry_run);
    assert!(!report.actions.is_empty());
    assert_eq!(std::fs::read_to_string(&settings).unwrap(), before);
}

#[test]
fn scanner_discovers_jetbrains_cli_and_custom_apps_and_parses_appx_manifest() {
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("LocalAppData");
    let appdata = tmp.path().join("AppData");
    let bin_dir = tmp.path().join("PathBin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    std::fs::write(bin_dir.join("codex.cmd"), "@echo off\r\n").unwrap();
    std::fs::write(bin_dir.join("git.exe"), b"fake-git").unwrap();

    // JetBrains product-info.json fixture
    let idea_dir = local.join("Programs").join("IntelliJ IDEA");
    std::fs::create_dir_all(idea_dir.join("bin")).unwrap();
    std::fs::write(idea_dir.join("bin").join("idea64.exe"), b"fake-idea").unwrap();
    let product_info = r#"{
        "name": "IntelliJ IDEA Ultimate",
        "dataDirectoryName": "IntelliJIdea2025.1",
        "launch": [{"launcherPath": "bin/idea64.exe"}]
    }"#;
    std::fs::write(idea_dir.join("product-info.json"), product_info).unwrap();

    let custom_exe = tmp.path().join("my-custom-ai.exe");
    std::fs::write(&custom_exe, b"fake-custom").unwrap();
    let custom = AppEntry {
        id: "my-custom-ai".to_string(),
        display_name: "My Custom AI".to_string(),
        family: AppFamily::Custom,
        exe_path: Some(custom_exe.clone()),
        config_path: None,
        is_cli: false,
        is_msix: false,
        installed: false,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    let roots = ScanRoots {
        appdata: Some(appdata.clone()),
        local_appdata: Some(local),
        path_dirs: vec![bin_dir],
        backup_dir: Some(appdata.join("AgentAIProxy").join("app-backups")),
        ..ScanRoots::default()
    };

    let apps = scan_installed_apps_in(&roots, &[custom], false);
    assert!(apps.iter().any(|a| a.id == "codex-cli" && a.installed));
    assert!(!apps.iter().any(|a| a.id == "agent-git"));
    assert!(apps.iter().any(|a| {
        a.family == AppFamily::JetBrains
            && a.installed
            && a.config_path
                .as_ref()
                .is_some_and(|p| p.ends_with("proxy.settings.xml"))
    }));
    assert!(
        apps.iter()
            .any(|a| a.id == "my-custom-ai" && a.installed && a.custom)
    );

    let jb = parse_jetbrains_product_info(product_info, &idea_dir, &roots).unwrap();
    assert_eq!(jb.display_name, "IntelliJ IDEA Ultimate");

    let appx = r#"<?xml version="1.0" encoding="utf-8"?>
        <Package>
          <Applications>
            <Application Id="App" Executable="app\Codex.exe">
              <uap5:Extension Category="windows.appExecutionAlias">
                <uap5:AppExecutionAlias>
                  <uap5:ExecutionAlias Alias="Codex.exe" />
                </uap5:AppExecutionAlias>
              </uap5:Extension>
            </Application>
          </Applications>
        </Package>"#;
    let meta = parse_appx_manifest_metadata(appx);
    assert_eq!(meta.executable.as_deref(), Some(r"app\Codex.exe"));
    assert_eq!(meta.execution_alias.as_deref(), Some("Codex.exe"));
}

#[test]
fn launcher_builds_proxy_env_chromium_flag_and_cmd_wrapper() {
    let desktop_app = AppEntry {
        id: "cursor".to_string(),
        display_name: "Cursor".to_string(),
        family: AppFamily::Cursor,
        exe_path: Some(PathBuf::from(r"C:\Apps\Cursor\Cursor.exe")),
        config_path: None,
        is_cli: false,
        is_msix: false,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };
    assert!(uses_chromium_proxy_flag(&desktop_app));
    let spec = build_launch_spec(&desktop_app, 18080, &["--new-window".into()]).unwrap();
    assert_eq!(
        spec.args,
        vec![
            "--proxy-server=http://127.0.0.1:18080".to_string(),
            "--new-window".to_string()
        ]
    );
    assert_eq!(
        spec.env.get("HTTP_PROXY").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(
        spec.env.get("https_proxy").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(
        spec.env.get("NO_PROXY").map(String::as_str),
        Some("localhost,127.0.0.1,::1")
    );
    assert_eq!(
        spec.env.get("NODE_USE_ENV_PROXY").map(String::as_str),
        Some("1")
    );

    let cli_app = AppEntry {
        id: "codex-cli".to_string(),
        display_name: "Codex CLI".to_string(),
        family: AppFamily::Codex,
        exe_path: Some(PathBuf::from(r"C:\Tools\codex.cmd")),
        config_path: None,
        is_cli: true,
        is_msix: false,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };
    assert!(!uses_chromium_proxy_flag(&cli_app));
    let cli_spec = build_launch_spec(&cli_app, 18080, &["--help".into()]).unwrap();
    assert_eq!(cli_spec.args[0], "/c");
    assert_eq!(cli_spec.args[1], r"C:\Tools\codex.cmd");
    assert_eq!(cli_spec.args[2], "--help");
}

#[test]
fn cli_shim_setup_and_rollback_creates_and_removes_agent_git_shim() {
    let tmp = tempfile::tempdir().unwrap();
    let shims_dir = tmp.path().join("shims");
    let backup_dir = tmp.path().join("backups");
    let shim_exe = tmp.path().join("agent-ai-shim.exe");
    let git_app = AppEntry {
        id: "agent-git".to_string(),
        display_name: "Git (agent-git)".to_string(),
        family: AppFamily::Git,
        exe_path: Some(PathBuf::from(r"C:\Program Files\Git\cmd\git.exe")),
        config_path: None,
        is_cli: true,
        is_msix: false,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    let report = setup_app_with_paths(
        &git_app,
        &shim_exe,
        18080,
        &backup_dir,
        Some(&shims_dir),
        &[],
    )
    .unwrap();
    let expected_shim = shims_dir.join(if cfg!(windows) {
        "agent-git.cmd"
    } else {
        "agent-git"
    });
    assert_eq!(report.created_shims, vec![expected_shim.clone()]);
    let content = std::fs::read_to_string(&expected_shim).unwrap();
    if cfg!(windows) {
        assert!(content.contains("--launch agent-git -- %*"));
    } else {
        assert!(content.contains("--launch agent-git -- \"$@\""));
    }

    rollback_app(&git_app, &backup_dir).unwrap();
    assert!(!expected_shim.exists());
}

#[cfg(windows)]
#[test]
fn windows_pac_ownership_preserves_third_party_entries() {
    let pid = std::process::id();
    let internet_key = format!(r"Software\AgentAIProxy\Test\{pid}\InternetSettings");
    let env_key = format!(r"Software\AgentAIProxy\Test\{pid}\Env");
    let state_key = format!(r"Software\AgentAIProxy\Test\{pid}\State");

    // 1. Owned PAC roundtrip
    windows_pac::enable_selective_pac_at(&internet_key, &state_key, 18080, false).unwrap();
    assert_eq!(
        windows_pac::active_owned_pac_at(&internet_key, &state_key).unwrap(),
        Some("http://127.0.0.1:18080/proxy.pac".to_string())
    );
    assert!(windows_pac::disable_owned_pac_at(&internet_key, &state_key, false).unwrap());
    assert_eq!(
        windows_pac::active_owned_pac_at(&internet_key, &state_key).unwrap(),
        None
    );

    // 2. Owned proxy env roundtrip (includes NODE_USE_ENV_PROXY=1 ownership)
    windows_pac::set_user_proxy_env_at(&env_key, &state_key, 18080, false).unwrap();
    assert!(windows_pac::has_owned_proxy_env_at(&env_key, &state_key).unwrap());
    let query_env = |name: &str| -> Option<String> {
        let out = std::process::Command::new("reg")
            .args(["query", &format!(r"HKCU\{env_key}"), "/v", name])
            .output()
            .unwrap();
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.lines()
            .find(|l| l.contains(name) && l.contains("REG_SZ"))
            .and_then(|l| l.split("REG_SZ").nth(1))
            .map(|v| v.trim().to_string())
    };
    assert_eq!(query_env("NODE_USE_ENV_PROXY").as_deref(), Some("1"));
    assert!(windows_pac::clear_owned_proxy_env_at(&env_key, &state_key, false).unwrap());
    assert!(!windows_pac::has_owned_proxy_env_at(&env_key, &state_key).unwrap());
    assert_eq!(query_env("NODE_USE_ENV_PROXY"), None);

    // 2b. Pre-existing user NODE_USE_ENV_PROXY is never overwritten or removed on clear
    let seed_node_env = std::process::Command::new("reg")
        .args([
            "add",
            &format!(r"HKCU\{env_key}"),
            "/v",
            "NODE_USE_ENV_PROXY",
            "/t",
            "REG_SZ",
            "/d",
            "0",
            "/f",
        ])
        .output()
        .unwrap();
    assert!(seed_node_env.status.success());
    windows_pac::set_user_proxy_env_at(&env_key, &state_key, 18080, false).unwrap();
    assert_eq!(query_env("NODE_USE_ENV_PROXY").as_deref(), Some("0"));
    assert!(windows_pac::clear_owned_proxy_env_at(&env_key, &state_key, false).unwrap());
    assert_eq!(
        query_env("NODE_USE_ENV_PROXY").as_deref(),
        Some("0"),
        "user-defined NODE_USE_ENV_PROXY must survive clear_owned_proxy_env_at"
    );
    let _ = std::process::Command::new("reg")
        .args([
            "delete",
            &format!(r"HKCU\{env_key}"),
            "/v",
            "NODE_USE_ENV_PROXY",
            "/f",
        ])
        .output();

    // 3. Clearing when nothing is owned returns false cleanly
    assert!(!windows_pac::disable_owned_pac_at(&internet_key, &state_key, false).unwrap());
    assert!(!windows_pac::clear_owned_proxy_env_at(&env_key, &state_key, false).unwrap());

    // 4. Third-party PAC written after AgentAIProxy is NEVER removed by disable_owned_pac_at
    let third_party_state = format!(r"Software\AgentAIProxy\Test\{pid}\ThirdPartyState");
    windows_pac::enable_selective_pac_at(&internet_key, &state_key, 18080, false).unwrap();
    windows_pac::enable_selective_pac_at(&internet_key, &third_party_state, 3128, false).unwrap();
    assert!(!windows_pac::disable_owned_pac_at(&internet_key, &state_key, false).unwrap());
    assert_eq!(
        windows_pac::active_owned_pac_at(&internet_key, &third_party_state).unwrap(),
        Some("http://127.0.0.1:3128/proxy.pac".to_string())
    );
    assert!(windows_pac::disable_owned_pac_at(&internet_key, &third_party_state, false).unwrap());
}

#[test]
fn recovery_rejects_traversal_app_id_in_dry_run_and_execute() {
    let tmp = tempfile::tempdir().unwrap();
    let backup_dir = tmp.path().join("backups");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(&backup_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("manifest.json"), "{}").unwrap();

    let evil_app = AppEntry {
        id: "../outside".to_string(),
        display_name: "Evil Traversal".to_string(),
        family: AppFamily::Custom,
        exe_path: None,
        config_path: None,
        is_cli: false,
        is_msix: false,
        installed: true,
        configured: true,
        custom: true,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    let dry = recover_internet(RecoveryOptions {
        dry_run: true,
        gui_pid: None,
        backup_dir: backup_dir.clone(),
        app_entries: vec![evil_app.clone()],
    });
    assert!(!dry.succeeded);
    assert!(
        dry.errors.iter().any(|e| e.contains("invalid app id")),
        "expected invalid app id error in dry_run: {:?}",
        dry.errors
    );
    assert!(
        !dry.actions.iter().any(|a| a.contains("outside")),
        "dry_run must not plan rollback for traversal id: {:?}",
        dry.actions
    );

    let exec = recover_internet(RecoveryOptions {
        dry_run: false,
        gui_pid: None,
        backup_dir,
        app_entries: vec![evil_app],
    });
    assert!(!exec.succeeded);
    assert!(
        exec.errors.iter().any(|e| e.contains("invalid app id")),
        "expected invalid app id error in execute: {:?}",
        exec.errors
    );
    assert!(outside_dir.join("manifest.json").is_file());
}

#[test]
fn scanner_skips_own_shims_directory_in_path() {
    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("LocalAppData");
    let shims_dir = local.join("AgentAIProxy").join("shims");
    let real_bin = tmp.path().join("RealBin");
    std::fs::create_dir_all(&shims_dir).unwrap();
    std::fs::create_dir_all(&real_bin).unwrap();

    // Put shim first in PATH and real CLI second; scanner must resolve the real binary.
    std::fs::write(shims_dir.join("codex.cmd"), "@echo shim\r\n").unwrap();
    let real_codex = real_bin.join("codex.cmd");
    std::fs::write(&real_codex, "@echo real\r\n").unwrap();

    let roots = ScanRoots {
        local_appdata: Some(local.clone()),
        path_dirs: vec![shims_dir.clone(), real_bin],
        ..ScanRoots::default()
    };
    let apps = scan_installed_apps_in(&roots, &[], false);
    let codex = apps.iter().find(|a| a.id == "codex-cli").unwrap();
    assert!(codex.installed);
    assert_eq!(codex.exe_path.as_deref(), Some(real_codex.as_path()));

    // When ONLY the generated shim exists in PATH, scanner must not report a real CLI installation.
    let shim_only_roots = ScanRoots {
        local_appdata: Some(local),
        path_dirs: vec![shims_dir],
        ..ScanRoots::default()
    };
    let apps_shim_only = scan_installed_apps_in(&shim_only_roots, &[], false);
    let codex_only = apps_shim_only.iter().find(|a| a.id == "codex-cli").unwrap();
    assert!(!codex_only.installed);
    assert!(codex_only.exe_path.is_none());
}

#[test]
fn scanner_distinguishes_google_antigravity_antigravity_ide_and_manager_and_applies_overrides() {
    use agent_ai_proxy_app_manager::{AppPathOverride, apply_app_overrides};

    let tmp = tempfile::tempdir().unwrap();
    let local = tmp.path().join("LocalAppData");
    let appdata = tmp.path().join("AppData");

    let ag_exe = local
        .join("Programs")
        .join("antigravity")
        .join("Antigravity.exe");
    let ag_cfg = appdata
        .join("Antigravity")
        .join("User")
        .join("settings.json");
    let ide_exe = local
        .join("Programs")
        .join("Antigravity IDE")
        .join("Antigravity IDE.exe");
    let ide_cfg = appdata
        .join("Antigravity IDE")
        .join("User")
        .join("settings.json");
    let mgr_exe = local
        .join("antigravity_manager")
        .join("antigravity-manager.exe");

    for f in [&ag_exe, &ag_cfg, &ide_exe, &ide_cfg, &mgr_exe] {
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, b"stub").unwrap();
    }

    let roots = ScanRoots {
        appdata: Some(appdata),
        local_appdata: Some(local),
        ..ScanRoots::default()
    };
    let scanned = scan_installed_apps_in(&roots, &[], false);

    let ag = scanned
        .iter()
        .find(|a| a.id == "google-antigravity")
        .unwrap();
    assert!(ag.installed);
    assert_eq!(ag.exe_path.as_deref(), Some(ag_exe.as_path()));
    assert_eq!(ag.config_path.as_deref(), Some(ag_cfg.as_path()));

    let ide = scanned.iter().find(|a| a.id == "antigravity-ide").unwrap();
    assert!(ide.installed);
    assert_eq!(ide.exe_path.as_deref(), Some(ide_exe.as_path()));
    assert_eq!(ide.config_path.as_deref(), Some(ide_cfg.as_path()));

    assert!(
        !scanned.iter().any(|a| a.id == "antigravity-manager"),
        "third-party Antigravity Manager must not be listed in official apps"
    );

    // Overriding an unfound app marks it installed once the chosen exe exists on disk.
    let custom_cursor_exe = tmp.path().join("PortableCursor").join("Cursor.exe");
    let custom_cursor_cfg = tmp.path().join("PortableCursor").join("settings.json");
    std::fs::create_dir_all(custom_cursor_exe.parent().unwrap()).unwrap();
    std::fs::write(&custom_cursor_exe, b"exe").unwrap();
    std::fs::write(&custom_cursor_cfg, b"{}").unwrap();

    let overridden = apply_app_overrides(
        scanned,
        &[
            AppPathOverride {
                id: "cursor".to_string(),
                exe_path: Some(custom_cursor_exe.clone()),
                config_path: Some(custom_cursor_cfg.clone()),
                clear_exe: false,
                clear_config: false,
                chromium_flag_only: None,
            },
            AppPathOverride {
                id: "antigravity-ide".to_string(),
                exe_path: Some(ide_exe.clone()),
                config_path: None,
                clear_exe: false,
                clear_config: true,
                chromium_flag_only: None,
            },
        ],
    );
    let cursor = overridden.iter().find(|a| a.id == "cursor").unwrap();
    assert!(cursor.installed);
    assert_eq!(
        cursor.exe_path.as_deref(),
        Some(custom_cursor_exe.as_path())
    );
    assert_eq!(
        cursor.config_path.as_deref(),
        Some(custom_cursor_cfg.as_path())
    );

    let ide_cleared = overridden
        .iter()
        .find(|a| a.id == "antigravity-ide")
        .unwrap();
    assert!(ide_cleared.installed);
    assert_eq!(ide_cleared.exe_path.as_deref(), Some(ide_exe.as_path()));
    assert_eq!(
        ide_cleared.config_path, None,
        "clear_config must clear auto-detected config_path"
    );
}

#[test]
fn launcher_chromium_flag_only_omits_proxy_env_and_override_applies() {
    let codex_desktop = AppEntry {
        id: "codex-desktop".to_string(),
        display_name: "Codex Desktop".to_string(),
        family: AppFamily::Codex,
        exe_path: Some(PathBuf::from(r"C:\Apps\Codex\ChatGPT.exe")),
        config_path: None,
        is_cli: false,
        is_msix: true,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    let overridden = agent_ai_proxy_app_manager::apply_app_overrides(
        vec![codex_desktop],
        &[agent_ai_proxy_app_manager::AppPathOverride {
            id: "codex-desktop".to_string(),
            exe_path: None,
            config_path: None,
            clear_exe: false,
            clear_config: false,
            chromium_flag_only: Some(true),
        }],
    );
    assert!(overridden[0].chromium_flag_only);

    let spec = build_launch_spec(&overridden[0], 18080, &[]).unwrap();
    assert_eq!(
        spec.args,
        vec!["--proxy-server=http://127.0.0.1:18080".to_string()]
    );
    assert!(!spec.env.contains_key("HTTP_PROXY"));
    assert!(!spec.env.contains_key("HTTPS_PROXY"));
    assert!(!spec.env.contains_key("http_proxy"));
    assert!(!spec.env.contains_key("https_proxy"));
    assert!(!spec.env.contains_key("NODE_USE_ENV_PROXY"));
}

#[test]
fn build_launch_spec_for_cli_preserves_caller_cwd_and_sets_proxy_env() {
    let codex_cli = AppEntry {
        id: "codex-cli".to_string(),
        display_name: "Codex CLI".to_string(),
        family: AppFamily::Codex,
        exe_path: Some(PathBuf::from(r"C:\Users\dev\AppData\Roaming\npm\codex.cmd")),
        config_path: None,
        is_cli: true,
        is_msix: false,
        installed: true,
        configured: true,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    let spec = build_launch_spec(&codex_cli, 18080, &["--version".to_string()]).unwrap();
    assert_eq!(
        spec.working_dir, None,
        "CLI launch must preserve caller CWD instead of locking to npm folder"
    );
    assert_eq!(
        spec.env.get("HTTP_PROXY").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(
        spec.env.get("HTTPS_PROXY").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(
        spec.env.get("ALL_PROXY").map(String::as_str),
        Some("http://127.0.0.1:18080")
    );
    assert_eq!(
        spec.env.get("NODE_USE_ENV_PROXY").map(String::as_str),
        Some("1")
    );
    assert!(
        !spec.args.iter().any(|a| a.starts_with("--proxy-server=")),
        "CLI app must not receive Chromium --proxy-server flag"
    );
}

#[test]
fn build_interactive_cli_console_command_quotes_spaces_and_args() {
    use agent_ai_proxy_app_manager::build_interactive_cli_console_command;

    let cmd = build_interactive_cli_console_command(
        Path::new(r"C:\Program Files\Codex CLI\codex.cmd"),
        &["exec".to_string(), "hello world".to_string()],
    );
    assert_eq!(
        cmd,
        r#""call "C:\Program Files\Codex CLI\codex.cmd" exec "hello world"""#
    );
}

#[test]
fn user_path_prepend_and_remove_helpers_dedup_and_preserve_order() {
    use agent_ai_proxy_app_manager::configurator::{
        prepend_dir_to_path_value, remove_dir_from_path_value,
    };

    let shims = Path::new(r"C:\Users\dev\AppData\Local\AgentAIProxy\shims");
    let current = r"C:\Windows\System32;C:\Users\dev\AppData\Roaming\npm;C:\users\dev\AppData\Local\AgentAIProxy\shims\";

    let prepended = prepend_dir_to_path_value(current, shims);
    assert_eq!(
        prepended,
        r"C:\Users\dev\AppData\Local\AgentAIProxy\shims;C:\Windows\System32;C:\Users\dev\AppData\Roaming\npm"
    );
    assert_eq!(
        prepend_dir_to_path_value(&prepended, shims),
        prepended,
        "prepend helper must be idempotent"
    );

    let removed = remove_dir_from_path_value(&prepended, shims);
    assert_eq!(
        removed,
        r"C:\Windows\System32;C:\Users\dev\AppData\Roaming\npm"
    );
}

#[test]
fn antigravity_ide_oauth_proto_roundtrip_preserves_other_sentinels() {
    use agent_ai_proxy_app_manager::antigravity::{
        IdeOAuthProto, decode_ide_oauth_proto, upsert_ide_oauth_proto,
    };
    use base64::Engine as _;

    // Hand-craft an initial outer blob with a non-oauth sentinel entry `authStateWithContextSentinelKey`
    fn encode_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            } else {
                out.push(b | 0x80);
            }
        }
    }
    fn push_ld(out: &mut Vec<u8>, fno: u32, bytes: &[u8]) {
        encode_varint(out, ((fno as u64) << 3) | 2);
        encode_varint(out, bytes.len() as u64);
        out.extend_from_slice(bytes);
    }

    let mut ctx_val = Vec::new();
    push_ld(&mut ctx_val, 1, b"opaque-auth-context-payload");
    let mut ctx_entry = Vec::new();
    push_ld(&mut ctx_entry, 1, b"authStateWithContextSentinelKey");
    push_ld(&mut ctx_entry, 2, &ctx_val);
    let mut outer = Vec::new();
    push_ld(&mut outer, 1, &ctx_entry);
    let initial_b64 = base64::engine::general_purpose::STANDARD.encode(outer);

    let updated_b64 = upsert_ide_oauth_proto(
        Some(&initial_b64),
        &IdeOAuthProto {
            access_token: "ya29.test-access-token".to_string(),
            token_type: "Bearer".to_string(),
            refresh_token: "1//test-refresh-token".to_string(),
            expiry_unix_secs: Some(1_800_000_000),
        },
    )
    .unwrap();

    let decoded_raw = base64::engine::general_purpose::STANDARD
        .decode(&updated_b64)
        .unwrap();
    let decoded_lossy = String::from_utf8_lossy(&decoded_raw);
    assert!(
        decoded_lossy.contains("authStateWithContextSentinelKey"),
        "other sentinel entries must be preserved"
    );
    assert!(
        decoded_lossy.contains("opaque-auth-context-payload"),
        "other sentinel payload must stay intact"
    );

    let oauth = decode_ide_oauth_proto(&updated_b64).unwrap().unwrap();
    assert_eq!(oauth.access_token, "ya29.test-access-token");
    assert_eq!(oauth.token_type, "Bearer");
    assert_eq!(oauth.refresh_token, "1//test-refresh-token");
    assert_eq!(oauth.expiry_unix_secs, Some(1_800_000_000));
}

#[test]
fn antigravity_ide_sqlite_read_write_and_backup_roundtrip() {
    use agent_ai_proxy_app_manager::antigravity::{
        AntigravityTokenSecret, read_ide_account_from_db, write_ide_account_to_db,
    };

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("state.vscdb");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value BLOB)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
            [
                "antigravityAuthStatus",
                r#"{"name":"Old Name","email":"old@example.com","apiKey":"ya29.old","customFlag":true}"#,
            ],
        )
        .unwrap();
    }

    write_ide_account_to_db(
        &db_path,
        "new@example.com",
        Some("New User"),
        &AntigravityTokenSecret {
            access_token: "ya29.new-token".to_string(),
            refresh_token: "1//new-refresh".to_string(),
            token_type: "Bearer".to_string(),
            expiry: Some("2026-12-03T10:00:00Z".to_string()),
            ..Default::default()
        },
    )
    .unwrap();

    assert!(
        db_path.with_extension("vscdb.agproxy.bak").is_file(),
        "SQLite backup must be created prior to write"
    );

    let readback = read_ide_account_from_db(&db_path).unwrap().unwrap();
    assert_eq!(readback.email, "new@example.com");
    assert_eq!(readback.name.as_deref(), Some("New User"));
    assert_eq!(readback.token.access_token, "ya29.new-token");
    assert_eq!(readback.token.refresh_token, "1//new-refresh");

    // Verify unknown keys inside antigravityAuthStatus JSON survived intact.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let raw_auth: String = conn
        .query_row(
            "SELECT value FROM ItemTable WHERE key = 'antigravityAuthStatus'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(raw_auth.contains("\"customFlag\":true"));
}

#[test]
fn antigravity_tools_account_importer_loads_tokens_and_quotas() {
    use agent_ai_proxy_app_manager::antigravity::import_accounts_from_dir;

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("broken.json"), b"{not valid json").unwrap();
    std::fs::write(
        tmp.path().join("acc1.json"),
        serde_json::json!({
            "email": "tooluser@example.com",
            "name": "Tool User",
            "token": {
                "access_token": "ya29.tool-acc",
                "refresh_token": "1//tool-ref",
                "expiry_timestamp": 1800000000,
                "token_type": "Bearer",
                "project_id": "bamboo-proj-42"
            },
            "quota": {
                "subscription_tier": "PRO",
                "last_updated": 1796000000,
                "is_forbidden": false,
                "models": [
                    {
                        "name": "gemini-3.1-pro",
                        "display_name": "Gemini 3.1 Pro",
                        "percentage": 75,
                        "reset_time": "2026-12-04T00:00:00Z"
                    }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let imported = import_accounts_from_dir(tmp.path()).unwrap();
    assert_eq!(imported.len(), 1);
    assert_eq!(imported[0].email, "tooluser@example.com");
    assert_eq!(imported[0].project_id.as_deref(), Some("bamboo-proj-42"));
    assert_eq!(imported[0].token.access_token, "ya29.tool-acc");
    let quota = imported[0].quota.as_ref().unwrap();
    assert_eq!(quota.tier.as_deref(), Some("PRO"));
    assert_eq!(quota.models.len(), 1);
    assert_eq!(quota.models[0].remaining_percent, 75);
}

#[tokio::test]
async fn antigravity_quota_fetcher_parses_load_code_assist_and_models() {
    use agent_ai_proxy_app_manager::antigravity::fetch_quota_with_base;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("loadCodeAssist") {
                    serde_json::json!({
                        "cloudaicompanionProject": "mock-proj-99",
                        "paidTier": { "id": "ULTRA" }
                    })
                    .to_string()
                } else {
                    serde_json::json!({
                        "models": {
                            "gemini-3-pro-high": {
                                "displayName": "Gemini 3 Pro (High)",
                                "quotaInfo": {
                                    "remainingFraction": 0.42,
                                    "resetTime": "2026-12-03T12:00:00Z"
                                }
                            },
                            "gemini-4-hydrogen": {
                                "displayName": "Gemini 4 Hydrogen"
                            },
                            "orchestrator-carbon": {
                                "displayName": "Orchestrator (Carbon)"
                            },
                            "internal-hidden": {
                                "displayName": "No Quota"
                            }
                        }
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        }
    });

    let base = format!("http://{addr}");
    let (project_id, snap) = fetch_quota_with_base(&[&base], "ya29.mock-token", None, None)
        .await
        .unwrap();
    assert_eq!(project_id.as_deref(), Some("mock-proj-99"));
    assert_eq!(snap.tier.as_deref(), Some("ULTRA"));
    assert_eq!(snap.models.len(), 3);
    assert_eq!(snap.models[0].model_id, "gemini-3-pro-high");
    assert_eq!(snap.models[0].remaining_percent, 42);
    assert_eq!(
        snap.models[0].reset_time.as_deref(),
        Some("2026-12-03T12:00:00Z")
    );
    assert_eq!(snap.models[1].model_id, "gemini-4-hydrogen");
    assert_eq!(snap.models[2].model_id, "orchestrator-carbon");
}

#[test]
fn antigravity_folder_scanner_reads_cloud_accounts_db_and_dedups_nested_json() {
    use agent_ai_proxy_app_manager::antigravity::import_accounts_from_path;

    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("cloud_accounts.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE accounts (id TEXT PRIMARY KEY, email TEXT NOT NULL, name TEXT, token_json TEXT NOT NULL, quota_json TEXT, last_used INTEGER)",
            [],
        )
        .unwrap();
        let insert_row = |id: &str, email: &str, name: &str, acc_tok: &str, pct: i64| {
            let tok = serde_json::json!({
                "access_token": acc_tok,
                "refresh_token": "1//ref",
                "expiry_timestamp": 1800000000,
                "token_type": "Bearer",
                "project_id": "proj-1"
            })
            .to_string();
            let quota = serde_json::json!({
                "subscription_tier": "PRO",
                "models": {
                    "gemini-4-argon-high": {
                        "percentage": pct,
                        "resetTime": "2026-12-04T00:00:00Z",
                        "display_name": "Gemini 4 Argon (High)"
                    }
                },
                "quota_groups": [
                    {
                        "display_name": "Gemini Models",
                        "buckets": [
                            {
                                "window": "5h",
                                "remaining_fraction": (pct as f64) / 100.0,
                                "reset_time": "2026-12-03T06:00:00Z"
                            }
                        ]
                    }
                ]
            })
            .to_string();
            conn.execute(
                "INSERT INTO accounts (id, email, name, token_json, quota_json, last_used) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![id, email, name, tok, quota, 1796111650i64],
            )
            .unwrap();
        };
        insert_row("1", "one@example.com", "First", "ya29.one", 88);
        insert_row("2", "two@example.com", "Second", "ya29.two", 64);
    }

    let nested = tmp.path().join("extra");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::write(
        nested.join("three.json"),
        serde_json::json!({
            "email": "three@example.com",
            "token": {
                "access_token": "ya29.three",
                "refresh_token": "1//three",
                "expiry_timestamp": 1800000000
            }
        })
        .to_string(),
    )
    .unwrap();

    let found = import_accounts_from_path(tmp.path()).unwrap();
    assert_eq!(found.len(), 3);
    let one = found.iter().find(|a| a.email == "one@example.com").unwrap();
    let q = one.quota.as_ref().unwrap();
    assert_eq!(q.models.len(), 1);
    assert_eq!(q.models[0].remaining_percent, 88);
    assert_eq!(q.groups.len(), 1);
    assert_eq!(q.groups[0].window_label, "5h");
    assert_eq!(q.groups[0].remaining_percent, 88);
}

#[test]
fn antigravity_merge_prefers_newer_quota_even_when_older_file_has_more_models() {
    use agent_ai_proxy_app_manager::antigravity::import_accounts_from_path;

    let tmp = tempfile::tempdir().unwrap();
    let accounts_dir = tmp.path().join("accounts");
    std::fs::create_dir_all(&accounts_dir).unwrap();

    // Older September JSON has 2 models, while newer December SQLite DB has 1 model.
    // Merge must pick the fresher timestamp instead of letting stale model count win.
    let old_json = serde_json::json!({
        "email": "user@example.com",
        "name": "User Name",
        "token": {
            "access_token": "ya29.old_sept",
            "refresh_token": "1//old_rt",
            "expiry_timestamp": 1790607000
        },
        "quota": {
            "subscription_tier": "PRO",
            "last_updated": 1790606693_u64,
            "models": [
                { "name": "claude-opus-4-6-thinking", "percentage": 100 },
                { "name": "gemini-3.1-pro-high", "percentage": 82 }
            ]
        }
    });
    std::fs::write(
        accounts_dir.join("old_sept.json"),
        serde_json::to_string_pretty(&old_json).unwrap(),
    )
    .unwrap();

    let db_path = tmp.path().join("cloud_accounts.db");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE accounts (email TEXT, name TEXT, token_json TEXT, quota_json TEXT, last_used INTEGER)",
            [],
        )
        .unwrap();
        let token_json = serde_json::json!({
            "access_token": "ya29.new_dec",
            "refresh_token": "1//new_rt",
            "expiry": "2026-12-01T12:00:00Z"
        })
        .to_string();
        let quota_json = serde_json::json!({
            "subscription_tier": "pro",
            "subscription": { "checked_at": 1796111658083_u64 },
            "models": {
                "gemini-4-argon-high": {
                    "display_name": "Gemini 4 Argon (High)",
                    "remaining_fraction": 0.95
                }
            }
        })
        .to_string();
        conn.execute(
            "INSERT INTO accounts (email, name, token_json, quota_json, last_used) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params!["user@example.com", "User Name", token_json, quota_json, 1796111658_i64],
        )
        .unwrap();
    }

    let found = import_accounts_from_path(tmp.path()).unwrap();
    assert_eq!(found.len(), 1);
    let q = found[0].quota.as_ref().expect("merged quota expected");
    assert_eq!(q.fetched_at_ms, 1796111658083);
    assert_eq!(q.models.len(), 1);
    assert_eq!(q.models[0].model_id, "gemini-4-argon-high");
    assert_eq!(q.models[0].remaining_percent, 95);
    assert_eq!(found[0].token.access_token, "ya29.new_dec");
}

#[test]
fn external_proxy_discovery_sniffs_socks5_and_http_and_excludes_self_ports() {
    use agent_ai_proxy_app_manager::external_proxies::{
        discover_from_listeners, probe_local_proxy_protocol,
    };
    use std::io::{Read, Write};
    use std::net::TcpListener;

    let socks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socks_port = socks_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut s, _)) = socks_listener.accept() {
                let mut buf = [0u8; 3];
                let _ = s.read(&mut buf);
                let _ = s.write_all(&[0x05, 0x00]);
            }
        }
    });

    let http_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..4 {
            if let Ok((mut s, _)) = http_listener.accept() {
                let mut buf = [0u8; 256];
                let n = s.read(&mut buf).unwrap_or(0);
                if n >= 3 && buf[0] == 0x05 {
                    // Reject SOCKS5 greeting so probe falls back to HTTP
                    let _ = s.write_all(&[0x05, 0xff]);
                } else {
                    let _ = s.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                }
            }
        }
    });

    let self_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let self_port = self_listener.local_addr().unwrap().port();

    let listeners = vec![
        (socks_port, 1001, "v2rayn.exe".to_string()),
        (http_port, 1002, "mihomo.exe".to_string()),
        (self_port, 1003, "happ.exe".to_string()),
        (12334, 1004, "hiddify.exe".to_string()),
        (2080, 9999, "sing-box.exe".to_string()),
        (10808, 1005, "AgentAIProxy.exe".to_lowercase()),
    ];

    let found = discover_from_listeners(&listeners, &[self_port], &[9999], |port| {
        if port == socks_port || port == http_port {
            probe_local_proxy_protocol(port)
        } else if port == 12334 {
            Some("socks5")
        } else {
            None
        }
    });

    assert_eq!(found.len(), 3);
    assert!(
        found
            .iter()
            .any(|x| x.client_id == "v2rayn" && x.protocol == "socks5" && x.port == socks_port)
    );
    assert!(
        found
            .iter()
            .any(|x| x.client_id == "clash" && x.protocol == "http" && x.port == http_port)
    );
    assert!(
        found
            .iter()
            .any(|x| x.client_id == "hiddify" && x.protocol == "socks5" && x.port == 12334)
    );
    assert!(
        !found
            .iter()
            .any(|x| x.port == self_port || x.port == 2080 || x.port == 10808)
    );
}

#[test]
fn external_proxy_config_parser_reads_clash_singbox_and_v2rayn_configs() {
    use agent_ai_proxy_app_manager::external_proxies::parse_external_client_configs_in;

    let tmp = tempfile::tempdir().unwrap();
    let clash_dir = tmp.path().join("clash");
    let hiddify_dir = tmp.path().join("Hiddify");
    let v2rayn_dir = tmp.path().join("v2rayN");
    let happ_dir = tmp.path().join("Happ");
    std::fs::create_dir_all(&clash_dir).unwrap();
    std::fs::create_dir_all(&hiddify_dir).unwrap();
    std::fs::create_dir_all(&v2rayn_dir).unwrap();
    std::fs::create_dir_all(&happ_dir).unwrap();

    std::fs::write(
        clash_dir.join("config.yaml"),
        "mixed-port: 7890\nsocks-port: 7891\nport: 7892\n",
    )
    .unwrap();
    std::fs::write(
        hiddify_dir.join("config.json"),
        serde_json::json!({
            "inbounds": [
                { "type": "mixed", "listen_port": 12334 },
                { "type": "tun", "interface_name": "tun0" }
            ]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        v2rayn_dir.join("guiNConfig.json"),
        serde_json::json!({
            "inbound": [
                { "localPort": 10808, "protocol": "socks" },
                { "localPort": 10809, "protocol": "http" }
            ]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        happ_dir.join("settings.json"),
        serde_json::json!({ "socksPort": 10888 }).to_string(),
    )
    .unwrap();

    let parsed = parse_external_client_configs_in(&[clash_dir, hiddify_dir, v2rayn_dir, happ_dir]);
    assert!(
        parsed
            .iter()
            .any(|x| x.0 == "clash" && x.2 == 7890 && x.3 == "socks5")
    );
    assert!(
        parsed
            .iter()
            .any(|x| x.0 == "clash" && x.2 == 7892 && x.3 == "http")
    );
    assert!(
        parsed
            .iter()
            .any(|x| x.0 == "hiddify" && x.2 == 12334 && x.3 == "socks5")
    );
    assert!(
        parsed
            .iter()
            .any(|x| x.0 == "v2rayn" && x.2 == 10808 && x.3 == "socks5")
    );
    assert!(
        parsed
            .iter()
            .any(|x| x.0 == "v2rayn" && x.2 == 10809 && x.3 == "http")
    );
    assert!(
        parsed
            .iter()
            .any(|x| x.0 == "happ" && x.2 == 10888 && x.3 == "socks5")
    );
}

#[test]
fn build_launch_spec_rejects_cmd_injection_metacharacters_for_batch_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let batch = tmp.path().join("tool.cmd");
    std::fs::write(&batch, "@echo off\r\necho hello\r\n").unwrap();

    let app = AppEntry {
        id: "test-cli".to_string(),
        display_name: "Test CLI".to_string(),
        family: AppFamily::Codex,
        exe_path: Some(batch),
        config_path: None,
        is_cli: true,
        is_msix: false,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    for bad_arg in ["a&calc", "%TEMP%", "bad\"quote"] {
        let err = build_launch_spec(&app, 18080, &[bad_arg.to_string()]).unwrap_err();
        assert!(
            err.to_string().contains("disallowed cmd.exe"),
            "expected cmd injection rejection for `{bad_arg}`, got {err}"
        );
    }
}

#[test]
fn is_token_expiring_soon_treats_missing_or_invalid_expiry_as_expiring() {
    use agent_ai_proxy_app_manager::antigravity::is_token_expiring_soon;

    assert!(is_token_expiring_soon(None));
    assert!(is_token_expiring_soon(Some("not-a-timestamp")));
    assert!(!is_token_expiring_soon(Some("2099-01-01T00:00:00Z")));
}

#[test]
fn verify_and_repair_detects_and_fixes_proxy_support_drift() {
    let tmp = tempfile::tempdir().unwrap();
    let settings = tmp.path().join("settings.json");
    std::fs::write(&settings, r#"{"editor.fontSize": 14}"#).unwrap();
    let backup_dir = tmp.path().join("backups");
    let shim_exe = tmp.path().join("agent-ai-shim.exe");
    let app = fake_vscode_app(&settings);

    setup_app(&app, &shim_exe, 18080, &backup_dir).unwrap();

    // Keep http.proxy identical, only drift http.proxySupport to "off".
    std::fs::write(
        &settings,
        r#"{"editor.fontSize": 14, "http.proxy": "http://127.0.0.1:18080", "http.proxySupport": "off"}"#,
    )
    .unwrap();

    let drift_report = verify_and_repair_app(&app, &shim_exe, 18080, &backup_dir, false).unwrap();
    assert!(!drift_report.ok);
    assert!(!drift_report.drifted_items.is_empty());

    let repair_report = verify_and_repair_app(&app, &shim_exe, 18080, &backup_dir, true).unwrap();
    assert!(repair_report.ok);
    assert!(repair_report.repaired);

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&settings).unwrap()).unwrap();
    assert_eq!(after["http.proxy"], "http://127.0.0.1:18080");
    assert_eq!(after["http.proxySupport"], "override");
}

#[test]
fn setup_app_refuses_empty_manifest_for_msix_without_config_or_shortcuts() {
    let tmp = tempfile::tempdir().unwrap();
    let backup_dir = tmp.path().join("backups");
    let shim_exe = tmp.path().join("agent-ai-shim.exe");
    let app = AppEntry {
        id: "codex-desktop-msix".to_string(),
        display_name: "Codex Desktop".to_string(),
        family: AppFamily::Codex,
        exe_path: None,
        config_path: None,
        is_cli: false,
        is_msix: true,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    let err = setup_app_with_paths(&app, &shim_exe, 18080, &backup_dir, None, &[]).unwrap_err();
    assert!(
        err.to_string().contains("MSIX"),
        "expected MSIX guidance error, got: {err}"
    );
    assert!(
        !backup_dir
            .join("codex-desktop-msix")
            .join("manifest.json")
            .exists()
    );
}

#[cfg(windows)]
#[test]
fn setup_app_creates_verifies_and_rolls_back_launcher_shortcut_for_msix_app() {
    let tmp = tempfile::tempdir().unwrap();
    let backup_dir = tmp.path().join("backups");
    let shim_exe = tmp.path().join("agent-ai-shim.exe");
    std::fs::write(&shim_exe, b"MZ-test-shim").unwrap();

    // 0-byte file simulates a WindowsApps MSIX App Execution Alias
    let windows_apps = tmp.path().join("WindowsApps");
    std::fs::create_dir_all(&windows_apps).unwrap();
    let alias_exe = windows_apps.join("chatgpt-desktop.exe");
    std::fs::write(&alias_exe, b"").unwrap();

    let desktop_dir = tmp.path().join("Desktop");
    let programs_dir = tmp.path().join("Start Menu").join("Programs");
    std::fs::create_dir_all(&desktop_dir).unwrap();
    std::fs::create_dir_all(&programs_dir).unwrap();

    let app = AppEntry {
        id: "codex-desktop".to_string(),
        display_name: "Codex Desktop".to_string(),
        family: AppFamily::Codex,
        exe_path: Some(alias_exe),
        config_path: None,
        is_cli: false,
        is_msix: true,
        installed: true,
        configured: false,
        custom: false,
        chromium_flag_only: false,
        icon_data_url: None,
    };

    let shortcut_dirs = vec![desktop_dir.clone(), programs_dir.clone()];
    let report =
        setup_app_with_paths(&app, &shim_exe, 18080, &backup_dir, None, &shortcut_dirs).unwrap();

    let expected_lnk = programs_dir.join("Codex Desktop (AgentAIProxy).lnk");
    assert_eq!(report.modified_shortcuts, vec![expected_lnk.clone()]);
    assert!(
        expected_lnk.is_file(),
        "launcher shortcut should be created in Start Menu Programs"
    );
    assert!(
        !desktop_dir
            .join("Codex Desktop (AgentAIProxy).lnk")
            .exists(),
        "Desktop should not be cluttered when Start Menu Programs is available"
    );

    let manifest_path = backup_dir.join("codex-desktop").join("manifest.json");
    assert!(manifest_path.is_file());
    let manifest_raw = std::fs::read_to_string(&manifest_path).unwrap();
    assert!(manifest_raw.contains("\"existed_before\": false"));

    // Idempotent re-setup preserves existed_before = false
    let report_again =
        setup_app_with_paths(&app, &shim_exe, 18080, &backup_dir, None, &shortcut_dirs).unwrap();
    assert_eq!(report_again.modified_shortcuts, vec![expected_lnk.clone()]);
    let manifest_raw_again = std::fs::read_to_string(&manifest_path).unwrap();
    assert!(manifest_raw_again.contains("\"existed_before\": false"));

    // Verify clean
    let verify_ok = verify_and_repair_app(&app, &shim_exe, 18080, &backup_dir, false).unwrap();
    assert!(verify_ok.ok);
    assert!(verify_ok.drifted_items.is_empty());

    // Delete shortcut and verify repair recreates it
    std::fs::remove_file(&expected_lnk).unwrap();
    let verify_repaired = verify_and_repair_app(&app, &shim_exe, 18080, &backup_dir, true).unwrap();
    assert!(verify_repaired.ok);
    assert!(verify_repaired.repaired);
    assert!(expected_lnk.is_file());

    // Rollback removes created launcher shortcut and cleans up backup dir
    let rb = rollback_app(&app, &backup_dir).unwrap();
    assert!(rb.restored_files.is_empty());
    assert_eq!(rb.removed_files, vec![expected_lnk.clone()]);
    assert!(!expected_lnk.exists());
    assert!(!backup_dir.join("codex-desktop").exists());
}

#[allow(dead_code)]
fn _unused(_p: PathBuf) {}

#[cfg(windows)]
#[test]
fn windows_pac_update_user_path_at_preserves_expand_sz_and_handles_types() {
    struct RegCleanup(String);
    impl Drop for RegCleanup {
        fn drop(&mut self) {
            let _ = std::process::Command::new("reg")
                .args(["delete", &format!(r"HKCU\{}", self.0), "/f"])
                .output();
        }
    }

    let subkey = format!(r"Software\AgentAIProxy\TestPath_{}", std::process::id());
    let _cleanup = RegCleanup(subkey.clone());
    let _ = std::process::Command::new("reg")
        .args(["delete", &format!(r"HKCU\{subkey}"), "/f"])
        .output();

    let shims_dir = PathBuf::from(r"C:\Users\dev\AppData\Local\AgentAIProxy\shims");

    // Removing when subkey does not exist is a no-op and does not create key
    assert!(!windows_pac::update_user_path_at(&subkey, &shims_dir, false, false).unwrap());

    // Preseed REG_EXPAND_SZ with %SystemRoot%\System32 and verify prepend preserves REG_EXPAND_SZ and placeholder
    let seed = std::process::Command::new("reg")
        .args([
            "add",
            &format!(r"HKCU\{subkey}"),
            "/v",
            "Path",
            "/t",
            "REG_EXPAND_SZ",
            "/d",
            r"%SystemRoot%\System32",
            "/f",
        ])
        .output()
        .unwrap();
    assert!(seed.status.success());

    assert!(windows_pac::update_user_path_at(&subkey, &shims_dir, true, false).unwrap());
    assert!(
        !windows_pac::update_user_path_at(&subkey, &shims_dir, true, false).unwrap(),
        "second prepend must be idempotent"
    );

    let queried = std::process::Command::new("reg")
        .args(["query", &format!(r"HKCU\{subkey}"), "/v", "Path"])
        .output()
        .unwrap();
    assert!(queried.status.success());
    let out = String::from_utf8_lossy(&queried.stdout);
    assert!(out.contains("REG_EXPAND_SZ"), "got: {out}");
    assert!(out.contains(r"%SystemRoot%\System32"), "got: {out}");
    assert!(out.contains("AgentAIProxy"), "got: {out}");

    assert!(windows_pac::update_user_path_at(&subkey, &shims_dir, false, false).unwrap());

    // Unexpected REG_DWORD must fail instead of clobbering data
    let seed_dword = std::process::Command::new("reg")
        .args([
            "add",
            &format!(r"HKCU\{subkey}"),
            "/v",
            "Path",
            "/t",
            "REG_DWORD",
            "/d",
            "1",
            "/f",
        ])
        .output()
        .unwrap();
    assert!(seed_dword.status.success());
    assert!(windows_pac::update_user_path_at(&subkey, &shims_dir, true, false).is_err());
}

#[test]
fn recovery_discovers_orphaned_app_backups_and_scanner_detects_new_clients() {
    let tmp = tempfile::tempdir().unwrap();
    let appdata = tmp.path().join("appdata");
    let local = tmp.path().join("local");
    let pf = tmp.path().join("pf");
    let pf86 = tmp.path().join("pf86");
    let user = tmp.path().join("user");
    let backup_dir = tmp.path().join("backups");

    // 1. Orphaned manifest in backup_dir must be picked up by recover_internet dry_run even when app_entries is empty
    let orphan_backup = backup_dir.join("orphan-deleted-custom");
    std::fs::create_dir_all(&orphan_backup).unwrap();
    std::fs::write(orphan_backup.join("manifest.json"), "{}").unwrap();
    let report = recover_internet(RecoveryOptions {
        dry_run: true,
        gui_pid: None,
        backup_dir: backup_dir.clone(),
        app_entries: Vec::new(),
    });
    assert!(
        report
            .actions
            .iter()
            .any(|a| a.contains("orphan-deleted-custom")),
        "expected orphaned backup recovery action, got: {:?}",
        report.actions
    );

    // 2. Scanner finds Win32 ChatGPT Classic.exe, pnpm Codex CLI, and embedded Claude Code
    let chatgpt_classic = local
        .join("Programs")
        .join("ChatGPT Classic")
        .join("ChatGPT Classic.exe");
    std::fs::create_dir_all(chatgpt_classic.parent().unwrap()).unwrap();
    std::fs::write(&chatgpt_classic, b"exe").unwrap();

    let pnpm_codex = local.join("pnpm").join("codex.cmd");
    std::fs::create_dir_all(pnpm_codex.parent().unwrap()).unwrap();
    std::fs::write(&pnpm_codex, b"@echo off").unwrap();

    let embedded_claude = appdata
        .join("Claude")
        .join("claude-code")
        .join("1.0.99")
        .join("claude.exe");
    std::fs::create_dir_all(embedded_claude.parent().unwrap()).unwrap();
    std::fs::write(&embedded_claude, b"exe").unwrap();

    let apps = scan_installed_apps_in(
        &ScanRoots {
            appdata: Some(appdata),
            local_appdata: Some(local),
            program_files: Some(pf),
            program_files_x86: Some(pf86),
            user_profile: Some(user),
            path_dirs: Vec::new(),
            backup_dir: Some(backup_dir),
        },
        &[],
        false,
    );

    let codex_desktop = apps.iter().find(|a| a.id == "codex-desktop").unwrap();
    assert_eq!(
        codex_desktop.exe_path.as_deref(),
        Some(chatgpt_classic.as_path())
    );
    let codex_cli = apps.iter().find(|a| a.id == "codex-cli").unwrap();
    assert_eq!(codex_cli.exe_path.as_deref(), Some(pnpm_codex.as_path()));
    let claude_code = apps.iter().find(|a| a.id == "claude-code").unwrap();
    assert_eq!(
        claude_code.exe_path.as_deref(),
        Some(embedded_claude.as_path())
    );
}

#[test]
fn antigravity_classic_credential_payload_supports_unified_schema_and_jwt_email_fallback() {
    use agent_ai_proxy_app_manager::antigravity::{
        AntigravityTokenSecret, ClassicCredentialPayload, parse_iso_to_unix_secs,
    };
    use base64::Engine as _;

    // 1. Unified payload produced from stored account normalizes legacy `personal` -> `consumer`
    //    and marks `unified: true` for `gemini:antigravity-unified`.
    let legacy_secret = AntigravityTokenSecret {
        access_token: "ya29.test-unified-token".to_string(),
        refresh_token: "1//test-unified-refresh".to_string(),
        token_type: "Bearer".to_string(),
        expiry: Some("2026-12-17T00:47:34.8055271+03:00".to_string()),
        expires_in: Some(3599),
        id_token: None,
        writer_id: Some("old-process-writer-id".to_string()),
        auth_method: Some("personal".to_string()),
    };
    let legacy = ClassicCredentialPayload::from_account("user@example.com", &legacy_secret);
    assert_eq!(legacy.unified, None);
    assert_eq!(legacy.auth_method.as_deref(), Some("consumer"));
    assert_eq!(legacy.writer_id.as_deref(), Some("AgentAIProxy"));

    let unified = legacy.as_unified();
    assert_eq!(unified.unified, Some(true));
    assert_eq!(unified.auth_method.as_deref(), Some("consumer"));
    assert_eq!(
        unified.resolved_email().as_deref(),
        Some("user@example.com")
    );
    let unified_json = serde_json::to_string(&unified).unwrap();
    assert!(unified_json.contains("\"unified\":true"));
    assert!(unified_json.contains("\"auth_method\":\"consumer\""));

    // Preserve explicit non-legacy auth_method (e.g. enterprise)
    let mut ent_secret = legacy_secret.clone();
    ent_secret.auth_method = Some("enterprise".to_string());
    let ent_unified =
        ClassicCredentialPayload::from_account("corp@example.com", &ent_secret).as_unified();
    assert_eq!(ent_unified.auth_method.as_deref(), Some("enterprise"));

    // 2. Deserializing legacy `gemini:antigravity` blob without top-level `id_token_email`
    //    falls back to decoding email from `token.id_token` JWT and keeps `project_id`.
    let jwt_header =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#);
    let jwt_payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(r#"{"email":"jwt-user@example.com","sub":"12345"}"#);
    let fake_jwt = format!("{jwt_header}.{jwt_payload}.sig");

    let raw_legacy_blob = serde_json::json!({
        "token": {
            "access_token": "ya29.legacy-token",
            "token_type": "Bearer",
            "refresh_token": "1//legacy-refresh",
            "expiry": "2026-12-16T22:12:37.000000Z",
            "id_token": fake_jwt,
            "project_id": "aicode-consumers"
        },
        "auth_method": "consumer"
    })
    .to_string();
    let parsed_legacy: ClassicCredentialPayload = serde_json::from_str(&raw_legacy_blob).unwrap();
    assert_eq!(parsed_legacy.id_token_email, None);
    assert_eq!(
        parsed_legacy.resolved_email().as_deref(),
        Some("jwt-user@example.com")
    );
    assert_eq!(
        parsed_legacy.token.project_id.as_deref(),
        Some("aicode-consumers")
    );
    assert_eq!(
        parsed_legacy.as_unified().id_token_email.as_deref(),
        Some("jwt-user@example.com")
    );

    // 3. Deserializing real Antigravity 2.41+ `gemini:antigravity-unified` JSON blob
    let raw_unified_blob = serde_json::json!({
        "token": {
            "access_token": "ya29.unified-live",
            "token_type": "Bearer",
            "refresh_token": "1//unified-live",
            "expiry": "2026-12-17T00:47:34.8055271+03:00"
        },
        "auth_method": "consumer",
        "unified": true,
        "id_token_email": "unified@example.com",
        "writer_id": "writer-abc"
    })
    .to_string();
    let parsed_unified: ClassicCredentialPayload = serde_json::from_str(&raw_unified_blob).unwrap();
    assert_eq!(parsed_unified.unified, Some(true));
    assert_eq!(
        parsed_unified.resolved_email().as_deref(),
        Some("unified@example.com")
    );
    assert!(
        parsed_unified
            .token
            .expiry
            .as_deref()
            .and_then(parse_iso_to_unix_secs)
            .is_some()
    );
}

#[test]
fn antigravity_merge_quota_snapshots_preserves_weekly_buckets_and_ignores_degraded_fallback() {
    use agent_ai_proxy_app_manager::antigravity::merge_quota_snapshots;
    use agent_ai_proxy_core::{
        AntigravityModelQuota, AntigravityQuotaGroup, AntigravityQuotaSnapshot,
    };

    let existing = AntigravityQuotaSnapshot {
        tier: Some("pro".to_string()),
        models: vec![
            AntigravityModelQuota {
                model_id: "gemini-4-carbon-high".to_string(),
                display_name: "Gemini 4 Carbon (High)".to_string(),
                remaining_percent: 86,
                reset_time: Some("2026-12-22T21:11:49Z".to_string()),
            },
            AntigravityModelQuota {
                model_id: "claude-opus-5-5-high".to_string(),
                display_name: "Claude Opus 5.5 (High)".to_string(),
                remaining_percent: 100,
                reset_time: Some("2026-12-17T01:53:02Z".to_string()),
            },
        ],
        groups: vec![
            AntigravityQuotaGroup {
                group_name: "Gemini Models".to_string(),
                window_label: "weekly".to_string(),
                remaining_percent: 86,
                reset_time: Some("2026-12-22T21:11:49Z".to_string()),
            },
            AntigravityQuotaGroup {
                group_name: "Gemini Models".to_string(),
                window_label: "5h".to_string(),
                remaining_percent: 100,
                reset_time: Some("2026-12-17T01:53:02Z".to_string()),
            },
        ],
        fetched_at_ms: 1_797_455_587_032,
        error: None,
        token_expired: false,
    };

    // 1. Degraded fallback (e.g. GOOGLE_TOS_NOT_SUPPORTED_BY_CLIENT returning vertex models with no resetTime)
    //    must NOT wipe out existing tier, weekly groups, or Gemini 4 flagship models.
    let degraded = AntigravityQuotaSnapshot {
        tier: None,
        models: vec![AntigravityModelQuota {
            model_id: "gemini-3.1-pro-high-vertex".to_string(),
            display_name: "Gemini 3.1 Pro (High)".to_string(),
            remaining_percent: 100,
            reset_time: None,
        }],
        groups: Vec::new(),
        fetched_at_ms: 1_797_456_000_000,
        error: None,
        token_expired: false,
    };
    let after_degraded = merge_quota_snapshots(Some(&existing), degraded);
    assert_eq!(after_degraded.tier.as_deref(), Some("pro"));
    assert_eq!(after_degraded.groups.len(), 2);
    assert!(
        after_degraded
            .models
            .iter()
            .any(|m| m.model_id == "gemini-4-carbon-high")
    );

    // 2. Live 5h refresh updates the 5h bucket and adds Claude 5h while preserving the cached weekly bucket
    //    and keeping Gemini 4 Carbon in the model catalog.
    let live_5h = AntigravityQuotaSnapshot {
        tier: Some("g1-pro-tier".to_string()),
        models: vec![AntigravityModelQuota {
            model_id: "claude-opus-5-5-high".to_string(),
            display_name: "Claude Opus 5.5 (High)".to_string(),
            remaining_percent: 72,
            reset_time: Some("2026-12-17T04:00:00Z".to_string()),
        }],
        groups: vec![
            AntigravityQuotaGroup {
                group_name: "Gemini Models".to_string(),
                window_label: "5h".to_string(),
                remaining_percent: 64,
                reset_time: Some("2026-12-17T04:00:00Z".to_string()),
            },
            AntigravityQuotaGroup {
                group_name: "Claude and GPT models".to_string(),
                window_label: "5h".to_string(),
                remaining_percent: 72,
                reset_time: Some("2026-12-17T04:00:00Z".to_string()),
            },
        ],
        fetched_at_ms: 1_797_457_000_000,
        error: None,
        token_expired: false,
    };
    let merged = merge_quota_snapshots(Some(&existing), live_5h);
    assert_eq!(merged.tier.as_deref(), Some("g1-pro-tier"));
    assert_eq!(merged.groups.len(), 3);
    let weekly = merged
        .groups
        .iter()
        .find(|g| g.group_name == "Gemini Models" && g.window_label == "weekly")
        .unwrap();
    assert_eq!(weekly.remaining_percent, 86);
    let g5h = merged
        .groups
        .iter()
        .find(|g| g.group_name == "Gemini Models" && g.window_label == "5h")
        .unwrap();
    assert_eq!(g5h.remaining_percent, 64);
    assert!(
        merged
            .models
            .iter()
            .any(|m| m.model_id == "gemini-4-carbon-high")
    );
    let claude = merged
        .models
        .iter()
        .find(|m| m.model_id == "claude-opus-5-5-high")
        .unwrap();
    assert_eq!(claude.remaining_percent, 72);
}

#[test]
fn is_unset_shortcut_icon_handles_empty_and_comma_prefixed_values() {
    use agent_ai_proxy_app_manager::configurator::is_unset_shortcut_icon;

    assert!(is_unset_shortcut_icon(""));
    assert!(is_unset_shortcut_icon("   "));
    assert!(is_unset_shortcut_icon(",0"));
    assert!(is_unset_shortcut_icon(" ,0"));
    assert!(is_unset_shortcut_icon(","));
    assert!(is_unset_shortcut_icon("  ,  12"));
    assert!(!is_unset_shortcut_icon(r"C:\Apps\Cursor\Cursor.exe,0"));
    assert!(!is_unset_shortcut_icon(r"C:\Apps\Cursor\Cursor.exe"));
    assert!(!is_unset_shortcut_icon(r" C:\Apps\Cursor\Cursor.exe , 1"));
}
