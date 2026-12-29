use std::collections::BTreeMap;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::process::{Command, Stdio};
#[cfg(windows)]
use std::time::{Duration, Instant};

use agent_ai_proxy_core::paths::AppPaths;
use agent_ai_proxy_core::sidecars::file_sha256_hex;
use agent_ai_proxy_core::verify_file_sha256;
use serde::{Deserialize, Serialize};

use crate::{
    AppEntry, AppFamily, AppManagerError, Result, RollbackReport, SetupReport, VerifyReport,
    validate_app_id, write_atomic_bytes,
};

const MANIFEST_VERSION: u32 = 1;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const PS_TIMEOUT: Duration = Duration::from_secs(15);
const PROXY_EXCEPTIONS_VALUE: &str = "localhost, 127.0.0.1, ::1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ConfigBackupKind {
    JsonSettings,
    JetBrainsProxyXml,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ConfigBackupRecord {
    target_path: PathBuf,
    kind: ConfigBackupKind,
    existed_before: bool,
    backup_path: Option<PathBuf>,
    backup_sha256: Option<String>,
    managed_json_keys: BTreeMap<String, Option<serde_json::Value>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileBackupRecord {
    target_path: PathBuf,
    existed_before: bool,
    backup_path: Option<PathBuf>,
    backup_sha256: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ShortcutBackupRecord {
    lnk_path: PathBuf,
    #[serde(default = "default_true")]
    existed_before: bool,
    #[serde(default)]
    backup_path: Option<PathBuf>,
    #[serde(default)]
    backup_sha256: Option<String>,
    original_target: String,
    original_args: String,
    original_workdir: String,
    original_icon: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    version: u32,
    app_id: String,
    bridge_port: u16,
    shim_exe: PathBuf,
    config_file: Option<ConfigBackupRecord>,
    shims: Vec<FileBackupRecord>,
    shortcuts: Vec<ShortcutBackupRecord>,
}

/// Applies reversible proxy configuration, CLI shims, and user-writable `.lnk` shortcut
/// trampolines for `app`, always recording an atomic SHA-256 backup manifest first.
///
/// Third-party executables are NEVER modified or patched.
pub fn setup_app(
    app: &AppEntry,
    shim_exe: &Path,
    bridge_port: u16,
    backup_dir: &Path,
) -> Result<SetupReport> {
    let shims_dir = if app.is_cli {
        Some(AppPaths::resolve()?.shims_dir())
    } else {
        None
    };
    let shortcut_dirs = if !app.is_cli && app.exe_path.is_some() {
        user_writable_shortcut_dirs()
    } else {
        Vec::new()
    };

    let report = setup_app_with_paths(
        app,
        shim_exe,
        bridge_port,
        backup_dir,
        shims_dir.as_deref(),
        &shortcut_dirs,
    )?;
    if app.is_cli
        && let Some(dir) = shims_dir.as_deref()
    {
        ensure_shims_dir_in_user_path(dir)?;
    }
    Ok(report)
}

#[doc(hidden)]
pub fn setup_app_with_paths(
    app: &AppEntry,
    shim_exe: &Path,
    bridge_port: u16,
    backup_dir: &Path,
    shims_dir: Option<&Path>,
    shortcut_dirs: &[PathBuf],
) -> Result<SetupReport> {
    let app_id = validate_app_id(&app.id)?.to_string();
    if bridge_port == 0 {
        return Err(AppManagerError::InvalidInput(
            "bridge_port must be non-zero".to_string(),
        ));
    }

    let app_backup_dir = backup_dir.join(&app_id);
    std::fs::create_dir_all(&app_backup_dir)?;

    let existing_manifest = load_manifest_if_present(&app_backup_dir)?;
    if let Some(prev) = &existing_manifest {
        verify_manifest_backups(prev)?;
    }

    let mut report = SetupReport {
        app_id: app_id.clone(),
        ..SetupReport::default()
    };

    let mut manifest = BackupManifest {
        version: MANIFEST_VERSION,
        app_id: app_id.clone(),
        bridge_port,
        shim_exe: shim_exe.to_path_buf(),
        config_file: existing_manifest
            .as_ref()
            .and_then(|m| m.config_file.clone()),
        shims: existing_manifest
            .as_ref()
            .map(|m| m.shims.clone())
            .unwrap_or_default(),
        shortcuts: existing_manifest
            .as_ref()
            .map(|m| m.shortcuts.clone())
            .unwrap_or_default(),
    };

    // 1. Config file setup (`settings.json` or JetBrains `proxy.settings.xml`)
    if let Some(config_path) = &app.config_path {
        match config_kind_for(app.family, config_path) {
            Some(ConfigBackupKind::JsonSettings) => {
                let record = apply_json_settings_setup(
                    config_path,
                    bridge_port,
                    &app_backup_dir,
                    manifest.config_file.as_ref(),
                )?;
                manifest.config_file = Some(record);
                report.modified_files.push(config_path.clone());
            }
            Some(ConfigBackupKind::JetBrainsProxyXml) => {
                let record = apply_jetbrains_xml_setup(
                    config_path,
                    bridge_port,
                    &app_backup_dir,
                    manifest.config_file.as_ref(),
                )?;
                manifest.config_file = Some(record);
                report.modified_files.push(config_path.clone());
            }
            None => {}
        }
    }

    // 2. CLI shim setup in `%LOCALAPPDATA%\AgentAIProxy\shims`
    if app.is_cli
        && let Some(dir) = shims_dir
    {
        std::fs::create_dir_all(dir)?;
        let shim_name = cli_shim_filename(app);
        let shim_path = dir.join(&shim_name);
        let existing_rec = manifest
            .shims
            .iter()
            .find(|s| s.target_path == shim_path)
            .cloned();

        let rec = if let Some(prev) = existing_rec {
            prev
        } else if shim_path.is_file() {
            let bak_name = format!("{shim_name}.bak");
            let bak_path = app_backup_dir.join(bak_name);
            let bytes = std::fs::read(&shim_path)?;
            write_atomic_bytes(&bak_path, &bytes)?;
            let sha = file_sha256_hex(&bak_path)?;
            FileBackupRecord {
                target_path: shim_path.clone(),
                existed_before: true,
                backup_path: Some(bak_path),
                backup_sha256: Some(sha),
            }
        } else {
            FileBackupRecord {
                target_path: shim_path.clone(),
                existed_before: false,
                backup_path: None,
                backup_sha256: None,
            }
        };

        let script = build_cmd_shim_script(shim_exe, &app_id);
        agent_ai_proxy_core::write_atomic_bytes_with_mode(
            &shim_path,
            script.as_bytes(),
            Some(0o755),
        )?;
        if !manifest.shims.iter().any(|s| s.target_path == shim_path) {
            manifest.shims.push(rec);
        }
        report.created_shims.push(shim_path);
    }

    // 3. User-writable `.lnk` shortcut trampolines (Desktop + Start Menu Programs only)
    if !app.is_cli
        && let Some(target_exe) = &app.exe_path
        && !shortcut_dirs.is_empty()
    {
        let shortcut_records = apply_shortcut_setup(
            &app_id,
            target_exe,
            shim_exe,
            shortcut_dirs,
            &app_backup_dir,
            &manifest.shortcuts,
        )?;
        for rec in shortcut_records {
            report.modified_shortcuts.push(rec.lnk_path.clone());
            if !manifest
                .shortcuts
                .iter()
                .any(|s| s.lnk_path == rec.lnk_path)
            {
                manifest.shortcuts.push(rec);
            }
        }
    }

    if !app.is_cli
        && let Some(target_exe) = &app.exe_path
        && !shortcut_dirs.is_empty()
        && report.modified_files.is_empty()
        && report.created_shims.is_empty()
        && report.modified_shortcuts.is_empty()
        && let Some(rec) = create_launcher_shortcut(
            app,
            &app_id,
            target_exe,
            shim_exe,
            shortcut_dirs,
            &app_backup_dir,
            &manifest.shortcuts,
        )?
    {
        report.modified_shortcuts.push(rec.lnk_path.clone());
        if !manifest
            .shortcuts
            .iter()
            .any(|s| s.lnk_path == rec.lnk_path)
        {
            manifest.shortcuts.push(rec);
        }
    }

    if report.modified_files.is_empty()
        && report.created_shims.is_empty()
        && report.modified_shortcuts.is_empty()
        && existing_manifest.is_none()
    {
        let _ = std::fs::remove_dir(&app_backup_dir);
        let msg = if app.is_msix {
            "MSIX / Microsoft Store приложение не удалось настроить: не найден исполняемый файл или папка ярлыков. Укажите путь вручную, используйте кнопку «Запустить», системный Selective PAC или Split-Tunnel Wintun."
        } else {
            "Для приложения не найдено ни файла настроек, ни CLI-обёртки, ни ярлыка в меню «Пуск»/на рабочем столе. Укажите путь к файлу настроек или запускайте его через «Запустить»."
        };
        return Err(AppManagerError::InvalidInput(msg.to_string()));
    }

    save_manifest(&app_backup_dir, &manifest)?;
    Ok(report)
}

/// Verifies every backup SHA-256 digest in `backup_dir/<app.id>/manifest.json` and rolls back
/// all changes made for `app`, preserving later user edits inside `settings.json`.
pub fn rollback_app(app: &AppEntry, backup_dir: &Path) -> Result<RollbackReport> {
    let app_id = validate_app_id(&app.id)?.to_string();
    let app_backup_dir = backup_dir.join(&app_id);
    let manifest = load_manifest_required(&app_backup_dir)?;

    // Refuse rollback if ANY backup artifact fails SHA-256 verification.
    verify_manifest_backups(&manifest)?;

    let mut report = RollbackReport {
        app_id: app_id.clone(),
        ..RollbackReport::default()
    };

    // 1. Revert config file
    if let Some(cfg) = &manifest.config_file {
        match cfg.kind {
            ConfigBackupKind::JsonSettings => {
                rollback_json_settings(cfg, &mut report)?;
            }
            ConfigBackupKind::JetBrainsProxyXml => {
                rollback_exact_file(
                    &cfg.target_path,
                    cfg.existed_before,
                    cfg.backup_path.as_deref(),
                    &mut report,
                )?;
            }
        }
    }

    // 2. Revert CLI shims
    for shim_rec in &manifest.shims {
        rollback_exact_file(
            &shim_rec.target_path,
            shim_rec.existed_before,
            shim_rec.backup_path.as_deref(),
            &mut report,
        )?;
    }

    // 3. Revert `.lnk` shortcuts from exact byte backups (or delete newly created launcher shortcuts)
    for sc in &manifest.shortcuts {
        rollback_exact_file(
            &sc.lnk_path,
            sc.existed_before,
            sc.backup_path.as_deref(),
            &mut report,
        )?;
    }

    // Clean up manifest & backup artifacts now that rollback succeeded
    let _ = std::fs::remove_dir_all(&app_backup_dir);

    if let Ok(real_shims_dir) = AppPaths::resolve().map(|p| p.shims_dir())
        && manifest
            .shims
            .iter()
            .any(|s| s.target_path.parent() == Some(real_shims_dir.as_path()))
    {
        let _ = remove_shims_dir_from_user_path_if_empty(&real_shims_dir);
    }

    Ok(report)
}

/// Checks whether `app`'s configured proxy settings, shims, and shortcuts match expectations,
/// optionally repairing drifted items when `repair` is `true`.
pub fn verify_and_repair_app(
    app: &AppEntry,
    shim_exe: &Path,
    bridge_port: u16,
    backup_dir: &Path,
    repair: bool,
) -> Result<VerifyReport> {
    let app_id = validate_app_id(&app.id)?.to_string();
    if bridge_port == 0 {
        return Err(AppManagerError::InvalidInput(
            "bridge_port must be non-zero".to_string(),
        ));
    }

    let app_backup_dir = backup_dir.join(&app_id);
    let Some(manifest) = load_manifest_if_present(&app_backup_dir)? else {
        return Ok(VerifyReport {
            app_id,
            ok: false,
            drifted_items: vec!["missing backup manifest".to_string()],
            repaired: false,
        });
    };

    let mut drifted = Vec::new();
    let mut repaired = false;

    if let Some(cfg) = &manifest.config_file {
        match cfg.kind {
            ConfigBackupKind::JsonSettings => {
                let expected_proxy = format!("http://127.0.0.1:{bridge_port}");
                let config_ok = match std::fs::read_to_string(&cfg.target_path) {
                    Ok(raw) => match parse_json_or_jsonc_object(&raw) {
                        Ok(map) => {
                            map.get("http.proxy").and_then(|v| v.as_str())
                                == Some(expected_proxy.as_str())
                                && map.get("http.proxySupport").and_then(|v| v.as_str())
                                    == Some("override")
                        }
                        Err(_) => false,
                    },
                    Err(_) => false,
                };
                if !config_ok {
                    drifted.push(format!(
                        "settings.json drift at {}",
                        cfg.target_path.display()
                    ));
                    if repair {
                        verify_manifest_backups(&manifest)?;
                        apply_json_settings_setup(
                            &cfg.target_path,
                            bridge_port,
                            &app_backup_dir,
                            Some(cfg),
                        )?;
                        repaired = true;
                    }
                }
            }
            ConfigBackupKind::JetBrainsProxyXml => {
                let expected_port = format!("name=\"PROXY_PORT\" value=\"{bridge_port}\"");
                let xml_ok = std::fs::read_to_string(&cfg.target_path).is_ok_and(|raw| {
                    raw.contains("name=\"USE_HTTP_PROXY\" value=\"true\"")
                        && raw.contains("name=\"PROXY_HOST\" value=\"127.0.0.1\"")
                        && raw.contains(&expected_port)
                });
                if !xml_ok {
                    drifted.push(format!(
                        "proxy.settings.xml drift at {}",
                        cfg.target_path.display()
                    ));
                    if repair {
                        verify_manifest_backups(&manifest)?;
                        apply_jetbrains_xml_setup(
                            &cfg.target_path,
                            bridge_port,
                            &app_backup_dir,
                            Some(cfg),
                        )?;
                        repaired = true;
                    }
                }
            }
        }
    }

    for shim_rec in &manifest.shims {
        let expected_script = build_cmd_shim_script(shim_exe, &app_id);
        let shim_ok = std::fs::read_to_string(&shim_rec.target_path)
            .is_ok_and(|content| content == expected_script);
        if !shim_ok {
            drifted.push(format!(
                "CLI shim drift at {}",
                shim_rec.target_path.display()
            ));
            if repair {
                agent_ai_proxy_core::write_atomic_bytes_with_mode(
                    &shim_rec.target_path,
                    expected_script.as_bytes(),
                    Some(0o755),
                )?;
                repaired = true;
            }
        }
    }

    if !manifest.shortcuts.is_empty() {
        #[cfg(windows)]
        {
            let existing_lnk: Vec<PathBuf> = manifest
                .shortcuts
                .iter()
                .map(|s| s.lnk_path.clone())
                .collect();
            let inspected = inspect_shortcuts_via_powershell(&existing_lnk)?;
            for sc in &manifest.shortcuts {
                let matches_shim = inspected.iter().any(|info| {
                    paths_equal_ignore_case(&info.lnk_path, &sc.lnk_path)
                        && paths_equal_ignore_case(&info.target_path, shim_exe)
                        && args_contain_launch_id(&info.arguments, &app_id)
                });
                if !matches_shim {
                    drifted.push(format!("shortcut drift at {}", sc.lnk_path.display()));
                    if repair {
                        let args = build_shortcut_args(&app_id, &sc.original_args);
                        let icon = if sc.original_icon.trim().is_empty() {
                            format!("{},0", sc.original_target)
                        } else {
                            sc.original_icon.clone()
                        };
                        let workdir = if sc.original_workdir.trim().is_empty() {
                            Path::new(&sc.original_target)
                                .parent()
                                .map(|p| p.to_string_lossy().into_owned())
                                .unwrap_or_default()
                        } else {
                            sc.original_workdir.clone()
                        };
                        if let Some(parent) = sc.lnk_path.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        update_shortcut_via_powershell(
                            &sc.lnk_path,
                            shim_exe,
                            &args,
                            &workdir,
                            &icon,
                        )?;
                        repaired = true;
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            for sc in &manifest.shortcuts {
                let ok = verify_desktop_shortcut_file(&sc.lnk_path, shim_exe, &app_id);
                if !ok {
                    drifted.push(format!("shortcut drift at {}", sc.lnk_path.display()));
                    if repair {
                        repair_desktop_shortcut_record(app, sc, shim_exe, &app_id)?;
                        repaired = true;
                    }
                }
            }
        }
    }

    if app.is_cli
        && repair
        && let Ok(real_shims_dir) = AppPaths::resolve().map(|p| p.shims_dir())
        && manifest
            .shims
            .iter()
            .any(|s| s.target_path.parent() == Some(real_shims_dir.as_path()))
    {
        ensure_shims_dir_in_user_path(&real_shims_dir)?;
    }

    if repaired {
        let mut updated = manifest;
        updated.bridge_port = bridge_port;
        updated.shim_exe = shim_exe.to_path_buf();
        save_manifest(&app_backup_dir, &updated)?;
    }

    Ok(VerifyReport {
        app_id,
        ok: drifted.is_empty() || repaired,
        drifted_items: drifted,
        repaired,
    })
}

fn config_kind_for(family: AppFamily, path: &Path) -> Option<ConfigBackupKind> {
    if family == AppFamily::JetBrains
        || path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("proxy.settings.xml"))
    {
        return Some(ConfigBackupKind::JetBrainsProxyXml);
    }

    if matches!(
        family,
        AppFamily::Antigravity
            | AppFamily::VsCode
            | AppFamily::Cursor
            | AppFamily::Windsurf
            | AppFamily::Vscodium
            | AppFamily::Custom
    ) && path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
    {
        return Some(ConfigBackupKind::JsonSettings);
    }

    None
}

fn apply_json_settings_setup(
    settings_path: &Path,
    bridge_port: u16,
    app_backup_dir: &Path,
    existing_record: Option<&ConfigBackupRecord>,
) -> Result<ConfigBackupRecord> {
    let existed_before = settings_path.is_file();
    let (mut map, raw_bytes) = if existed_before {
        let bytes = std::fs::read(settings_path)?;
        let raw_str = String::from_utf8(bytes.clone()).map_err(|e| {
            AppManagerError::InvalidInput(format!(
                "settings file `{}` is not valid UTF-8: {e}",
                settings_path.display()
            ))
        })?;
        let map = parse_json_or_jsonc_object(&raw_str)?;
        (map, Some(bytes))
    } else {
        (serde_json::Map::new(), None)
    };

    let (backup_path, backup_sha256, managed_keys) = if let Some(prev) = existing_record {
        (
            prev.backup_path.clone(),
            prev.backup_sha256.clone(),
            prev.managed_json_keys.clone(),
        )
    } else {
        let mut keys = BTreeMap::new();
        keys.insert("http.proxy".to_string(), map.get("http.proxy").cloned());
        keys.insert(
            "http.proxySupport".to_string(),
            map.get("http.proxySupport").cloned(),
        );

        if let Some(bytes) = raw_bytes {
            let bak_name = backup_filename_for(settings_path);
            let bak_path = app_backup_dir.join(bak_name);
            write_atomic_bytes(&bak_path, &bytes)?;
            let sha = file_sha256_hex(&bak_path)?;
            (Some(bak_path), Some(sha), keys)
        } else {
            (None, None, keys)
        }
    };

    map.insert(
        "http.proxy".to_string(),
        serde_json::Value::String(format!("http://127.0.0.1:{bridge_port}")),
    );
    map.insert(
        "http.proxySupport".to_string(),
        serde_json::Value::String("override".to_string()),
    );

    let mut out = serde_json::to_string_pretty(&serde_json::Value::Object(map))?;
    out.push('\n');
    write_atomic_bytes(settings_path, out.as_bytes())?;

    Ok(ConfigBackupRecord {
        target_path: settings_path.to_path_buf(),
        kind: ConfigBackupKind::JsonSettings,
        existed_before,
        backup_path,
        backup_sha256,
        managed_json_keys: managed_keys,
    })
}

fn rollback_json_settings(cfg: &ConfigBackupRecord, report: &mut RollbackReport) -> Result<()> {
    if cfg.target_path.is_file() {
        let raw = std::fs::read_to_string(&cfg.target_path)?;
        if let Ok(mut map) = parse_json_or_jsonc_object(&raw) {
            for (key, prior) in &cfg.managed_json_keys {
                match prior {
                    Some(val) => {
                        map.insert(key.clone(), val.clone());
                    }
                    None => {
                        map.remove(key);
                    }
                }
            }
            if !cfg.existed_before && map.is_empty() {
                std::fs::remove_file(&cfg.target_path)?;
                report.removed_files.push(cfg.target_path.clone());
            } else {
                let mut out = serde_json::to_string_pretty(&serde_json::Value::Object(map))?;
                out.push('\n');
                write_atomic_bytes(&cfg.target_path, out.as_bytes())?;
                report.restored_files.push(cfg.target_path.clone());
            }
            return Ok(());
        }
    }

    // Fallback: if current file is missing or unparseable, restore verified backup bytes.
    rollback_exact_file(
        &cfg.target_path,
        cfg.existed_before,
        cfg.backup_path.as_deref(),
        report,
    )
}

fn apply_jetbrains_xml_setup(
    xml_path: &Path,
    bridge_port: u16,
    app_backup_dir: &Path,
    existing_record: Option<&ConfigBackupRecord>,
) -> Result<ConfigBackupRecord> {
    let existed_before = xml_path.is_file();
    let existing_raw = if existed_before {
        Some(std::fs::read(xml_path)?)
    } else {
        None
    };

    let (backup_path, backup_sha256) = if let Some(prev) = existing_record {
        (prev.backup_path.clone(), prev.backup_sha256.clone())
    } else if let Some(bytes) = &existing_raw {
        let bak_path = app_backup_dir.join(backup_filename_for(xml_path));
        write_atomic_bytes(&bak_path, bytes)?;
        let sha = file_sha256_hex(&bak_path)?;
        (Some(bak_path), Some(sha))
    } else {
        (None, None)
    };

    let updated_xml = match existing_raw {
        Some(bytes) => {
            let text = String::from_utf8(bytes).map_err(|e| {
                AppManagerError::InvalidInput(format!(
                    "JetBrains proxy.settings.xml `{}` is not valid UTF-8: {e}",
                    xml_path.display()
                ))
            })?;
            upsert_jetbrains_proxy_xml(&text, bridge_port)
        }
        None => default_jetbrains_proxy_xml(bridge_port),
    };

    write_atomic_bytes(xml_path, updated_xml.as_bytes())?;

    Ok(ConfigBackupRecord {
        target_path: xml_path.to_path_buf(),
        kind: ConfigBackupKind::JetBrainsProxyXml,
        existed_before,
        backup_path,
        backup_sha256,
        managed_json_keys: BTreeMap::new(),
    })
}

fn default_jetbrains_proxy_xml(port: u16) -> String {
    format!(
        "<application>\n  \
         <component name=\"HttpConfigurable\">\n    \
           <option name=\"USE_HTTP_PROXY\" value=\"true\" />\n    \
           <option name=\"PROXY_HOST\" value=\"127.0.0.1\" />\n    \
           <option name=\"PROXY_PORT\" value=\"{port}\" />\n    \
           <option name=\"PROXY_EXCEPTIONS\" value=\"{PROXY_EXCEPTIONS_VALUE}\" />\n  \
         </component>\n\
         </application>\n"
    )
}

fn upsert_jetbrains_proxy_xml(existing: &str, port: u16) -> String {
    let options = [
        ("USE_HTTP_PROXY", "true".to_string()),
        ("PROXY_HOST", "127.0.0.1".to_string()),
        ("PROXY_PORT", port.to_string()),
        ("PROXY_EXCEPTIONS", PROXY_EXCEPTIONS_VALUE.to_string()),
    ];

    if let Some(comp_start) = find_http_configurable_start(existing)
        && let Some(comp_end_rel) = existing[comp_start..].find("</component>")
    {
        let body_start = existing[comp_start..]
            .find('>')
            .map(|i| comp_start + i + 1)
            .unwrap_or(comp_start);
        let comp_end = comp_start + comp_end_rel;
        let mut body = existing[body_start..comp_end].to_string();
        for (name, val) in &options {
            body = upsert_xml_option(&body, name, val);
        }
        let mut out = String::with_capacity(existing.len() + 128);
        out.push_str(&existing[..body_start]);
        out.push_str(&body);
        out.push_str(&existing[comp_end..]);
        return out;
    }

    if let Some(app_end) = existing.rfind("</application>") {
        let block = format!(
            "  <component name=\"HttpConfigurable\">\n    \
             <option name=\"USE_HTTP_PROXY\" value=\"true\" />\n    \
             <option name=\"PROXY_HOST\" value=\"127.0.0.1\" />\n    \
             <option name=\"PROXY_PORT\" value=\"{port}\" />\n    \
             <option name=\"PROXY_EXCEPTIONS\" value=\"{PROXY_EXCEPTIONS_VALUE}\" />\n  \
             </component>\n"
        );
        let mut out = String::with_capacity(existing.len() + block.len());
        out.push_str(&existing[..app_end]);
        if !existing[..app_end].ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&block);
        out.push_str(&existing[app_end..]);
        return out;
    }

    default_jetbrains_proxy_xml(port)
}

fn find_http_configurable_start(xml: &str) -> Option<usize> {
    xml.find("<component name=\"HttpConfigurable\"")
        .or_else(|| xml.find("<component name='HttpConfigurable'"))
}

fn upsert_xml_option(body: &str, option_name: &str, value: &str) -> String {
    let double_pat = format!("name=\"{option_name}\"");
    let single_pat = format!("name='{option_name}'");
    if let Some(pos) = body.find(&double_pat).or_else(|| body.find(&single_pat))
        && let Some(tag_start) = body[..pos].rfind('<')
        && let Some(tag_end_rel) = body[pos..].find('>')
    {
        let tag_end = pos + tag_end_rel + 1;
        let replacement = format!("<option name=\"{option_name}\" value=\"{value}\" />");
        let mut out = String::with_capacity(body.len() + replacement.len());
        out.push_str(&body[..tag_start]);
        out.push_str(&replacement);
        out.push_str(&body[tag_end..]);
        return out;
    }

    let trimmed_end = body.trim_end_matches([' ', '\t']);
    let mut out = String::from(trimmed_end);
    if !out.ends_with('\n') && !out.is_empty() {
        out.push('\n');
    }
    out.push_str(&format!(
        "    <option name=\"{option_name}\" value=\"{value}\" />\n  "
    ));
    out
}

fn rollback_exact_file(
    target_path: &Path,
    existed_before: bool,
    backup_path: Option<&Path>,
    report: &mut RollbackReport,
) -> Result<()> {
    if existed_before {
        let bak = backup_path.ok_or_else(|| {
            AppManagerError::BackupIntegrity(format!(
                "missing backup path for `{}`",
                target_path.display()
            ))
        })?;
        let bytes = std::fs::read(bak)?;
        write_atomic_bytes(target_path, &bytes)?;
        report.restored_files.push(target_path.to_path_buf());
    } else if target_path.exists() {
        std::fs::remove_file(target_path)?;
        report.removed_files.push(target_path.to_path_buf());
    }
    Ok(())
}

fn backup_filename_for(target: &Path) -> String {
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("config");
    format!("{name}.bak")
}

#[cfg(windows)]
fn cli_shim_filename(app: &AppEntry) -> String {
    match app.family {
        AppFamily::Git => "agent-git.cmd".to_string(),
        AppFamily::Codex => "codex.cmd".to_string(),
        AppFamily::Claude => "claude.cmd".to_string(),
        AppFamily::Gemini => "gemini.cmd".to_string(),
        AppFamily::OpenCode => "opencode.cmd".to_string(),
        AppFamily::Custom => {
            let base = if !app.id.trim().is_empty() {
                app.id.as_str()
            } else {
                app.exe_path
                    .as_ref()
                    .and_then(|p| p.file_stem())
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("custom-cli")
            };
            let clean: String = base
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            format!("{clean}.cmd")
        }
        _ => {
            let base = app
                .exe_path
                .as_ref()
                .and_then(|p| p.file_stem())
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&app.id);
            let clean: String = base
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            format!("{clean}.cmd")
        }
    }
}

#[cfg(windows)]
fn build_cmd_shim_script(shim_exe: &Path, app_id: &str) -> String {
    format!(
        "@echo off\r\n\"{}\" --launch {} -- %*\r\n",
        shim_exe.display(),
        app_id
    )
}

#[cfg(not(windows))]
fn cli_shim_filename(app: &AppEntry) -> String {
    match app.family {
        AppFamily::Git => "agent-git".to_string(),
        AppFamily::Codex => "codex".to_string(),
        AppFamily::Claude => "claude".to_string(),
        AppFamily::Gemini => "gemini".to_string(),
        AppFamily::OpenCode => "opencode".to_string(),
        AppFamily::Custom => {
            let base = if !app.id.trim().is_empty() {
                app.id.as_str()
            } else {
                app.exe_path
                    .as_ref()
                    .and_then(|p| p.file_stem())
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("custom-cli")
            };
            base.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect()
        }
        _ => {
            let base = app
                .exe_path
                .as_ref()
                .and_then(|p| p.file_stem())
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&app.id);
            base.chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                        c
                    } else {
                        '-'
                    }
                })
                .collect()
        }
    }
}

#[cfg(not(windows))]
fn build_cmd_shim_script(shim_exe: &Path, app_id: &str) -> String {
    let escaped_exe = shim_exe.to_string_lossy().replace('\'', "'\\''");
    format!("#!/bin/sh\nexec '{escaped_exe}' --launch {app_id} -- \"$@\"\n")
}

fn load_manifest_if_present(app_backup_dir: &Path) -> Result<Option<BackupManifest>> {
    let path = app_backup_dir.join("manifest.json");
    if !path.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)?;
    let manifest: BackupManifest = serde_json::from_str(&raw).map_err(|e| {
        AppManagerError::BackupIntegrity(format!(
            "corrupt backup manifest `{}`: {e}",
            path.display()
        ))
    })?;
    if manifest.version != MANIFEST_VERSION {
        return Err(AppManagerError::BackupIntegrity(format!(
            "unsupported backup manifest version {}",
            manifest.version
        )));
    }
    Ok(Some(manifest))
}

fn load_manifest_required(app_backup_dir: &Path) -> Result<BackupManifest> {
    load_manifest_if_present(app_backup_dir)?.ok_or_else(|| {
        AppManagerError::BackupIntegrity(format!(
            "no backup manifest found in `{}`",
            app_backup_dir.display()
        ))
    })
}

fn save_manifest(app_backup_dir: &Path, manifest: &BackupManifest) -> Result<()> {
    let json = serde_json::to_vec_pretty(manifest)?;
    write_atomic_bytes(&app_backup_dir.join("manifest.json"), &json)
}

fn verify_manifest_backups(manifest: &BackupManifest) -> Result<()> {
    if let Some(cfg) = &manifest.config_file
        && cfg.existed_before
    {
        verify_backup_entry(cfg.backup_path.as_deref(), cfg.backup_sha256.as_deref())?;
    }
    for shim in &manifest.shims {
        if shim.existed_before {
            verify_backup_entry(shim.backup_path.as_deref(), shim.backup_sha256.as_deref())?;
        }
    }
    for sc in &manifest.shortcuts {
        if sc.existed_before {
            verify_backup_entry(sc.backup_path.as_deref(), sc.backup_sha256.as_deref())?;
        }
    }
    Ok(())
}

fn verify_backup_entry(path: Option<&Path>, expected_sha: Option<&str>) -> Result<()> {
    let bak = path.ok_or_else(|| {
        AppManagerError::BackupIntegrity("backup entry missing backup_path".to_string())
    })?;
    let expected = expected_sha.ok_or_else(|| {
        AppManagerError::BackupIntegrity(format!(
            "backup entry `{}` missing expected SHA-256",
            bak.display()
        ))
    })?;
    if !bak.is_file() {
        return Err(AppManagerError::BackupIntegrity(format!(
            "backup file `{}` is missing",
            bak.display()
        )));
    }
    if !verify_file_sha256(bak, expected)? {
        return Err(AppManagerError::BackupIntegrity(format!(
            "SHA-256 mismatch for backup file `{}`",
            bak.display()
        )));
    }
    Ok(())
}

/// Parses JSON (or VS Code-style JSONC with comments / trailing commas) into a JSON object map.
fn parse_json_or_jsonc_object(raw: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
    let clean_bom = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(clean_bom)
    {
        return Ok(map);
    }

    let stripped = strip_jsonc_comments_and_trailing_commas(clean_bom);
    match serde_json::from_str::<serde_json::Value>(&stripped)? {
        serde_json::Value::Object(map) => Ok(map),
        _ => Err(AppManagerError::InvalidInput(
            "settings.json root must be a JSON object".to_string(),
        )),
    }
}

fn strip_jsonc_comments_and_trailing_commas(input: &str) -> String {
    let input_chars: Vec<char> = input.chars().collect();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < input_chars.len() {
        let ch = input_chars[i];
        if in_string {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            i += 1;
            continue;
        }

        if ch == '/' && i + 1 < input_chars.len() {
            let next = input_chars[i + 1];
            if next == '/' {
                i += 2;
                while i < input_chars.len() && input_chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if next == '*' {
                i += 2;
                while i + 1 < input_chars.len()
                    && !(input_chars[i] == '*' && input_chars[i + 1] == '/')
                {
                    i += 1;
                }
                i = (i + 2).min(input_chars.len());
                continue;
            }
        }

        no_comments.push(ch);
        i += 1;
    }

    // Strip trailing commas before `}` or `]`
    let chars: Vec<char> = no_comments.chars().collect();
    let mut out = String::with_capacity(no_comments.len());
    in_string = false;
    escaped = false;
    for idx in 0..chars.len() {
        let ch = chars[idx];
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }
        if ch == ',' {
            let mut lookahead = idx + 1;
            while lookahead < chars.len() && chars[lookahead].is_whitespace() {
                lookahead += 1;
            }
            if lookahead < chars.len() && (chars[lookahead] == '}' || chars[lookahead] == ']') {
                continue;
            }
        }
        out.push(ch);
    }

    out
}

#[cfg(windows)]
fn user_writable_shortcut_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        let desktop = PathBuf::from(profile).join("Desktop");
        if desktop.is_dir() {
            dirs.push(desktop);
        }
    }
    if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
        let start_programs = PathBuf::from(appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs");
        if start_programs.is_dir() {
            dirs.push(start_programs);
        }
    }
    dirs
}

#[cfg(not(windows))]
fn user_writable_shortcut_dirs() -> Vec<PathBuf> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local").join("share"))
        });
    match base {
        Some(dir) => vec![dir.join("applications")],
        None => Vec::new(),
    }
}

#[cfg(windows)]
fn collect_lnk_files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in dirs {
        collect_lnk_recursive(dir, 0, 4, &mut out);
    }
    out
}

#[cfg(windows)]
fn collect_lnk_recursive(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() || depth > max_depth {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_lnk_recursive(&path, depth + 1, max_depth, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
        {
            out.push(path);
        }
    }
}

#[cfg(windows)]
#[derive(Debug, Deserialize)]
struct ShortcutInfo {
    lnk_path: PathBuf,
    target_path: PathBuf,
    arguments: String,
    working_directory: String,
    icon_location: String,
}

/// Returns `true` if a Windows shortcut `IconLocation` string has no explicit icon path
/// (e.g. `""`, `"   "`, `",0"`, `" ,0"`, or `","`).
pub fn is_unset_shortcut_icon(icon: &str) -> bool {
    let trimmed = icon.trim();
    if trimmed.is_empty() {
        return true;
    }
    match trimmed.split_once(',') {
        Some((path_part, _)) => path_part.trim().is_empty(),
        None => false,
    }
}

#[cfg(windows)]
fn is_non_empty_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

#[cfg(windows)]
fn find_first_exe_in_dir(dir: &Path) -> Option<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                && is_non_empty_file(p)
        })
        .collect();
    entries.sort();
    entries.into_iter().next()
}

#[cfg(windows)]
fn resolve_msix_icon_exe_in_location(install_location: &Path, alias_name: &str) -> Option<PathBuf> {
    if !install_location.is_dir() {
        return None;
    }
    let manifest_path = install_location.join("AppxManifest.xml");
    if let Ok(xml) = std::fs::read_to_string(&manifest_path) {
        let meta = crate::scanner::parse_appx_manifest_metadata(&xml);
        if let Some(rel_exe) = meta.executable {
            let candidate = install_location.join(rel_exe.trim_start_matches(['/', '\\']));
            if is_non_empty_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    let direct = install_location.join(alias_name);
    if is_non_empty_file(&direct) {
        return Some(direct);
    }

    let app_dir = install_location.join("app");
    if app_dir.is_dir() {
        let app_match = app_dir.join(alias_name);
        if is_non_empty_file(&app_match) {
            return Some(app_match);
        }
        if let Some(first_exe) = find_first_exe_in_dir(&app_dir) {
            return Some(first_exe);
        }
    }

    find_first_exe_in_dir(install_location)
}

#[cfg(windows)]
fn resolve_msix_icon_exe(alias_exe: &Path) -> Option<PathBuf> {
    let alias_name = alias_exe.file_name()?.to_str()?.trim();
    if alias_name.is_empty() {
        return None;
    }
    let alias_stem = alias_exe
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(alias_name)
        .trim();
    let parent_pfn = alias_exe
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .filter(|n| !n.eq_ignore_ascii_case("WindowsApps") && n.contains('_'))
        .unwrap_or("");

    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$aliasName = $env:AGENT_AI_ALIAS_NAME
$aliasStem = $env:AGENT_AI_ALIAS_STEM
$pfn = $env:AGENT_AI_ALIAS_PFN
$locations = @()
if ($pfn) {
    $pkg = Get-AppxPackage | Where-Object { $_.PackageFamilyName -ieq $pfn } | Select-Object -First 1
    if ($pkg -and $pkg.InstallLocation) {
        $locations += [string]$pkg.InstallLocation
    }
}
if ($locations.Count -eq 0 -and $aliasName) {
    $pkgs = Get-AppxPackage | Where-Object { $_.InstallLocation }
    foreach ($pkg in $pkgs) {
        $manifest = Join-Path $pkg.InstallLocation 'AppxManifest.xml'
        if ((Test-Path -LiteralPath $manifest) -and (Select-String -LiteralPath $manifest -SimpleMatch $aliasName -Quiet)) {
            $locations += [string]$pkg.InstallLocation
        }
    }
}
if ($locations.Count -eq 0 -and $aliasStem) {
    $pkg = Get-AppxPackage | Where-Object { $_.InstallLocation -and $_.Name -like "*$aliasStem*" } | Select-Object -First 1
    if ($pkg -and $pkg.InstallLocation) {
        $locations += [string]$pkg.InstallLocation
    }
}
$locations -join "`n"
"#;

    let stdout = run_powershell_with_env(
        script,
        &[
            ("AGENT_AI_ALIAS_NAME", alias_name),
            ("AGENT_AI_ALIAS_STEM", alias_stem),
            ("AGENT_AI_ALIAS_PFN", parent_pfn),
        ],
    )
    .ok()?;

    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(real_exe) = resolve_msix_icon_exe_in_location(Path::new(trimmed), alias_name) {
            return Some(real_exe);
        }
    }
    None
}

#[cfg(windows)]
fn apply_shortcut_setup(
    app_id: &str,
    target_exe: &Path,
    shim_exe: &Path,
    shortcut_dirs: &[PathBuf],
    app_backup_dir: &Path,
    existing_shortcuts: &[ShortcutBackupRecord],
) -> Result<Vec<ShortcutBackupRecord>> {
    let lnk_files = collect_lnk_files(shortcut_dirs);
    if lnk_files.is_empty() {
        return Ok(Vec::new());
    }

    let inspected = inspect_shortcuts_via_powershell(&lnk_files)?;
    let shortcuts_backup_dir = app_backup_dir.join("shortcuts");
    let mut updated_records = Vec::new();

    for info in inspected {
        let points_to_target = paths_equal_ignore_case(&info.target_path, target_exe);
        let already_shimmed = paths_equal_ignore_case(&info.target_path, shim_exe)
            && args_contain_launch_id(&info.arguments, app_id);
        if !points_to_target && !already_shimmed {
            continue;
        }

        let record = if let Some(prev) = existing_shortcuts
            .iter()
            .find(|s| s.lnk_path == info.lnk_path)
        {
            prev.clone()
        } else {
            std::fs::create_dir_all(&shortcuts_backup_dir)?;
            let stem = info
                .lnk_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("shortcut.lnk");
            let path_hash = shortcut_path_hash8(&info.lnk_path);
            let bak_path = shortcuts_backup_dir.join(format!("{path_hash}-{stem}.bak"));
            let bytes = std::fs::read(&info.lnk_path)?;
            write_atomic_bytes(&bak_path, &bytes)?;
            let sha = file_sha256_hex(&bak_path)?;
            ShortcutBackupRecord {
                lnk_path: info.lnk_path.clone(),
                existed_before: true,
                backup_path: Some(bak_path),
                backup_sha256: Some(sha),
                original_target: info.target_path.to_string_lossy().into_owned(),
                original_args: info.arguments.clone(),
                original_workdir: info.working_directory.clone(),
                original_icon: info.icon_location.clone(),
            }
        };

        let new_args = build_shortcut_args(app_id, &record.original_args);
        let workdir = if record.original_workdir.trim().is_empty() {
            target_exe
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        } else {
            record.original_workdir.clone()
        };
        let icon = if is_unset_shortcut_icon(&record.original_icon) {
            format!("{},0", target_exe.display())
        } else {
            record.original_icon.clone()
        };

        update_shortcut_via_powershell(&record.lnk_path, shim_exe, &new_args, &workdir, &icon)?;
        updated_records.push(record);
    }

    Ok(updated_records)
}

#[cfg(not(windows))]
fn apply_shortcut_setup(
    app_id: &str,
    target_exe: &Path,
    shim_exe: &Path,
    shortcut_dirs: &[PathBuf],
    app_backup_dir: &Path,
    existing_shortcuts: &[ShortcutBackupRecord],
) -> Result<Vec<ShortcutBackupRecord>> {
    apply_desktop_shortcut_setup(
        app_id,
        target_exe,
        shim_exe,
        shortcut_dirs,
        app_backup_dir,
        existing_shortcuts,
    )
}

fn sanitize_shortcut_name(display_name: &str, fallback_id: &str) -> String {
    let cleaned: String = display_name
        .chars()
        .filter(|&c| {
            !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') && !c.is_control()
        })
        .collect();
    let trimmed = cleaned.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        fallback_id.to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(windows)]
fn preferred_launcher_shortcut_dir(shortcut_dirs: &[PathBuf]) -> Option<&Path> {
    shortcut_dirs
        .iter()
        .find(|d| {
            d.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("Programs"))
        })
        .or_else(|| shortcut_dirs.first())
        .map(PathBuf::as_path)
}

#[cfg(windows)]
fn create_launcher_shortcut(
    app: &AppEntry,
    app_id: &str,
    target_exe: &Path,
    shim_exe: &Path,
    shortcut_dirs: &[PathBuf],
    app_backup_dir: &Path,
    existing_shortcuts: &[ShortcutBackupRecord],
) -> Result<Option<ShortcutBackupRecord>> {
    let Some(dir) = preferred_launcher_shortcut_dir(shortcut_dirs) else {
        return Ok(None);
    };
    let name = sanitize_shortcut_name(&app.display_name, app_id);
    let lnk_path = dir.join(format!("{name} (AgentAIProxy).lnk"));

    let record = if let Some(prev) = existing_shortcuts.iter().find(|s| s.lnk_path == lnk_path) {
        prev.clone()
    } else {
        let (existed_before, backup_path, backup_sha256) = if lnk_path.is_file() {
            let shortcuts_backup_dir = app_backup_dir.join("shortcuts");
            std::fs::create_dir_all(&shortcuts_backup_dir)?;
            let stem = lnk_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("shortcut.lnk");
            let bak_path = shortcuts_backup_dir.join(format!("launcher-{stem}.bak"));
            let bytes = std::fs::read(&lnk_path)?;
            write_atomic_bytes(&bak_path, &bytes)?;
            let sha = file_sha256_hex(&bak_path)?;
            (true, Some(bak_path), Some(sha))
        } else {
            (false, None, None)
        };
        let workdir = target_exe
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let is_zero_byte_alias = std::fs::metadata(target_exe)
            .map(|m| m.len() == 0)
            .unwrap_or(false);
        let icon = if is_zero_byte_alias {
            if let Some(real_exe) = resolve_msix_icon_exe(target_exe) {
                format!("{},0", real_exe.display())
            } else {
                format!("{},0", shim_exe.display())
            }
        } else {
            format!("{},0", target_exe.display())
        };
        ShortcutBackupRecord {
            lnk_path: lnk_path.clone(),
            existed_before,
            backup_path,
            backup_sha256,
            original_target: target_exe.to_string_lossy().into_owned(),
            original_args: String::new(),
            original_workdir: workdir,
            original_icon: icon,
        }
    };

    let new_args = build_shortcut_args(app_id, &record.original_args);
    if let Some(parent) = record.lnk_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    update_shortcut_via_powershell(
        &record.lnk_path,
        shim_exe,
        &new_args,
        &record.original_workdir,
        &record.original_icon,
    )?;

    Ok(Some(record))
}

#[cfg(not(windows))]
fn create_launcher_shortcut(
    app: &AppEntry,
    app_id: &str,
    target_exe: &Path,
    shim_exe: &Path,
    shortcut_dirs: &[PathBuf],
    app_backup_dir: &Path,
    existing_shortcuts: &[ShortcutBackupRecord],
) -> Result<Option<ShortcutBackupRecord>> {
    create_desktop_launcher_shortcut(
        app,
        app_id,
        target_exe,
        shim_exe,
        shortcut_dirs,
        app_backup_dir,
        existing_shortcuts,
    )
}

#[cfg(any(not(windows), test))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DesktopEntryMeta {
    name: Option<String>,
    exec: Option<String>,
    icon: Option<String>,
    path: Option<String>,
    categories: Option<String>,
    startup_wm_class: Option<String>,
}

#[cfg(any(not(windows), test))]
fn parse_desktop_entry(content: &str) -> Option<DesktopEntryMeta> {
    let mut in_main_section = false;
    let mut saw_main = false;
    let mut meta = DesktopEntryMeta::default();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_main_section = line == "[Desktop Entry]";
            if in_main_section {
                saw_main = true;
            }
            continue;
        }
        if !in_main_section {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "Name" if meta.name.is_none() => meta.name = Some(val.to_string()),
            "Exec" if meta.exec.is_none() => meta.exec = Some(val.to_string()),
            "Icon" if meta.icon.is_none() => meta.icon = Some(val.to_string()),
            "Path" if meta.path.is_none() => meta.path = Some(val.to_string()),
            "Categories" if meta.categories.is_none() => meta.categories = Some(val.to_string()),
            "StartupWMClass" if meta.startup_wm_class.is_none() => {
                meta.startup_wm_class = Some(val.to_string())
            }
            _ => {}
        }
    }

    saw_main.then_some(meta)
}

#[cfg(any(not(windows), test))]
fn split_desktop_exec(exec_line: &str) -> Option<(String, String)> {
    let trimmed = exec_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes[0] == b'"' || bytes[0] == b'\'' {
        let quote = bytes[0];
        let mut out = String::new();
        let mut escaped = false;
        let mut end_idx = None;
        for (i, ch) in trimmed[1..].char_indices() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' && quote == b'"' {
                escaped = true;
            } else if ch as u32 == u32::from(quote) {
                end_idx = Some(1 + i + ch.len_utf8());
                break;
            } else {
                out.push(ch);
            }
        }
        let rest = end_idx
            .map(|idx| trimmed[idx..].trim().to_string())
            .unwrap_or_default();
        if out.is_empty() {
            None
        } else {
            Some((out, rest))
        }
    } else {
        match trimmed.find(char::is_whitespace) {
            Some(idx) => Some((
                trimmed[..idx].to_string(),
                trimmed[idx..].trim().to_string(),
            )),
            None => Some((trimmed.to_string(), String::new())),
        }
    }
}

#[cfg(any(not(windows), test))]
fn format_desktop_exec_token(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if raw
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | '`'))
    {
        let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        raw.into_owned()
    }
}

#[cfg(any(not(windows), test))]
fn build_desktop_exec_line(shim_exe: &Path, app_id: &str, original_args: &str) -> String {
    let shim_tok = format_desktop_exec_token(shim_exe);
    let args = build_shortcut_args(app_id, original_args);
    format!("{shim_tok} {args}")
}

#[cfg(any(not(windows), test))]
fn rewrite_desktop_entry_exec(content: &str, new_exec: &str) -> String {
    let mut out = Vec::new();
    let mut in_main = false;
    let mut replaced = false;
    let mut inserted_after_header = false;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_main && !replaced && !inserted_after_header {
                out.push(format!("Exec={new_exec}"));
                inserted_after_header = true;
            }
            in_main = trimmed == "[Desktop Entry]";
            out.push(line.to_string());
            continue;
        }
        if in_main
            && !replaced
            && let Some((key, _)) = trimmed.split_once('=')
            && key.trim() == "Exec"
        {
            out.push(format!("Exec={new_exec}"));
            replaced = true;
            continue;
        }
        out.push(line.to_string());
    }

    if in_main && !replaced && !inserted_after_header {
        out.push(format!("Exec={new_exec}"));
    }

    let mut rendered = out.join("\n");
    rendered.push('\n');
    rendered
}

#[cfg(any(not(windows), test))]
fn desktop_exec_matches_target(exec_bin: &str, target_exe: &Path) -> bool {
    let bin_path = Path::new(exec_bin);
    if paths_equal_ignore_case(bin_path, target_exe) {
        return true;
    }
    // Match bare command names in `.desktop` (e.g. `Exec=cursor %F` vs `/usr/bin/cursor`)
    if !exec_bin.contains('/') && !exec_bin.contains('\\') {
        return target_exe
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(exec_bin));
    }
    false
}

#[cfg(any(not(windows), test))]
fn collect_desktop_files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("desktop"))
            {
                out.push(path);
            }
        }
    }
    out.sort();
    out
}

#[cfg(not(windows))]
fn readonly_system_desktop_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
    ];
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        dirs.push(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("flatpak")
                .join("exports")
                .join("share")
                .join("applications"),
        );
    }
    dirs
}

#[cfg(any(not(windows), test))]
fn find_readonly_system_desktop_meta(
    target_exe: &Path,
    search_dirs: &[PathBuf],
) -> Option<DesktopEntryMeta> {
    for path in collect_desktop_files(search_dirs) {
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Some(meta) = parse_desktop_entry(&raw) else {
            continue;
        };
        let Some(ref exec_line) = meta.exec else {
            continue;
        };
        let Some((bin, _)) = split_desktop_exec(exec_line) else {
            continue;
        };
        if desktop_exec_matches_target(&bin, target_exe) {
            return Some(meta);
        }
    }
    None
}

#[cfg(any(not(windows), test))]
fn render_launcher_desktop_entry(
    display_name: &str,
    exec_line: &str,
    icon: &str,
    workdir: &str,
    categories: Option<&str>,
    startup_wm_class: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str("[Desktop Entry]\n");
    out.push_str("Type=Application\n");
    out.push_str(&format!("Name={display_name} (AgentAIProxy)\n"));
    out.push_str(&format!("Exec={exec_line}\n"));
    if !icon.trim().is_empty() {
        out.push_str(&format!("Icon={}\n", icon.trim()));
    }
    if !workdir.trim().is_empty() {
        out.push_str(&format!("Path={}\n", workdir.trim()));
    }
    out.push_str("Terminal=false\n");
    out.push_str(&format!(
        "Categories={}\n",
        categories
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Development;Utility;")
    ));
    if let Some(wm) = startup_wm_class.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!("StartupWMClass={wm}\n"));
    }
    out
}

#[cfg(any(not(windows), test))]
fn apply_desktop_shortcut_setup(
    app_id: &str,
    target_exe: &Path,
    shim_exe: &Path,
    shortcut_dirs: &[PathBuf],
    app_backup_dir: &Path,
    existing_shortcuts: &[ShortcutBackupRecord],
) -> Result<Vec<ShortcutBackupRecord>> {
    let desktop_files = collect_desktop_files(shortcut_dirs);
    if desktop_files.is_empty() {
        return Ok(Vec::new());
    }

    let shortcuts_backup_dir = app_backup_dir.join("shortcuts");
    let mut updated_records = Vec::new();

    for desktop_path in desktop_files {
        let Ok(raw) = std::fs::read_to_string(&desktop_path) else {
            continue;
        };
        let Some(meta) = parse_desktop_entry(&raw) else {
            continue;
        };
        let Some(ref exec_line) = meta.exec else {
            continue;
        };
        let Some((bin, args)) = split_desktop_exec(exec_line) else {
            continue;
        };

        let points_to_target = desktop_exec_matches_target(&bin, target_exe);
        let already_shimmed = paths_equal_ignore_case(Path::new(&bin), shim_exe)
            && args_contain_launch_id(&args, app_id);
        if !points_to_target && !already_shimmed {
            continue;
        }

        let record = if let Some(prev) = existing_shortcuts
            .iter()
            .find(|s| s.lnk_path == desktop_path)
        {
            prev.clone()
        } else {
            std::fs::create_dir_all(&shortcuts_backup_dir)?;
            let stem = desktop_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("app.desktop");
            let path_hash = shortcut_path_hash8(&desktop_path);
            let bak_path = shortcuts_backup_dir.join(format!("{path_hash}-{stem}.bak"));
            let bytes = std::fs::read(&desktop_path)?;
            write_atomic_bytes(&bak_path, &bytes)?;
            let sha = file_sha256_hex(&bak_path)?;
            ShortcutBackupRecord {
                lnk_path: desktop_path.clone(),
                existed_before: true,
                backup_path: Some(bak_path),
                backup_sha256: Some(sha),
                original_target: bin,
                original_args: args,
                original_workdir: meta.path.unwrap_or_default(),
                original_icon: meta.icon.unwrap_or_default(),
            }
        };

        let new_exec = build_desktop_exec_line(shim_exe, app_id, &record.original_args);
        let rewritten = rewrite_desktop_entry_exec(&raw, &new_exec);
        write_atomic_bytes(&record.lnk_path, rewritten.as_bytes())?;
        updated_records.push(record);
    }

    Ok(updated_records)
}

#[cfg(not(windows))]
fn create_desktop_launcher_shortcut(
    app: &AppEntry,
    app_id: &str,
    target_exe: &Path,
    shim_exe: &Path,
    shortcut_dirs: &[PathBuf],
    app_backup_dir: &Path,
    existing_shortcuts: &[ShortcutBackupRecord],
) -> Result<Option<ShortcutBackupRecord>> {
    create_desktop_launcher_shortcut_with_system_dirs(
        app,
        app_id,
        target_exe,
        shim_exe,
        shortcut_dirs,
        &readonly_system_desktop_dirs(),
        app_backup_dir,
        existing_shortcuts,
    )
}

#[cfg(any(not(windows), test))]
#[allow(clippy::too_many_arguments)]
fn create_desktop_launcher_shortcut_with_system_dirs(
    app: &AppEntry,
    app_id: &str,
    target_exe: &Path,
    shim_exe: &Path,
    shortcut_dirs: &[PathBuf],
    system_desktop_dirs: &[PathBuf],
    app_backup_dir: &Path,
    existing_shortcuts: &[ShortcutBackupRecord],
) -> Result<Option<ShortcutBackupRecord>> {
    let Some(dir) = shortcut_dirs.first() else {
        return Ok(None);
    };
    let desktop_path = dir.join(format!("{app_id}-agentaiproxy.desktop"));

    let sys_meta = find_readonly_system_desktop_meta(target_exe, system_desktop_dirs);
    let record = if let Some(prev) = existing_shortcuts
        .iter()
        .find(|s| s.lnk_path == desktop_path)
    {
        prev.clone()
    } else {
        let (existed_before, backup_path, backup_sha256) = if desktop_path.is_file() {
            let shortcuts_backup_dir = app_backup_dir.join("shortcuts");
            std::fs::create_dir_all(&shortcuts_backup_dir)?;
            let stem = desktop_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("launcher.desktop");
            let bak_path = shortcuts_backup_dir.join(format!("launcher-{stem}.bak"));
            let bytes = std::fs::read(&desktop_path)?;
            write_atomic_bytes(&bak_path, &bytes)?;
            let sha = file_sha256_hex(&bak_path)?;
            (true, Some(bak_path), Some(sha))
        } else {
            (false, None, None)
        };
        let workdir = sys_meta
            .as_ref()
            .and_then(|m| m.path.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                target_exe
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
            })
            .unwrap_or_default();
        let icon = sys_meta
            .as_ref()
            .and_then(|m| m.icon.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| app_id.to_string());
        let orig_args = sys_meta
            .as_ref()
            .and_then(|m| m.exec.as_deref())
            .and_then(split_desktop_exec)
            .map(|(_, args)| args)
            .unwrap_or_default();
        ShortcutBackupRecord {
            lnk_path: desktop_path.clone(),
            existed_before,
            backup_path,
            backup_sha256,
            original_target: target_exe.to_string_lossy().into_owned(),
            original_args: orig_args,
            original_workdir: workdir,
            original_icon: icon,
        }
    };

    let display_name = sanitize_shortcut_name(&app.display_name, app_id);
    let exec_line = build_desktop_exec_line(shim_exe, app_id, &record.original_args);
    let rendered = render_launcher_desktop_entry(
        &display_name,
        &exec_line,
        &record.original_icon,
        &record.original_workdir,
        sys_meta.as_ref().and_then(|m| m.categories.as_deref()),
        sys_meta
            .as_ref()
            .and_then(|m| m.startup_wm_class.as_deref()),
    );
    write_atomic_bytes(&record.lnk_path, rendered.as_bytes())?;
    Ok(Some(record))
}

#[cfg(any(not(windows), test))]
fn verify_desktop_shortcut_file(desktop_path: &Path, shim_exe: &Path, app_id: &str) -> bool {
    let Ok(raw) = std::fs::read_to_string(desktop_path) else {
        return false;
    };
    let Some(meta) = parse_desktop_entry(&raw) else {
        return false;
    };
    let Some(ref exec_line) = meta.exec else {
        return false;
    };
    let Some((bin, args)) = split_desktop_exec(exec_line) else {
        return false;
    };
    paths_equal_ignore_case(Path::new(&bin), shim_exe) && args_contain_launch_id(&args, app_id)
}

#[cfg(any(not(windows), test))]
fn repair_desktop_shortcut_record(
    app: &AppEntry,
    sc: &ShortcutBackupRecord,
    shim_exe: &Path,
    app_id: &str,
) -> Result<()> {
    let new_exec = build_desktop_exec_line(shim_exe, app_id, &sc.original_args);
    if sc.lnk_path.is_file()
        && let Ok(raw) = std::fs::read_to_string(&sc.lnk_path)
        && parse_desktop_entry(&raw).is_some()
    {
        let rewritten = rewrite_desktop_entry_exec(&raw, &new_exec);
        return write_atomic_bytes(&sc.lnk_path, rewritten.as_bytes());
    }
    if sc.existed_before
        && let Some(ref bak) = sc.backup_path
        && let Ok(raw) = std::fs::read_to_string(bak)
        && parse_desktop_entry(&raw).is_some()
    {
        let rewritten = rewrite_desktop_entry_exec(&raw, &new_exec);
        return write_atomic_bytes(&sc.lnk_path, rewritten.as_bytes());
    }
    let display_name = sanitize_shortcut_name(&app.display_name, app_id);
    let rendered = render_launcher_desktop_entry(
        &display_name,
        &new_exec,
        &sc.original_icon,
        &sc.original_workdir,
        None,
        None,
    );
    write_atomic_bytes(&sc.lnk_path, rendered.as_bytes())
}

fn build_shortcut_args(app_id: &str, original_args: &str) -> String {
    let trimmed = original_args.trim();
    if trimmed.is_empty() {
        format!("--launch {app_id}")
    } else {
        format!("--launch {app_id} -- {trimmed}")
    }
}

fn paths_equal_ignore_case(a: &Path, b: &Path) -> bool {
    if a.to_string_lossy()
        .eq_ignore_ascii_case(&b.to_string_lossy())
    {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca
            .to_string_lossy()
            .eq_ignore_ascii_case(&cb.to_string_lossy()),
        _ => false,
    }
}

#[cfg(windows)]
fn explicit_powershell_exe() -> PathBuf {
    let sys_root = std::env::var_os("SystemRoot")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    sys_root
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

#[cfg(windows)]
fn inspect_shortcuts_via_powershell(lnk_paths: &[PathBuf]) -> Result<Vec<ShortcutInfo>> {
    if lnk_paths.is_empty() {
        return Ok(Vec::new());
    }
    let joined = lnk_paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\n");

    let script = r#"
$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject WScript.Shell
$paths = ($env:AGENT_AI_LNK_PATHS -split "`r?`n") | Where-Object { $_.Trim() -ne '' }
$items = @()
foreach ($p in $paths) {
    if (Test-Path -LiteralPath $p) {
        $sc = $shell.CreateShortcut($p)
        $items += [PSCustomObject]@{
            lnk_path = $p
            target_path = [string]$sc.TargetPath
            arguments = [string]$sc.Arguments
            working_directory = [string]$sc.WorkingDirectory
            icon_location = [string]$sc.IconLocation
        }
    }
}
$items | ConvertTo-Json -Depth 3 -Compress
"#;

    let stdout = run_powershell_with_env(script, &[("AGENT_AI_LNK_PATHS", &joined)])?;
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<ShortcutInfo>>(trimmed)
            .map_err(|e| AppManagerError::Process(format!("failed to parse shortcut JSON: {e}")))
    } else {
        let single: ShortcutInfo = serde_json::from_str(trimmed)
            .map_err(|e| AppManagerError::Process(format!("failed to parse shortcut JSON: {e}")))?;
        Ok(vec![single])
    }
}

#[cfg(windows)]
fn update_shortcut_via_powershell(
    lnk_path: &Path,
    target_path: &Path,
    arguments: &str,
    working_directory: &str,
    icon_location: &str,
) -> Result<()> {
    let script = r#"
$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject WScript.Shell
$sc = $shell.CreateShortcut($env:AGENT_AI_LNK_PATH)
$sc.TargetPath = $env:AGENT_AI_LNK_TARGET
$sc.Arguments = $env:AGENT_AI_LNK_ARGS
if ($env:AGENT_AI_LNK_WORKDIR) {
    $sc.WorkingDirectory = $env:AGENT_AI_LNK_WORKDIR
}
if ($env:AGENT_AI_LNK_ICON) {
    $sc.IconLocation = $env:AGENT_AI_LNK_ICON
}
$sc.Save()
"#;

    let lnk_str = lnk_path.to_string_lossy();
    let target_str = target_path.to_string_lossy();
    let _ = run_powershell_with_env(
        script,
        &[
            ("AGENT_AI_LNK_PATH", &lnk_str),
            ("AGENT_AI_LNK_TARGET", &target_str),
            ("AGENT_AI_LNK_ARGS", arguments),
            ("AGENT_AI_LNK_WORKDIR", working_directory),
            ("AGENT_AI_LNK_ICON", icon_location),
        ],
    )?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn run_powershell_with_env(script: &str, envs: &[(&str, &str)]) -> Result<String> {
    const UTF8_PRELUDE: &str = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [Console]::InputEncoding = [System.Text.Encoding]::UTF8;";
    let full_script = format!("{UTF8_PRELUDE}\n{script}");
    let ps_exe = explicit_powershell_exe();
    let mut cmd = Command::new(&ps_exe);
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        &full_script,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .creation_flags(CREATE_NO_WINDOW);

    for (k, v) in envs {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| {
        AppManagerError::Process(format!("failed to spawn `{}`: {e}", ps_exe.display()))
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = std::io::Read::read_to_end(&mut s, &mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = std::io::Read::read_to_end(&mut s, &mut buf);
        }
        buf
    });

    let deadline = Instant::now() + PS_TIMEOUT;
    let status = loop {
        match child.try_wait()? {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(AppManagerError::Process(
                    "PowerShell shortcut operation timed out".to_string(),
                ));
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        return Err(AppManagerError::Process(format!(
            "PowerShell exited with {status}: {}",
            stderr.trim()
        )));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

fn args_contain_launch_id(arguments: &str, app_id: &str) -> bool {
    let bytes = arguments.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = arguments[start..].find("--launch") {
        let idx = start + rel;
        let before_ok = idx == 0 || bytes[idx - 1].is_ascii_whitespace();
        let after_flag = idx + "--launch".len();
        if before_ok {
            let ws_count = bytes[after_flag..]
                .iter()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
            if ws_count > 0 {
                let rest = &arguments[after_flag + ws_count..];
                if let Some(after_quote) = rest.strip_prefix('"') {
                    if let Some(tail) = after_quote.strip_prefix(app_id)
                        && let Some(after_close) = tail.strip_prefix('"')
                        && after_close
                            .as_bytes()
                            .first()
                            .is_none_or(|b| b.is_ascii_whitespace())
                    {
                        return true;
                    }
                } else if let Some(tail) = rest.strip_prefix(app_id)
                    && tail
                        .as_bytes()
                        .first()
                        .is_none_or(|b| b.is_ascii_whitespace())
                {
                    return true;
                }
            }
        }
        start = after_flag;
    }
    false
}

fn shortcut_path_hash8(path: &Path) -> String {
    use sha2::{Digest, Sha256};

    let normalized = path.to_string_lossy().to_lowercase();
    let digest = Sha256::digest(normalized.as_bytes());
    format!(
        "{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

fn normalize_path_segment(raw: &str) -> String {
    raw.trim().trim_end_matches(['\\', '/']).to_lowercase()
}

/// Prepends `dir` cleanly to a Windows `PATH` list, deduplicating any existing case-insensitive occurrences.
pub fn prepend_dir_to_path_value(current: &str, dir: &Path) -> String {
    let dir_str = dir.to_string_lossy();
    let dir_trimmed = dir_str.trim().trim_end_matches(['\\', '/']);
    let norm_target = normalize_path_segment(dir_trimmed);
    let mut entries = Vec::new();
    if !dir_trimmed.is_empty() {
        entries.push(dir_trimmed.to_string());
    }
    for part in current.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() || normalize_path_segment(trimmed) == norm_target {
            continue;
        }
        entries.push(trimmed.to_string());
    }
    entries.join(";")
}

/// Removes any case-insensitive occurrences of `dir` from a Windows `PATH` list.
pub fn remove_dir_from_path_value(current: &str, dir: &Path) -> String {
    let norm_target = normalize_path_segment(&dir.to_string_lossy());
    current
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && normalize_path_segment(part) != norm_target)
        .collect::<Vec<_>>()
        .join(";")
}

fn ensure_shims_dir_in_user_path(shims_dir: &Path) -> Result<()> {
    crate::windows_pac::update_user_path(shims_dir, true)?;
    Ok(())
}

fn remove_shims_dir_from_user_path_if_empty(shims_dir: &Path) -> Result<()> {
    let has_remaining_shims = std::fs::read_dir(shims_dir).is_ok_and(|rd| {
        rd.flatten().any(|entry| {
            let path = entry.path();
            if !path.is_file() {
                return false;
            }
            #[cfg(windows)]
            {
                path.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| {
                        ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat")
                    })
            }
            #[cfg(not(windows))]
            {
                // Linux CLI shims are extensionless POSIX scripts (`claude`, `codex`, `gemini`, ...).
                path.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.'))
            }
        })
    });
    if has_remaining_shims {
        return Ok(());
    }
    crate::windows_pac::update_user_path(shims_dir, false)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::{AppEntry, AppFamily};

    use super::{args_contain_launch_id, cli_shim_filename, normalize_path_segment};

    #[test]
    fn args_contain_launch_id_enforces_token_boundaries() {
        assert!(args_contain_launch_id("--launch cursor", "cursor"));
        assert!(args_contain_launch_id(
            r#"--launch "cursor" --existing-arg"#,
            "cursor"
        ));
        assert!(
            !args_contain_launch_id("--launch cursor-nightly", "cursor"),
            "prefix match must NOT match a different app id"
        );
        assert!(
            !args_contain_launch_id(r#"--launch "cursor-nightly""#, "cursor"),
            "quoted prefix match must NOT match a different app id"
        );
    }

    #[test]
    fn cli_shim_filename_avoids_custom_app_collisions() {
        let a = AppEntry {
            id: "custom-codex-a".to_string(),
            display_name: "Tool".to_string(),
            family: AppFamily::Custom,
            exe_path: Some(PathBuf::from(r"C:\Tools\A\my-cli.exe")),
            config_path: None,
            is_cli: true,
            is_msix: false,
            installed: true,
            configured: false,
            custom: true,
            chromium_flag_only: false,
            icon_data_url: None,
        };
        let b = AppEntry {
            id: "custom-codex-b".to_string(),
            ..a.clone()
        };
        assert_ne!(cli_shim_filename(&a), cli_shim_filename(&b));
        #[cfg(windows)]
        assert!(cli_shim_filename(&a).ends_with(".cmd"));
        #[cfg(not(windows))]
        assert!(!cli_shim_filename(&a).is_empty());
    }

    #[test]
    fn normalize_path_segment_handles_unicode_case_and_trailing_slashes() {
        assert_eq!(
            normalize_path_segment(r"C:\Пользователи\User\Shims\"),
            normalize_path_segment(r"c:\пользователи\user\shims")
        );
    }

    #[test]
    fn linux_desktop_shortcut_setup_verify_repair_and_rollback_preserves_icon() {
        let tmp = tempfile::tempdir().unwrap();
        let user_apps = tmp.path().join("user-applications");
        let sys_apps = tmp.path().join("sys-applications");
        let backup_dir = tmp.path().join("backups");
        std::fs::create_dir_all(&user_apps).unwrap();
        std::fs::create_dir_all(&sys_apps).unwrap();

        let target_exe = tmp.path().join("opt").join("cursor");
        let shim_exe = tmp.path().join("AgentAIProxy").join("agent-ai-shim");
        std::fs::create_dir_all(target_exe.parent().unwrap()).unwrap();
        std::fs::create_dir_all(shim_exe.parent().unwrap()).unwrap();
        std::fs::write(&target_exe, b"bin").unwrap();
        std::fs::write(&shim_exe, b"shim").unwrap();

        // 1. Existing user `.desktop` file gets backed up & its Exec= rewritten while preserving Icon= & actions
        let user_desktop = user_apps.join("cursor.desktop");
        let original_desktop = format!(
            "[Desktop Entry]\nType=Application\nName=Cursor\nExec={} --new-window %F\nIcon=cursor-custom-icon\nCategories=Development;IDE;\n\n[Desktop Action empty]\nName=New Empty Window\nExec=cursor --new-window\n",
            super::format_desktop_exec_token(&target_exe)
        );
        std::fs::write(&user_desktop, &original_desktop).unwrap();

        let records = super::apply_desktop_shortcut_setup(
            "cursor",
            &target_exe,
            &shim_exe,
            std::slice::from_ref(&user_apps),
            &backup_dir,
            &[],
        )
        .unwrap();
        assert_eq!(records.len(), 1);
        assert!(records[0].existed_before);
        assert_eq!(records[0].original_icon, "cursor-custom-icon");

        let updated = std::fs::read_to_string(&user_desktop).unwrap();
        assert!(updated.contains("Icon=cursor-custom-icon"));
        assert!(updated.contains("--launch cursor -- --new-window %F"));
        assert!(
            updated.contains(
                "[Desktop Action empty]\nName=New Empty Window\nExec=cursor --new-window"
            )
        );
        assert!(super::verify_desktop_shortcut_file(
            &user_desktop,
            &shim_exe,
            "cursor"
        ));

        // Simulate drift and verify repair restores shim Exec= while keeping Icon=
        let drifted = updated.replace("--launch cursor", "--launch other");
        std::fs::write(&user_desktop, drifted).unwrap();
        assert!(!super::verify_desktop_shortcut_file(
            &user_desktop,
            &shim_exe,
            "cursor"
        ));
        let app = AppEntry {
            id: "cursor".to_string(),
            display_name: "Cursor".to_string(),
            family: AppFamily::Cursor,
            exe_path: Some(target_exe.clone()),
            config_path: None,
            is_cli: false,
            is_msix: false,
            installed: true,
            configured: false,
            custom: false,
            chromium_flag_only: false,
            icon_data_url: None,
        };
        super::repair_desktop_shortcut_record(&app, &records[0], &shim_exe, "cursor").unwrap();
        assert!(super::verify_desktop_shortcut_file(
            &user_desktop,
            &shim_exe,
            "cursor"
        ));

        // 2. Launcher creation reads read-only system `.desktop` for Icon=/StartupWMClass= without touching it
        let sys_desktop = sys_apps.join("windsurf.desktop");
        let windsurf_exe = tmp.path().join("opt").join("windsurf");
        std::fs::write(&windsurf_exe, b"bin").unwrap();
        let sys_content = format!(
            "[Desktop Entry]\nType=Application\nName=Windsurf\nExec={} %U\nIcon=/usr/share/pixmaps/windsurf.png\nCategories=Development;\nStartupWMClass=Windsurf\n",
            super::format_desktop_exec_token(&windsurf_exe)
        );
        std::fs::write(&sys_desktop, &sys_content).unwrap();

        let ws_app = AppEntry {
            id: "windsurf".to_string(),
            display_name: "Windsurf".to_string(),
            family: AppFamily::Windsurf,
            exe_path: Some(windsurf_exe.clone()),
            config_path: None,
            is_cli: false,
            is_msix: false,
            installed: true,
            configured: false,
            custom: false,
            chromium_flag_only: false,
            icon_data_url: None,
        };
        let created = super::create_desktop_launcher_shortcut_with_system_dirs(
            &ws_app,
            "windsurf",
            &windsurf_exe,
            &shim_exe,
            std::slice::from_ref(&user_apps),
            std::slice::from_ref(&sys_apps),
            &backup_dir,
            &[],
        )
        .unwrap()
        .expect("launcher desktop entry created");
        assert!(!created.existed_before);
        assert_eq!(created.original_icon, "/usr/share/pixmaps/windsurf.png");
        let launcher_txt = std::fs::read_to_string(&created.lnk_path).unwrap();
        assert!(launcher_txt.contains("Icon=/usr/share/pixmaps/windsurf.png"));
        assert!(launcher_txt.contains("StartupWMClass=Windsurf"));
        assert!(launcher_txt.contains("--launch windsurf -- %U"));
        assert_eq!(std::fs::read_to_string(&sys_desktop).unwrap(), sys_content);
    }
}
