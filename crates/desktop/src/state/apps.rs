use std::path::PathBuf;
use std::time::Duration;

use crate::file_dialog::{FilePickerKind, pick_file_dialog};
use agent_ai_proxy_app_manager::{
    AppEntry, AppFamily, AppPathOverride, RollbackReport, SetupReport, VerifyReport,
    apply_app_overrides, launch_via_proxy, load_app_overrides_file, load_custom_apps_file,
    rollback_app, scan_installed_apps, setup_app, validate_app_id, verify_and_repair_app,
};
use agent_ai_proxy_core::LogLevel;
use agent_ai_proxy_net_engine::probe::{
    EndpointProbeDetail, probe_antigravity_code_assist_via_proxy,
};

use crate::{DesktopError, Result};

use super::helpers::*;
use super::types::*;
use super::*;

impl AppCoordinator {
    pub fn list_custom_apps(&self) -> Vec<AppEntry> {
        load_custom_apps_file(&self.paths.config_dir.join("custom-apps.json"))
    }

    pub(super) fn save_custom_apps(&self, apps: &[AppEntry]) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(apps)?;
        write_atomic_bytes(&self.paths.config_dir.join("custom-apps.json"), &bytes)
    }

    pub(super) fn list_app_overrides(&self) -> Vec<AppPathOverride> {
        load_app_overrides_file(&self.paths.config_dir.join("app-overrides.json"))
    }

    pub(super) fn save_app_overrides(&self, overrides: &[AppPathOverride]) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(overrides)?;
        write_atomic_bytes(&self.paths.config_dir.join("app-overrides.json"), &bytes)
    }

    pub async fn scan_apps(&self) -> Result<Vec<AppEntry>> {
        let custom = self.list_custom_apps();
        let overrides = self.list_app_overrides();
        let backup_dir = self.paths.app_backups_dir();
        let icon_cache_dir = self.paths.data_dir.join("icon-cache");
        let is_test = self.is_test;
        tokio::task::spawn_blocking(move || {
            let scanned = scan_installed_apps(&custom);
            let mut entries = apply_app_overrides(scanned, &overrides);
            for entry in &mut entries {
                entry.configured = backup_dir.join(&entry.id).join("manifest.json").is_file();
            }
            if !is_test {
                agent_ai_proxy_app_manager::populate_app_icons(&mut entries, &icon_cache_dir);
            }
            entries
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("scan_apps task failed: {e}")))
    }

    pub async fn pick_file_cmd(
        filter_kind: Option<String>,
        initial_path: Option<String>,
        owner_hwnd: Option<isize>,
    ) -> Result<Option<String>> {
        let kind = FilePickerKind::parse(filter_kind.as_deref());
        let initial = initial_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let picked = tokio::task::spawn_blocking(move || {
            pick_file_dialog(kind, initial.as_deref(), owner_hwnd)
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("file picker task failed: {e}")))?
        .map_err(DesktopError::InvalidInput)?;
        Ok(picked.map(|p| p.to_string_lossy().into_owned()))
    }

    pub async fn update_app_paths(
        &self,
        app_id: &str,
        exe_path: Option<String>,
        config_path: Option<String>,
        reset: bool,
    ) -> Result<AppEntry> {
        let clean_id = validate_app_id(app_id)?.to_string();
        let current = self.resolve_app_entry(&clean_id).await?;
        if current.configured {
            return Err(DesktopError::InvalidInput(format!(
                "cannot modify paths while `{clean_id}` is configured; roll back first"
            )));
        }

        let exe = if reset {
            None
        } else {
            validate_user_path_input(exe_path, "exe_path", true)?
        };
        let cfg = if reset {
            None
        } else {
            validate_user_path_input(config_path, "config_path", false)?
        };

        let mut custom = self.list_custom_apps();
        if let Some(entry) = custom
            .iter_mut()
            .find(|a| a.id.eq_ignore_ascii_case(&clean_id))
        {
            if reset {
                return Err(DesktopError::InvalidInput(
                    "auto-detect reset is only supported for built-in applications".to_string(),
                ));
            }
            let Some(new_exe) = exe else {
                return Err(DesktopError::InvalidInput(
                    "exe_path must not be empty for custom applications".to_string(),
                ));
            };
            entry.installed = new_exe.is_file();
            entry.exe_path = Some(new_exe);
            entry.config_path = cfg;
            let updated = entry.clone();
            self.save_custom_apps(&custom)?;
            self.logger.push(
                LogLevel::Info,
                "Apps",
                format!(
                    "Updated custom app paths for `{}` ({clean_id})",
                    updated.display_name
                ),
            );
            return Ok(updated);
        }

        // Built-in discovered app: store or clear override in `app-overrides.json`.
        let mut overrides = self.list_app_overrides();
        if reset || (exe.is_none() && cfg.is_none()) {
            overrides.retain(|o| !o.id.eq_ignore_ascii_case(&clean_id));
            self.save_app_overrides(&overrides)?;
            self.logger.push(
                LogLevel::Info,
                "Apps",
                format!("Cleared custom path override for `{clean_id}`"),
            );
            return self.resolve_app_entry(&clean_id).await;
        }

        let existing_flag_only = overrides
            .iter()
            .find(|o| o.id.eq_ignore_ascii_case(&clean_id))
            .and_then(|o| o.chromium_flag_only);

        let new_override = AppPathOverride {
            id: current.id.clone(),
            clear_exe: exe.is_none(),
            clear_config: cfg.is_none(),
            exe_path: exe,
            config_path: cfg,
            chromium_flag_only: existing_flag_only,
        };
        if let Some(slot) = overrides
            .iter_mut()
            .find(|o| o.id.eq_ignore_ascii_case(&clean_id))
        {
            *slot = new_override;
        } else {
            overrides.push(new_override);
        }
        self.save_app_overrides(&overrides)?;
        let updated = self.resolve_app_entry(&clean_id).await?;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Saved path override for `{}` ({})",
                updated.display_name, updated.id
            ),
        );
        Ok(updated)
    }

    pub fn add_custom_app(&self, input: CustomAppInput) -> Result<AppEntry> {
        let name = input.display_name.trim();
        if name.is_empty() {
            return Err(DesktopError::InvalidInput(
                "display_name must not be empty".to_string(),
            ));
        }
        let Some(exe_path) = validate_user_path_input(Some(input.exe_path), "exe_path", true)?
        else {
            return Err(DesktopError::InvalidInput(
                "exe_path must not be empty".to_string(),
            ));
        };
        let config_path = validate_user_path_input(input.config_path, "config_path", false)?;

        let id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(slugify_identifier)
            .unwrap_or_else(|| format!("custom-{}", slugify_identifier(name)));

        let list = self.list_custom_apps();
        let existing_manifest = self
            .paths
            .app_backups_dir()
            .join(&id)
            .join("manifest.json")
            .is_file();
        let is_builtin_collision = agent_ai_proxy_app_manager::scanner::is_builtin_app_id(&id);
        if is_builtin_collision {
            return Err(DesktopError::InvalidInput(format!(
                "идентификатор `{id}` занят встроенным приложением"
            )));
        }

        let entry = AppEntry {
            id: id.clone(),
            display_name: name.to_string(),
            family: input.family.unwrap_or(AppFamily::Custom),
            installed: exe_path.is_file(),
            exe_path: Some(exe_path),
            config_path,
            is_cli: input.is_cli,
            is_msix: false,
            configured: existing_manifest,
            custom: true,
            chromium_flag_only: false,
            icon_data_url: None,
        };

        let mut list = list;
        if let Some(existing) = list
            .iter_mut()
            .find(|a| a.id.eq_ignore_ascii_case(&entry.id))
        {
            if existing_manifest {
                return Err(DesktopError::InvalidInput(format!(
                    "приложение `{}` уже настроено — сначала нажмите «Откатить», затем обновляйте запись",
                    existing.display_name
                )));
            }
            *existing = entry.clone();
        } else {
            list.push(entry.clone());
        }
        self.save_custom_apps(&list)?;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Registered custom app `{}` ({})",
                entry.display_name, entry.id
            ),
        );
        Ok(entry)
    }

    pub fn remove_custom_app(&self, app_id: &str) -> Result<bool> {
        let target = app_id.trim();
        let clean_id = validate_app_id(target).map_err(|err| {
            DesktopError::InvalidInput(format!("некорректный id приложения `{target}`: {err}"))
        })?;
        let has_manifest = self
            .paths
            .app_backups_dir()
            .join(clean_id)
            .join("manifest.json")
            .is_file();
        if has_manifest {
            return Err(DesktopError::InvalidInput(
                "Сначала откатите настройки (нажмите «Отменить настройку»), затем удаляйте приложение."
                    .to_string(),
            ));
        }

        let mut list = self.list_custom_apps();
        let before = list.len();
        list.retain(|a| !a.id.eq_ignore_ascii_case(clean_id));
        let removed = list.len() != before;
        if removed {
            self.save_custom_apps(&list)?;
            let mut overrides = self.list_app_overrides();
            let ov_before = overrides.len();
            overrides.retain(|o| !o.id.eq_ignore_ascii_case(clean_id));
            if overrides.len() != ov_before {
                let _ = self.save_app_overrides(&overrides);
            }
            self.logger.push(
                LogLevel::Info,
                "Apps",
                format!("Removed custom app `{clean_id}`"),
            );
        }
        Ok(removed)
    }

    pub(super) async fn resolve_app_entry(&self, app_id: &str) -> Result<AppEntry> {
        let target = app_id.trim().to_string();
        if target.is_empty() {
            return Err(DesktopError::InvalidInput(
                "app_id must not be empty".to_string(),
            ));
        }
        let apps = self.scan_apps().await?;
        apps.into_iter()
            .find(|a| a.id.eq_ignore_ascii_case(&target))
            .ok_or_else(|| DesktopError::NotFound(format!("application `{target}` not found")))
    }

    pub async fn launch_app(&self, app_id: &str) -> Result<u32> {
        if !self.is_route_ready() {
            return Err(DesktopError::InvalidInput(
                "Не выбран рабочий маршрут. Выберите прокси/VPN-профиль или выполните автоподбор во вкладке «Подключение».".to_string(),
            ));
        }
        let app = self.resolve_app_entry(app_id).await?;
        if !app.configured {
            return Err(DesktopError::InvalidInput(format!(
                "Клиент «{}» не настроен. Сначала нажмите «Настроить запуск».",
                app.display_name
            )));
        }
        let port = self.bridge.bound_port();
        let app_name = app.display_name.clone();
        let pid = tokio::task::spawn_blocking(move || launch_via_proxy(&app, port))
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("launch task failed: {e}")))??;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!("Launched `{app_name}` via 127.0.0.1:{port} (PID {pid})"),
        );
        Ok(pid)
    }

    pub async fn check_antigravity_preflight(&self) -> EndpointProbeDetail {
        if self.is_test {
            return EndpointProbeDetail::ok("cloudcode-pa.googleapis.com", 401, 1);
        }
        let detail = probe_antigravity_code_assist_via_proxy(
            self.bridge.bound_port(),
            Duration::from_millis(3500),
        )
        .await;
        self.logger.push(
            if detail.ok {
                LogLevel::Info
            } else {
                LogLevel::Warn
            },
            "Antigravity",
            format!(
                "Code Assist preflight {}: {} ({} ms)",
                if detail.ok { "ok" } else { "failed" },
                detail.detail,
                detail.latency_ms
            ),
        );
        detail
    }

    pub async fn setup_app_cmd(&self, app_id: &str) -> Result<SetupReport> {
        let app = self.resolve_app_entry(app_id).await?;
        let shim_exe = self.resolve_shim_exe()?;
        let port = self.bridge.bound_port();
        let backup_dir = self.paths.app_backups_dir();
        let shims_dir = self.paths.shims_dir();
        let is_test = self.is_test;

        let report = tokio::task::spawn_blocking(move || {
            if is_test {
                agent_ai_proxy_app_manager::configurator::setup_app_with_paths(
                    &app,
                    &shim_exe,
                    port,
                    &backup_dir,
                    Some(&shims_dir),
                    &[],
                )
            } else {
                setup_app(&app, &shim_exe, port, &backup_dir)
            }
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("setup_app task failed: {e}")))??;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Configured `{}` ({} files, {} shims, {} shortcuts)",
                report.app_id,
                report.modified_files.len(),
                report.created_shims.len(),
                report.modified_shortcuts.len()
            ),
        );
        Ok(report)
    }

    pub async fn rollback_app_cmd(&self, app_id: &str) -> Result<RollbackReport> {
        let app = self.resolve_app_entry(app_id).await?;
        let backup_dir = self.paths.app_backups_dir();

        let report = tokio::task::spawn_blocking(move || rollback_app(&app, &backup_dir))
            .await
            .map_err(|e| DesktopError::InvalidInput(format!("rollback_app task failed: {e}")))??;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Rolled back `{}` ({} restored, {} removed)",
                report.app_id,
                report.restored_files.len(),
                report.removed_files.len()
            ),
        );
        Ok(report)
    }

    pub async fn verify_repair_app_cmd(&self, app_id: &str, repair: bool) -> Result<VerifyReport> {
        let app = self.resolve_app_entry(app_id).await?;
        let shim_exe = self.resolve_shim_exe()?;
        let port = self.bridge.bound_port();
        let backup_dir = self.paths.app_backups_dir();

        let report = tokio::task::spawn_blocking(move || {
            verify_and_repair_app(&app, &shim_exe, port, &backup_dir, repair)
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("verify_repair task failed: {e}")))??;
        Ok(report)
    }

    pub async fn set_block_updaters(&self, enabled: bool) -> Result<bool> {
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.routing.block_updater_domains = enabled;
            cfg.clone()
        };
        *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated.routing.clone();
        self.dns_router.clear_cache();
        self.persist_config(&updated)?;
        self.sync_elevated_runtime_if_active().await;
        let _ = self.export_browser_extension_cmd(None);
        self.logger.push(
            LogLevel::Info,
            "Routing",
            format!("Updater domain blocking set to {enabled}"),
        );
        Ok(enabled)
    }

    pub async fn set_app_launch_options(
        &self,
        app_id: &str,
        chromium_flag_only: bool,
    ) -> Result<AppEntry> {
        let clean_id = validate_app_id(app_id)?;
        let current = self.resolve_app_entry(clean_id).await?;
        let mut overrides = self.list_app_overrides();
        if let Some(slot) = overrides
            .iter_mut()
            .find(|o| o.id.eq_ignore_ascii_case(clean_id))
        {
            slot.chromium_flag_only = Some(chromium_flag_only);
        } else {
            overrides.push(AppPathOverride {
                id: current.id.clone(),
                exe_path: None,
                config_path: None,
                clear_exe: false,
                clear_config: false,
                chromium_flag_only: Some(chromium_flag_only),
            });
        }
        self.save_app_overrides(&overrides)?;
        let updated = self.resolve_app_entry(clean_id).await?;
        self.logger.push(
            LogLevel::Info,
            "Apps",
            format!(
                "Set launch option chromium_flag_only={chromium_flag_only} for `{}`",
                updated.display_name
            ),
        );
        Ok(updated)
    }

    // -------------------------------------------------------------------------
    // Connection & Routing (Tab 2)
    // -------------------------------------------------------------------------
}
