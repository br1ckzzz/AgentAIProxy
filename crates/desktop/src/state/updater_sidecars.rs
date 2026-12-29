use std::fs::OpenOptions;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_ai_proxy_app_manager::recovery::{RecoveryOptions, RecoveryReport, recover_internet};
use agent_ai_proxy_app_manager::updater::{
    DEFAULT_GITHUB_REPO, UpdateStatus, check_github_release_with_proxy,
    download_and_verify_release_with_proxy,
};
use agent_ai_proxy_app_manager::{apply_app_overrides, scan_installed_apps};
use agent_ai_proxy_core::{
    LogLevel, SidecarKind, pinned_artifacts, redact_secrets, verify_file_sha256,
};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex as AsyncMutex;

use crate::{DesktopError, Result};

use super::helpers::*;
use super::types::*;
use super::*;

const STARTUP_CLEANUP_DELAY: Duration = Duration::from_secs(10);
const UPDATE_ARTIFACT_MAX_AGE: Duration = Duration::from_secs(60 * 60);
const UPDATE_LOG_MAX_BYTES: u64 = 512 * 1024;
const UPDATE_LOG_KEEP_BYTES: usize = 256 * 1024;

/// Summary of stale update/sidecar artifacts cleaned up on background startup sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartupCleanupReport {
    pub removed_files: usize,
    pub removed_dirs: usize,
    pub trimmed_log: bool,
}

fn is_orphaned_swap_artifact(name: &str) -> bool {
    name.starts_with('.') && (name.contains(".prev.") || name.contains(".new."))
}

fn is_orphaned_part_artifact(name: &str) -> bool {
    name.starts_with('.') && name.contains(".part.")
}

fn is_older_than(meta: &std::fs::Metadata, now: SystemTime, max_age: Duration) -> bool {
    meta.modified()
        .ok()
        .and_then(|mtime| now.duration_since(mtime).ok())
        .is_some_and(|age| age >= max_age)
}

fn trim_log_file_if_oversized(log_path: &Path, max_bytes: u64, keep_bytes: usize) -> bool {
    let Ok(meta) = std::fs::metadata(log_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() <= max_bytes {
        return false;
    }
    let Ok(raw) = std::fs::read(log_path) else {
        return false;
    };
    if raw.len() <= keep_bytes {
        return false;
    }
    let mut start = raw.len().saturating_sub(keep_bytes);
    // Advance to the next newline so we keep clean whole lines and valid UTF-8 boundaries.
    if let Some(rel_nl) = raw[start..].iter().position(|&b| b == b'\n') {
        start = (start + rel_nl + 1).min(raw.len());
    } else {
        while start < raw.len() && (raw[start] & 0b1100_0000) == 0b1000_0000 {
            start += 1;
        }
    }
    write_atomic_bytes(log_path, &raw[start..]).is_ok()
}

/// Cleans orphaned update swap files, stale update downloads/staging directories,
/// orphaned sidecar `.part.` files, and trims oversized `update-apply.log` safely.
pub fn cleanup_startup_artifacts(
    install_dir: Option<&Path>,
    data_dir: &Path,
    logs_dir: &Path,
    now: SystemTime,
) -> StartupCleanupReport {
    let mut report = StartupCleanupReport::default();
    let current_pid_token = format!(".part.{}.", std::process::id());

    // 1. Delete orphaned `.*.prev.*` and `.*.new.*` files in `install_dir` and `install_dir/bin`.
    if let Some(inst) = install_dir {
        for dir in [inst.to_path_buf(), inst.join("bin")] {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if !ft.is_file() {
                    continue;
                }
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if is_orphaned_swap_artifact(name_str) && std::fs::remove_file(&path).is_ok() {
                    report.removed_files += 1;
                }
            }
        }
    }

    // 2. Delete old `AgentAIProxy-v*` archives, `.*.part.*`, and `staging-*` dirs > 1h in `data_dir/updates/`.
    let updates_dir = data_dir.join("updates");
    if let Ok(entries) = std::fs::read_dir(&updates_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !is_older_than(&meta, now, UPDATE_ARTIFACT_MAX_AGE) {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if meta.is_dir() && name_str.starts_with("staging-") {
                if std::fs::remove_dir_all(&path).is_ok() {
                    report.removed_dirs += 1;
                }
            } else if meta.is_file()
                && (name_str.starts_with("AgentAIProxy-v") || is_orphaned_part_artifact(name_str))
                && std::fs::remove_file(&path).is_ok()
            {
                report.removed_files += 1;
            }
        }
    }

    // 3. Delete orphaned `.*.part.*` files in `data_dir/bin/` (skipping active current-PID downloads < 1h).
    let bin_dir = data_dir.join("bin");
    if let Ok(entries) = std::fs::read_dir(&bin_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !is_orphaned_part_artifact(name_str) {
                continue;
            }
            if name_str.contains(&current_pid_token)
                && !is_older_than(&meta, now, UPDATE_ARTIFACT_MAX_AGE)
            {
                continue;
            }
            if std::fs::remove_file(&path).is_ok() {
                report.removed_files += 1;
            }
        }
    }

    // 4. Trim `logs/update-apply.log` if > 512 KB (keep last ~256 KB).
    let apply_log = logs_dir.join("update-apply.log");
    report.trimmed_log =
        trim_log_file_if_oversized(&apply_log, UPDATE_LOG_MAX_BYTES, UPDATE_LOG_KEEP_BYTES);

    report
}

/// Pure helper determining whether a background update check is due given the last successful
/// check timestamp (in Unix seconds) and the minimum cooldown interval.
pub fn should_run_background_update_check(
    last_checked_unix: Option<i64>,
    now_unix: i64,
    min_interval_secs: i64,
) -> bool {
    let Some(last) = last_checked_unix else {
        return true;
    };
    if last <= 0 || now_unix < last {
        return true;
    }
    now_unix.saturating_sub(last) >= min_interval_secs.max(0)
}

impl AppCoordinator {
    /// Test-only helper to seed cached authoritative release metadata without network calls.
    #[doc(hidden)]
    pub fn seed_update_status_for_test(&self, status: UpdateStatus) {
        if self.is_test {
            self.flags
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .latest_update = Some(status);
        }
    }

    pub fn set_check_prereleases(&self, enabled: bool) -> Result<bool> {
        let updated = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            cfg.check_prereleases = enabled;
            cfg.clone()
        };
        self.persist_config(&updated)?;
        Ok(enabled)
    }

    pub fn save_github_pat(&self, pat: Option<String>) -> Result<bool> {
        let cleaned = pat
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let configured = if let Some(token) = cleaned {
            self.secrets.put(GITHUB_PAT_SECRET_KEY, &token)?;
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.github_pat_secret_ref = Some(GITHUB_PAT_SECRET_KEY.to_string());
                cfg.clone()
            };
            self.persist_config(&updated)?;
            self.logger
                .push(LogLevel::Info, "Updater", "Saved GitHub PAT in DPAPI store");
            true
        } else {
            self.secrets.delete(GITHUB_PAT_SECRET_KEY)?;
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.github_pat_secret_ref = None;
                cfg.clone()
            };
            self.persist_config(&updated)?;
            self.logger.push(
                LogLevel::Info,
                "Updater",
                "Cleared GitHub PAT from DPAPI store",
            );
            false
        };

        self.flags
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .latest_update = None;

        Ok(configured)
    }

    pub async fn check_updates(&self, include_prereleases: Option<bool>) -> Result<UpdateStatus> {
        let (check_pre, pat_ref) = {
            let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
            if let Some(flag) = include_prereleases {
                cfg.check_prereleases = flag;
            }
            (cfg.check_prereleases, cfg.github_pat_secret_ref.clone())
        };
        if include_prereleases.is_some() {
            let snapshot = self.snapshot_config();
            self.persist_config(&snapshot)?;
        }

        let pat = match pat_ref {
            Some(ref key) => self.secrets.get(key)?,
            None => None,
        };

        let local_proxy =
            (!self.is_test).then(|| format!("http://127.0.0.1:{}", self.bridge.bound_port()));
        let status = check_github_release_with_proxy(
            DEFAULT_GITHUB_REPO,
            env!("CARGO_PKG_VERSION"),
            check_pre,
            pat.as_deref(),
            local_proxy.as_deref(),
        )
        .await;

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            flags.latest_update = Some(status.clone());
            flags.last_bg_update_attempt_at = Some(Instant::now());
        }
        self.emit_event(EVENT_UPDATE_STATUS, &status);
        self.refresh_tray_now();
        Ok(status)
    }

    /// Performs a quiet background check against GitHub Releases.
    ///
    /// Respects a minimum cooldown to avoid hitting GitHub API rate limits and never overwrites
    /// previously detected release info or spams errors when offline.
    pub async fn check_updates_background(&self) -> Option<UpdateStatus> {
        if self.is_test {
            return None;
        }

        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let now_inst = Instant::now();

        {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            if let Some(prev_attempt) = flags.last_bg_update_attempt_at
                && now_inst.saturating_duration_since(prev_attempt) < UPDATE_CHECK_MIN_COOLDOWN
            {
                return None;
            }
            let last_checked_unix = flags
                .latest_update
                .as_ref()
                .filter(|u| u.error.is_none())
                .map(|u| u.checked_at_unix);
            if !should_run_background_update_check(
                last_checked_unix,
                now_unix,
                UPDATE_CHECK_MIN_COOLDOWN.as_secs() as i64,
            ) {
                return None;
            }
            flags.last_bg_update_attempt_at = Some(now_inst);
        }

        let (check_pre, pat_ref) = {
            let cfg = self.snapshot_config();
            (cfg.check_prereleases, cfg.github_pat_secret_ref)
        };
        let pat = match pat_ref {
            Some(ref key) => self.secrets.get(key).ok().flatten(),
            None => None,
        };

        let local_proxy = format!("http://127.0.0.1:{}", self.bridge.bound_port());
        let status = check_github_release_with_proxy(
            DEFAULT_GITHUB_REPO,
            env!("CARGO_PKG_VERSION"),
            check_pre,
            pat.as_deref(),
            Some(local_proxy.as_str()),
        )
        .await;

        if let Some(ref err) = status.error {
            self.logger.push(
                LogLevel::Debug,
                "Updater",
                format!("Фоновая проверка обновлений пропущена: {err}"),
            );
            return None;
        }

        let newly_found_version = {
            let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
            let prev_version = flags
                .latest_update
                .as_ref()
                .filter(|u| u.update_available && u.error.is_none())
                .and_then(|u| u.latest_version.clone());
            flags.latest_update = Some(status.clone());
            if status.update_available && status.latest_version != prev_version {
                status.latest_version.clone()
            } else {
                None
            }
        };

        self.emit_event(EVENT_UPDATE_STATUS, &status);
        if let Some(ver) = newly_found_version {
            self.logger.push(
                LogLevel::Info,
                "Updater",
                format!(
                    "Доступно обновление AgentAIProxy {ver} (текущая v{})",
                    status.current_version
                ),
            );
            self.refresh_tray_now();
        }
        Some(status)
    }

    pub(super) fn spawn_startup_artifact_cleanup(
        self: &Arc<Self>,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        let coord = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(STARTUP_CLEANUP_DELAY) => {}
            }
            if *stop_rx.borrow() {
                return;
            }

            let install_dir = coord.resolve_install_dir().ok();
            let data_dir = coord.paths.data_dir.clone();
            let logs_dir = coord.paths.logs_dir();
            if let Ok(report) = tokio::task::spawn_blocking(move || {
                cleanup_startup_artifacts(
                    install_dir.as_deref(),
                    &data_dir,
                    &logs_dir,
                    SystemTime::now(),
                )
            })
            .await
                && (report.removed_files > 0 || report.removed_dirs > 0 || report.trimmed_log)
            {
                coord.logger.push(
                    LogLevel::Info,
                    "Updater",
                    format!(
                        "Фоновая очистка артефактов: удалено файлов={}, папок={}, обрезка update-apply.log={}",
                        report.removed_files, report.removed_dirs, report.trimmed_log
                    ),
                );
            }
        });
    }

    pub(super) fn spawn_periodic_update_checker(
        self: &Arc<Self>,
        mut stop_rx: watch::Receiver<bool>,
    ) {
        let coord = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(UPDATE_CHECK_STARTUP_DELAY) => {}
            }

            loop {
                if *stop_rx.borrow() {
                    break;
                }
                let _ = coord.check_updates_background().await;
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(UPDATE_CHECK_INTERVAL) => {}
                }
            }
        });
    }

    pub async fn download_and_apply_update(
        &self,
        asset_url: Option<String>,
        checksums_url: Option<String>,
        _latest_version: Option<String>,
    ) -> Result<String> {
        let cached = self
            .flags
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .latest_update
            .clone()
            .filter(|u| u.asset_url.is_some() && u.checksums_url.is_some());

        // Reject untrusted caller-supplied URLs immediately before any network check
        // when no authoritative update metadata is cached.
        if cached.is_none() {
            if let Some(ref supplied) = asset_url
                && !is_trusted_release_url(supplied)
            {
                return Err(DesktopError::InvalidInput(
                    "untrusted update asset URL; only authoritative GitHub release URLs are permitted"
                        .to_string(),
                ));
            }
            if let Some(ref supplied) = checksums_url
                && !is_trusted_release_url(supplied)
            {
                return Err(DesktopError::InvalidInput(
                    "untrusted update checksums URL; only authoritative GitHub release URLs are permitted"
                        .to_string(),
                ));
            }
        }

        let from_cached = cached.is_some();
        let status = if let Some(prev) = cached {
            prev
        } else {
            self.check_updates(None).await?
        };

        let auth_asset_url = status.asset_url.clone().ok_or_else(|| {
            DesktopError::InvalidInput("release status has no downloadable asset URL".to_string())
        })?;
        let auth_checksums_url = status.checksums_url.clone().ok_or_else(|| {
            DesktopError::InvalidInput("release status has no SHA256SUMS URL".to_string())
        })?;

        let allow_test_cached = self.is_test && from_cached;
        if !is_trusted_release_url(&auth_asset_url)
            && !(allow_test_cached && is_test_loopback_url(&auth_asset_url))
        {
            return Err(DesktopError::InvalidInput(
                "authoritative release asset URL is not from trusted GitHub repository".to_string(),
            ));
        }
        if !is_trusted_release_url(&auth_checksums_url)
            && !(allow_test_cached && is_test_loopback_url(&auth_checksums_url))
        {
            return Err(DesktopError::InvalidInput(
                "authoritative release checksums URL is not from trusted GitHub repository"
                    .to_string(),
            ));
        }

        if let Some(ref supplied) = asset_url
            && supplied != &auth_asset_url
        {
            return Err(DesktopError::InvalidInput(
                "supplied asset_url does not match authoritative release metadata".to_string(),
            ));
        }
        if let Some(ref supplied) = checksums_url
            && supplied != &auth_checksums_url
        {
            return Err(DesktopError::InvalidInput(
                "supplied checksums_url does not match authoritative release metadata".to_string(),
            ));
        }

        let asset_name = derive_release_asset_name(
            status.asset_name.as_deref(),
            status.latest_version.as_deref(),
            &auth_asset_url,
        );

        let pat_ref = self.snapshot_config().github_pat_secret_ref;
        let pat = match pat_ref {
            Some(ref key) => self.secrets.get(key)?,
            None => None,
        };

        let updates_dir = self.paths.data_dir.join("updates");
        self.logger.push(
            LogLevel::Info,
            "Updater",
            format!("Downloading verified update asset `{asset_name}`"),
        );

        let local_proxy =
            (!self.is_test).then(|| format!("http://127.0.0.1:{}", self.bridge.bound_port()));
        let downloaded_zip = download_and_verify_release_with_proxy(
            &auth_asset_url,
            &auth_checksums_url,
            &asset_name,
            &updates_dir,
            pat.as_deref(),
            local_proxy.as_deref(),
        )
        .await?;

        let staging_dir = updates_dir.join(format!("staging-{}", unix_millis_u64()));
        let zip_clone = downloaded_zip.clone();
        let staging_clone = staging_dir.clone();
        tokio::task::spawn_blocking(move || extract_zip_safely(&zip_clone, &staging_clone))
            .await
            .map_err(|e| DesktopError::Archive(format!("update extraction task failed: {e}")))??;
        let _ = tokio::fs::remove_file(&downloaded_zip).await;

        let effective_staging = unwrap_single_root_dir(&staging_dir);
        let install_dir = self.resolve_install_dir()?;
        let shim_exe = self.resolve_shim_exe()?;
        let shim_name = if cfg!(windows) {
            "agent-ai-shim.exe"
        } else {
            "agent-ai-shim"
        };
        if !shim_exe.is_file() {
            return Err(DesktopError::NotFound(format!(
                "{shim_name} not found at `{}`",
                shim_exe.display()
            )));
        }

        let current_pid = std::process::id();
        let mut cmd = Command::new(&shim_exe);
        let log_path = self.paths.logs_dir().join("update-apply.log");
        let (stdout_cfg, stderr_cfg) =
            match OpenOptions::new().create(true).append(true).open(&log_path) {
                Ok(out_file) => match out_file.try_clone() {
                    Ok(err_file) => (Stdio::from(out_file), Stdio::from(err_file)),
                    Err(_) => (Stdio::from(out_file), Stdio::null()),
                },
                Err(_) => (Stdio::null(), Stdio::null()),
            };
        cmd.arg("--apply-update")
            .arg(&effective_staging)
            .arg(&install_dir)
            .arg(current_pid.to_string())
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.spawn()?;

        self.logger.push(
            LogLevel::Info,
            "Updater",
            "Verified update staged; launching agent-ai-shim to apply and restart",
        );

        let handle = self.current_app_handle();
        self.shutdown().await;
        if let Some(h) = handle {
            h.exit(0);
        }

        Ok(format!(
            "Update staged from `{asset_name}`; restarting via agent-ai-shim"
        ))
    }

    pub async fn recover_internet_cmd(&self, dry_run: bool) -> Result<RecoveryReport> {
        let _route_guard = self.route_op_lock.lock().await;
        let backup_dir = self.paths.app_backups_dir();
        let custom_apps = self.list_custom_apps();
        let overrides = self.list_app_overrides();
        let gui_pid = if self.is_test {
            None
        } else {
            Some(std::process::id())
        };

        let report = tokio::task::spawn_blocking(move || {
            let apps = apply_app_overrides(scan_installed_apps(&custom_apps), &overrides);
            recover_internet(RecoveryOptions {
                dry_run,
                gui_pid,
                backup_dir,
                app_entries: apps,
            })
        })
        .await
        .map_err(|e| DesktopError::InvalidInput(format!("recovery task failed: {e}")))?;

        if !dry_run {
            self.bridge.set_kill_switch(false);
            self.bridge.set_full_proxy_mode(false);
            self.bridge.set_paused(true);
            self.bridge.disconnect_active_connections();
            self.stop_xray_sidecar().await;

            {
                let mut client_guard = self.elevated_client.lock().await;
                *client_guard = None;
            }
            self.bridge.clear_service_upstreams();
            self.bridge.clear_service_dpis();
            self.bridge.clear_service_dns_lookups();
            self.stop_secondary_xrays().await;
            let updated = {
                let mut cfg = self.config.write().unwrap_or_else(|p| p.into_inner());
                cfg.wintun_enabled = false;
                cfg.kill_switch_enabled = false;
                cfg.route_pinned = false;
                cfg.routing.proxy_all_foreign = false;
                cfg.clone()
            };
            *self.routing.write().unwrap_or_else(|p| p.into_inner()) = updated.routing.clone();
            self.dns_router.clear_cache();
            {
                let mut flags = self.flags.write().unwrap_or_else(|p| p.into_inner());
                flags.windows_pac_enabled = false;
                flags.windows_proxy_env_enabled = false;
                flags.split_wintun_enabled = false;
                flags.system_nrpt_enabled = false;
                flags.winws_active = false;
                flags.bridge_paused = true;
                flags.route_verified = false;
                flags.target_label = "отключён (напрямую)".to_string();
                flags.exit_ip = None;
                flags.exit_country = None;
                flags.last_latency_ms = None;
            }
            let _ = self.persist_config(&updated);
            self.emit_route_state();
        }

        self.logger.push(
            LogLevel::Info,
            "Recovery",
            format!(
                "Internet recovery (dry_run={dry_run}) finished: succeeded={}, actions={}, errors={}",
                report.succeeded,
                report.actions.len(),
                report.errors.len()
            ),
        );
        Ok(report)
    }

    pub(super) fn sidecar_lock(&self, kind: SidecarKind) -> &AsyncMutex<()> {
        match kind {
            SidecarKind::Xray => &self.sidecar_download_locks[0],
            SidecarKind::Wintun => &self.sidecar_download_locks[1],
            SidecarKind::Wireproxy => &self.sidecar_download_locks[2],
            SidecarKind::Usque => &self.sidecar_download_locks[3],
        }
    }

    pub(super) fn build_sidecar_http_client(&self, via_bridge: bool) -> Result<reqwest::Client> {
        let mut builder = reqwest::Client::builder()
            .user_agent("AgentAIProxy")
            .https_only(true)
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(15))
            .timeout(SIDECAR_DOWNLOAD_TIMEOUT);

        if via_bridge {
            let mut headers = HeaderMap::new();
            headers.insert(
                HeaderName::from_static("x-agentaiproxy-sidecar"),
                HeaderValue::from_static("1"),
            );
            let proxy =
                reqwest::Proxy::https(format!("http://127.0.0.1:{}", self.bridge.bound_port()))
                    .map_err(|e| {
                        DesktopError::Http(format!("failed to construct bridge proxy: {e}"))
                    })?
                    .headers(headers);
            builder = builder.proxy(proxy);
        } else {
            // Prevent env/system HTTP_PROXY from hijacking direct attempts without the sidecar header.
            builder = builder.no_proxy();
        }

        builder
            .build()
            .map_err(|e| DesktopError::Http(format!("failed to create HTTP client: {e}")))
    }

    pub async fn download_sidecar(&self, kind: SidecarKind) -> Result<SidecarStatus> {
        let _guard = self.sidecar_lock(kind).lock().await;
        self.download_sidecar_locked(kind).await
    }

    pub(super) async fn download_sidecar_locked(&self, kind: SidecarKind) -> Result<SidecarStatus> {
        let artifact = pinned_artifacts()
            .iter()
            .find(|a| a.kind == kind)
            .ok_or_else(|| {
                DesktopError::NotFound(format!("no pinned sidecar artifact for {kind:?}"))
            })?;

        let bin_dir = self.paths.local_bin_dir();
        tokio::fs::create_dir_all(&bin_dir).await?;

        let final_path = bin_dir.join(artifact.file_name);
        if let Ok(meta) = tokio::fs::metadata(&final_path).await
            && meta.is_file()
        {
            let check_path = final_path.clone();
            let expected_sha = artifact.sha256;
            let already_valid =
                tokio::task::spawn_blocking(move || verify_file_sha256(&check_path, expected_sha))
                    .await
                    .map_err(|e| {
                        DesktopError::Archive(format!("sidecar hash verification task failed: {e}"))
                    })??;
            if already_valid {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &final_path,
                        std::fs::Permissions::from_mode(0o755),
                    );
                }
                self.record_sidecar_hash_cache(
                    artifact.kind,
                    meta.len(),
                    meta.modified().ok(),
                    true,
                );
                return Ok(SidecarStatus {
                    id: artifact.id.to_string(),
                    kind: artifact.kind,
                    version: artifact.version.to_string(),
                    file_name: artifact.file_name.to_string(),
                    installed: true,
                    verified: true,
                    path: final_path,
                });
            }
        }

        self.logger.push(
            LogLevel::Info,
            "Sidecars",
            format!(
                "Downloading pinned {} {} from {}",
                artifact.id, artifact.version, artifact.archive_url
            ),
        );

        let has_proxy_upstream = !matches!(
            self.bridge.current_upstream(),
            UpstreamTarget::Direct | UpstreamTarget::SmartDnsDirect { .. }
        );
        let transports = sidecar_transport_order(has_proxy_upstream);

        let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
        let zip_tmp = bin_dir.join(format!(
            ".{}.zip.part.{}.{seq}",
            artifact.id,
            std::process::id()
        ));
        let bin_tmp = bin_dir.join(format!(
            ".{}.bin.part.{}.{seq}",
            artifact.file_name,
            std::process::id()
        ));

        let mut errors: Vec<(&'static str, String)> = Vec::with_capacity(transports.len());
        let mut downloaded = false;
        for (idx, &via_bridge) in transports.iter().enumerate() {
            let label = if via_bridge {
                "active tunnel"
            } else {
                "direct"
            };
            let client = match self.build_sidecar_http_client(via_bridge) {
                Ok(c) => c,
                Err(err) => {
                    errors.push((label, err.to_string()));
                    continue;
                }
            };
            match download_archive_attempt(
                &client,
                artifact.archive_url,
                &zip_tmp,
                artifact.archive_sha256,
            )
            .await
            {
                Ok(()) => {
                    downloaded = true;
                    break;
                }
                Err(err) => {
                    let msg = err.to_string();
                    errors.push((label, msg.clone()));
                    if idx + 1 < transports.len() {
                        let next_label = if transports[idx + 1] {
                            "active tunnel"
                        } else {
                            "direct"
                        };
                        self.logger.push(
                            LogLevel::Warn,
                            "Sidecars",
                            format!(
                                "Sidecar {} download via {} failed ({}); retrying via {}",
                                artifact.id, label, msg, next_label
                            ),
                        );
                    }
                }
            }
        }

        if !downloaded {
            let summary = if has_proxy_upstream {
                errors
                    .iter()
                    .map(|(label, msg)| format!("via {label} ({msg})"))
                    .collect::<Vec<_>>()
                    .join(" and ")
            } else {
                let first = errors
                    .first()
                    .map(|(_, msg)| msg.as_str())
                    .unwrap_or("unknown error");
                format!(
                    "{first} (ISP/TSPU may throttle direct downloads from {} — activate a proxy/VLESS profile and retry)",
                    artifact.archive_url
                )
            };
            return Err(DesktopError::Http(redact_secrets(&format!(
                "download failed: {summary}"
            ))));
        }

        let zip_for_extract = zip_tmp.clone();
        let bin_for_extract = bin_tmp.clone();
        let target_name = artifact.file_name;
        let extract_res = tokio::task::spawn_blocking(move || {
            extract_sidecar_binary_from_zip(&zip_for_extract, kind, target_name, &bin_for_extract)
        })
        .await
        .map_err(|e| DesktopError::Archive(format!("sidecar extraction task failed: {e}")));

        let _ = tokio::fs::remove_file(&zip_tmp).await;
        match extract_res {
            Ok(Ok(())) => {}
            Ok(Err(err)) | Err(err) => {
                let _ = tokio::fs::remove_file(&bin_tmp).await;
                return Err(err);
            }
        }

        let bin_for_hash = bin_tmp.clone();
        let bin_expected = artifact.sha256;
        let bin_res =
            tokio::task::spawn_blocking(move || verify_file_sha256(&bin_for_hash, bin_expected))
                .await;
        let bin_ok = match bin_res {
            Ok(Ok(ok)) => ok,
            Ok(Err(e)) => {
                let _ = tokio::fs::remove_file(&bin_tmp).await;
                return Err(e.into());
            }
            Err(e) => {
                let _ = tokio::fs::remove_file(&bin_tmp).await;
                return Err(DesktopError::Archive(format!(
                    "sidecar hash verification task failed: {e}"
                )));
            }
        };
        if !bin_ok {
            let _ = tokio::fs::remove_file(&bin_tmp).await;
            return Err(DesktopError::Archive(format!(
                "SHA-256 verification failed for extracted `{}`",
                artifact.file_name
            )));
        }

        if let Err(err) = tokio::fs::rename(&bin_tmp, &final_path).await {
            let _ = tokio::fs::remove_file(&bin_tmp).await;
            return Err(DesktopError::Io(err));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&final_path, std::fs::Permissions::from_mode(0o755));
        }

        if let Ok(meta) = tokio::fs::metadata(&final_path).await {
            self.record_sidecar_hash_cache(artifact.kind, meta.len(), meta.modified().ok(), true);
        }

        self.logger.push(
            LogLevel::Info,
            "Sidecars",
            format!(
                "Verified and installed {} {} at {}",
                artifact.id,
                artifact.version,
                final_path.display()
            ),
        );

        Ok(SidecarStatus {
            id: artifact.id.to_string(),
            kind: artifact.kind,
            version: artifact.version.to_string(),
            file_name: artifact.file_name.to_string(),
            installed: true,
            verified: true,
            path: final_path,
        })
    }

    async fn try_sync_local_or_bundled_sidecar_locked(
        &self,
        kind: SidecarKind,
        copy_bundled: bool,
    ) -> Result<Option<PathBuf>> {
        let artifact = pinned_artifacts()
            .iter()
            .find(|a| a.kind == kind)
            .ok_or_else(|| {
                DesktopError::NotFound(format!("no pinned sidecar artifact for {kind:?}"))
            })?;

        let bin_dir = self.paths.local_bin_dir();
        let target = bin_dir.join(artifact.file_name);

        // 1. Check existing file in local_bin_dir
        let target_check = target.clone();
        let expected_sha = artifact.sha256;
        let local_valid = tokio::task::spawn_blocking(move || {
            target_check.is_file()
                && verify_file_sha256(&target_check, expected_sha).unwrap_or(false)
        })
        .await
        .map_err(|e| DesktopError::Archive(format!("sidecar verify task failed: {e}")))?;
        if local_valid {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755));
            }
            return Ok(Some(target));
        }

        if !copy_bundled {
            return Ok(None);
        }

        // 2. Check portable/bundled binary adjacent to AgentAIProxy.exe
        // (`<dir>\bin\<name>`, `<dir>\resources\bin\<name>`, `<dir>\<name>`, and dev `resources\bin\<name>`)
        let mut candidates = Vec::with_capacity(4);
        if let Ok(install_dir) = self.resolve_install_dir() {
            candidates.push(install_dir.join("bin").join(artifact.file_name));
            candidates.push(
                install_dir
                    .join("resources")
                    .join("bin")
                    .join(artifact.file_name),
            );
            candidates.push(install_dir.join(artifact.file_name));
        }
        candidates.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("resources")
                .join("bin")
                .join(artifact.file_name),
        );

        let target_dest = target.clone();
        let bin_dir_create = bin_dir.clone();
        let copied_from = tokio::task::spawn_blocking(move || -> Result<Option<PathBuf>> {
            for cand in candidates {
                if cand.is_file() && verify_file_sha256(&cand, expected_sha).unwrap_or(false) {
                    std::fs::create_dir_all(&bin_dir_create)?;
                    let bytes = std::fs::read(&cand)?;
                    agent_ai_proxy_core::write_atomic_bytes_with_mode(
                        &target_dest,
                        &bytes,
                        Some(0o755),
                    )?;
                    return Ok(Some(cand));
                }
            }
            Ok(None)
        })
        .await
        .map_err(|e| DesktopError::Archive(format!("portable sidecar check failed: {e}")))??;

        if let Some(src) = copied_from {
            if let Ok(meta) = tokio::fs::metadata(&target).await {
                self.record_sidecar_hash_cache(
                    artifact.kind,
                    meta.len(),
                    meta.modified().ok(),
                    true,
                );
            }
            self.logger.push(
                LogLevel::Info,
                "Sidecars",
                format!(
                    "Synced bundled {} {} from {} (SHA-256 OK)",
                    artifact.id,
                    artifact.version,
                    src.display()
                ),
            );
            return Ok(Some(target));
        }

        Ok(None)
    }

    /// Copies SHA-256-verified bundled sidecars (`bin/xray.exe`, `bin/wintun.dll`) from the
    /// portable install directory into `%LOCALAPPDATA%\AgentAIProxy\bin` so fresh installs work offline.
    pub(super) async fn sync_bundled_sidecars_from_install_dir(&self) {
        if self.is_test {
            return;
        }
        for artifact in pinned_artifacts() {
            let _guard = self.sidecar_lock(artifact.kind).lock().await;
            if let Err(err) = self
                .try_sync_local_or_bundled_sidecar_locked(artifact.kind, true)
                .await
            {
                self.logger.push(
                    LogLevel::Warn,
                    "Sidecars",
                    format!(
                        "Bundled sync check failed for {}: {}",
                        artifact.file_name,
                        redact_secrets(&err.to_string())
                    ),
                );
            }
        }
    }

    /// Ensures `kind` (`xray.exe` / `wintun.dll`) is present and SHA-256 verified in
    /// `%LOCALAPPDATA%\AgentAIProxy\bin`, copying an adjacent portable copy if present or
    /// automatically downloading it when running interactively (`!self.is_test`).
    pub(super) async fn ensure_sidecar_ready(&self, kind: SidecarKind) -> Result<PathBuf> {
        let _guard = self.sidecar_lock(kind).lock().await;
        if let Some(path) = self
            .try_sync_local_or_bundled_sidecar_locked(kind, !self.is_test)
            .await?
        {
            return Ok(path);
        }

        if self.is_test {
            let file_name = pinned_artifacts()
                .iter()
                .find(|a| a.kind == kind)
                .map(|a| a.file_name)
                .unwrap_or("sidecar");
            return Err(DesktopError::NotFound(format!(
                "{file_name} is not installed (automatic sidecar provisioning disabled in test mode)"
            )));
        }

        // 3. Auto-download & verify SHA-256 seamlessly on first activation
        let status = self.download_sidecar_locked(kind).await?;
        Ok(status.path)
    }

    pub(super) fn record_sidecar_hash_cache(
        &self,
        kind: SidecarKind,
        file_len: u64,
        modified: Option<SystemTime>,
        verified: bool,
    ) {
        let mut cache = self
            .sidecar_hash_cache
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        cache.insert(
            kind,
            SidecarHashCacheEntry {
                file_len,
                modified,
                verified,
            },
        );
    }

    pub(super) async fn sidecar_statuses(&self) -> Vec<SidecarStatus> {
        let bin_dir = self.paths.local_bin_dir();
        let artifacts = pinned_artifacts();
        let mut statuses = Vec::with_capacity(artifacts.len());

        for a in artifacts {
            let path = bin_dir.join(a.file_name);
            let (installed, verified) = match tokio::fs::metadata(&path).await {
                Ok(meta) if meta.is_file() => {
                    let file_len = meta.len();
                    let modified = meta.modified().ok();
                    let cached = {
                        let cache = self
                            .sidecar_hash_cache
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        cache
                            .get(&a.kind)
                            .filter(|e| e.file_len == file_len && e.modified == modified)
                            .map(|e| e.verified)
                    };
                    let verified = match cached {
                        Some(v) => v,
                        None => {
                            let hash_path = path.clone();
                            let expected = a.sha256;
                            let v = tokio::task::spawn_blocking(move || {
                                verify_file_sha256(&hash_path, expected).unwrap_or(false)
                            })
                            .await
                            .unwrap_or(false);
                            self.record_sidecar_hash_cache(a.kind, file_len, modified, v);
                            v
                        }
                    };
                    (true, verified)
                }
                _ => {
                    self.sidecar_hash_cache
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&a.kind);
                    (false, false)
                }
            };

            statuses.push(SidecarStatus {
                id: a.id.to_string(),
                kind: a.kind,
                version: a.version.to_string(),
                file_name: a.file_name.to_string(),
                installed,
                verified,
                path,
            });
        }

        statuses
    }

    // -------------------------------------------------------------------------
    // Apps (Tab 1)
    // -------------------------------------------------------------------------
}

async fn download_archive_attempt(
    client: &reqwest::Client,
    url: &str,
    zip_tmp: &Path,
    expected_archive_sha256: &str,
) -> Result<()> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| DesktopError::Http(redact_secrets(&e.to_string())))?;

    if !resp.status().is_success() {
        return Err(DesktopError::Http(format!(
            "HTTP {}",
            resp.status().as_u16()
        )));
    }

    let write_res: Result<()> = async {
        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(zip_tmp)
            .await?;
        let mut total = 0usize;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| DesktopError::Http(redact_secrets(&format!("read error: {e}"))))?
        {
            total = total.saturating_add(chunk.len());
            if total > MAX_SIDECAR_ARCHIVE_BYTES {
                return Err(DesktopError::Archive(format!(
                    "sidecar archive exceeded {} bytes limit",
                    MAX_SIDECAR_ARCHIVE_BYTES
                )));
            }
            file.write_all(&chunk).await?;
        }
        file.sync_all().await?;
        Ok(())
    }
    .await;

    if let Err(err) = write_res {
        let _ = tokio::fs::remove_file(zip_tmp).await;
        return Err(err);
    }

    let zip_for_hash = zip_tmp.to_path_buf();
    let expected = expected_archive_sha256.to_string();
    let archive_res =
        tokio::task::spawn_blocking(move || verify_file_sha256(&zip_for_hash, &expected)).await;
    let archive_ok = match archive_res {
        Ok(Ok(ok)) => ok,
        Ok(Err(e)) => {
            let _ = tokio::fs::remove_file(zip_tmp).await;
            return Err(e.into());
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(zip_tmp).await;
            return Err(DesktopError::Archive(format!(
                "archive hash verification task failed: {e}"
            )));
        }
    };
    if !archive_ok {
        let _ = tokio::fs::remove_file(zip_tmp).await;
        return Err(DesktopError::Archive(
            "SHA-256 verification failed for downloaded archive".into(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_ai_proxy_core::sidecars::file_sha256_hex;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn sidecar_transport_order_prefers_active_tunnel_before_direct() {
        assert_eq!(sidecar_transport_order(true), &[true, false]);
        assert_eq!(sidecar_transport_order(false), &[false]);
    }

    #[tokio::test]
    async fn download_archive_attempt_rejects_mid_body_truncation_and_cleans_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .read_timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        // 1. Server sends HTTP 200 with Content-Length: 65536, streams 16 KB, then drops connection.
        let truncated_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let truncated_addr = truncated_listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = truncated_listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let header =
                    b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(header).await;
                let partial = vec![b'X'; 16 * 1024];
                let _ = sock.write_all(&partial).await;
                let _ = sock.shutdown().await;
            }
        });

        let truncated_tmp = dir.path().join("truncated.zip.part");
        let err = download_archive_attempt(
            &client,
            &format!("http://{truncated_addr}/wintun.zip"),
            &truncated_tmp,
            "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
        )
        .await
        .expect_err("mid-body truncation after HTTP 200 must fail");
        assert!(
            !err.to_string().is_empty(),
            "error message should describe failed body read"
        );
        assert!(
            !truncated_tmp.exists(),
            "truncated partial archive should be cleaned up on failure"
        );

        // 2. Server sends complete body matching expected SHA-256.
        let full_payload = b"agent-ai-proxy-valid-sidecar-payload".to_vec();
        let ref_file = dir.path().join("expected.bin");
        std::fs::write(&ref_file, &full_payload).unwrap();
        let expected_sha = file_sha256_hex(&ref_file).unwrap();

        let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_listener.local_addr().unwrap();
        let payload_len = full_payload.len();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = ok_listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(header.as_bytes()).await;
                let _ = sock.write_all(&full_payload).await;
                let _ = sock.shutdown().await;
            }
        });

        let ok_tmp = dir.path().join("ok.zip.part");
        download_archive_attempt(
            &client,
            &format!("http://{ok_addr}/wintun.zip"),
            &ok_tmp,
            &expected_sha,
        )
        .await
        .expect("complete response with matching SHA-256 should succeed");
        assert_eq!(
            std::fs::read(&ok_tmp).unwrap(),
            b"agent-ai-proxy-valid-sidecar-payload"
        );
    }

    #[test]
    fn startup_artifact_cleanup_removes_orphans_and_preserves_active_and_fresh_files() {
        let dir = tempfile::tempdir().unwrap();
        let install_dir = dir.path().join("install");
        let install_bin = install_dir.join("bin");
        let data_dir = dir.path().join("data");
        let updates_dir = data_dir.join("updates");
        let data_bin = data_dir.join("bin");
        let logs_dir = dir.path().join("logs");

        for d in [&install_bin, &updates_dir, &data_bin, &logs_dir] {
            std::fs::create_dir_all(d).unwrap();
        }

        // Active binaries (MUST NEVER be deleted).
        let active_exe = install_dir.join("AgentAIProxy.exe");
        let active_inst_xray = install_bin.join("xray.exe");
        let active_data_xray = data_bin.join("xray.exe");
        std::fs::write(&active_exe, b"active-gui").unwrap();
        std::fs::write(&active_inst_xray, b"active-xray-inst").unwrap();
        std::fs::write(&active_data_xray, b"active-xray-data").unwrap();

        // Orphaned swap artifacts in install_dir and install_dir/bin (MUST be deleted).
        let orphan_prev = install_dir.join(".AgentAIProxy.exe.prev.12345");
        let orphan_new = install_bin.join(".xray.exe.new.67890");
        std::fs::write(&orphan_prev, b"old-gui").unwrap();
        std::fs::write(&orphan_new, b"half-xray").unwrap();

        // Orphaned part file in data_dir/bin from another PID (MUST be deleted).
        let orphan_bin_part = data_bin.join(".xray.zip.part.99999999.0");
        std::fs::write(&orphan_bin_part, b"partial").unwrap();

        // Active download part file for current PID (fresh -> MUST be kept).
        let active_bin_part = data_bin.join(format!(".xray.zip.part.{}.1", std::process::id()));
        std::fs::write(&active_bin_part, b"downloading").unwrap();

        let now = SystemTime::now();
        let two_hours_ago = now - Duration::from_secs(2 * 60 * 60);

        // Old (>1h) update artifacts in data_dir/updates/ (MUST be deleted).
        let old_zip = updates_dir.join("AgentAIProxy-v0.6.3-windows-x64.zip");
        let old_part = updates_dir.join(".AgentAIProxy-v0.6.3.part.111");
        let old_staging = updates_dir.join("staging-1000");
        std::fs::create_dir_all(&old_staging).unwrap();
        std::fs::write(old_staging.join("AgentAIProxy.exe"), b"staged").unwrap();
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&old_zip)
            .unwrap()
            .set_modified(two_hours_ago)
            .unwrap();
        std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&old_part)
            .unwrap()
            .set_modified(two_hours_ago)
            .unwrap();
        // Set mtime on staging directory itself by creating a handle? On Windows directory
        // set_modified works via testing with `now_future` in a separate check too; let's test
        // fresh files now and aged staging dir via `now + 2h` below.

        // Fresh (<1h) update artifacts in data_dir/updates/ (MUST be preserved).
        let fresh_zip = updates_dir.join("AgentAIProxy-v0.6.5-windows-x64.zip");
        let fresh_part = updates_dir.join(".AgentAIProxy-v0.6.5.part.222");
        let fresh_staging = updates_dir.join("staging-9999");
        std::fs::create_dir_all(&fresh_staging).unwrap();
        std::fs::write(fresh_staging.join("AgentAIProxy.exe"), b"fresh-staged").unwrap();
        std::fs::write(&fresh_zip, b"fresh-zip").unwrap();
        std::fs::write(&fresh_part, b"fresh-part").unwrap();

        // Oversized update-apply.log (> 512 KB) with distinct marker at the tail.
        let apply_log = logs_dir.join("update-apply.log");
        let mut big_log = String::with_capacity(600 * 1024);
        for i in 0..10_000 {
            big_log.push_str(&format!(
                "[2026-12-29] line-{i:05} applying update payload chunk\n"
            ));
        }
        big_log.push_str("TAIL_MARKER_LATEST_ENTRY\n");
        assert!(big_log.len() as u64 > UPDATE_LOG_MAX_BYTES);
        std::fs::write(&apply_log, &big_log).unwrap();

        let report = cleanup_startup_artifacts(Some(&install_dir), &data_dir, &logs_dir, now);

        // Orphans & old files removed.
        assert!(!orphan_prev.exists());
        assert!(!orphan_new.exists());
        assert!(!orphan_bin_part.exists());
        assert!(!old_zip.exists());
        assert!(!old_part.exists());
        assert!(report.removed_files >= 5);
        assert!(report.trimmed_log);

        // Active binaries & fresh (<1h) files preserved.
        assert!(active_exe.is_file());
        assert!(active_inst_xray.is_file());
        assert!(active_data_xray.is_file());
        assert!(active_bin_part.is_file());
        assert!(fresh_zip.is_file());
        assert!(fresh_part.is_file());
        assert!(fresh_staging.is_dir());

        // Log trimmed to <= 256 KB while keeping latest tail marker.
        let trimmed = std::fs::read_to_string(&apply_log).unwrap();
        assert!(trimmed.len() <= UPDATE_LOG_KEEP_BYTES);
        assert!(trimmed.contains("TAIL_MARKER_LATEST_ENTRY"));

        // Second sweep 2 hours later cleans the now-aged `staging-*` dirs and archives safely.
        let future = now + Duration::from_secs(2 * 60 * 60);
        let report2 = cleanup_startup_artifacts(Some(&install_dir), &data_dir, &logs_dir, future);
        assert!(!old_staging.exists());
        assert!(!fresh_staging.exists());
        assert!(!fresh_zip.exists());
        assert!(!fresh_part.exists());
        assert!(!active_bin_part.exists());
        assert_eq!(report2.removed_dirs, 2);
        // Active binaries STILL intact.
        assert!(active_exe.is_file());
        assert!(active_inst_xray.is_file());
        assert!(active_data_xray.is_file());
    }
}
