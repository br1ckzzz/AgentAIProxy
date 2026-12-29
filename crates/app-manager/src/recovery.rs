use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

use agent_ai_proxy_dns_engine::windows_dns;
use agent_ai_proxy_elevated_helper::ElevatedClient;
use serde::{Deserialize, Serialize};

use crate::{AppEntry, AppFamily, autostart, rollback_app, windows_pac};

const ELEVATED_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const ELEVATED_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(4);

/// Options controlling offline internet recovery.
#[derive(Debug, Clone)]
pub struct RecoveryOptions {
    pub dry_run: bool,
    pub gui_pid: Option<u32>,
    pub backup_dir: PathBuf,
    pub app_entries: Vec<AppEntry>,
}

/// Result summary returned by `recover_internet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub dry_run: bool,
    pub succeeded: bool,
    pub actions: Vec<String>,
    pub errors: Vec<String>,
}

/// Performs offline recovery to restore normal internet connectivity:
/// - Disables AgentAIProxy-owned Windows selective PAC (`AutoConfigURL`)
/// - Clears AgentAIProxy-owned `HKCU\Environment` proxy variables
/// - Tears down any running resident `elevated-helper` (NRPT / Wintun / Winws)
/// - Rolls back configured app settings/shims/shortcuts from SHA-256 verified backups
///
/// When `opts.dry_run` is `true`, NO OS, registry, process, or filesystem state is mutated.
pub fn recover_internet(opts: RecoveryOptions) -> RecoveryReport {
    let mut actions = Vec::new();
    let mut errors = Vec::new();

    let entries = collect_recovery_entries(&opts.app_entries, &opts.backup_dir);

    if opts.dry_run {
        match windows_pac::active_owned_pac() {
            Ok(Some(url)) => {
                actions.push(format!("Would disable owned Windows PAC ({url})"));
            }
            Ok(None) => {}
            Err(err) => errors.push(format!("Failed to inspect Windows PAC state: {err}")),
        }

        match windows_pac::has_owned_proxy_env() {
            Ok(true) => {
                actions.push("Would clear owned HKCU\\Environment proxy variables".to_string());
            }
            Ok(false) => {}
            Err(err) => errors.push(format!("Failed to inspect proxy environment state: {err}")),
        }

        if let Some(pid) = opts.gui_pid {
            actions.push(format!(
                "Would tear down elevated helper (NRPT/Wintun/Winws) for GUI PID {pid}"
            ));
        }

        if windows_dns::has_owned_nrpt_rules().unwrap_or(false) {
            actions.push(
                "Found leftover AgentAIProxy NRPT rules in Windows DNS policy (would remove)"
                    .to_string(),
            );
        }

        for app in &entries {
            let Ok(clean_id) = crate::validate_app_id(&app.id) else {
                errors.push(format!("Skipped invalid app id `{}`", app.id));
                continue;
            };
            let has_manifest = opts
                .backup_dir
                .join(clean_id)
                .join("manifest.json")
                .is_file();
            if app.configured || has_manifest {
                actions.push(format!(
                    "Would roll back app configuration for {} ({})",
                    app.display_name, clean_id
                ));
            }
        }

        return RecoveryReport {
            dry_run: true,
            succeeded: errors.is_empty(),
            actions,
            errors,
        };
    }

    match windows_pac::disable_owned_pac() {
        Ok(true) => actions.push("Disabled owned Windows selective PAC".to_string()),
        Ok(false) => {}
        Err(err) => errors.push(format!("Failed to disable owned Windows PAC: {err}")),
    }

    match windows_pac::clear_owned_proxy_env() {
        Ok(true) => actions.push("Cleared owned HKCU\\Environment proxy variables".to_string()),
        Ok(false) => {}
        Err(err) => errors.push(format!("Failed to clear owned proxy env vars: {err}")),
    }

    let _ = autostart::clear_boot_proxy_cleanup_guard();

    if let Some(pid) = opts.gui_pid {
        teardown_elevated_helper(pid, &mut actions, &mut errors);
    }

    if windows_dns::has_owned_nrpt_rules().unwrap_or(false) {
        match windows_dns::remove_owned_nrpt_native(true) {
            Ok(removed) if removed > 0 => actions.push(format!(
                "Removed {removed} leftover AgentAIProxy NRPT rule(s) from Windows DNS policy"
            )),
            Ok(_) => {}
            Err(err) => errors.push(format!(
                "Leftover AgentAIProxy NRPT rules remain in Windows DNS policy (administrator privileges required; use «Восстановить DNS»): {err}"
            )),
        }
    }

    // Flush OS DNS cache so stale Fake-IP (198.18.x.x) or cached split-tunnel records
    // are immediately cleared and apps reconnect on the regular network adapter.
    if agent_ai_proxy_dns_engine::nrpt_native::flush_dns_resolver_cache_native() {
        actions.push("Flushed Windows DNS resolver cache".to_string());
    }

    for app in &entries {
        let Ok(clean_id) = crate::validate_app_id(&app.id) else {
            errors.push(format!("Skipped invalid app id `{}`", app.id));
            continue;
        };
        let has_manifest = opts
            .backup_dir
            .join(clean_id)
            .join("manifest.json")
            .is_file();
        if !app.configured && !has_manifest {
            continue;
        }
        match rollback_app(app, &opts.backup_dir) {
            Ok(report) => {
                actions.push(format!(
                    "Rolled back {} ({} restored, {} removed)",
                    app.id,
                    report.restored_files.len(),
                    report.removed_files.len()
                ));
            }
            Err(err) => {
                errors.push(format!("Failed to roll back `{}`: {err}", app.id));
            }
        }
    }

    RecoveryReport {
        dry_run: false,
        succeeded: errors.is_empty(),
        actions,
        errors,
    }
}

fn collect_recovery_entries(
    app_entries: &[AppEntry],
    backup_dir: &std::path::Path,
) -> Vec<AppEntry> {
    let mut entries = app_entries.to_vec();
    let mut seen: HashSet<String> = app_entries
        .iter()
        .map(|a| a.id.trim().to_ascii_lowercase())
        .collect();
    if let Ok(rd) = std::fs::read_dir(backup_dir) {
        for item in rd.flatten() {
            let path = item.path();
            if !path.is_dir() || !path.join("manifest.json").is_file() {
                continue;
            }
            let dir_name = item.file_name().to_string_lossy().into_owned();
            let Ok(clean_id) = crate::validate_app_id(&dir_name) else {
                continue;
            };
            if seen.insert(clean_id.to_ascii_lowercase()) {
                entries.push(AppEntry {
                    id: clean_id.to_string(),
                    display_name: clean_id.to_string(),
                    family: AppFamily::Custom,
                    exe_path: None,
                    config_path: None,
                    is_cli: false,
                    is_msix: false,
                    installed: false,
                    configured: true,
                    custom: true,
                    chromium_flag_only: false,
                    icon_data_url: None,
                });
            }
        }
    }
    entries
}

fn teardown_elevated_helper(pid: u32, actions: &mut Vec<String>, errors: &mut Vec<String>) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            errors.push(format!(
                "Failed to build async runtime for elevated helper teardown: {err}"
            ));
            return;
        }
    };

    rt.block_on(async move {
        let client = match tokio::time::timeout(
            ELEVATED_CONNECT_TIMEOUT,
            ElevatedClient::connect_existing(pid),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(_)) => return,
            Err(_) => {
                errors.push(format!(
                    "Timed out connecting to elevated helper pipe for PID {pid}"
                ));
                return;
            }
        };

        match tokio::time::timeout(ELEVATED_SHUTDOWN_TIMEOUT, client.shutdown()).await {
            Ok(Ok(())) => actions.push(
                "Shut down resident elevated helper (stopped NRPT/Wintun/Winws and restored DNS)"
                    .to_string(),
            ),
            Ok(Err(err)) => errors.push(format!("Elevated helper shutdown failed: {err}")),
            Err(_) => errors.push("Elevated helper shutdown timed out".to_string()),
        }
    });
}
