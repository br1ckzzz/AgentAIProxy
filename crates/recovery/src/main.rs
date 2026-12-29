#![deny(unsafe_code)]

//! Lightweight standalone emergency recovery utility for AgentAIProxy (no GUI / WebView runtime).
//!
//! Safely restores OS networking and application settings owned by AgentAIProxy:
//! - Stops running AgentAIProxy processes (main app, elevated helper, managed sidecars)
//! - Disables owned selective PAC and Proxy ENV variables
//! - Removes owned NRPT / Split-DNS rules and flushes OS DNS cache
//! - Cleans up leftover `198.18.0.0/15` split-tunnel routes
//! - Rolls back configured AI app settings/shims/shortcuts from SHA-256 verified backups
//! - With `--full-uninstall`, also removes OS autostart registration and leftover update/cache artifacts.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use agent_ai_proxy_app_manager::autostart;
use agent_ai_proxy_app_manager::recovery::{RecoveryOptions, RecoveryReport, recover_internet};
use agent_ai_proxy_app_manager::{
    apply_app_overrides, load_app_overrides_file, load_custom_apps_file, scan_installed_apps,
};
use agent_ai_proxy_core::AppPaths;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Default, PartialEq, Eq)]
struct RecoveryCliArgs {
    dry_run: bool,
    full_uninstall: bool,
    quiet: bool,
    json: bool,
    show_help: bool,
}

fn parse_args(args: &[String]) -> std::result::Result<RecoveryCliArgs, String> {
    let mut parsed = RecoveryCliArgs::default();
    for raw in args {
        match raw.as_str() {
            "--dry-run" => parsed.dry_run = true,
            "--full-uninstall" => parsed.full_uninstall = true,
            "--quiet" | "-q" => parsed.quiet = true,
            "--json" => parsed.json = true,
            "--help" | "-h" => parsed.show_help = true,
            other => {
                return Err(format!(
                    "Неизвестный флаг `{other}` (доступны: --dry-run, --full-uninstall, --quiet, --json, --help)"
                ));
            }
        }
    }
    Ok(parsed)
}

fn owned_process_targets_for_os(is_windows: bool) -> &'static [&'static str] {
    if is_windows {
        &[
            "AgentAIProxy.exe",
            "agent-ai-elevated-helper.exe",
            "xray.exe",
            "wireproxy.exe",
            "usque.exe",
        ]
    } else {
        &[
            "AgentAIProxy",
            "agent-ai-elevated-helper",
            "xray",
            "wireproxy",
            "usque",
        ]
    }
}

fn stop_owned_processes(dry_run: bool, actions: &mut Vec<String>) {
    let targets = owned_process_targets_for_os(cfg!(windows));

    if dry_run {
        actions.push(format!(
            "Будут остановлены процессы AgentAIProxy (если запущены): {}",
            targets.join(", ")
        ));
        return;
    }

    let mut stopped = Vec::new();
    for &name in targets {
        #[cfg(windows)]
        let ok = {
            let mut cmd = Command::new("taskkill.exe");
            cmd.args(["/F", "/IM", name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW);
            cmd.status().is_ok_and(|s| s.success())
        };
        #[cfg(not(windows))]
        let ok = {
            // Linux `/proc/<pid>/comm` truncates process names to 15 bytes (`TASK_COMM_LEN - 1`),
            // so `pkill -x` cannot match `agent-ai-elevated-helper` (24 bytes); use anchored `-f`.
            let mut cmd = Command::new("pkill");
            if name.len() <= 15 {
                cmd.args(["-x", name]);
            } else {
                cmd.args(["-f", &format!("(^|/){name}($| )")]);
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };

        if ok {
            stopped.push(name);
        }
    }

    if !stopped.is_empty() {
        actions.push(format!("Остановлены процессы: {}", stopped.join(", ")));
    }
}

fn cleanup_split_tunnel_route(dry_run: bool, actions: &mut Vec<String>) {
    if dry_run {
        actions.push("Будет проверен и очищен маршрут 198.18.0.0/15 (если остался)".to_string());
        return;
    }

    #[cfg(windows)]
    {
        let mut cmd = Command::new("netsh.exe");
        cmd.args([
            "interface",
            "ipv4",
            "delete",
            "route",
            "198.18.0.0/15",
            "interface=AgentAIProxy",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
        if cmd.status().is_ok_and(|s| s.success()) {
            actions.push("Удалён остаточный маршрут Wintun 198.18.0.0/15".to_string());
        }
    }

    #[cfg(not(windows))]
    {
        let route_ok = Command::new("ip")
            .args(["route", "del", "198.18.0.0/15", "dev", "agentaiproxy0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if route_ok {
            actions.push("Удалён остаточный маршрут TUN 198.18.0.0/15".to_string());
        }
        let link_ok = Command::new("ip")
            .args(["link", "del", "agentaiproxy0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if link_ok {
            actions.push("Удалён остаточный TUN-интерфейс agentaiproxy0".to_string());
        }
        let dns_revert_ok = Command::new("resolvectl")
            .args(["revert", "agentaiproxy0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if dns_revert_ok {
            let _ = Command::new("resolvectl")
                .args(["flush-caches"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            actions.push("Сброшены правила systemd-resolved на agentaiproxy0".to_string());
        }
    }
}

fn format_summary_text(report: &RecoveryReport, full_uninstall: bool) -> String {
    let mut out = String::new();
    if report.dry_run {
        out.push_str("AgentAIProxy Recovery — пробный запуск (--dry-run)\n\n");
    } else if report.succeeded {
        out.push_str("AgentAIProxy Recovery — сетевые настройки успешно восстановлены\n\n");
    } else {
        out.push_str("AgentAIProxy Recovery — завершено с предупреждениями\n\n");
    }

    if report.actions.is_empty() {
        out.push_str(
            "Следов активных настроек AgentAIProxy не обнаружено — всё уже в штатном состоянии.\n",
        );
    } else {
        out.push_str("Выполненные действия:\n");
        for item in &report.actions {
            out.push_str("  - ");
            out.push_str(item);
            out.push('\n');
        }
    }

    if !report.errors.is_empty() {
        out.push_str("\nПредупреждения / ошибки:\n");
        for err in &report.errors {
            out.push_str("  ! ");
            out.push_str(err);
            out.push('\n');
        }
    }

    if full_uninstall && !report.dry_run {
        out.push_str("\nРежим --full-uninstall: автозапуск отключён, можно безопасно удалить папку программы.\n");
    }

    out
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn show_windows_message_box(title: &str, body: &str, ok: bool) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MessageBoxW,
    };

    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let body_w: Vec<u16> = body.encode_utf16().chain(std::iter::once(0)).collect();
    let flags = MB_OK
        | if ok {
            MB_ICONINFORMATION
        } else {
            MB_ICONWARNING
        };
    // SAFETY: `title_w` and `body_w` are valid NUL-terminated UTF-16 buffers.
    unsafe {
        let _ = MessageBoxW(
            std::ptr::null_mut(),
            body_w.as_ptr(),
            title_w.as_ptr(),
            flags,
        );
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    if cli.show_help {
        println!(
            "AgentAIProxy Recovery — автономное восстановление сети и откат настроек\n\n\
             Использование:\n  AgentAIProxy-Recovery [--dry-run] [--full-uninstall] [--quiet] [--json]\n\n\
             Флаги:\n  --dry-run         Только проверить, что будет восстановлено, без изменений\n  \
             --full-uninstall  Дополнительно удалить автозапуск, updates/, icon-cache/ и временные файлы обновлений\n  \
             --quiet           Не показывать диалоговое окно (для скриптов)\n  \
             --json            Вывести отчёт в формате JSON"
        );
        return ExitCode::SUCCESS;
    }

    let mut pre_actions = Vec::new();
    stop_owned_processes(cli.dry_run, &mut pre_actions);

    let resolved_paths = AppPaths::resolve().ok();
    let backup_dir = resolved_paths
        .as_ref()
        .map(AppPaths::app_backups_dir)
        .unwrap_or_else(|| PathBuf::from("app-backups"));
    let custom_apps = resolved_paths
        .as_ref()
        .map(|p| load_custom_apps_file(&p.config_dir.join("custom-apps.json")))
        .unwrap_or_default();
    let overrides = resolved_paths
        .as_ref()
        .map(|p| load_app_overrides_file(&p.config_dir.join("app-overrides.json")))
        .unwrap_or_default();
    let app_entries = apply_app_overrides(scan_installed_apps(&custom_apps), &overrides);

    let mut report = recover_internet(RecoveryOptions {
        dry_run: cli.dry_run,
        gui_pid: None,
        backup_dir,
        app_entries,
    });

    cleanup_split_tunnel_route(cli.dry_run, &mut report.actions);

    if cli.full_uninstall {
        if cli.dry_run {
            report
                .actions
                .push("Будет удалена запись автозапуска AgentAIProxy".to_string());
        } else {
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("AgentAIProxy"));
            match autostart::set_windows_autostart(false, &exe, true) {
                Ok(_) => report
                    .actions
                    .push("Удалена запись автозапуска с системой".to_string()),
                Err(err) => report
                    .errors
                    .push(format!("Не удалось удалить автозапуск: {err}")),
            }
            let _ = autostart::clear_boot_proxy_cleanup_guard();
        }

        let install_dirs = collect_install_dirs(resolved_paths.as_ref());
        cleanup_full_uninstall_artifacts(
            resolved_paths.as_ref().map(|p| p.data_dir.as_path()),
            &install_dirs,
            cli.dry_run,
            &mut report.actions,
            &mut report.errors,
        );
    }

    // Prepend process termination actions at the front so the report reads chronologically.
    pre_actions.extend(report.actions);
    report.actions = pre_actions;
    report.succeeded = report.errors.is_empty();

    if cli.json {
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            println!("{json}");
        }
    } else {
        let summary = format_summary_text(&report, cli.full_uninstall);
        println!("{summary}");
        #[cfg(windows)]
        if !cli.quiet {
            show_windows_message_box("AgentAIProxy Recovery", &summary, report.succeeded);
        }
    }

    if report.succeeded {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn collect_install_dirs(paths: Option<&AppPaths>) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut push_unique = |candidate: PathBuf| {
        if !candidate.is_dir() {
            return;
        }
        let norm = normalize_path_for_dedup(&candidate);
        if !dirs.iter().any(|d| normalize_path_for_dedup(d) == norm) {
            dirs.push(candidate);
        }
    };

    if let Some(p) = paths
        && let Ok(raw) = std::fs::read_to_string(p.install_path_file())
    {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            push_unique(PathBuf::from(trimmed));
        }
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        push_unique(parent.to_path_buf());
    }

    dirs
}

fn normalize_path_for_dedup(path: &Path) -> String {
    #[cfg(windows)]
    {
        path.to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        let raw = path.to_string_lossy();
        let trimmed = raw.trim_end_matches('/');
        if trimmed.is_empty() && raw.starts_with('/') {
            "/".to_string()
        } else {
            trimmed.to_string()
        }
    }
}

fn is_part_artifact_name(name: &str) -> bool {
    name.contains(".part.")
}

fn is_swap_artifact_name(name: &str) -> bool {
    name.starts_with('.') && (name.contains(".prev.") || name.contains(".new."))
}

fn cleanup_matching_files_in_dir(
    dir: &Path,
    predicate: fn(&str) -> bool,
    dry_run: bool,
    label: &str,
    actions: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut matched = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if predicate(name) {
            matched.push(path);
        }
    }
    if matched.is_empty() {
        return;
    }

    if dry_run {
        actions.push(format!(
            "Будет удалено {} ({}) в {}",
            matched.len(),
            label,
            dir.display()
        ));
        return;
    }

    let mut removed = 0usize;
    for file in matched {
        match std::fs::remove_file(&file) {
            Ok(()) => removed += 1,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => errors.push(format!(
                "Не удалось удалить временный файл {}: {err}",
                file.display()
            )),
        }
    }
    if removed > 0 {
        actions.push(format!("Удалено {removed} ({label}) в {}", dir.display()));
    }
}

fn cleanup_dir_if_exists(
    dir: &Path,
    label: &str,
    dry_run: bool,
    actions: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if !dir.is_dir() {
        return;
    }
    if dry_run {
        actions.push(format!(
            "Будет удалена директория {label}: {}",
            dir.display()
        ));
        return;
    }
    match std::fs::remove_dir_all(dir) {
        Ok(()) => actions.push(format!("Удалена директория {label}: {}", dir.display())),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => errors.push(format!(
            "Не удалось удалить директорию {label} ({}): {err}",
            dir.display()
        )),
    }
}

fn cleanup_full_uninstall_artifacts(
    data_dir: Option<&Path>,
    install_dirs: &[PathBuf],
    dry_run: bool,
    actions: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if let Some(data) = data_dir {
        cleanup_dir_if_exists(
            &data.join("updates"),
            "кэша обновлений updates/",
            dry_run,
            actions,
            errors,
        );
        cleanup_dir_if_exists(
            &data.join("icon-cache"),
            "кэша иконок icon-cache/",
            dry_run,
            actions,
            errors,
        );
        cleanup_matching_files_in_dir(
            &data.join("bin"),
            is_part_artifact_name,
            dry_run,
            "временных файлов *.part.*",
            actions,
            errors,
        );
    }

    for install_dir in install_dirs {
        cleanup_matching_files_in_dir(
            install_dir,
            is_swap_artifact_name,
            dry_run,
            "остаточных файлов .*.prev.* / .*.new.*",
            actions,
            errors,
        );
        let install_bin = install_dir.join("bin");
        cleanup_matching_files_in_dir(
            &install_bin,
            is_swap_artifact_name,
            dry_run,
            "остаточных файлов .*.prev.* / .*.new.*",
            actions,
            errors,
        );
        cleanup_matching_files_in_dir(
            &install_bin,
            is_part_artifact_name,
            dry_run,
            "временных файлов *.part.*",
            actions,
            errors,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_cli_flags_and_rejects_unknown() {
        let ok = parse_args(&[
            "--dry-run".into(),
            "--full-uninstall".into(),
            "--quiet".into(),
            "--json".into(),
        ])
        .expect("valid flags");
        assert!(ok.dry_run);
        assert!(ok.full_uninstall);
        assert!(ok.quiet);
        assert!(ok.json);

        let err = parse_args(&["--unknown".into()]);
        assert!(err.is_err());
    }

    #[test]
    fn formats_clean_russian_summary() {
        let rep = RecoveryReport {
            dry_run: false,
            succeeded: true,
            actions: vec!["Disabled owned Windows selective PAC".to_string()],
            errors: Vec::new(),
        };
        let text = format_summary_text(&rep, true);
        assert!(text.contains("успешно восстановлены"));
        assert!(text.contains("Disabled owned Windows selective PAC"));
        assert!(text.contains("--full-uninstall"));
    }

    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let unique = format!(
                "aap-recovery-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let dir = std::env::temp_dir().join(unique);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn full_uninstall_artifact_cleanup_respects_dry_run_and_preserves_active_binaries() {
        let tmp = TestTempDir::new("cleanup");
        let data_dir = tmp.path().join("data");
        let install_dir = tmp.path().join("install");

        std::fs::create_dir_all(data_dir.join("updates").join("staging-123")).unwrap();
        std::fs::write(
            data_dir
                .join("updates")
                .join("AgentAIProxy-v0.6.4-windows-x64.zip"),
            b"zip",
        )
        .unwrap();
        std::fs::create_dir_all(data_dir.join("icon-cache")).unwrap();
        std::fs::write(data_dir.join("icon-cache").join("abc.png"), b"png").unwrap();
        std::fs::create_dir_all(data_dir.join("bin")).unwrap();
        let data_part = data_dir.join("bin").join(".xray.exe.part.123.0");
        let data_active = data_dir.join("bin").join("xray.exe");
        std::fs::write(&data_part, b"part").unwrap();
        std::fs::write(&data_active, b"active").unwrap();

        std::fs::create_dir_all(install_dir.join("bin")).unwrap();
        let prev_file = install_dir.join(".AgentAIProxy.exe.prev.99.0");
        let new_file = install_dir.join(".AgentAIProxy.exe.new.99.1");
        let active_exe = install_dir.join("AgentAIProxy.exe");
        let bin_prev = install_dir.join("bin").join(".wireproxy.exe.prev.99.2");
        let bin_part = install_dir.join("bin").join("wintun.dll.part.55");
        let bin_active = install_dir.join("bin").join("wireproxy.exe");
        for f in [
            &prev_file,
            &new_file,
            &active_exe,
            &bin_prev,
            &bin_part,
            &bin_active,
        ] {
            std::fs::write(f, b"data").unwrap();
        }

        // Dry run must report planned actions without deleting anything.
        let mut dry_actions = Vec::new();
        let mut dry_errors = Vec::new();
        cleanup_full_uninstall_artifacts(
            Some(&data_dir),
            std::slice::from_ref(&install_dir),
            true,
            &mut dry_actions,
            &mut dry_errors,
        );
        assert!(dry_errors.is_empty());
        assert!(!dry_actions.is_empty());
        assert!(data_dir.join("updates").is_dir());
        assert!(data_dir.join("icon-cache").is_dir());
        assert!(data_part.is_file());
        assert!(prev_file.is_file());
        assert!(new_file.is_file());

        // Real cleanup removes artifacts while keeping active binaries intact.
        let mut actions = Vec::new();
        let mut errors = Vec::new();
        cleanup_full_uninstall_artifacts(
            Some(&data_dir),
            std::slice::from_ref(&install_dir),
            false,
            &mut actions,
            &mut errors,
        );
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
        assert!(!data_dir.join("updates").exists());
        assert!(!data_dir.join("icon-cache").exists());
        assert!(!data_part.exists());
        assert!(!prev_file.exists());
        assert!(!new_file.exists());
        assert!(!bin_prev.exists());
        assert!(!bin_part.exists());
        assert!(data_active.is_file(), "active sidecar must be preserved");
        assert!(active_exe.is_file(), "active app exe must be preserved");
        assert!(bin_active.is_file(), "active install bin must be preserved");
    }

    #[test]
    fn owned_process_targets_include_usque_on_windows_and_linux() {
        let win_targets = owned_process_targets_for_os(true);
        assert!(win_targets.contains(&"usque.exe"));
        assert!(win_targets.contains(&"xray.exe"));
        assert!(win_targets.contains(&"wireproxy.exe"));
        assert!(win_targets.contains(&"AgentAIProxy.exe"));
        assert!(win_targets.contains(&"agent-ai-elevated-helper.exe"));

        let linux_targets = owned_process_targets_for_os(false);
        assert!(linux_targets.contains(&"usque"));
        assert!(linux_targets.contains(&"xray"));
        assert!(linux_targets.contains(&"wireproxy"));
        assert!(linux_targets.contains(&"AgentAIProxy"));
        assert!(linux_targets.contains(&"agent-ai-elevated-helper"));
    }

    #[test]
    fn linux_xdg_full_uninstall_cleanup_removes_orphans_and_preserves_usque_and_config() {
        let tmp = TestTempDir::new("linux-xdg-cleanup");
        // Simulate Linux XDG layout: ~/.local/share/AgentAIProxy, ~/.config/AgentAIProxy, /opt/AgentAIProxy
        let xdg_data = tmp.path().join(".local").join("share").join("AgentAIProxy");
        let xdg_config = tmp.path().join(".config").join("AgentAIProxy");
        let opt_install = tmp.path().join("opt").join("AgentAIProxy");

        std::fs::create_dir_all(xdg_data.join("updates").join("staging-700")).unwrap();
        std::fs::write(
            xdg_data
                .join("updates")
                .join("AgentAIProxy-v0.7.0-linux-arm64.tar.gz"),
            b"tgz",
        )
        .unwrap();
        std::fs::create_dir_all(xdg_data.join("icon-cache")).unwrap();
        std::fs::write(xdg_data.join("icon-cache").join("flatpak.png"), b"png").unwrap();
        std::fs::create_dir_all(xdg_data.join("bin")).unwrap();
        let usque_part = xdg_data.join("bin").join(".usque.bin.part.42.0");
        let usque_active = xdg_data.join("bin").join("usque");
        std::fs::write(&usque_part, b"part").unwrap();
        std::fs::write(&usque_active, b"usque-elf").unwrap();

        std::fs::create_dir_all(&xdg_config).unwrap();
        let user_cfg = xdg_config.join("config.v1.json");
        std::fs::write(&user_cfg, b"{}").unwrap();

        std::fs::create_dir_all(opt_install.join("bin")).unwrap();
        let app_active = opt_install.join("AgentAIProxy");
        let app_prev = opt_install.join(".AgentAIProxy.prev.42.0");
        let usque_inst_active = opt_install.join("bin").join("usque");
        let usque_inst_new = opt_install.join("bin").join(".usque.new.42.1");
        let xray_inst_part = opt_install.join("bin").join(".xray.part.42.2");
        for f in [
            &app_active,
            &app_prev,
            &usque_inst_active,
            &usque_inst_new,
            &xray_inst_part,
        ] {
            std::fs::write(f, b"elf").unwrap();
        }

        let mut actions = Vec::new();
        let mut errors = Vec::new();
        cleanup_full_uninstall_artifacts(
            Some(&xdg_data),
            std::slice::from_ref(&opt_install),
            false,
            &mut actions,
            &mut errors,
        );

        assert!(errors.is_empty(), "unexpected cleanup errors: {errors:?}");
        assert!(!xdg_data.join("updates").exists());
        assert!(!xdg_data.join("icon-cache").exists());
        assert!(!usque_part.exists());
        assert!(!app_prev.exists());
        assert!(!usque_inst_new.exists());
        assert!(!xray_inst_part.exists());

        assert!(usque_active.is_file(), "active Linux usque must remain");
        assert!(app_active.is_file(), "active Linux GUI binary must remain");
        assert!(
            usque_inst_active.is_file(),
            "active bundled Linux usque must remain"
        );
        assert!(user_cfg.is_file(), "XDG config.v1.json must be preserved");
    }
}
