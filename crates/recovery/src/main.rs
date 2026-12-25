#![deny(unsafe_code)]

//! Lightweight standalone emergency recovery utility for AgentAIProxy (no GUI / WebView runtime).
//!
//! Safely restores OS networking and application settings owned by AgentAIProxy:
//! - Stops running AgentAIProxy processes (main app, elevated helper, managed sidecars)
//! - Disables owned selective PAC and Proxy ENV variables
//! - Removes owned NRPT / Split-DNS rules and flushes OS DNS cache
//! - Cleans up leftover `198.18.0.0/15` split-tunnel routes
//! - Rolls back configured AI app settings/shims/shortcuts from SHA-256 verified backups
//! - With `--full-uninstall`, also removes OS autostart registration.

use std::path::PathBuf;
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

fn stop_owned_processes(dry_run: bool, actions: &mut Vec<String>) {
    #[cfg(windows)]
    let targets = [
        "AgentAIProxy.exe",
        "agent-ai-elevated-helper.exe",
        "xray.exe",
        "wireproxy.exe",
    ];
    #[cfg(not(windows))]
    let targets = [
        "AgentAIProxy",
        "agent-ai-elevated-helper",
        "xray",
        "wireproxy",
    ];

    if dry_run {
        actions.push(format!(
            "Будут остановлены процессы AgentAIProxy (если запущены): {}",
            targets.join(", ")
        ));
        return;
    }

    let mut stopped = Vec::new();
    for name in targets {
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
        let ok = Command::new("pkill")
            .args(["-x", name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());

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
             --full-uninstall  Дополнительно удалить автозапуск с системой\n  \
             --quiet           Не показывать диалоговое окно (для скриптов)\n  \
             --json            Вывести отчёт в формате JSON"
        );
        return ExitCode::SUCCESS;
    }

    let mut pre_actions = Vec::new();
    stop_owned_processes(cli.dry_run, &mut pre_actions);

    let backup_dir = AppPaths::resolve()
        .map(|p| p.app_backups_dir())
        .unwrap_or_else(|_| PathBuf::from("app-backups"));
    let custom_apps = AppPaths::resolve()
        .map(|p| load_custom_apps_file(&p.config_dir.join("custom-apps.json")))
        .unwrap_or_default();
    let overrides = AppPaths::resolve()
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
}
