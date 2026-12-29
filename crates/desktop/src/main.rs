#![deny(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process::ExitCode;
use std::sync::Arc;

use agent_ai_proxy_app_manager::{autostart, windows_pac};
use agent_ai_proxy_core::{AppPaths, LogRingBuffer, RedactingLogLayer};
use agent_ai_proxy_desktop::commands;
use agent_ai_proxy_desktop::shutdown_hook::ShutdownHookGuard;
use agent_ai_proxy_desktop::single_instance::{SingleInstanceGuard, attach_parent_console};
use agent_ai_proxy_desktop::state::{AppCoordinator, CliCommand, parse_cli_args, run_cli_recover};
use agent_ai_proxy_desktop::tray;
use tauri::{Manager, RunEvent, WindowEvent};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

fn main() -> ExitCode {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    let command = match parse_cli_args(&cli_args) {
        Ok(cmd) => cmd,
        Err(err) => {
            attach_parent_console();
            eprintln!("AgentAIProxy: {err}");
            return ExitCode::from(2);
        }
    };

    if let CliCommand::Recover { dry_run } = command {
        attach_parent_console();
        let report = run_cli_recover(dry_run);
        if let Ok(json) = serde_json::to_string_pretty(&report) {
            println!("{json}");
        }
        return if report.succeeded {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    if let CliCommand::RecoverProxyOnBoot = command {
        // Crash/power-loss safety net triggered via HKCU\...\RunOnce: probe non-destructively
        // without claiming `SingleInstanceGuard` so a concurrently starting `--autostart` GUI
        // instance is never blocked from launching.
        if !SingleInstanceGuard::is_another_instance_running() {
            let _ = windows_pac::disable_owned_pac();
            let _ = windows_pac::clear_owned_proxy_env();
            let _ = autostart::clear_boot_proxy_cleanup_guard();
        }
        return ExitCode::SUCCESS;
    }

    let (minimized, autostart) = match command {
        CliCommand::RunGui {
            minimized,
            autostart,
        } => (minimized, autostart),
        CliCommand::Recover { .. } | CliCommand::RecoverProxyOnBoot => (false, false),
    };

    let _single_instance = match SingleInstanceGuard::acquire() {
        Ok(Some(guard)) => guard,
        Ok(None) => {
            // Another instance is already running; exit cleanly without duplicating listeners.
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            attach_parent_console();
            eprintln!("AgentAIProxy single-instance check failed: {err}");
            return ExitCode::FAILURE;
        }
    };

    let logger = Arc::new(LogRingBuffer::new(2000));
    let logs_dir = AppPaths::resolve().ok().map(|p| p.logs_dir());
    let _ = tracing_subscriber::registry()
        .with(RedactingLogLayer::new((*logger).clone(), logs_dir))
        .try_init();

    let coordinator = match tauri::async_runtime::block_on(AppCoordinator::new_with_logger(
        None,
        Arc::clone(&logger),
    )) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            attach_parent_console();
            eprintln!("AgentAIProxy failed to initialize backend coordinator: {err}");
            return ExitCode::FAILURE;
        }
    };

    let coord_for_setup = Arc::clone(&coordinator);
    let coord_for_events = Arc::clone(&coordinator);
    let coord_for_window = Arc::clone(&coordinator);
    let coord_for_os_shutdown = Arc::clone(&coordinator);

    let _shutdown_hook = ShutdownHookGuard::install(move || {
        // Immediately wipe owned Windows PAC / ProxyEnv / RunOnce (< 2 ms, no HWND_BROADCAST)
        // before awaiting async sidecar/helper shutdown so a fast reboot can never leave stale
        // proxy settings behind.
        let _ = windows_pac::disable_owned_pac_no_notify();
        let _ = windows_pac::clear_owned_proxy_env_no_notify();
        let _ = autostart::clear_boot_proxy_cleanup_guard();
        tauri::async_runtime::block_on(coord_for_os_shutdown.shutdown_for_os_session_end());
    });

    let builder = tauri::Builder::default()
        .manage(Arc::clone(&coordinator))
        .setup(move |app| {
            let handle = app.handle().clone();
            coord_for_setup.attach_app_handle(handle.clone());
            tray::setup_tray(&handle, Arc::clone(&coord_for_setup))?;
            if autostart {
                coord_for_setup.spawn_autostart_sequence();
            }

            if let Some(window) = app.get_webview_window("main") {
                if let Ok(icon) =
                    tauri::image::Image::from_bytes(include_bytes!("../icons/icon.png"))
                {
                    let _ = window.set_icon(icon);
                }
                #[cfg(target_os = "windows")]
                {
                    let _ = window.set_effects(
                        tauri::window::EffectsBuilder::new()
                            .effect(tauri::window::Effect::Mica)
                            .build(),
                    );
                }
                let startup_mode = coord_for_setup.current_ui_mode();
                let startup_sz = coord_for_setup.window_size_for_mode(startup_mode);
                coord_for_setup
                    .suppress_window_resize_tracking(std::time::Duration::from_millis(500));
                let _ = window.set_size(tauri::LogicalSize::new(
                    f64::from(startup_sz.width),
                    f64::from(startup_sz.height),
                ));
                if !minimized {
                    let _ = window.show();
                }
            }
            Ok(())
        })
        .on_window_event(move |window, event| match event {
            WindowEvent::Resized(phys) => {
                if !window.is_minimized().unwrap_or(false)
                    && !window.is_maximized().unwrap_or(false)
                    && phys.width > 0
                    && phys.height > 0
                {
                    let scale = window.scale_factor().unwrap_or(1.0);
                    let logical = phys.to_logical::<f64>(scale);
                    coord_for_window.on_user_window_resized(
                        logical.width.round() as u32,
                        logical.height.round() as u32,
                    );
                }
            }
            WindowEvent::CloseRequested { api, .. } => {
                // Flush any pending window resize, then hide to tray.
                coord_for_window.flush_window_size_if_needed();
                api.prevent_close();
                let _ = window.hide();
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            // General & Updates
            commands::get_app_state,
            commands::set_theme,
            commands::set_ui_mode,
            commands::check_model_response_live,
            commands::export_settings_bundle,
            commands::import_settings_bundle,
            commands::check_nrpt_effective,
            commands::set_autostart_settings,
            commands::set_check_prereleases,
            commands::check_updates,
            commands::download_and_apply_update,
            commands::save_github_pat,
            commands::recover_internet,
            commands::download_sidecar,
            // Apps (Tab 1)
            commands::scan_apps,
            commands::add_custom_app,
            commands::remove_custom_app,
            commands::update_app_paths,
            commands::pick_file,
            commands::launch_app,
            commands::setup_app,
            commands::rollback_app,
            commands::verify_repair_app,
            commands::set_block_updaters,
            commands::set_app_launch_options,
            // Connection & Routing (Tab 2)
            commands::list_profiles,
            commands::import_profile_uri,
            commands::save_profile,
            commands::delete_profile,
            commands::activate_profile,
            commands::activate_and_verify_profile,
            commands::run_auto_route,
            commands::run_auto_route_and_prepare,
            commands::scan_public_tunnels,
            commands::set_dpi_strategy,
            commands::apply_strategy_and_scan,
            commands::probe_dpi_strategies,
            commands::probe_and_apply_dpi,
            commands::toggle_windows_pac,
            commands::toggle_split_wintun,
            commands::toggle_windows_proxy_env,
            commands::export_browser_extension,
            commands::save_routing_rules,
            commands::set_proxy_all_foreign,
            commands::set_bridge_connected,
            commands::set_kill_switch,
            commands::set_route_pinned,
            commands::set_service_route_override,
            commands::set_service_route_config,
            commands::auto_route_service_group,
            commands::run_deep_strategy_sweep,
            commands::apply_deep_sweep_result,
            commands::probe_service_route,
            commands::save_bridge_ports,
            commands::list_subscriptions,
            commands::add_subscription,
            commands::refresh_subscription,
            commands::delete_subscription,
            commands::ping_all_profiles,
            // DNS (Tab 3)
            commands::list_dns_servers,
            commands::save_custom_dns,
            commands::delete_custom_dns,
            commands::import_mobileconfig,
            commands::select_active_dns,
            commands::run_dns_benchmark,
            commands::toggle_system_nrpt,
            commands::apply_manual_adapter_dns,
            commands::restore_system_dns,
            commands::full_reset_dns_nrpt,
            // Logs (Tab 4)
            commands::get_logs,
            commands::clear_logs,
            commands::export_redacted_logs,
            commands::get_traffic_events,
            commands::clear_traffic_events,
            // Diagnostics (Tab 5)
            commands::run_service_diagnostics,
            commands::run_client_audit,
            commands::run_system_conflict_scan,
            commands::run_full_diagnostics,
            commands::check_antigravity_preflight,
            commands::scan_external_vpn_proxies,
            // Antigravity Accounts & Quotas (Tab 6)
            commands::list_antigravity_accounts,
            commands::capture_current_antigravity_account,
            commands::import_antigravity_tools_accounts,
            commands::scan_all_antigravity_accounts,
            commands::import_antigravity_accounts_from_path,
            commands::switch_antigravity_account,
            commands::refresh_antigravity_quotas,
            commands::delete_antigravity_account,
            commands::save_antigravity_oauth_client,
        ]);

    let app = match builder.build(tauri::generate_context!()) {
        Ok(a) => a,
        Err(err) => {
            attach_parent_console();
            eprintln!("AgentAIProxy Tauri build failed: {err}");
            tauri::async_runtime::block_on(coordinator.shutdown());
            return ExitCode::FAILURE;
        }
    };

    app.run(move |_app_handle, event| {
        if let RunEvent::Exit = event {
            tauri::async_runtime::block_on(coord_for_events.shutdown());
        }
    });

    ExitCode::SUCCESS
}
