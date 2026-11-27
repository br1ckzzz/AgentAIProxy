use std::sync::Arc;

use agent_ai_proxy_core::AiService;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

use crate::state::AppCoordinator;

const TRAY_ID: &str = "agent-ai-proxy-tray";
const MENU_SHOW: &str = "tray_show_window";
const MENU_AUTOROUTE: &str = "tray_auto_route";
const MENU_RECOVER: &str = "tray_recover_internet";
const MENU_EXIT: &str = "tray_exit";

const TRAY_ICON_PNG: &[u8] = include_bytes!("../icons/icon.png");

/// Configures the Windows system tray icon and context menu for `AgentAIProxy`.
pub fn setup_tray(app: &AppHandle, coordinator: Arc<AppCoordinator>) -> tauri::Result<()> {
    let show_item = MenuItem::with_id(app, MENU_SHOW, "Показать окно", true, None::<&str>)?;
    let autoroute_item = MenuItem::with_id(
        app,
        MENU_AUTOROUTE,
        "Автоподбор маршрута",
        true,
        None::<&str>,
    )?;
    let recover_item = MenuItem::with_id(
        app,
        MENU_RECOVER,
        "Восстановить интернет",
        true,
        None::<&str>,
    )?;
    let sep = PredefinedMenuItem::separator(app)?;
    let exit_item = MenuItem::with_id(app, MENU_EXIT, "Выход", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[&show_item, &autoroute_item, &recover_item, &sep, &exit_item],
    )?;

    let icon = tauri::image::Image::from_bytes(TRAY_ICON_PNG)?;
    let coord_for_menu = Arc::clone(&coordinator);

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("AgentAIProxy")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| {
            let id = event.id().as_ref();
            match id {
                MENU_SHOW => {
                    show_main_window(app_handle);
                }
                MENU_AUTOROUTE => {
                    let coord = Arc::clone(&coord_for_menu);
                    tauri::async_runtime::spawn(async move {
                        let _ = coord
                            .run_auto_route_and_prepare(AiService::Antigravity, None, true)
                            .await;
                    });
                }
                MENU_RECOVER => {
                    let coord = Arc::clone(&coord_for_menu);
                    tauri::async_runtime::spawn(async move {
                        let _ = coord.recover_internet_cmd(false).await;
                    });
                }
                MENU_EXIT => {
                    let coord = Arc::clone(&coord_for_menu);
                    let handle = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        coord.shutdown().await;
                        handle.exit(0);
                    });
                }
                _ => {}
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

/// Restores and focuses the main window from minimized or hidden-to-tray state.
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}
