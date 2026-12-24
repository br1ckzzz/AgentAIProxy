use std::sync::Arc;

use agent_ai_proxy_core::{AiService, AntigravityAccount};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

use crate::state::{AppCoordinator, EVENT_OPEN_UPDATE_MODAL, ProxyProfileView, RouteStateSnapshot};

const TRAY_ID: &str = "agent-ai-proxy-tray";
const MENU_STATUS: &str = "tray_status_header";
const MENU_UPDATE: &str = "tray_open_update";
const MENU_SHOW: &str = "tray_show_window";
const MENU_TOGGLE_CONNECT: &str = "tray_toggle_connect";
const MENU_AUTOROUTE: &str = "tray_auto_route";
const MENU_RECOVER: &str = "tray_recover_internet";
const MENU_EXIT: &str = "tray_exit";
const PROFILE_ID_PREFIX: &str = "tray_profile:";
const ACCOUNT_ID_PREFIX: &str = "tray_ag_account:";
const MAX_TRAY_PROFILES: usize = 12;
const MAX_TRAY_ACCOUNTS: usize = 10;

const TRAY_ICON_PNG: &[u8] = include_bytes!("../icons/icon.png");

/// Builds a concise single-line tooltip summarizing active route, exit country/latency, and modes.
pub fn format_tray_tooltip(route: &RouteStateSnapshot, available_update: Option<&str>) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let update_suffix = available_update
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|ver| format!(" · Обновление {ver}"))
        .unwrap_or_default();
    if route.kill_switch_tripped {
        return format!(
            "AgentAIProxy {version} · KILL SWITCH (трафик ИИ заблокирован){update_suffix}"
        )
        .chars()
        .take(124)
        .collect();
    }
    if route.bridge_paused {
        return format!("AgentAIProxy {version} · Отключён (напрямую){update_suffix}")
            .chars()
            .take(124)
            .collect();
    }
    let mut meta = Vec::new();
    if let Some(country) = route.exit_country.as_deref().filter(|s| !s.is_empty()) {
        meta.push(country.to_string());
    }
    if let Some(ms) = route.last_latency_ms {
        meta.push(format!("{ms} мс"));
    }
    let meta_str = if meta.is_empty() {
        String::new()
    } else {
        format!(" ({})", meta.join(", "))
    };
    let mut modes = Vec::new();
    if route.windows_pac_enabled {
        modes.push("PAC");
    }
    if route.split_wintun_enabled {
        modes.push("Wintun");
    }
    let mode_str = if modes.is_empty() {
        format!("127.0.0.1:{}", route.bridge_port)
    } else {
        modes.join("+")
    };
    let pinned_str = if route.route_pinned {
        " · Закреплён"
    } else {
        ""
    };
    let full = format!(
        "AgentAIProxy {version} · {}{meta_str}{pinned_str} · {mode_str}{update_suffix}",
        route.active_profile_name
    );
    full.chars().take(124).collect()
}

/// Builds the tray context menu with live route summary, quick profile switcher, and Antigravity account switcher.
pub fn build_tray_menu(
    app: &AppHandle,
    route: &RouteStateSnapshot,
    profiles: &[ProxyProfileView],
    accounts: &[AntigravityAccount],
    active_account_id: Option<&str>,
    available_update: Option<&str>,
) -> tauri::Result<Menu<tauri::Wry>> {
    let status_label = if route.kill_switch_tripped {
        "Статус: Kill Switch — трафик ИИ заблокирован".to_string()
    } else if route.bridge_paused {
        "Статус: Отключён (весь трафик напрямую)".to_string()
    } else {
        format!(
            "Маршрут: {}{}",
            route.active_profile_name,
            route
                .last_latency_ms
                .map(|ms| format!(" ({ms} мс)"))
                .unwrap_or_default()
        )
    };
    let status_item = MenuItem::with_id(app, MENU_STATUS, status_label, false, None::<&str>)?;
    let show_item = MenuItem::with_id(app, MENU_SHOW, "Показать окно", true, None::<&str>)?;
    let toggle_connect_label = if route.bridge_paused {
        "Подключить обход"
    } else {
        "Отключить обход (напрямую)"
    };
    let toggle_connect_item = MenuItem::with_id(
        app,
        MENU_TOGGLE_CONNECT,
        toggle_connect_label,
        true,
        None::<&str>,
    )?;

    let mut profile_items: Vec<MenuItem<tauri::Wry>> = Vec::new();
    for p in profiles
        .iter()
        .filter(|p| p.enabled)
        .take(MAX_TRAY_PROFILES)
    {
        let label = if p.active {
            format!("✓ {}", p.name)
        } else {
            p.name.clone()
        };
        let item = MenuItem::with_id(
            app,
            format!("{PROFILE_ID_PREFIX}{}", p.id),
            label,
            true,
            None::<&str>,
        )?;
        profile_items.push(item);
    }
    let profile_refs: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = profile_items
        .iter()
        .map(|i| i as &dyn tauri::menu::IsMenuItem<tauri::Wry>)
        .collect();
    let quick_submenu = Submenu::with_items(
        app,
        "Быстрый профиль",
        !profile_refs.is_empty(),
        &profile_refs,
    )?;

    let mut account_items: Vec<MenuItem<tauri::Wry>> = Vec::new();
    for acc in accounts.iter().take(MAX_TRAY_ACCOUNTS) {
        let is_active = active_account_id == Some(acc.id.as_str());
        let min_pct = acc
            .quota
            .as_ref()
            .and_then(|q| q.models.iter().map(|m| m.remaining_percent).min());
        let quota_suffix = min_pct.map(|pct| format!(" ({pct}%)")).unwrap_or_default();
        let label = if is_active {
            format!("● {}{quota_suffix}", acc.email)
        } else {
            format!("{}{quota_suffix}", acc.email)
        };
        let item = MenuItem::with_id(
            app,
            format!("{ACCOUNT_ID_PREFIX}{}", acc.id),
            label,
            true,
            None::<&str>,
        )?;
        account_items.push(item);
    }
    let account_refs: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = account_items
        .iter()
        .map(|i| i as &dyn tauri::menu::IsMenuItem<tauri::Wry>)
        .collect();
    let account_submenu = Submenu::with_items(
        app,
        "Аккаунт Antigravity",
        !account_refs.is_empty(),
        &account_refs,
    )?;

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
    let sep_top = PredefinedMenuItem::separator(app)?;
    let sep_bottom = PredefinedMenuItem::separator(app)?;
    let exit_item = MenuItem::with_id(app, MENU_EXIT, "Выход", true, None::<&str>)?;

    let update_item = match available_update.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ver) => Some(MenuItem::with_id(
            app,
            MENU_UPDATE,
            format!("Доступно обновление {ver}…"),
            true,
            None::<&str>,
        )?),
        None => None,
    };

    let mut items: Vec<&dyn tauri::menu::IsMenuItem<tauri::Wry>> = vec![&status_item];
    if let Some(ref upd) = update_item {
        items.push(upd);
    }
    items.extend_from_slice(&[
        &sep_top,
        &show_item,
        &toggle_connect_item,
        &quick_submenu,
        &account_submenu,
        &autoroute_item,
        &recover_item,
        &sep_bottom,
        &exit_item,
    ]);

    Menu::with_items(app, &items)
}

/// Refreshes the system tray tooltip and context menu after route, profile, account, or update changes.
pub fn refresh_tray(
    app: &AppHandle,
    route: &RouteStateSnapshot,
    profiles: &[ProxyProfileView],
    accounts: &[AntigravityAccount],
    active_account_id: Option<&str>,
    available_update: Option<&str>,
) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let _ = tray.set_tooltip(Some(format_tray_tooltip(route, available_update)));
    if let Ok(menu) = build_tray_menu(
        app,
        route,
        profiles,
        accounts,
        active_account_id,
        available_update,
    ) {
        let _ = tray.set_menu(Some(menu));
    }
}

/// Configures the Windows system tray icon and context menu for `AgentAIProxy`.
pub fn setup_tray(app: &AppHandle, coordinator: Arc<AppCoordinator>) -> tauri::Result<()> {
    let route = coordinator.route_state_snapshot();
    let profiles = coordinator.list_profiles();
    let snap = coordinator.antigravity_tray_snapshot();
    let update_ver = coordinator.available_update_version();
    let menu = build_tray_menu(
        app,
        &route,
        &profiles,
        &snap.0,
        snap.1.as_deref(),
        update_ver.as_deref(),
    )?;
    let tooltip = format_tray_tooltip(&route, update_ver.as_deref());

    let icon = tauri::image::Image::from_bytes(TRAY_ICON_PNG)?;
    let coord_for_menu = Arc::clone(&coordinator);

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip(tooltip)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app_handle, event| {
            let id = event.id().as_ref();
            if let Some(profile_id) = id.strip_prefix(PROFILE_ID_PREFIX) {
                let coord = Arc::clone(&coord_for_menu);
                let pid = profile_id.to_string();
                tauri::async_runtime::spawn(async move {
                    let _ = coord
                        .activate_and_verify_profile(&pid, AiService::Antigravity, true)
                        .await;
                });
                return;
            }
            if let Some(account_id) = id.strip_prefix(ACCOUNT_ID_PREFIX) {
                let coord = Arc::clone(&coord_for_menu);
                let aid = account_id.to_string();
                tauri::async_runtime::spawn(async move {
                    if let Err(err) = coord
                        .switch_antigravity_account(&aid, "classic", true)
                        .await
                    {
                        coord.push_log("Antigravity", &format!("Tray switch failed: {err}"));
                    }
                });
                return;
            }
            match id {
                MENU_UPDATE => {
                    show_main_window(app_handle);
                    let _ = app_handle.emit(EVENT_OPEN_UPDATE_MODAL, ());
                }
                MENU_SHOW => {
                    show_main_window(app_handle);
                }
                MENU_TOGGLE_CONNECT => {
                    let coord = Arc::clone(&coord_for_menu);
                    tauri::async_runtime::spawn(async move {
                        let currently_paused = coord.route_state_snapshot().bridge_paused;
                        let _ = coord.set_bridge_connected(currently_paused).await;
                    });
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

#[cfg(test)]
mod tests {
    use super::format_tray_tooltip;
    use crate::state::RouteStateSnapshot;
    use agent_ai_proxy_core::DpiStrategy;

    #[test]
    fn tray_tooltip_includes_version_profile_and_flags() {
        let snap = RouteStateSnapshot {
            active_profile_id: Some("se-vless".to_string()),
            active_profile_name: "SE VLESS".to_string(),
            target_label: "xray://se.example:443".to_string(),
            bridge_port: 18080,
            socks_port: Some(18081),
            dpi_strategy: DpiStrategy::AutoCombo,
            exit_ip: None,
            exit_country: Some("SE".to_string()),
            last_latency_ms: Some(42),
            windows_pac_enabled: true,
            split_wintun_enabled: false,
            windows_proxy_env_enabled: false,
            system_nrpt_enabled: false,
            public_pool_enabled: true,
            proxy_all_foreign: false,
            bridge_paused: false,
            kill_switch_enabled: false,
            kill_switch_tripped: false,
            route_ready: true,
            route_pinned: false,
        };
        let tip = format_tray_tooltip(&snap, None);
        assert!(tip.contains(env!("CARGO_PKG_VERSION")));
        assert!(tip.contains("SE VLESS"));
        assert!(tip.contains("SE, 42 мс"));
        assert!(tip.contains("PAC"));

        let update_tip = format_tray_tooltip(&snap, Some("v0.7.0"));
        assert!(update_tip.contains("Обновление v0.7.0"));

        let paused_snap = RouteStateSnapshot {
            bridge_paused: true,
            ..snap.clone()
        };
        let paused_tip = format_tray_tooltip(&paused_snap, None);
        assert!(paused_tip.contains("Отключён (напрямую)"));

        let tripped_snap = RouteStateSnapshot {
            kill_switch_enabled: true,
            kill_switch_tripped: true,
            ..snap
        };
        let tripped_tip = format_tray_tooltip(&tripped_snap, Some("v0.7.0"));
        assert!(tripped_tip.contains("KILL SWITCH"));
        assert!(tripped_tip.contains("v0.7.0"));
    }
}
