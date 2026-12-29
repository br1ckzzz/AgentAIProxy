use std::io::Write;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

use agent_ai_proxy_core::{AiService, AntigravityAccount};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

use crate::state::{
    AppCoordinator, EVENT_OPEN_UPDATE_MODAL, ProxyProfileView, RouteStateSnapshot,
    ServiceRouteHealthState, ServiceRouteStatusEntry,
};

const TRAY_ID: &str = "agent-ai-proxy-tray";
const MENU_STATUS: &str = "tray_status_header";
const MENU_UPDATE: &str = "tray_open_update";
const MENU_SHOW: &str = "tray_show_window";
const MENU_COPY_PROXY: &str = "tray_copy_proxy_address";
const MENU_TOGGLE_CONNECT: &str = "tray_toggle_connect";
const MENU_AUTOROUTE: &str = "tray_auto_route";
const MENU_RECOVER: &str = "tray_recover_internet";
const MENU_EXIT: &str = "tray_exit";
const PROFILE_ID_PREFIX: &str = "tray_profile:";
const ACCOUNT_ID_PREFIX: &str = "tray_ag_account:";
const MAX_TRAY_PROFILES: usize = 12;
const MAX_TRAY_ACCOUNTS: usize = 10;

const TRAY_ICON_SIZE: u32 = 32;
const TRAY_ICON_PNG: &[u8] = include_bytes!("../icons/icon.png");

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Status color dot overlaid onto the 32x32 system tray icon (Section B.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatusColor {
    /// Bridge paused / bypass disabled (`#8E94A0`).
    Gray,
    /// Active route verified & all configured service overrides healthy (`#22C55E`).
    Green,
    /// Active route on fallback or one or more service route overrides degraded/failed (`#F59E0B`).
    Yellow,
    /// Kill Switch tripped or bridge unpaused without a verified working route (`#EF4444`).
    Red,
}

impl TrayStatusColor {
    fn rgb(self) -> (u8, u8, u8) {
        match self {
            Self::Gray => (142, 148, 160),
            Self::Green => (34, 197, 94),
            Self::Yellow => (245, 158, 11),
            Self::Red => (239, 68, 68),
        }
    }
}

static BASE_TRAY_RGBA_32: OnceLock<Vec<u8>> = OnceLock::new();
static LAST_TRAY_COLOR: OnceLock<Mutex<Option<TrayStatusColor>>> = OnceLock::new();

fn last_tray_color_lock() -> &'static Mutex<Option<TrayStatusColor>> {
    LAST_TRAY_COLOR.get_or_init(|| Mutex::new(None))
}

/// Computes the tray icon status color from the current route snapshot and per-service route states.
pub fn determine_tray_status_color(
    route: &RouteStateSnapshot,
    service_statuses: &[ServiceRouteStatusEntry],
) -> TrayStatusColor {
    if route.kill_switch_tripped {
        return TrayStatusColor::Red;
    }
    if route.bridge_paused {
        return TrayStatusColor::Gray;
    }
    if !route.route_ready {
        return TrayStatusColor::Red;
    }
    let has_degraded_service = service_statuses.iter().any(|s| {
        matches!(
            s.state,
            ServiceRouteHealthState::Degraded | ServiceRouteHealthState::Failed
        )
    });
    let is_fallback_profile = matches!(
        route.active_profile_id.as_deref(),
        Some("direct") | Some("public-pool")
    );
    if has_degraded_service || is_fallback_profile {
        return TrayStatusColor::Yellow;
    }
    TrayStatusColor::Green
}

fn base_tray_rgba_32() -> &'static [u8] {
    BASE_TRAY_RGBA_32.get_or_init(|| {
        if let Ok(decoded) = Image::from_bytes(TRAY_ICON_PNG) {
            resize_rgba_bilinear(
                decoded.rgba(),
                decoded.width(),
                decoded.height(),
                TRAY_ICON_SIZE,
                TRAY_ICON_SIZE,
            )
        } else {
            vec![0u8; (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize]
        }
    })
}

/// Clean bilinear RGBA resize used to prepare the 32x32 base tray icon in pure safe Rust.
fn resize_rgba_bilinear(src: &[u8], src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
    let mut out = vec![0u8; (dst_w * dst_h * 4) as usize];
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return out;
    }
    let scale_x = src_w as f32 / dst_w as f32;
    let scale_y = src_h as f32 / dst_h as f32;

    for y in 0..dst_h {
        let sy = ((y as f32 + 0.5) * scale_y - 0.5).clamp(0.0, (src_h - 1) as f32);
        let y0 = sy.floor() as u32;
        let y1 = (y0 + 1).min(src_h - 1);
        let fy = sy - y0 as f32;

        for x in 0..dst_w {
            let sx = ((x as f32 + 0.5) * scale_x - 0.5).clamp(0.0, (src_w - 1) as f32);
            let x0 = sx.floor() as u32;
            let x1 = (x0 + 1).min(src_w - 1);
            let fx = sx - x0 as f32;

            let idx00 = ((y0 * src_w + x0) * 4) as usize;
            let idx10 = ((y0 * src_w + x1) * 4) as usize;
            let idx01 = ((y1 * src_w + x0) * 4) as usize;
            let idx11 = ((y1 * src_w + x1) * 4) as usize;

            let w00 = (1.0 - fx) * (1.0 - fy);
            let w10 = fx * (1.0 - fy);
            let w01 = (1.0 - fx) * fy;
            let w11 = fx * fy;

            let dst_idx = ((y * dst_w + x) * 4) as usize;
            for c in 0..4 {
                let v = src[idx00 + c] as f32 * w00
                    + src[idx10 + c] as f32 * w10
                    + src[idx01 + c] as f32 * w01
                    + src[idx11 + c] as f32 * w11;
                out[dst_idx + c] = v.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

fn alpha_blend_pixel(dst: &mut [u8], r: u8, g: u8, b: u8, a: f32) {
    let src_a = a.clamp(0.0, 1.0);
    if src_a <= 0.0 {
        return;
    }
    let dst_a = dst[3] as f32 / 255.0;
    let out_a = src_a + dst_a * (1.0 - src_a);
    if out_a <= 0.0 {
        return;
    }
    let blend = |sc: u8, dc: u8| -> u8 {
        let num = sc as f32 * src_a + dc as f32 * dst_a * (1.0 - src_a);
        (num / out_a).round().clamp(0.0, 255.0) as u8
    };
    dst[0] = blend(r, dst[0]);
    dst[1] = blend(g, dst[1]);
    dst[2] = blend(b, dst[2]);
    dst[3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}

/// Renders a crisp 32x32 RGBA tray icon with a dark-ringed anti-aliased status dot in the bottom-right corner.
pub fn render_tray_icon_rgba(status: TrayStatusColor) -> Vec<u8> {
    let mut buf = base_tray_rgba_32().to_vec();
    let (dot_r, dot_g, dot_b) = status.rgb();

    // Bottom-right circular badge (radius 5.2px dot inside 6.8px dark contrast ring).
    let cx = 24.5_f32;
    let cy = 24.5_f32;
    let inner_r = 5.0_f32;
    let ring_r = 6.7_f32;

    for y in 0..TRAY_ICON_SIZE {
        for x in 0..TRAY_ICON_SIZE {
            let dx = x as f32 + 0.5 - cx;
            let dy = y as f32 + 0.5 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            if dist > ring_r + 1.0 {
                continue;
            }
            let idx = ((y * TRAY_ICON_SIZE + x) * 4) as usize;
            let px = &mut buf[idx..idx + 4];

            // Outer dark contrast halo for legibility on both light and dark taskbars.
            if dist <= ring_r + 0.7 {
                let ring_alpha = ((ring_r + 0.7 - dist) / 1.2).clamp(0.0, 1.0) * 0.92;
                alpha_blend_pixel(px, 16, 18, 24, ring_alpha);
            }
            // Inner crisp status dot.
            if dist <= inner_r + 0.6 {
                let dot_alpha = ((inner_r + 0.6 - dist) / 1.1).clamp(0.0, 1.0);
                alpha_blend_pixel(px, dot_r, dot_g, dot_b, dot_alpha);
            }
        }
    }
    buf
}

fn build_tray_icon(status: TrayStatusColor) -> Image<'static> {
    Image::new_owned(
        render_tray_icon_rgba(status),
        TRAY_ICON_SIZE,
        TRAY_ICON_SIZE,
    )
}

/// Formats the tray menu label for the 1-click Copy Proxy Address action.
pub fn format_copy_proxy_menu_label(bridge_port: u16) -> String {
    format!("Скопировать адрес прокси (127.0.0.1:{bridge_port})")
}

/// Formats the HTTP proxy URL copied to the OS clipboard.
pub fn format_proxy_clipboard_url(bridge_port: u16) -> String {
    format!("http://127.0.0.1:{bridge_port}")
}

/// Copies `text` to the OS clipboard using native system utilities in pure safe Rust.
pub fn copy_text_to_clipboard(text: &str) -> std::result::Result<(), String> {
    #[cfg(windows)]
    {
        let mut child = Command::new("clip.exe")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("clip.exe failed to start: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("clip.exe stdin write failed: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("clip.exe wait failed: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("clip.exe exited with status {status}"))
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("pbcopy failed to start: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("pbcopy stdin write failed: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("pbcopy wait failed: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("pbcopy exited with status {status}"))
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let candidates: &[(&str, &[&str])] = &[
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        let mut last_err = "не найдена утилита буфера обмена (wl-copy / xclip / xsel)".to_string();
        for &(bin, args) in candidates {
            match Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(mut child) => {
                    if let Some(mut stdin) = child.stdin.take() {
                        let write_res = stdin.write_all(text.as_bytes());
                        drop(stdin);
                        if let Err(e) = write_res {
                            let _ = child.wait();
                            last_err = format!("{bin} stdin write failed: {e}");
                            continue;
                        }
                    }
                    match child.wait() {
                        Ok(status) if status.success() => return Ok(()),
                        Ok(status) => {
                            last_err = format!("{bin} завершился со статусом {status}");
                        }
                        Err(e) => {
                            last_err = format!("{bin} wait failed: {e}");
                        }
                    }
                }
                Err(e) => {
                    last_err = format!("{bin}: {e}");
                }
            }
        }
        Err(last_err)
    }
}

/// Formats a user-facing Russian error message when tray clipboard copy fails,
/// suggesting `wl-clipboard` / `xclip` on Linux and always displaying the proxy address.
pub fn format_clipboard_copy_error_ru(proxy_url: &str, detail: &str, is_linux: bool) -> String {
    let host_port = proxy_url.strip_prefix("http://").unwrap_or(proxy_url);
    if is_linux {
        format!(
            "Не удалось скопировать адрес прокси ({host_port}): установите wl-clipboard (Wayland) или xclip/xsel (X11) и скопируйте вручную: {proxy_url} ({detail})"
        )
    } else {
        format!(
            "Не удалось скопировать адрес прокси ({host_port}): {detail}. Скопируйте вручную: {proxy_url}"
        )
    }
}

/// Sends a best-effort desktop notification on Linux via `notify-send` when available.
#[cfg(all(unix, not(target_os = "macos")))]
fn notify_linux_desktop(title: &str, body: &str) {
    let _ = Command::new("notify-send")
        .args(["--app-name=AgentAIProxy", title, body])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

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
        modes.push(if cfg!(windows) { "Wintun" } else { "TUN" });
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

/// Builds the tray context menu with live route summary, 1-click Copy Proxy Address,
/// quick profile switcher, and Antigravity account switcher.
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
    let copy_proxy_item = MenuItem::with_id(
        app,
        MENU_COPY_PROXY,
        format_copy_proxy_menu_label(route.bridge_port),
        true,
        None::<&str>,
    )?;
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
        &copy_proxy_item,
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

/// Refreshes the system tray status icon, tooltip, and context menu after route, profile, account, or update changes.
pub fn refresh_tray(
    app: &AppHandle,
    route: &RouteStateSnapshot,
    profiles: &[ProxyProfileView],
    accounts: &[AntigravityAccount],
    active_account_id: Option<&str>,
    available_update: Option<&str>,
    service_statuses: &[ServiceRouteStatusEntry],
) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let next_color = determine_tray_status_color(route, service_statuses);
    let color_changed = {
        let mut last = last_tray_color_lock()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if *last != Some(next_color) {
            *last = Some(next_color);
            true
        } else {
            false
        }
    };
    if color_changed {
        let _ = tray.set_icon(Some(build_tray_icon(next_color)));
    }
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

/// Configures the system tray icon and context menu for `AgentAIProxy`.
pub fn setup_tray(app: &AppHandle, coordinator: Arc<AppCoordinator>) -> tauri::Result<()> {
    let route = coordinator.route_state_snapshot();
    let profiles = coordinator.list_profiles();
    let snap = coordinator.antigravity_tray_snapshot();
    let update_ver = coordinator.available_update_version();
    let service_statuses = coordinator.service_route_statuses_snapshot();
    let menu = build_tray_menu(
        app,
        &route,
        &profiles,
        &snap.0,
        snap.1.as_deref(),
        update_ver.as_deref(),
    )?;
    let tooltip = format_tray_tooltip(&route, update_ver.as_deref());

    let initial_color = determine_tray_status_color(&route, &service_statuses);
    *last_tray_color_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(initial_color);
    let icon = build_tray_icon(initial_color);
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
                MENU_COPY_PROXY => {
                    let coord = Arc::clone(&coord_for_menu);
                    let proxy_url = format_proxy_clipboard_url(coord.bridge_port());
                    tauri::async_runtime::spawn(async move {
                        let url_for_copy = proxy_url.clone();
                        match tokio::task::spawn_blocking(move || {
                            copy_text_to_clipboard(&url_for_copy)
                        })
                        .await
                        {
                            Ok(Ok(())) => {
                                coord.push_log(
                                    "Tray",
                                    &format!("Скопирован адрес прокси в буфер обмена: {proxy_url}"),
                                );
                            }
                            Ok(Err(err)) => {
                                let msg = format_clipboard_copy_error_ru(
                                    &proxy_url,
                                    &err,
                                    cfg!(all(unix, not(target_os = "macos"))),
                                );
                                coord.push_log("Tray", &msg);
                                #[cfg(all(unix, not(target_os = "macos")))]
                                {
                                    let _ = tokio::task::spawn_blocking(move || {
                                        notify_linux_desktop("AgentAIProxy", &msg);
                                    })
                                    .await;
                                }
                            }
                            Err(err) => {
                                coord.push_log(
                                    "Tray",
                                    &format!("Ошибка копирования адреса прокси: {err}"),
                                );
                            }
                        }
                    });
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
    use super::*;
    use agent_ai_proxy_core::{AiServiceGroup, DpiStrategy};

    fn sample_route() -> RouteStateSnapshot {
        RouteStateSnapshot {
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
        }
    }

    #[test]
    fn tray_tooltip_includes_version_profile_and_flags() {
        let snap = sample_route();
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

    #[test]
    fn tray_status_color_maps_all_states_accurately() {
        let healthy = sample_route();
        assert_eq!(
            determine_tray_status_color(&healthy, &[]),
            TrayStatusColor::Green
        );

        let paused = RouteStateSnapshot {
            bridge_paused: true,
            route_ready: false,
            ..healthy.clone()
        };
        assert_eq!(
            determine_tray_status_color(&paused, &[]),
            TrayStatusColor::Gray
        );

        let offline = RouteStateSnapshot {
            route_ready: false,
            ..healthy.clone()
        };
        assert_eq!(
            determine_tray_status_color(&offline, &[]),
            TrayStatusColor::Red
        );

        let kill_switch = RouteStateSnapshot {
            bridge_paused: true,
            kill_switch_enabled: true,
            kill_switch_tripped: true,
            ..healthy.clone()
        };
        assert_eq!(
            determine_tray_status_color(&kill_switch, &[]),
            TrayStatusColor::Red
        );

        let degraded_svc = vec![ServiceRouteStatusEntry {
            group: AiServiceGroup::OpenAi,
            profile_id: Some("de-node".to_string()),
            profile_name: "DE Node".to_string(),
            state: ServiceRouteHealthState::Degraded,
            exit_country: None,
            exit_ip: None,
            latency_ms: None,
            detail: Some("timeout".to_string()),
            last_checked_ms: None,
        }];
        assert_eq!(
            determine_tray_status_color(&healthy, &degraded_svc),
            TrayStatusColor::Yellow
        );

        let fallback = RouteStateSnapshot {
            active_profile_id: Some("public-pool".to_string()),
            ..healthy
        };
        assert_eq!(
            determine_tray_status_color(&fallback, &[]),
            TrayStatusColor::Yellow
        );
    }

    #[test]
    fn rendered_tray_icon_has_expected_dimensions_and_colored_status_dot() {
        let green = render_tray_icon_rgba(TrayStatusColor::Green);
        let red = render_tray_icon_rgba(TrayStatusColor::Red);
        assert_eq!(green.len(), (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize);
        assert_eq!(red.len(), (TRAY_ICON_SIZE * TRAY_ICON_SIZE * 4) as usize);

        // Center of the bottom-right status dot at (24, 24).
        let center_idx = ((24 * TRAY_ICON_SIZE + 24) * 4) as usize;
        assert!(green[center_idx + 1] > 180, "green channel should dominate");
        assert_eq!(green[center_idx + 3], 255);
        assert!(red[center_idx] > 200, "red channel should dominate");
        assert_eq!(red[center_idx + 3], 255);

        assert_eq!(
            format_copy_proxy_menu_label(18080),
            "Скопировать адрес прокси (127.0.0.1:18080)"
        );
        assert_eq!(format_proxy_clipboard_url(18080), "http://127.0.0.1:18080");
    }

    #[test]
    fn clipboard_copy_error_message_includes_linux_packages_and_proxy_address() {
        let linux_msg = format_clipboard_copy_error_ru(
            "http://127.0.0.1:18080",
            "xsel: No such file or directory",
            true,
        );
        assert!(linux_msg.contains("wl-clipboard"));
        assert!(linux_msg.contains("xclip"));
        assert!(linux_msg.contains("127.0.0.1:18080"));
        assert!(linux_msg.contains("http://127.0.0.1:18080"));

        let win_msg =
            format_clipboard_copy_error_ru("http://127.0.0.1:18080", "clip.exe failed", false);
        assert!(win_msg.contains("127.0.0.1:18080"));
        assert!(!win_msg.contains("wl-clipboard"));
    }
}
