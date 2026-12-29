//! Cross-platform, `#![deny(unsafe_code)]`-compliant wake-from-sleep detector (Section B.1).
//!
//! Monitors monotonic (`Instant`) vs wall-clock (`SystemTime`) progression every 3 seconds:
//! - On Windows, `Instant` (`QueryPerformanceCounter`) often keeps advancing across standby/sleep
//!   so a 3-second timer wakes up with `mono_elapsed >= 18s`.
//! - On macOS/Linux, `Instant` pauses during sleep while `SystemTime` jumps forward relative to
//!   `Instant::elapsed()`.
//!
//! Detecting both signals catches sleep/hibernate/modern-standby wake transitions reliably on all
//! platforms with zero `unsafe` code, immediately disconnecting stale half-open bridge sockets and
//! triggering a gentle non-blocking route verification / sidecar health check.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use agent_ai_proxy_core::{AiService, LogLevel, redact_secrets};
use agent_ai_proxy_net_engine::upstream::UpstreamTarget;
use agent_ai_proxy_net_engine::xray_supervisor::XraySupervisor;
use tokio::sync::watch;

use super::AppCoordinator;

/// Polling cadence for sleep/wake clock-jump detection.
pub const POWER_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Minimum forward wall-clock drift or timer stall treated as a system sleep/wake event.
pub const WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(15);

/// Minimum cooldown between consecutive wake recovery passes.
const WAKE_RECOVERY_COOLDOWN: Duration = Duration::from_secs(10);

/// Brief delay after wake to let OS Wi-Fi / NIC links settle before probing endpoints.
const POST_WAKE_SETTLE_DELAY: Duration = Duration::from_millis(1500);

/// Pure sleep/wake jump detector returning the estimated sleep duration when a wake occurred.
///
/// Returns `Some(gap)` if:
/// 1. `mono_elapsed >= poll_interval + threshold` (timer stalled across sleep, e.g. Windows QPC), OR
/// 2. `wall_elapsed` advanced forward by at least `threshold` more than `mono_elapsed`
///    (monotonic clock paused across sleep while wall clock jumped, e.g. Linux/macOS).
///
/// Backward wall-clock NTP adjustments (`wall_elapsed == None`) and small scheduler jitter
/// (`< threshold`) safely return `None`.
pub fn detect_sleep_wake_jump(
    mono_elapsed: Duration,
    wall_elapsed: Option<Duration>,
    poll_interval: Duration,
    threshold: Duration,
) -> Option<Duration> {
    if mono_elapsed >= poll_interval.saturating_add(threshold) {
        return Some(mono_elapsed);
    }
    if let Some(wall) = wall_elapsed
        && wall.saturating_sub(mono_elapsed) >= threshold
    {
        return Some(wall);
    }
    None
}

impl AppCoordinator {
    /// Spawns the background wake-from-sleep watcher tied to `stop_rx`.
    pub(super) fn spawn_power_monitor(self: &Arc<Self>, mut stop_rx: watch::Receiver<bool>) {
        let coord = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            let mut prev_mono = Instant::now();
            let mut prev_wall = SystemTime::now();
            let mut last_recovery_at: Option<Instant> = None;

            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(POWER_POLL_INTERVAL) => {}
                }

                let now_mono = Instant::now();
                let now_wall = SystemTime::now();
                let mono_elapsed = now_mono.saturating_duration_since(prev_mono);
                let wall_elapsed = now_wall.duration_since(prev_wall).ok();

                prev_mono = now_mono;
                prev_wall = now_wall;

                if detect_sleep_wake_jump(
                    mono_elapsed,
                    wall_elapsed,
                    POWER_POLL_INTERVAL,
                    WAKE_JUMP_THRESHOLD,
                )
                .is_none()
                {
                    continue;
                }

                if let Some(last) = last_recovery_at
                    && now_mono.saturating_duration_since(last) < WAKE_RECOVERY_COOLDOWN
                {
                    continue;
                }
                last_recovery_at = Some(now_mono);

                let (is_paused, active_profile_id) = {
                    let flags = coord.flags.read().unwrap_or_else(|p| p.into_inner());
                    (
                        flags.bridge_paused,
                        flags.effective_active_profile_id.clone(),
                    )
                };
                if is_paused || active_profile_id.is_none() {
                    continue;
                }

                coord.handle_system_wake(stop_rx.clone()).await;
            }
        });
    }

    /// Immediately resets stale half-open sockets after OS wake and performs a gentle non-blocking
    /// sidecar/route verification check without tearing down working user sessions.
    pub(super) async fn handle_system_wake(self: &Arc<Self>, mut stop_rx: watch::Receiver<bool>) {
        // 1. Immediately abort hung pre-sleep connections and clear stale DNS cache entries.
        self.bridge.disconnect_active_connections();
        self.dns_router.clear_cache();
        self.logger.push(
            LogLevel::Info,
            "Power",
            "[Power] Выход из сна: сброс зависших соединений и проверка маршрута",
        );

        // 2. Spawn gentle non-blocking verification so the watcher loop never blocks.
        let coord = Arc::clone(self);
        tauri::async_runtime::spawn(async move {
            tokio::select! {
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep(POST_WAKE_SETTLE_DELAY) => {}
            }

            if coord.is_test {
                return;
            }

            let Ok(_op_guard) = coord.route_op_lock.try_lock() else {
                return;
            };

            let (is_paused, active_id) = {
                let flags = coord.flags.read().unwrap_or_else(|p| p.into_inner());
                (
                    flags.bridge_paused,
                    flags.effective_active_profile_id.clone(),
                )
            };
            if is_paused {
                return;
            }

            // If an Xray/Wireproxy sidecar died across sleep, revive the active profile first.
            let upstream = coord.bridge.current_upstream();
            if matches!(upstream, UpstreamTarget::Xray { .. }) {
                let xray_alive = coord
                    .xray_slot
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .is_some_and(XraySupervisor::is_alive);
                if !xray_alive && let Some(ref pid) = active_id {
                    coord.logger.push(
                        LogLevel::Warn,
                        "Power",
                        format!(
                            "[Power] Процесс туннеля остановился во время сна — перезапуск `{pid}`"
                        ),
                    );
                    match coord.activate_profile_with_prev_xray(pid).await {
                        Ok((_, old_xray)) => {
                            if let Some(mut sup) = old_xray {
                                let _ = tokio::task::spawn_blocking(move || sup.stop()).await;
                            }
                            let cfg = coord.snapshot_config();
                            let _ = coord.apply_service_route_overrides_locked(&cfg).await;
                        }
                        Err(err) => {
                            coord.logger.push(
                                LogLevel::Warn,
                                "Power",
                                format!(
                                    "[Power] Не удалось перезапустить туннель после сна: {}",
                                    redact_secrets(&err.to_string())
                                ),
                            );
                            return;
                        }
                    }
                }
            }

            match coord
                .run_service_diagnostics_unlocked(AiService::Antigravity)
                .await
            {
                Ok(probe) if probe.ok => {
                    coord.logger.push(
                        LogLevel::Info,
                        "Power",
                        format!(
                            "[Power] Маршрут после сна подтверждён ({} мс)",
                            probe.latency_ms
                        ),
                    );
                }
                Ok(probe) => {
                    let reason = probe
                        .failure
                        .unwrap_or_else(|| "проверка не пройдена".to_string());
                    coord.logger.push(
                        LogLevel::Warn,
                        "Power",
                        format!(
                            "[Power] Проверка маршрута после сна не прошла: {}",
                            redact_secrets(&reason)
                        ),
                    );
                }
                Err(err) => {
                    coord.logger.push(
                        LogLevel::Warn,
                        "Power",
                        format!(
                            "[Power] Ошибка проверки маршрута после сна: {}",
                            redact_secrets(&err.to_string())
                        ),
                    );
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normal_tick_and_small_jitter_do_not_trigger_wake() {
        assert_eq!(
            detect_sleep_wake_jump(
                Duration::from_secs(3),
                Some(Duration::from_secs(3)),
                POWER_POLL_INTERVAL,
                WAKE_JUMP_THRESHOLD,
            ),
            None
        );
        assert_eq!(
            detect_sleep_wake_jump(
                Duration::from_secs(5),
                Some(Duration::from_secs(7)),
                POWER_POLL_INTERVAL,
                WAKE_JUMP_THRESHOLD,
            ),
            None
        );
    }

    #[test]
    fn backward_ntp_clock_adjustment_does_not_trigger_wake() {
        assert_eq!(
            detect_sleep_wake_jump(
                Duration::from_secs(3),
                None,
                POWER_POLL_INTERVAL,
                WAKE_JUMP_THRESHOLD,
            ),
            None
        );
    }

    #[test]
    fn detects_unix_style_wall_clock_jump_when_monotonic_paused() {
        let gap = detect_sleep_wake_jump(
            Duration::from_secs(3),
            Some(Duration::from_secs(45)),
            POWER_POLL_INTERVAL,
            WAKE_JUMP_THRESHOLD,
        );
        assert_eq!(gap, Some(Duration::from_secs(45)));
    }

    #[test]
    fn detects_windows_style_monotonic_timer_stall_across_sleep() {
        let gap = detect_sleep_wake_jump(
            Duration::from_secs(120),
            Some(Duration::from_secs(120)),
            POWER_POLL_INTERVAL,
            WAKE_JUMP_THRESHOLD,
        );
        assert_eq!(gap, Some(Duration::from_secs(120)));
    }
}
