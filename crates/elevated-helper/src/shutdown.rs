#[cfg(windows)]
mod imp {
    #![allow(unsafe_code)]

    use std::sync::{Arc, Condvar, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use windows_sys::Win32::System::Console::{
        CTRL_BREAK_EVENT, CTRL_C_EVENT, CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT,
        SetConsoleCtrlHandler,
    };
    use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;

    const CTRL_WAIT_BUDGET: Duration = Duration::from_secs(3);

    struct ShutdownSlot {
        on_signal: Box<dyn Fn() + Send + Sync>,
        done: Arc<(Mutex<bool>, Condvar)>,
    }

    static SHUTDOWN_SLOT: OnceLock<Mutex<Option<ShutdownSlot>>> = OnceLock::new();

    fn slot_mutex() -> &'static Mutex<Option<ShutdownSlot>> {
        SHUTDOWN_SLOT.get_or_init(|| Mutex::new(None))
    }

    /// Handle returned by [`install_os_shutdown_handler`] that notifies the OS shutdown handler
    /// once async teardown has completed.
    pub struct OsShutdownGuard {
        done: Arc<(Mutex<bool>, Condvar)>,
    }

    impl OsShutdownGuard {
        /// Signals that helper teardown has completed so any blocked Windows shutdown handler
        /// can return immediately.
        pub fn mark_teardown_complete(&self) {
            let (lock, cv) = &*self.done;
            let mut finished = lock.lock().unwrap_or_else(|p| p.into_inner());
            *finished = true;
            cv.notify_all();
        }
    }

    impl Drop for OsShutdownGuard {
        fn drop(&mut self) {
            self.mark_teardown_complete();
            if let Ok(mut slot) = slot_mutex().lock() {
                *slot = None;
            }
        }
    }

    /// Installs a native Win32 console control handler covering `CTRL_C_EVENT`, `CTRL_BREAK_EVENT`,
    /// `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, and `CTRL_SHUTDOWN_EVENT` so OS reboot/shutdown
    /// triggers immediate NRPT/Wintun/Winws teardown before Windows kills the helper process.
    pub fn install_os_shutdown_handler(
        on_signal: impl Fn() + Send + Sync + 'static,
    ) -> OsShutdownGuard {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        {
            let mut slot = slot_mutex().lock().unwrap_or_else(|p| p.into_inner());
            *slot = Some(ShutdownSlot {
                on_signal: Box::new(on_signal),
                done: Arc::clone(&done),
            });
        }

        // SAFETY: Setting process shutdown priority (`0x300`) and registering a process-wide
        // console control handler callback with valid `extern "system"` ABI.
        unsafe {
            let _ = SetProcessShutdownParameters(0x300, 0);
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
        }

        OsShutdownGuard { done }
    }

    unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
        if !matches!(
            ctrl_type,
            CTRL_C_EVENT
                | CTRL_BREAK_EVENT
                | CTRL_CLOSE_EVENT
                | CTRL_LOGOFF_EVENT
                | CTRL_SHUTDOWN_EVENT
        ) {
            return 0;
        }

        // Best-effort instant (~1 ms) native Win32 NRPT removal before waiting on async teardown.
        let _ = agent_ai_proxy_dns_engine::windows_dns::remove_owned_nrpt_native(true);

        let done_pair = {
            let slot = slot_mutex().lock().unwrap_or_else(|p| p.into_inner());
            if let Some(s) = slot.as_ref() {
                (s.on_signal)();
                Some(Arc::clone(&s.done))
            } else {
                None
            }
        };

        // On OS shutdown / logoff / console close, wait briefly for full Wintun/Winws/DNS teardown
        // so Windows does not kill the process mid-cleanup.
        if matches!(
            ctrl_type,
            CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT
        ) && let Some(pair) = done_pair
        {
            let (lock, cv) = &*pair;
            let deadline = Instant::now() + CTRL_WAIT_BUDGET;
            let mut finished = lock.lock().unwrap_or_else(|p| p.into_inner());
            while !*finished {
                let now = Instant::now();
                if now >= deadline {
                    break;
                }
                let (guard, timeout_res) = cv
                    .wait_timeout(finished, deadline.saturating_duration_since(now))
                    .unwrap_or_else(|p| p.into_inner());
                finished = guard;
                if timeout_res.timed_out() {
                    break;
                }
            }
        }

        1
    }
}

#[cfg(not(windows))]
mod imp {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    struct Slot {
        fired: AtomicBool,
        on_signal: Box<dyn Fn() + Send + Sync>,
    }

    static SLOT: OnceLock<Mutex<Option<Arc<Slot>>>> = OnceLock::new();

    fn slot_mutex() -> &'static Mutex<Option<Arc<Slot>>> {
        SLOT.get_or_init(|| Mutex::new(None))
    }

    pub struct OsShutdownGuard;

    impl OsShutdownGuard {
        pub fn mark_teardown_complete(&self) {}
    }

    impl Drop for OsShutdownGuard {
        fn drop(&mut self) {
            if let Ok(mut guard) = slot_mutex().lock() {
                *guard = None;
            }
        }
    }

    #[allow(unsafe_code)]
    extern "C" fn unix_signal_handler(_sig: libc::c_int) {
        if let Ok(guard) = slot_mutex().try_lock()
            && let Some(slot) = guard.as_ref()
            && !slot.fired.swap(true, Ordering::SeqCst)
        {
            (slot.on_signal)();
        }
    }

    #[allow(unsafe_code)]
    pub fn install_os_shutdown_handler(
        on_signal: impl Fn() + Send + Sync + 'static,
    ) -> OsShutdownGuard {
        let slot = Arc::new(Slot {
            fired: AtomicBool::new(false),
            on_signal: Box::new(on_signal),
        });
        if let Ok(mut guard) = slot_mutex().lock() {
            *guard = Some(slot);
        }
        #[cfg(unix)]
        // SAFETY: Registering a C-ABI signal handler for SIGTERM/SIGINT/SIGHUP.
        unsafe {
            let _ = libc::signal(
                libc::SIGTERM,
                unix_signal_handler as *const () as libc::sighandler_t,
            );
            let _ = libc::signal(
                libc::SIGINT,
                unix_signal_handler as *const () as libc::sighandler_t,
            );
            let _ = libc::signal(
                libc::SIGHUP,
                unix_signal_handler as *const () as libc::sighandler_t,
            );
        }
        OsShutdownGuard
    }
}

pub use imp::{OsShutdownGuard, install_os_shutdown_handler};
