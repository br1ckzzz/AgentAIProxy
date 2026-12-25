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
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::thread::{self, JoinHandle};

    static SIGNAL_PIPE_WR: AtomicI32 = AtomicI32::new(-1);
    const SIGNAL_BYTE: u8 = b'S';
    const STOP_BYTE: u8 = b'Q';

    pub struct OsShutdownGuard {
        write_fd: i32,
        worker: Option<JoinHandle<()>>,
    }

    impl OsShutdownGuard {
        pub fn mark_teardown_complete(&self) {}
    }

    impl Drop for OsShutdownGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                let _ = SIGNAL_PIPE_WR.compare_exchange(
                    self.write_fd,
                    -1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                // SAFETY: Restoring `SIG_DFL` for signals previously registered by `install_os_shutdown_handler`.
                unsafe {
                    let _ = libc::signal(libc::SIGTERM, libc::SIG_DFL);
                    let _ = libc::signal(libc::SIGINT, libc::SIG_DFL);
                    let _ = libc::signal(libc::SIGHUP, libc::SIG_DFL);
                }
                if self.write_fd >= 0 {
                    let stop = STOP_BYTE;
                    // SAFETY: `self.write_fd` is owned by this guard; writing 1 byte wakes `read()`.
                    unsafe {
                        let _ =
                            libc::write(self.write_fd, (&raw const stop).cast::<libc::c_void>(), 1);
                    }
                }
                if let Some(worker) = self.worker.take() {
                    let _ = worker.join();
                }
                if self.write_fd >= 0 {
                    // SAFETY: Worker exited and global fd detached; closing write end once.
                    unsafe {
                        let _ = libc::close(self.write_fd);
                    }
                    self.write_fd = -1;
                }
            }
        }
    }

    #[cfg(unix)]
    #[allow(unsafe_code)]
    extern "C" fn unix_signal_handler(_sig: libc::c_int) {
        let fd = SIGNAL_PIPE_WR.load(Ordering::Relaxed);
        if fd >= 0 {
            let b = SIGNAL_BYTE;
            // SAFETY: `libc::write` to a non-blocking pipe fd is POSIX async-signal-safe.
            unsafe {
                let _ = libc::write(fd, (&raw const b).cast::<libc::c_void>(), 1);
            }
        }
    }

    #[allow(unsafe_code)]
    pub fn install_os_shutdown_handler(
        on_signal: impl Fn() + Send + Sync + 'static,
    ) -> OsShutdownGuard {
        #[cfg(unix)]
        {
            let mut fds = [-1i32; 2];
            // SAFETY: `fds` is a valid 2-element `c_int` array for `libc::pipe`.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return OsShutdownGuard {
                    write_fd: -1,
                    worker: None,
                };
            }
            let read_fd = fds[0];
            let write_fd = fds[1];
            // SAFETY: Configuring non-blocking write end and `FD_CLOEXEC` on owned pipe fds.
            unsafe {
                let flags = libc::fcntl(write_fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(write_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                let _ = libc::fcntl(read_fd, libc::F_SETFD, libc::FD_CLOEXEC);
                let _ = libc::fcntl(write_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }

            SIGNAL_PIPE_WR.store(write_fd, Ordering::SeqCst);

            let worker = thread::Builder::new()
                .name("helper-unix-signal".into())
                .spawn(move || {
                    let mut byte = 0u8;
                    loop {
                        // SAFETY: `read_fd` is exclusively owned by this thread until closed below.
                        let n = unsafe {
                            libc::read(read_fd, (&raw mut byte).cast::<libc::c_void>(), 1)
                        };
                        if n > 0 {
                            if byte == SIGNAL_BYTE {
                                on_signal();
                            }
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    // SAFETY: Closing our owned read end before thread exit.
                    unsafe {
                        let _ = libc::close(read_fd);
                    }
                })
                .ok();

            if worker.is_none() {
                SIGNAL_PIPE_WR.store(-1, Ordering::SeqCst);
                // SAFETY: Closing fds on thread spawn failure.
                unsafe {
                    let _ = libc::close(read_fd);
                    let _ = libc::close(write_fd);
                }
                return OsShutdownGuard {
                    write_fd: -1,
                    worker: None,
                };
            }

            // SAFETY: Registering POSIX async-signal-safe C handler that only writes 1 byte to pipe.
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

            OsShutdownGuard { write_fd, worker }
        }
        #[cfg(not(unix))]
        {
            let _ = on_signal;
            OsShutdownGuard {
                write_fd: -1,
                worker: None,
            }
        }
    }
}

pub use imp::{OsShutdownGuard, install_os_shutdown_handler};
