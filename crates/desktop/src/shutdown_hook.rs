#[cfg(windows)]
mod imp {
    #![allow(unsafe_code)]

    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock, mpsc};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::SetProcessShutdownParameters;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, MSG,
        PostMessageW, PostQuitMessage, RegisterClassW, TranslateMessage, UnregisterClassW,
        WM_CLOSE, WM_DESTROY, WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
    };

    const HOOK_CLASS_NAME: &str = "AgentAIProxySessionEndHookWindow";

    struct HookCallbackState {
        ran: AtomicBool,
        callback: Box<dyn Fn() + Send + Sync>,
    }

    static CALLBACK_SLOT: OnceLock<Mutex<Option<Arc<HookCallbackState>>>> = OnceLock::new();

    fn callback_slot() -> &'static Mutex<Option<Arc<HookCallbackState>>> {
        CALLBACK_SLOT.get_or_init(|| Mutex::new(None))
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16()
            .filter(|&u| u != 0)
            .chain(std::iter::once(0))
            .collect()
    }

    /// RAII guard for the invisible top-level Win32 window that listens for `WM_QUERYENDSESSION`
    /// and `WM_ENDSESSION` during Windows restart, shutdown, or user sign-out.
    ///
    /// Tauri / `tao` does not reliably emit `RunEvent::Exit` before Windows terminates a tray app
    /// on `WM_ENDSESSION`, which previously left `AutoConfigURL` PAC and `HKCU\Environment` proxy
    /// variables active across reboots.
    pub struct ShutdownHookGuard {
        hwnd: Arc<AtomicIsize>,
        thread: Option<JoinHandle<()>>,
    }

    impl ShutdownHookGuard {
        /// Installs the Windows session-end hook on a dedicated lightweight UI message thread.
        ///
        /// `on_session_end` is guaranteed to run at most once if Windows sends `WM_ENDSESSION`
        /// with `wParam != 0`.
        pub fn install(on_session_end: impl Fn() + Send + Sync + 'static) -> Option<Self> {
            let cb_state = Arc::new(HookCallbackState {
                ran: AtomicBool::new(false),
                callback: Box::new(on_session_end),
            });
            {
                let mut slot = callback_slot().lock().unwrap_or_else(|p| p.into_inner());
                *slot = Some(cb_state);
            }

            // Request an early shutdown slot (`0x3FF`, ahead of `elevated-helper` at `0x300` and
            // standard system services at `0x280`) so cleanup finishes cleanly before OS kill.
            // SAFETY: Valid Win32 API call with documented priority range `0x100..=0x3FF`.
            unsafe {
                let _ = SetProcessShutdownParameters(0x3FF, 0);
            }

            let hwnd_slot = Arc::new(AtomicIsize::new(0));
            let hwnd_for_thread = Arc::clone(&hwnd_slot);
            let (ready_tx, ready_rx) = mpsc::channel::<bool>();

            let thread = std::thread::Builder::new()
                .name("win32-shutdown-hook".to_string())
                .spawn(move || {
                    run_message_loop(hwnd_for_thread, ready_tx);
                })
                .ok()?;

            match ready_rx.recv_timeout(Duration::from_secs(2)) {
                Ok(true) => Some(Self {
                    hwnd: hwnd_slot,
                    thread: Some(thread),
                }),
                _ => {
                    if let Ok(mut slot) = callback_slot().lock() {
                        *slot = None;
                    }
                    let _ = thread.join();
                    None
                }
            }
        }
    }

    impl Drop for ShutdownHookGuard {
        fn drop(&mut self) {
            let raw = self.hwnd.swap(0, Ordering::SeqCst);
            if raw != 0 {
                let hwnd = raw as HWND;
                // SAFETY: Posting `WM_CLOSE` to our own message-loop window causes it to destroy
                // itself and exit `GetMessageW`.
                unsafe {
                    let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
                }
            }
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
            if let Ok(mut slot) = callback_slot().lock() {
                *slot = None;
            }
        }
    }

    fn run_message_loop(hwnd_slot: Arc<AtomicIsize>, ready_tx: mpsc::Sender<bool>) {
        let class_w = to_wide_null(HOOK_CLASS_NAME);
        let title_w = to_wide_null("AgentAIProxyShutdownHook");

        // SAFETY: `GetModuleHandleW(null())` returns the current executable's `HINSTANCE`.
        let hinstance = unsafe { GetModuleHandleW(null()) };

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(shutdown_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: null_mut(),
            hCursor: null_mut(),
            hbrBackground: null_mut(),
            lpszMenuName: null(),
            lpszClassName: class_w.as_ptr(),
        };

        // SAFETY: `wc` is a fully initialized `WNDCLASSW` with valid NUL-terminated class name.
        // Ignore `ERROR_CLASS_ALREADY_EXISTS` by checking `CreateWindowExW` result below.
        let registered_atom = unsafe { RegisterClassW(&raw const wc) };

        // Must be a top-level hidden window (`hwndParent = null_mut()`, NOT `HWND_MESSAGE`),
        // because Windows only broadcasts `WM_QUERYENDSESSION`/`WM_ENDSESSION` to top-level windows.
        // Because `ShowWindow` is never called, the window stays completely invisible and never
        // appears on screen, in the taskbar, or in Alt+Tab.
        // SAFETY: All pointers are valid NUL-terminated UTF-16 strings or null.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_w.as_ptr(),
                title_w.as_ptr(),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                hinstance,
                null(),
            )
        };

        if hwnd.is_null() {
            if registered_atom != 0 {
                // SAFETY: Unregister the class we registered when window creation failed.
                unsafe {
                    let _ = UnregisterClassW(class_w.as_ptr(), hinstance);
                }
            }
            let _ = ready_tx.send(false);
            return;
        }

        hwnd_slot.store(hwnd as isize, Ordering::SeqCst);
        let _ = ready_tx.send(true);

        let mut msg: MSG = unsafe { std::mem::zeroed() };
        // SAFETY: Standard Win32 thread message loop for our dedicated hidden window.
        unsafe {
            while GetMessageW(&raw mut msg, null_mut(), 0, 0) > 0 {
                let _ = TranslateMessage(&raw const msg);
                let _ = DispatchMessageW(&raw const msg);
            }
        }

        hwnd_slot.store(0, Ordering::SeqCst);
        if registered_atom != 0 {
            // SAFETY: Window is already destroyed; unregistering class cleanly releases OS resources.
            unsafe {
                let _ = UnregisterClassW(class_w.as_ptr(), hinstance);
            }
        }
    }

    unsafe extern "system" fn shutdown_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_QUERYENDSESSION => {
                // Never block Windows restart/shutdown/logoff.
                1
            }
            WM_ENDSESSION => {
                if wparam != 0 {
                    let maybe_cb = callback_slot()
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .clone();
                    if let Some(cb) = maybe_cb
                        && !cb.ran.swap(true, Ordering::SeqCst)
                    {
                        (cb.callback)();
                    }
                }
                0
            }
            WM_CLOSE => {
                // SAFETY: `hwnd` is our owned top-level hook window.
                unsafe {
                    let _ = DestroyWindow(hwnd);
                }
                0
            }
            WM_DESTROY => {
                // SAFETY: Ends the dedicated hook thread's `GetMessageW` loop.
                unsafe {
                    PostQuitMessage(0);
                }
                0
            }
            _ => {
                // SAFETY: Forward all other messages to Win32 default window procedure.
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn shutdown_hook_installs_and_drops_cleanly() {
            let called = Arc::new(AtomicBool::new(false));
            let called_clone = Arc::clone(&called);
            let guard = ShutdownHookGuard::install(move || {
                called_clone.store(true, Ordering::SeqCst);
            });
            assert!(guard.is_some(), "shutdown hook window must initialize");
            drop(guard);
            assert!(
                !called.load(Ordering::SeqCst),
                "normal Drop must not fire WM_ENDSESSION callback"
            );
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::thread::{self, JoinHandle};

    /// Write end of the async-signal-safe self-pipe (`-1` when no hook is installed).
    static SIGNAL_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

    const SIGNAL_BYTE: u8 = b'S';
    const STOP_BYTE: u8 = b'Q';

    /// Async-signal-safe Unix shutdown hook using a self-pipe and a dedicated watcher thread.
    ///
    /// The C signal handler ONLY calls POSIX async-signal-safe `libc::write(fd, &SIGNAL_BYTE, 1)`
    /// (zero locks, zero allocations, zero Rust callbacks in signal context). The watcher thread
    /// wakes up on the read end and executes `on_session_end` safely in normal thread context.
    pub struct ShutdownHookGuard {
        write_fd: i32,
        worker: Option<JoinHandle<()>>,
    }

    impl ShutdownHookGuard {
        #[allow(unsafe_code)]
        pub fn install(on_session_end: impl Fn() + Send + Sync + 'static) -> Option<Self> {
            #[cfg(unix)]
            {
                let mut fds = [-1i32; 2];
                // SAFETY: `fds` is a valid 2-element `c_int` array for `libc::pipe`.
                if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                    return None;
                }
                let read_fd = fds[0];
                let write_fd = fds[1];

                // Set write end non-blocking so the signal handler can never block.
                // SAFETY: `write_fd` is a valid pipe file descriptor owned by this guard.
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
                    .name("unix-shutdown-hook".into())
                    .spawn(move || {
                        let mut byte = 0u8;
                        loop {
                            // SAFETY: `read_fd` is owned exclusively by this worker thread until closed below.
                            let n = unsafe {
                                libc::read(read_fd, (&raw mut byte).cast::<libc::c_void>(), 1)
                            };
                            if n > 0 {
                                if byte == SIGNAL_BYTE {
                                    on_session_end();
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
                        // SAFETY: Closing our owned read end before exiting the thread.
                        unsafe {
                            let _ = libc::close(read_fd);
                        }
                    })
                    .ok()?;

                // SAFETY: Installing a POSIX async-signal-safe C handler that only writes 1 byte to a non-blocking pipe.
                unsafe {
                    let _ = libc::signal(
                        libc::SIGTERM,
                        unix_shutdown_handler as *const () as libc::sighandler_t,
                    );
                    let _ = libc::signal(
                        libc::SIGINT,
                        unix_shutdown_handler as *const () as libc::sighandler_t,
                    );
                    let _ = libc::signal(
                        libc::SIGHUP,
                        unix_shutdown_handler as *const () as libc::sighandler_t,
                    );
                }

                Some(Self {
                    write_fd,
                    worker: Some(worker),
                })
            }
            #[cfg(not(unix))]
            {
                let _ = on_session_end;
                Some(Self {
                    write_fd: -1,
                    worker: None,
                })
            }
        }
    }

    impl Drop for ShutdownHookGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            #[cfg(unix)]
            {
                // Restore default signal handlers and detach global pipe fd before waking worker.
                let _ = SIGNAL_PIPE_WR.compare_exchange(
                    self.write_fd,
                    -1,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                // SAFETY: Restoring `SIG_DFL` for signals previously registered by `install`.
                unsafe {
                    let _ = libc::signal(libc::SIGTERM, libc::SIG_DFL);
                    let _ = libc::signal(libc::SIGINT, libc::SIG_DFL);
                    let _ = libc::signal(libc::SIGHUP, libc::SIG_DFL);
                }
                if self.write_fd >= 0 {
                    let stop = STOP_BYTE;
                    // SAFETY: `self.write_fd` is valid and owned by this guard; writing 1 byte wakes `read()`.
                    unsafe {
                        let _ =
                            libc::write(self.write_fd, (&raw const stop).cast::<libc::c_void>(), 1);
                    }
                }
                if let Some(worker) = self.worker.take() {
                    let _ = worker.join();
                }
                if self.write_fd >= 0 {
                    // SAFETY: Worker has exited and global fd is detached; closing write end once.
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
    extern "C" fn unix_shutdown_handler(_sig: libc::c_int) {
        let fd = SIGNAL_PIPE_WR.load(Ordering::Relaxed);
        if fd >= 0 {
            let b = SIGNAL_BYTE;
            // SAFETY: `libc::write` to a non-blocking pipe fd is POSIX async-signal-safe.
            unsafe {
                let _ = libc::write(fd, (&raw const b).cast::<libc::c_void>(), 1);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use super::*;

        #[test]
        fn shutdown_hook_installs_and_drops_cleanly() {
            let called = Arc::new(AtomicBool::new(false));
            let called_clone = Arc::clone(&called);
            let guard = ShutdownHookGuard::install(move || {
                called_clone.store(true, Ordering::SeqCst);
            });
            assert!(guard.is_some(), "shutdown hook pipe must initialize");
            drop(guard);
            assert!(
                !called.load(Ordering::SeqCst),
                "normal Drop must not fire shutdown callback"
            );
        }
    }
}

pub use imp::ShutdownHookGuard;
