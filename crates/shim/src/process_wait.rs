#[cfg(windows)]
mod imp {
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                close_handle(self.0);
            }
        }
    }

    #[allow(unsafe_code)]
    fn close_handle(handle: HANDLE) {
        // SAFETY: `handle` is an owned Win32 handle opened by `OpenProcess`.
        unsafe {
            let _ = CloseHandle(handle);
        }
    }

    /// Waits up to `timeout` for `pid` to exit. Returns `Ok(())` if the process already exited
    /// or exited within `timeout`, and `Err` if opening or waiting timed out.
    #[allow(unsafe_code)]
    pub fn wait_for_pid_exit(pid: u32, timeout: Duration) -> Result<(), String> {
        if pid == 0 {
            return Err("parent_pid must be non-zero".to_string());
        }

        // SAFETY: `OpenProcess` with `PROCESS_SYNCHRONIZE` requests wait-only access for `pid`.
        let handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            return Ok(());
        }
        let _guard = HandleGuard(handle);

        let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: `handle` is an owned process handle with `PROCESS_SYNCHRONIZE` access.
        let wait_res = unsafe { WaitForSingleObject(handle, timeout_ms) };
        if wait_res == WAIT_OBJECT_0 {
            Ok(())
        } else {
            Err(format!(
                "timed out waiting {}ms for parent PID {pid} to exit (wait={wait_res})",
                timeout_ms
            ))
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::time::{Duration, Instant};

    #[allow(unsafe_code)]
    pub fn wait_for_pid_exit(pid: u32, timeout: Duration) -> Result<(), String> {
        if pid == 0 {
            return Err("parent_pid must be non-zero".to_string());
        }
        #[cfg(unix)]
        {
            let Ok(raw_pid) = i32::try_from(pid) else {
                return Err("parent_pid exceeds i32::MAX".to_string());
            };
            let deadline = Instant::now() + timeout;
            loop {
                // SAFETY: `kill(raw_pid, 0)` only checks process liveness without signaling.
                let rc = unsafe { libc::kill(raw_pid, 0) };
                if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out waiting {}ms for parent PID {pid} to exit",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        #[cfg(not(unix))]
        {
            let _ = timeout;
            Ok(())
        }
    }
}

pub use imp::wait_for_pid_exit;
