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
        // Process has already exited or handle cannot be opened; nothing to wait on.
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
