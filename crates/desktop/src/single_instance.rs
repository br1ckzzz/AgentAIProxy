#[cfg(windows)]
mod imp {
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
    use windows_sys::Win32::System::Threading::{CreateMutexW, OpenMutexW};

    const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;

    use crate::{DesktopError, Result};

    /// Named per-session Win32 mutex guaranteeing a single running `AgentAIProxy` GUI instance.
    pub const SINGLE_INSTANCE_MUTEX_NAME: &str = r"Local\AgentAIProxy.SingleInstance";

    /// RAII owner of the Win32 single-instance mutex handle.
    #[derive(Debug)]
    pub struct SingleInstanceGuard {
        handle: HANDLE,
    }

    // SAFETY: A Win32 mutex `HANDLE` is an opaque kernel handle that can be closed on any thread
    // (we do not pass `bInitialOwner = TRUE`, so thread-affine mutex ownership is not held).
    #[allow(unsafe_code)]
    unsafe impl Send for SingleInstanceGuard {}
    #[allow(unsafe_code)]
    unsafe impl Sync for SingleInstanceGuard {}

    impl SingleInstanceGuard {
        /// Non-destructively checks whether another GUI instance already holds the single-instance
        /// mutex without creating or claiming ownership of it (safe for `--recover-proxy-on-boot`
        /// racing with `--autostart`).
        #[allow(unsafe_code)]
        pub fn is_another_instance_running() -> bool {
            let wide: Vec<u16> = SINGLE_INSTANCE_MUTEX_NAME
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            // SAFETY: `wide` is a valid null-terminated UTF-16 string.
            let handle = unsafe { OpenMutexW(SYNCHRONIZE_ACCESS, 0, wide.as_ptr()) };
            if handle.is_null() {
                false
            } else {
                // SAFETY: `handle` is a valid handle returned by `OpenMutexW`.
                unsafe {
                    let _ = CloseHandle(handle);
                }
                true
            }
        }

        /// Attempts to acquire the default `Local\AgentAIProxy.SingleInstance` mutex.
        ///
        /// Returns `Ok(Some(guard))` if this process is the primary instance, or `Ok(None)` if
        /// another instance already owns the mutex (`ERROR_ALREADY_EXISTS`).
        pub fn acquire() -> Result<Option<Self>> {
            Self::acquire_named(SINGLE_INSTANCE_MUTEX_NAME)
        }

        /// Acquires a named Win32 mutex; exposed primarily for isolated unit tests.
        #[allow(unsafe_code)]
        pub fn acquire_named(name: &str) -> Result<Option<Self>> {
            if name.trim().is_empty() || name.contains('\0') {
                return Err(DesktopError::InvalidInput(
                    "mutex name must be non-empty and contain no NUL bytes".to_string(),
                ));
            }

            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();

            // SAFETY: `wide` is a valid null-terminated UTF-16 string. `lpMutexAttributes` is null
            // (default per-session security descriptor) and `bInitialOwner` is 0 (false).
            let handle = unsafe { CreateMutexW(null(), 0, wide.as_ptr()) };
            if handle.is_null() {
                // SAFETY: `GetLastError` reads the calling thread's Win32 last-error code.
                let code = unsafe { GetLastError() };
                return Err(DesktopError::Win32 {
                    op: "CreateMutexW",
                    code,
                });
            }

            // SAFETY: `GetLastError` is valid immediately after `CreateMutexW` succeeds and reports
            // `ERROR_ALREADY_EXISTS` when opening an existing named mutex.
            let last_err = unsafe { GetLastError() };
            if last_err == ERROR_ALREADY_EXISTS {
                // SAFETY: `handle` is a valid handle returned by `CreateMutexW` above.
                unsafe {
                    let _ = CloseHandle(handle);
                }
                return Ok(None);
            }

            Ok(Some(Self { handle }))
        }
    }

    impl Drop for SingleInstanceGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` is an owned Win32 kernel handle created by `CreateMutexW`.
                unsafe {
                    let _ = CloseHandle(self.handle);
                }
                self.handle = null_mut();
            }
        }
    }

    /// Best-effort attaches to the parent console when running CLI flags (such as `--recover`)
    /// from a release GUI binary built with `windows_subsystem = "windows"`.
    #[allow(unsafe_code)]
    pub fn attach_parent_console() {
        // SAFETY: `AttachConsole(ATTACH_PARENT_PROCESS)` is a safe Win32 call that fails harmlessly
        // when no parent console exists (e.g., launched from Explorer).
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn single_instance_mutex_blocks_second_holder_until_dropped() {
            let name = format!(
                r"Local\AgentAIProxy.SingleInstance.Test.{}.{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let first = SingleInstanceGuard::acquire_named(&name)
                .expect("acquire first")
                .expect("first holder must succeed");
            let second = SingleInstanceGuard::acquire_named(&name).expect("acquire second");
            assert!(
                second.is_none(),
                "second holder must observe ERROR_ALREADY_EXISTS"
            );
            drop(first);

            let third = SingleInstanceGuard::acquire_named(&name).expect("acquire after drop");
            assert!(
                third.is_some(),
                "mutex must become available again after guard drops"
            );
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::path::PathBuf;

    use crate::{DesktopError, Result};

    pub const SINGLE_INSTANCE_MUTEX_NAME: &str = "AgentAIProxy.SingleInstance";

    #[derive(Debug)]
    pub struct SingleInstanceGuard {
        _file: File,
        path: PathBuf,
    }

    impl SingleInstanceGuard {
        pub fn is_another_instance_running() -> bool {
            matches!(Self::acquire(), Ok(None))
        }

        pub fn acquire() -> Result<Option<Self>> {
            Self::acquire_named(SINGLE_INSTANCE_MUTEX_NAME)
        }

        #[allow(unsafe_code)]
        pub fn acquire_named(name: &str) -> Result<Option<Self>> {
            if name.trim().is_empty() || name.contains('\0') {
                return Err(DesktopError::InvalidInput(
                    "lock name must be non-empty and contain no NUL bytes".to_string(),
                ));
            }
            let safe: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let base = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let path = base.join(format!("{safe}.lock"));
            let file = OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&path)?;

            #[cfg(unix)]
            {
                use std::os::unix::io::AsRawFd;
                // SAFETY: Calling `flock` on a valid open file descriptor we own.
                let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EWOULDBLOCK)
                        || err.raw_os_error() == Some(libc::EAGAIN)
                    {
                        return Ok(None);
                    }
                    return Err(DesktopError::Io(err));
                }
            }

            Ok(Some(Self { _file: file, path }))
        }
    }

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            let _ = &self.path;
        }
    }

    pub fn attach_parent_console() {}
}

pub use imp::{SINGLE_INSTANCE_MUTEX_NAME, SingleInstanceGuard, attach_parent_console};
