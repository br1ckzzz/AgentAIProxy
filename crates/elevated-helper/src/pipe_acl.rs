#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::io::RawHandle;
    use std::path::Path;
    use std::ptr::null_mut;

    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, HLOCAL, LocalFree,
        WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
        TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenUser,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, INFINITE, OpenProcess, OpenProcessToken,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };
    use windows_sys::Win32::UI::Shell::{
        SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    use crate::{HelperError, Result};

    const MAX_SID_STRING_LEN: usize = 256;
    const PIPE_BUFFER_BYTES: u32 = 64 * 1024;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                close_raw_handle(self.0);
            }
        }
    }

    struct LocalFreeGuard(*mut c_void);

    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                local_free_ptr(self.0);
            }
        }
    }

    /// Validates that `sid` is a well-formed Windows SID string (e.g. `S-1-5-21-...`)
    /// so it cannot inject extra SDDL ACE clauses.
    pub fn validate_sid_string(sid: &str) -> Result<()> {
        let trimmed = sid.trim();
        if trimmed.len() < 5 || trimmed.len() > MAX_SID_STRING_LEN {
            return Err(HelperError::InvalidInput(
                "caller SID has invalid length".into(),
            ));
        }
        let Some(rest) = trimmed.strip_prefix("S-1-") else {
            return Err(HelperError::InvalidInput(
                "caller SID must start with `S-1-`".into(),
            ));
        };
        if rest.is_empty() || rest.starts_with('-') || rest.ends_with('-') || rest.contains("--") {
            return Err(HelperError::InvalidInput(
                "caller SID contains malformed sub-authority separators".into(),
            ));
        }
        if !rest.bytes().all(|b| b.is_ascii_digit() || b == b'-') {
            return Err(HelperError::InvalidInput(
                "caller SID contains non-SID characters".into(),
            ));
        }
        Ok(())
    }

    /// Builds the explicit SDDL DACL allowing ONLY `SY` (SYSTEM), `BA` (Administrators),
    /// and `<caller_sid>` full generic access to the named pipe.
    pub fn build_pipe_sddl(caller_sid: &str) -> Result<String> {
        validate_sid_string(caller_sid)?;
        let sid = caller_sid.trim();
        Ok(format!("D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})"))
    }

    /// Resolves the current process user's SID string (e.g. `S-1-5-21-...`).
    pub fn current_user_sid_string() -> Result<String> {
        resolve_current_user_sid()
    }

    /// Returns `true` if the current process token has elevated administrator privileges.
    pub fn is_process_elevated() -> Result<bool> {
        check_process_elevated()
    }

    /// Creates a Tokio async named pipe server at `pipe_name` secured with an explicit SDDL DACL
    /// granting access exclusively to `SY`, `BA`, and `caller_sid`.
    pub fn create_acl_named_pipe_server(
        pipe_name: &str,
        caller_sid: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer> {
        if !pipe_name.starts_with(r"\\.\pipe\") {
            return Err(HelperError::InvalidInput(format!(
                "named pipe must start with `\\\\.\\pipe\\`, got `{pipe_name}`"
            )));
        }
        let sddl = build_pipe_sddl(caller_sid)?;
        create_pipe_with_sddl(pipe_name, &sddl, first_instance)
    }

    #[allow(unsafe_code)]
    fn resolve_current_user_sid() -> Result<String> {
        let mut token: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` receives an owned handle
        // wrapped immediately in `HandleGuard`.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "OpenProcessToken",
                code,
            });
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        // SAFETY: Probing required buffer size with null buffer and 0 length is standard Win32 usage.
        let _ = unsafe { GetTokenInformation(token, TokenUser, null_mut(), 0, &raw mut needed) };
        // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
        let probe_err = unsafe { GetLastError() };
        if probe_err != ERROR_INSUFFICIENT_BUFFER || needed < size_of::<TOKEN_USER>() as u32 {
            return Err(HelperError::Win32 {
                op: "GetTokenInformation(TokenUser, size)",
                code: probe_err,
            });
        }

        let mut buf = vec![0u8; needed as usize];
        let mut actual: u32 = 0;
        // SAFETY: `buf` has length `needed` bytes as returned by `GetTokenInformation`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &raw mut actual,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "GetTokenInformation(TokenUser)",
                code,
            });
        }

        // SAFETY: `buf` is at least `size_of::<TOKEN_USER>()` bytes and populated by `GetTokenInformation`;
        // `read_unaligned` avoids any alignment assumptions on the `Vec<u8>` allocation.
        let token_user = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<TOKEN_USER>()) };
        let mut sid_wide_ptr: *mut u16 = null_mut();
        // SAFETY: `token_user.User.Sid` points into `buf` (alive across this call); `sid_wide_ptr`
        // receives a LocalAlloc UTF-16 NUL-terminated string freed by `LocalFreeGuard`.
        let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &raw mut sid_wide_ptr) };
        if ok == 0 || sid_wide_ptr.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "ConvertSidToStringSidW",
                code,
            });
        }
        let _sid_guard = LocalFreeGuard(sid_wide_ptr.cast());

        let sid = wide_ptr_to_string(sid_wide_ptr)?;
        validate_sid_string(&sid)?;
        Ok(sid)
    }

    #[allow(unsafe_code)]
    fn check_process_elevated() -> Result<bool> {
        let mut token: HANDLE = null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `token` is guarded by `HandleGuard`.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &raw mut token) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "OpenProcessToken",
                code,
            });
        }
        let _token_guard = HandleGuard(token);

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        // SAFETY: `elevation` is a stack `TOKEN_ELEVATION` matching `TokenElevation`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &raw mut ret_len,
            )
        };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "GetTokenInformation(TokenElevation)",
                code,
            });
        }

        Ok(elevation.TokenIsElevated != 0)
    }

    #[allow(unsafe_code)]
    fn create_pipe_with_sddl(
        pipe_name: &str,
        sddl: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer> {
        let wide_sddl = to_wide_null(sddl);
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide_sddl` is a valid NUL-terminated UTF-16 string; `sd` receives a LocalAlloc
        // security descriptor wrapped immediately in `LocalFreeGuard`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut sd,
                null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                code,
            });
        }
        let _sd_guard = LocalFreeGuard(sd);

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true)
            .in_buffer_size(PIPE_BUFFER_BYTES)
            .out_buffer_size(PIPE_BUFFER_BYTES);

        // SAFETY: `sa` and `sa.lpSecurityDescriptor` (`sd`) remain valid and immutable for the
        // duration of `create_with_security_attributes_raw`.
        let server =
            unsafe { opts.create_with_security_attributes_raw(pipe_name, (&raw mut sa).cast()) }?;
        Ok(server)
    }

    #[allow(unsafe_code)]
    pub(crate) fn open_process_for_wait(pid: u32) -> Result<usize> {
        if pid == 0 {
            return Err(HelperError::InvalidInput(
                "parent_pid must be non-zero".into(),
            ));
        }
        // SAFETY: `OpenProcess` with `SYNCHRONIZE` requests wait-only access to `pid` and returns
        // an owned handle or null on error.
        let handle: HANDLE = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "OpenProcess",
                code,
            });
        }
        Ok(handle as usize)
    }

    #[allow(unsafe_code)]
    pub(crate) fn wait_and_close_process_handle(raw_handle: usize) {
        if raw_handle == 0 {
            return;
        }
        let handle = raw_handle as HANDLE;
        // SAFETY: `handle` is an owned process handle opened with `SYNCHRONIZE` and closed once here.
        unsafe {
            let _ = WaitForSingleObject(handle, INFINITE);
            CloseHandle(handle);
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn shell_execute_runas(exe: &Path, args: &str) -> Result<Option<usize>> {
        let wide_verb = to_wide_null("runas");
        let wide_file = to_wide_null(&exe.as_os_str().to_string_lossy());
        let wide_params = to_wide_null(args);

        // SAFETY: All pointers in `SHELLEXECUTEINFOW` point to stack-pinned UTF-16 NUL-terminated
        // buffers alive for the synchronous `ShellExecuteExW` call.
        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = wide_verb.as_ptr();
        sei.lpFile = wide_file.as_ptr();
        sei.lpParameters = wide_params.as_ptr();
        sei.nShow = SW_HIDE;

        // SAFETY: `sei` is properly sized and initialized above.
        let ok = unsafe { ShellExecuteExW(&raw mut sei) };
        if ok == 0 {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "ShellExecuteExW(runas)",
                code,
            });
        }

        if sei.hProcess.is_null() {
            Ok(None)
        } else {
            Ok(Some(sei.hProcess as usize))
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn process_has_exited(raw_handle: usize) -> bool {
        if raw_handle == 0 {
            return false;
        }
        let handle = raw_handle as HANDLE;
        // SAFETY: `handle` is an owned process handle with wait access; zero timeout polls state.
        unsafe { WaitForSingleObject(handle, 0) == WAIT_OBJECT_0 }
    }

    #[allow(unsafe_code)]
    pub(crate) fn close_process_handle(raw_handle: usize) {
        if raw_handle != 0 {
            close_raw_handle(raw_handle as HANDLE);
        }
    }

    #[allow(unsafe_code)]
    fn close_raw_handle(handle: HANDLE) {
        // SAFETY: Caller guarantees `handle` is an owned Win32 handle closed exactly once.
        unsafe {
            CloseHandle(handle);
        }
    }

    #[allow(unsafe_code)]
    fn local_free_ptr(ptr: *mut c_void) {
        // SAFETY: Caller guarantees `ptr` was allocated by a Win32 LocalAlloc API and is freed once.
        unsafe {
            LocalFree(ptr as HLOCAL);
        }
    }

    #[allow(unsafe_code)]
    fn wide_ptr_to_string(ptr: *const u16) -> Result<String> {
        let mut len = 0usize;
        // SAFETY: Win32 `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string; cap scan
        // at `MAX_SID_STRING_LEN` to guarantee bounded reads.
        while len <= MAX_SID_STRING_LEN {
            let ch = unsafe { *ptr.add(len) };
            if ch == 0 {
                let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
                return String::from_utf16(slice).map_err(|e| {
                    HelperError::InvalidInput(format!("invalid UTF-16 SID string: {e}"))
                });
            }
            len += 1;
        }
        Err(HelperError::InvalidInput(
            "SID string exceeded maximum expected length".into(),
        ))
    }

    #[allow(unsafe_code)]
    pub(crate) fn verify_pipe_server_elevated_or_self(raw_pipe: RawHandle) -> Result<()> {
        let pipe_handle = raw_pipe as HANDLE;
        if pipe_handle.is_null() {
            return Err(HelperError::Ipc("named pipe handle is null".into()));
        }

        let mut server_pid: u32 = 0;
        // SAFETY: `pipe_handle` is a live connected named pipe handle and `server_pid` is writable.
        let ok = unsafe { GetNamedPipeServerProcessId(pipe_handle, &raw mut server_pid) };
        if ok == 0 {
            // SAFETY: Reads thread last Win32 error immediately after failure.
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "GetNamedPipeServerProcessId",
                code,
            });
        }
        if server_pid == 0 {
            return Err(HelperError::Ipc("named pipe server PID is zero".into()));
        }
        if server_pid == std::process::id() {
            return Ok(());
        }

        // SAFETY: Process handle is wrapped immediately in `HandleGuard` for deterministic close.
        let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, server_pid) };
        if proc_handle.is_null() {
            let code = unsafe { GetLastError() };
            return Err(HelperError::Ipc(format!(
                "refusing untrusted named pipe server PID {server_pid} (OpenProcess error {code})"
            )));
        }
        let _proc_guard = HandleGuard(proc_handle);

        let mut token: HANDLE = null_mut();
        // SAFETY: `proc_handle` is valid and `token` receives an owned token handle.
        let ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &raw mut token) };
        if ok == 0 || token.is_null() {
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "OpenProcessToken",
                code,
            });
        }
        let _token_guard = HandleGuard(token);

        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut returned: u32 = 0;
        // SAFETY: `token` is valid for `TOKEN_QUERY`; `elevation` matches `size_of::<TOKEN_ELEVATION>()`.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&raw mut elevation).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &raw mut returned,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            return Err(HelperError::Win32 {
                op: "GetTokenInformation(TokenElevation)",
                code,
            });
        }

        if elevation.TokenIsElevated == 0 {
            return Err(HelperError::Ipc(format!(
                "refusing non-elevated named pipe server PID {server_pid}"
            )));
        }
        Ok(())
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::Path;

    use crate::{HelperError, Result};

    /// Accepts either a numeric Unix UID (e.g. `"1000"`) or a Windows SID (`S-1-...`).
    pub fn validate_sid_string(sid: &str) -> Result<()> {
        let trimmed = sid.trim();
        if trimmed.is_empty() || trimmed.len() > 256 {
            return Err(HelperError::InvalidInput(
                "caller identifier has invalid length".into(),
            ));
        }
        if trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(());
        }
        if let Some(rest) = trimmed.strip_prefix("S-1-")
            && !rest.is_empty()
            && !rest.starts_with('-')
            && !rest.ends_with('-')
            && !rest.contains("--")
            && rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        {
            return Ok(());
        }
        Err(HelperError::InvalidInput(
            "caller identifier must be a numeric UID or valid S-1-* SID".into(),
        ))
    }

    pub fn build_pipe_sddl(caller_sid: &str) -> Result<String> {
        validate_sid_string(caller_sid)?;
        Ok(format!("uid={}", caller_sid.trim()))
    }

    #[allow(unsafe_code)]
    pub fn current_user_sid_string() -> Result<String> {
        #[cfg(unix)]
        {
            // SAFETY: `geteuid()` is always safe and infallible on Unix.
            let uid = unsafe { libc::geteuid() };
            Ok(uid.to_string())
        }
        #[cfg(not(unix))]
        {
            Ok("0".to_string())
        }
    }

    #[allow(unsafe_code)]
    pub fn is_process_elevated() -> Result<bool> {
        #[cfg(unix)]
        {
            // SAFETY: `geteuid()` is always safe and infallible on Unix.
            Ok(unsafe { libc::geteuid() } == 0)
        }
        #[cfg(not(unix))]
        {
            Ok(false)
        }
    }

    pub fn open_process_for_wait(pid: u32) -> Result<usize> {
        if pid == 0 {
            return Err(HelperError::InvalidInput("pid must be non-zero".into()));
        }
        Ok(pid as usize)
    }

    #[allow(unsafe_code)]
    pub fn wait_and_close_process_handle(pid_raw: usize) {
        #[cfg(unix)]
        {
            let Ok(pid) = i32::try_from(pid_raw) else {
                return;
            };
            if pid <= 0 {
                return;
            }
            loop {
                // SAFETY: `kill(pid, 0)` only checks process existence without sending a signal.
                let rc = unsafe { libc::kill(pid, 0) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ESRCH) {
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
        }
        #[cfg(not(unix))]
        let _ = pid_raw;
    }

    #[allow(unsafe_code)]
    pub fn close_process_handle(pid_raw: usize) {
        #[cfg(unix)]
        {
            if let Ok(pid) = i32::try_from(pid_raw)
                && pid > 0
            {
                let mut status: libc::c_int = 0;
                // SAFETY: Non-blocking `waitpid(WNOHANG)` reaps an exited child (`pkexec`) without blocking.
                unsafe {
                    let _ = libc::waitpid(pid, &raw mut status, libc::WNOHANG);
                }
            }
        }
        #[cfg(not(unix))]
        let _ = pid_raw;
    }

    #[allow(unsafe_code)]
    pub fn process_has_exited(pid_raw: usize) -> bool {
        #[cfg(unix)]
        {
            let Ok(pid) = i32::try_from(pid_raw) else {
                return true;
            };
            if pid <= 0 {
                return true;
            }
            // First try non-blocking `waitpid` so an exited child (`pkexec` after Polkit cancel)
            // is reaped immediately instead of remaining a zombie where `kill(pid, 0)` returns 0.
            let mut status: libc::c_int = 0;
            // SAFETY: Non-blocking `waitpid(WNOHANG)` checks and reaps our direct child if exited.
            let waited = unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG) };
            if waited == pid {
                return true;
            }
            if waited == 0 {
                return false;
            }
            // Fallback (ECHILD): not our direct child; probe existence via `kill(pid, 0)`.
            // SAFETY: `kill(pid, 0)` only checks process existence.
            let rc = unsafe { libc::kill(pid, 0) };
            rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        }
        #[cfg(not(unix))]
        {
            let _ = pid_raw;
            true
        }
    }

    pub fn spawn_elevated_unix(
        helper_exe: &Path,
        parent_pid: u32,
        caller_uid: &str,
    ) -> Result<Option<usize>> {
        let mut cmd = if is_process_elevated().unwrap_or(false) {
            std::process::Command::new(helper_exe)
        } else {
            let mut c = std::process::Command::new("pkexec");
            c.arg(helper_exe);
            c
        };
        cmd.args([
            "--parent-pid",
            &parent_pid.to_string(),
            "--caller-sid",
            caller_uid,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
        let child = cmd.spawn().map_err(|e| {
            HelperError::Ipc(format!("failed to launch elevated helper via pkexec: {e}"))
        })?;
        Ok(Some(child.id() as usize))
    }
}

pub use imp::*;
