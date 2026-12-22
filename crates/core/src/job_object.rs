#[cfg(windows)]
mod imp {
    use std::mem::size_of;
    use std::ptr::null;

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    use crate::{CoreError, Result};

    /// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
    ///
    /// Any child process assigned to this job is automatically terminated by the OS kernel
    /// when the `KillOnDropJob` handle is dropped or the parent process crashes.
    #[derive(Debug)]
    pub struct KillOnDropJob {
        raw_handle: usize,
    }

    impl KillOnDropJob {
        /// Creates a new anonymous Windows Job Object with `KILL_ON_JOB_CLOSE`.
        pub fn new() -> Result<Self> {
            let raw_handle = create_kill_on_drop_job()?;
            Ok(Self { raw_handle })
        }

        /// Assigns an existing process by `pid` to this Job Object.
        pub fn assign_pid(&self, pid: u32) -> Result<()> {
            assign_pid_to_job(self.raw_handle, pid)
        }
    }

    impl Drop for KillOnDropJob {
        fn drop(&mut self) {
            close_raw_handle(self.raw_handle);
        }
    }

    #[allow(unsafe_code)]
    fn create_kill_on_drop_job() -> Result<usize> {
        // SAFETY: Passing null security attributes and null name creates a private unnamed Job Object.
        let job: HANDLE = unsafe { CreateJobObjectW(null(), null()) };
        if job.is_null() {
            let code = unsafe { GetLastError() };
            return Err(CoreError::Win32 {
                op: "CreateJobObjectW",
                code,
            });
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `job` is a valid Job Object handle and `info` is a stack-allocated
        // `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` matching `JobObjectExtendedLimitInformation`.
        let ok = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };

        if ok == 0 {
            let code = unsafe { GetLastError() };
            unsafe {
                CloseHandle(job);
            }
            return Err(CoreError::Win32 {
                op: "SetInformationJobObject",
                code,
            });
        }

        Ok(job as usize)
    }

    #[allow(unsafe_code)]
    fn assign_pid_to_job(job_raw: usize, pid: u32) -> Result<()> {
        // SAFETY: `OpenProcess` requests minimum required rights (`PROCESS_SET_QUOTA | PROCESS_TERMINATE`)
        // for `AssignProcessToJobObject` and is always closed before returning.
        let proc_handle: HANDLE =
            unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) };
        if proc_handle.is_null() {
            let code = unsafe { GetLastError() };
            return Err(CoreError::Win32 {
                op: "OpenProcess",
                code,
            });
        }

        let job_handle = job_raw as HANDLE;
        // SAFETY: Both `job_handle` and `proc_handle` are valid Win32 handles.
        let ok = unsafe { AssignProcessToJobObject(job_handle, proc_handle) };
        let code = if ok == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        unsafe {
            CloseHandle(proc_handle);
        }

        if ok == 0 {
            return Err(CoreError::Win32 {
                op: "AssignProcessToJobObject",
                code,
            });
        }

        Ok(())
    }

    #[allow(unsafe_code)]
    fn close_raw_handle(raw: usize) {
        if raw != 0 {
            let handle = raw as HANDLE;
            // SAFETY: `raw` is an owned Win32 handle only closed once in `Drop`.
            unsafe {
                CloseHandle(handle);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use std::sync::Mutex;

    use crate::{CoreError, Result};

    /// Unix fallback for `KillOnDropJob` that records assigned PIDs and terminates them with
    /// `SIGKILL` when dropped.
    #[derive(Debug)]
    pub struct KillOnDropJob {
        pids: Mutex<Vec<u32>>,
    }

    impl KillOnDropJob {
        pub fn new() -> Result<Self> {
            Ok(Self {
                pids: Mutex::new(Vec::new()),
            })
        }

        #[allow(unsafe_code)]
        pub fn assign_pid(&self, pid: u32) -> Result<()> {
            let Ok(raw) = i32::try_from(pid) else {
                return Err(CoreError::InvalidInput(format!("invalid pid {pid}")));
            };
            if raw <= 0 {
                return Err(CoreError::InvalidInput("pid must be non-zero".to_string()));
            }
            #[cfg(unix)]
            {
                // SAFETY: Signal 0 only checks whether process `raw` exists without sending a signal.
                let rc = unsafe { libc::kill(raw, 0) };
                if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    return Err(CoreError::InvalidInput(format!("pid {pid} does not exist")));
                }
            }
            let mut guard = self
                .pids
                .lock()
                .map_err(|_| CoreError::InvalidInput("KillOnDropJob lock poisoned".to_string()))?;
            if !guard.contains(&pid) {
                guard.push(pid);
            }
            Ok(())
        }
    }

    impl Drop for KillOnDropJob {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            let Ok(mut guard) = self.pids.lock() else {
                return;
            };
            for pid in guard.drain(..) {
                if let Ok(raw) = i32::try_from(pid)
                    && raw > 0
                {
                    #[cfg(unix)]
                    // SAFETY: Sending `SIGKILL` to a child PID explicitly assigned to this guard.
                    unsafe {
                        let _ = libc::kill(raw, libc::SIGKILL);
                    }
                }
            }
        }
    }
}

pub use imp::KillOnDropJob;
