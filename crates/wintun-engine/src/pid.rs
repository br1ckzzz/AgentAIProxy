#[cfg(windows)]
mod imp {
    use std::mem::{align_of, size_of};
    use std::net::Ipv4Addr;
    use std::os::windows::io::{AsRawSocket, BorrowedSocket};
    use std::path::Path;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestInterface, GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IP_UNICAST_IF, IPPROTO_IP, SOCKET, setsockopt,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    };

    use crate::{Result, WintunError};

    /// Bounded upper limit for `GetExtendedTcpTable` buffer allocation (16 MiB).
    const MAX_TCP_TABLE_BYTES: usize = 16 * 1024 * 1024;
    const MAX_IMAGE_PATH_CHARS: usize = 1024;

    /// Resolves the owning executable basename (e.g. `"claude.exe"`) for an IPv4 TCP connection
    /// via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` and `QueryFullProcessImageNameW`.
    pub fn resolve_tcp_v4_owner_exe(
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<String> {
        let pid = find_tcp_v4_owner_pid(local_ip, local_port, remote_ip, remote_port)?;
        if pid == 0 || pid == 4 {
            return None;
        }
        query_process_exe_name(pid)
    }

    /// Binds an unbound IPv4 WinSock `SOCKET` to the best physical network interface for `remote_ip`
    /// using `GetBestInterface` + `setsockopt(IPPROTO_IP, IP_UNICAST_IF)` so bypass traffic never
    /// loops back through the Wintun adapter.
    pub fn bind_ipv4_socket_to_physical_nic(
        socket: BorrowedSocket<'_>,
        remote_ip: Ipv4Addr,
        exclude_if_index: Option<u32>,
    ) -> Result<()> {
        let mut if_index = get_best_interface_v4(remote_ip)?;
        if Some(if_index) == exclude_if_index || if_index == 0 {
            // Fallback to a public non-Fake-IP destination to locate the default physical NIC.
            if_index = get_best_interface_v4(Ipv4Addr::new(1, 1, 1, 1))?;
        }
        if if_index == 0 || Some(if_index) == exclude_if_index {
            return Ok(());
        }
        set_ipv4_unicast_if(socket, if_index)
    }

    #[allow(unsafe_code)]
    fn find_tcp_v4_owner_pid(
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<u32> {
        let mut size: u32 = 0;
        // SAFETY: Probing required buffer size with null pointer and `size = 0`.
        let probe = unsafe {
            GetExtendedTcpTable(
                null_mut(),
                &raw mut size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR {
            return None;
        }

        let mut fallback_pid: Option<u32> = None;

        for _ in 0..4 {
            let cap_bytes = (size as usize).clamp(
                size_of::<u32>() + size_of::<MIB_TCPROW_OWNER_PID>(),
                MAX_TCP_TABLE_BYTES,
            );
            let word_len = cap_bytes.div_ceil(size_of::<u64>());
            let mut buf: Vec<u64> = vec![0; word_len];
            let mut actual_size = u32::try_from(buf.len() * size_of::<u64>()).ok()?;

            // SAFETY: `buf` is 8-byte aligned and sized to `actual_size` bytes.
            let status = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &raw mut actual_size,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };

            if status == ERROR_INSUFFICIENT_BUFFER {
                size = actual_size.max(size.saturating_mul(2));
                if (size as usize) > MAX_TCP_TABLE_BYTES {
                    return None;
                }
                continue;
            }
            if status != NO_ERROR {
                return None;
            }

            let total_bytes = (actual_size as usize).min(buf.len() * size_of::<u64>());
            let header_size = size_of::<u32>();
            if total_bytes < header_size {
                return None;
            }

            // Read `dwNumEntries` directly without constructing a wide `&MIB_TCPTABLE_OWNER_PID`
            // reference that would assume a trailing row when `dwNumEntries == 0` or narrow provenance.
            // SAFETY: `total_bytes >= size_of::<u32>()` and `buf` (`u64`-aligned) contains `dwNumEntries`.
            let dw_num_entries = unsafe { buf.as_ptr().cast::<u32>().read() } as usize;
            let max_rows =
                (total_bytes.saturating_sub(header_size)) / size_of::<MIB_TCPROW_OWNER_PID>();
            let count = dw_num_entries.min(max_rows);
            if count == 0 {
                return None;
            }

            const { assert!(align_of::<MIB_TCPROW_OWNER_PID>() <= size_of::<u32>()) };
            // SAFETY: `header_size + count * size_of::<MIB_TCPROW_OWNER_PID>() <= total_bytes <= buf bytes`.
            let rows_ptr = unsafe {
                buf.as_ptr()
                    .cast::<u8>()
                    .add(header_size)
                    .cast::<MIB_TCPROW_OWNER_PID>()
            };
            if !rows_ptr.is_aligned() {
                return None;
            }

            // SAFETY: `rows_ptr` is properly aligned and `count` rows lie strictly within `buf`.
            let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count) };

            for row in rows {
                let row_local_ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                let row_local_port = u16::from_be((row.dwLocalPort & 0xffff) as u16);
                let row_remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                let row_remote_port = u16::from_be((row.dwRemotePort & 0xffff) as u16);

                if row_local_port == local_port
                    && row_remote_ip == remote_ip
                    && row_remote_port == remote_port
                {
                    if row_local_ip == local_ip {
                        return Some(row.dwOwningPid);
                    }
                    if row_local_ip == Ipv4Addr::UNSPECIFIED && fallback_pid.is_none() {
                        fallback_pid = Some(row.dwOwningPid);
                    }
                }
            }
            return fallback_pid;
        }

        fallback_pid
    }

    #[allow(unsafe_code)]
    fn query_process_exe_name(pid: u32) -> Option<String> {
        use std::collections::HashMap;
        use std::sync::{Mutex, OnceLock};
        use std::time::{Duration, Instant};

        const PID_CACHE_TTL: Duration = Duration::from_secs(2);
        const PID_CACHE_MAX: usize = 256;
        type PidExeCacheMap = HashMap<u32, (Instant, Option<String>)>;
        static PID_EXE_CACHE: OnceLock<Mutex<PidExeCacheMap>> = OnceLock::new();

        let now = Instant::now();
        let cache = PID_EXE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = cache.lock()
            && let Some((expires, cached)) = guard.get(&pid)
            && *expires > now
        {
            return cached.clone();
        }

        // SAFETY: `OpenProcess` requests read-only `PROCESS_QUERY_LIMITED_INFORMATION` and closes `handle`.
        let handle: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        let resolved = if handle.is_null() {
            None
        } else {
            let mut buf = vec![0u16; MAX_IMAGE_PATH_CHARS];
            let mut len = u32::try_from(buf.len()).unwrap_or(1024);
            // SAFETY: `handle` is an open process handle and `buf` holds `len` UTF-16 code units.
            let ok =
                unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &raw mut len) };
            // SAFETY: `handle` is always closed once before returning.
            unsafe {
                CloseHandle(handle);
            }

            if ok == 0 || len == 0 {
                None
            } else {
                let valid_len = (len as usize).min(buf.len());
                let full_path = String::from_utf16_lossy(&buf[..valid_len]);
                Path::new(&full_path)
                    .file_name()
                    .map(|f| f.to_string_lossy().into_owned())
            }
        };

        if let Ok(mut guard) = cache.lock() {
            if guard.len() >= PID_CACHE_MAX {
                guard.retain(|_, (exp, _)| *exp > now);
                if guard.len() >= PID_CACHE_MAX {
                    guard.clear();
                }
            }
            guard.insert(pid, (now + PID_CACHE_TTL, resolved.clone()));
        }

        resolved
    }

    #[allow(unsafe_code)]
    fn get_best_interface_v4(dest_ip: Ipv4Addr) -> Result<u32> {
        let mut if_index: u32 = 0;
        let addr = u32::from_ne_bytes(dest_ip.octets());
        // SAFETY: `if_index` is a valid stack-allocated `u32` out parameter.
        let status = unsafe { GetBestInterface(addr, &raw mut if_index) };
        if status != NO_ERROR {
            return Err(WintunError::Win32 {
                op: "GetBestInterface",
                code: status,
            });
        }
        Ok(if_index)
    }

    #[allow(unsafe_code)]
    fn set_ipv4_unicast_if(socket: BorrowedSocket<'_>, if_index: u32) -> Result<()> {
        // Windows `IP_UNICAST_IF` expects the IPv4 interface index in network byte order (`htonl`).
        let if_be = if_index.to_be_bytes();
        let raw_socket = socket.as_raw_socket() as SOCKET;
        // SAFETY: `socket` is a borrowed live WinSock `SOCKET` and `if_be` is a 4-byte stack buffer.
        let rc = unsafe { setsockopt(raw_socket, IPPROTO_IP, IP_UNICAST_IF, if_be.as_ptr(), 4) };
        if rc != 0 {
            return Err(WintunError::Route(format!(
                "setsockopt(IP_UNICAST_IF={if_index}) failed with status {rc}"
            )));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    #[cfg(unix)]
    use std::os::unix::io::{AsRawFd, BorrowedFd};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use crate::router::WINTUN_ADAPTER_NAME;
    use crate::{Result, WintunError};

    const INODE_CACHE_TTL: Duration = Duration::from_secs(4);
    const INODE_CACHE_MAX_ENTRIES: usize = 512;

    fn inode_cache() -> &'static Mutex<HashMap<String, (String, Instant)>> {
        static CACHE: OnceLock<Mutex<HashMap<String, (String, Instant)>>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Resolves the owning executable basename for an IPv4 TCP connection on Linux via
    /// `/proc/net/tcp` and `/proc/<pid>/fd/*` -> `/proc/<pid>/exe`, with a short-lived
    /// `inode -> exe_name` TTL cache to avoid repeated full `/proc` scans on active flows.
    pub fn resolve_tcp_v4_owner_exe(
        local_ip: Ipv4Addr,
        local_port: u16,
        remote_ip: Ipv4Addr,
        remote_port: u16,
    ) -> Option<String> {
        let target_local = format_proc_addr(local_ip, local_port);
        let target_remote = format_proc_addr(remote_ip, remote_port);
        let table = std::fs::read_to_string("/proc/net/tcp").ok()?;

        let mut inode: Option<String> = None;
        for line in table.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            if cols[1].eq_ignore_ascii_case(&target_local)
                && cols[2].eq_ignore_ascii_case(&target_remote)
            {
                inode = Some(cols[9].to_string());
                break;
            }
        }
        let inode = inode?;
        let now = Instant::now();

        if let Ok(cache) = inode_cache().lock()
            && let Some((name, ts)) = cache.get(&inode)
            && now.duration_since(*ts) <= INODE_CACHE_TTL
        {
            return Some(name.clone());
        }

        let target_link = format!("socket:[{inode}]");
        let proc_dir = std::fs::read_dir("/proc").ok()?;
        let mut resolved: Option<String> = None;
        'outer: for entry in proc_dir.flatten() {
            let fname = entry.file_name();
            let Some(pid_str) = fname.to_str() else {
                continue;
            };
            if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let fd_dir = entry.path().join("fd");
            let Ok(fds) = std::fs::read_dir(&fd_dir) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(link) = std::fs::read_link(fd.path())
                    && link.to_string_lossy() == target_link
                {
                    if let Ok(exe) = std::fs::read_link(entry.path().join("exe"))
                        && let Some(name) = exe.file_name()
                    {
                        resolved = Some(name.to_string_lossy().into_owned());
                    } else if let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) {
                        let trimmed = comm.trim();
                        if !trimmed.is_empty() {
                            resolved = Some(trimmed.to_string());
                        }
                    }
                    break 'outer;
                }
            }
        }

        if let Some(ref name) = resolved
            && let Ok(mut cache) = inode_cache().lock()
        {
            if cache.len() >= INODE_CACHE_MAX_ENTRIES {
                cache.retain(|_, (_, ts)| now.duration_since(*ts) <= INODE_CACHE_TTL);
                if cache.len() >= INODE_CACHE_MAX_ENTRIES {
                    cache.clear();
                }
            }
            cache.insert(inode, (name.clone(), now));
        }

        resolved
    }

    /// Binds an outbound IPv4 socket to the primary physical network interface on Linux via
    /// `SO_BINDTODEVICE` so direct-bypass traffic can never loop back into `agentaiproxy0`.
    ///
    /// When `tun_if_index` is `None` (e.g., unprivileged tests) or `SO_BINDTODEVICE` returns
    /// `EPERM`/`EACCES` without `CAP_NET_ADMIN`, this degrades gracefully instead of blocking bypass.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    pub fn bind_ipv4_socket_to_physical_nic(
        socket: BorrowedFd<'_>,
        _dest_ip: Ipv4Addr,
        tun_if_index: Option<u32>,
    ) -> Result<()> {
        if tun_if_index.is_none() {
            return Ok(());
        }
        let Some(iface) = detect_primary_physical_iface() else {
            return Ok(());
        };
        let Ok(c_iface) = std::ffi::CString::new(iface.as_str()) else {
            return Ok(());
        };
        let bytes = c_iface.as_bytes_with_nul();
        let len = libc::socklen_t::try_from(bytes.len())
            .map_err(|_| WintunError::Route("interface name too long".into()))?;
        // SAFETY: `socket` is a live borrowed Unix fd and `bytes` is a valid NUL-terminated
        // interface name buffer of length `len`.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                bytes.as_ptr().cast::<libc::c_void>(),
                len,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::EPERM | libc::EACCES)) {
                return Ok(());
            }
            return Err(WintunError::Route(format!(
                "setsockopt(SO_BINDTODEVICE={iface}) failed: {err}"
            )));
        }
        Ok(())
    }

    #[cfg(unix)]
    fn detect_primary_physical_iface() -> Option<String> {
        let route_table = std::fs::read_to_string("/proc/net/route").ok()?;
        let mut best: Option<(u32, String)> = None;
        for line in route_table.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 7 {
                continue;
            }
            let iface = cols[0];
            let dest = cols[1];
            let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
            let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
            // RTF_UP = 0x1, default route has Destination == 00000000
            if dest != "00000000"
                || (flags & 0x1) == 0
                || iface == "lo"
                || iface == WINTUN_ADAPTER_NAME
            {
                continue;
            }
            if best.as_ref().is_none_or(|(m, _)| metric < *m) {
                best = Some((metric, iface.to_string()));
            }
        }
        best.map(|(_, iface)| iface)
    }

    fn format_proc_addr(ip: Ipv4Addr, port: u16) -> String {
        let raw = u32::from_ne_bytes(ip.octets());
        format!("{raw:08X}:{port:04X}")
    }
}

#[cfg(any(windows, unix))]
pub use imp::bind_ipv4_socket_to_physical_nic;
pub use imp::resolve_tcp_v4_owner_exe;
