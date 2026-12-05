use std::collections::HashSet;
use std::mem::{offset_of, size_of};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, INVALID_HANDLE_VALUE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};

const MAX_NET_TABLE_BYTES: usize = 16 * 1024 * 1024;
const MAX_IMAGE_PATH_CHARS: usize = 1024;

/// Inspects IPv4/IPv6 UDP and listening TCP socket tables for any process bound to port 53.
pub(crate) fn find_port_53_listener() -> Option<String> {
    let pid = find_udp_v4_port_pid(53)
        .or_else(|| find_udp_v6_port_pid(53))
        .or_else(|| find_tcp_v4_listener_pid(53))
        .or_else(|| find_tcp_v6_listener_pid(53))?;

    Some(format_pid_owner(pid))
}

fn format_pid_owner(pid: u32) -> String {
    if pid == 0 {
        return "System Idle (PID 0)".to_string();
    }
    if pid == 4 {
        return "System (PID 4)".to_string();
    }
    match query_process_exe_name(pid) {
        Some(exe) => format!("{exe} (PID {pid})"),
        None => format!("PID {pid}"),
    }
}

fn port_from_be_dword(raw: u32) -> u16 {
    u16::from_be((raw & 0xffff) as u16)
}

#[allow(unsafe_code)]
fn query_table_bytes<F>(min_bytes: usize, mut fetch: F) -> Option<(Vec<u64>, usize)>
where
    F: FnMut(*mut u8, *mut u32) -> u32,
{
    let mut size: u32 = 0;
    let probe = fetch(null_mut(), &raw mut size);
    if probe != ERROR_INSUFFICIENT_BUFFER && probe != NO_ERROR {
        return None;
    }

    for _ in 0..4 {
        let cap_bytes = (size as usize).clamp(min_bytes, MAX_NET_TABLE_BYTES);
        let word_len = cap_bytes.div_ceil(size_of::<u64>());
        let mut buf: Vec<u64> = vec![0; word_len];
        let mut actual_size = u32::try_from(buf.len() * size_of::<u64>()).ok()?;
        let status = fetch(buf.as_mut_ptr().cast::<u8>(), &raw mut actual_size);
        if status == ERROR_INSUFFICIENT_BUFFER {
            size = actual_size.max(size.saturating_mul(2));
            if (size as usize) > MAX_NET_TABLE_BYTES {
                return None;
            }
            continue;
        }
        if status != NO_ERROR {
            return None;
        }
        let total_bytes = (actual_size as usize).min(buf.len() * size_of::<u64>());
        if total_bytes < size_of::<u32>() {
            return None;
        }
        return Some((buf, total_bytes));
    }
    None
}

#[allow(unsafe_code)]
fn mib_table_rows<Row>(buf: &[u64], total_bytes: usize, table_offset: usize) -> &[Row] {
    let valid_bytes = total_bytes.min(std::mem::size_of_val(buf));
    if valid_bytes < size_of::<u32>() || size_of::<Row>() == 0 {
        return &[];
    }

    let base = buf.as_ptr().cast::<u8>();
    if !base.cast::<u32>().is_aligned() {
        return &[];
    }

    // SAFETY: `buf` is a live, aligned buffer containing at least `size_of::<u32>()` initialized
    // bytes populated by `GetExtended{Tcp,Udp}Table`, whose leading `u32` is `dwNumEntries`.
    let dw_num_entries = unsafe { base.cast::<u32>().read() } as usize;
    let max_rows = valid_bytes.saturating_sub(table_offset) / size_of::<Row>();
    let count = dw_num_entries.min(max_rows);
    if count == 0 {
        return &[];
    }

    // SAFETY: `count > 0` implies `table_offset + count * size_of::<Row>() <= valid_bytes`, so
    // `table_offset` lies strictly within `buf`'s allocation while preserving full provenance.
    let rows_ptr = unsafe { base.add(table_offset) }.cast::<Row>();
    if !rows_ptr.is_aligned() {
        return &[];
    }

    // SAFETY: `rows_ptr` is non-null, aligned for `Row`, and derived from `buf`'s full allocation
    // provenance without materializing a 1-row `&MIB_*TABLE_OWNER_PID` reference; `count <= max_rows`
    // guarantees all `count` contiguous `Row` elements lie within `buf`'s initialized byte range.
    unsafe { std::slice::from_raw_parts(rows_ptr, count) }
}

#[allow(unsafe_code)]
fn find_udp_v4_port_pid(target_port: u16) -> Option<u32> {
    let (buf, total_bytes) = query_table_bytes(size_of::<MIB_UDPTABLE_OWNER_PID>(), |ptr, sz| {
        // SAFETY: `ptr` is either null (size probe) or points to a buffer of `*sz` bytes.
        unsafe {
            GetExtendedUdpTable(
                ptr.cast(),
                sz,
                0,
                u32::from(AF_INET),
                UDP_TABLE_OWNER_PID,
                0,
            )
        }
    })?;

    let rows = mib_table_rows::<MIB_UDPROW_OWNER_PID>(
        &buf,
        total_bytes,
        offset_of!(MIB_UDPTABLE_OWNER_PID, table),
    );
    rows.iter()
        .find(|r| port_from_be_dword(r.dwLocalPort) == target_port)
        .map(|r| r.dwOwningPid)
}

#[allow(unsafe_code)]
fn find_udp_v6_port_pid(target_port: u16) -> Option<u32> {
    let (buf, total_bytes) = query_table_bytes(size_of::<MIB_UDP6TABLE_OWNER_PID>(), |ptr, sz| {
        // SAFETY: `ptr` is either null (size probe) or points to a buffer of `*sz` bytes.
        unsafe {
            GetExtendedUdpTable(
                ptr.cast(),
                sz,
                0,
                u32::from(AF_INET6),
                UDP_TABLE_OWNER_PID,
                0,
            )
        }
    })?;

    let rows = mib_table_rows::<MIB_UDP6ROW_OWNER_PID>(
        &buf,
        total_bytes,
        offset_of!(MIB_UDP6TABLE_OWNER_PID, table),
    );
    rows.iter()
        .find(|r| port_from_be_dword(r.dwLocalPort) == target_port)
        .map(|r| r.dwOwningPid)
}

#[allow(unsafe_code)]
fn find_tcp_v4_listener_pid(target_port: u16) -> Option<u32> {
    let (buf, total_bytes) = query_table_bytes(size_of::<MIB_TCPTABLE_OWNER_PID>(), |ptr, sz| {
        // SAFETY: `ptr` is either null (size probe) or points to a buffer of `*sz` bytes.
        unsafe {
            GetExtendedTcpTable(
                ptr.cast(),
                sz,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        }
    })?;

    let rows = mib_table_rows::<MIB_TCPROW_OWNER_PID>(
        &buf,
        total_bytes,
        offset_of!(MIB_TCPTABLE_OWNER_PID, table),
    );
    rows.iter()
        .find(|r| port_from_be_dword(r.dwLocalPort) == target_port)
        .map(|r| r.dwOwningPid)
}

#[allow(unsafe_code)]
fn find_tcp_v6_listener_pid(target_port: u16) -> Option<u32> {
    let (buf, total_bytes) = query_table_bytes(size_of::<MIB_TCP6TABLE_OWNER_PID>(), |ptr, sz| {
        // SAFETY: `ptr` is either null (size probe) or points to a buffer of `*sz` bytes.
        unsafe {
            GetExtendedTcpTable(
                ptr.cast(),
                sz,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        }
    })?;

    let rows = mib_table_rows::<MIB_TCP6ROW_OWNER_PID>(
        &buf,
        total_bytes,
        offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
    );
    rows.iter()
        .find(|r| port_from_be_dword(r.dwLocalPort) == target_port)
        .map(|r| r.dwOwningPid)
}

#[allow(unsafe_code)]
fn query_process_exe_name(pid: u32) -> Option<String> {
    // SAFETY: `OpenProcess` requests read-only `PROCESS_QUERY_LIMITED_INFORMATION` and closes `handle`.
    let handle: HANDLE = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }

    let mut buf = vec![0u16; MAX_IMAGE_PATH_CHARS];
    let mut len = u32::try_from(buf.len()).unwrap_or(1024);
    // SAFETY: `handle` is open and `buf` holds `len` UTF-16 code units.
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &raw mut len) };
    // SAFETY: `handle` is closed unconditionally before returning.
    unsafe {
        let _ = CloseHandle(handle);
    }

    if ok == 0 || len == 0 {
        return None;
    }

    let valid_len = (len as usize).min(buf.len());
    let full_path = String::from_utf16_lossy(&buf[..valid_len]);
    Path::new(&full_path)
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
}

/// Returns the set of lowercased running process executable filenames (e.g. `"antigravity.exe"`).
#[allow(unsafe_code)]
pub(crate) fn running_process_exe_names() -> HashSet<String> {
    let mut out = HashSet::new();
    // SAFETY: `CreateToolhelp32Snapshot` returns either `INVALID_HANDLE_VALUE` or a valid handle
    // closed unconditionally below; `PROCESSENTRY32W` has `dwSize` set to its exact struct size.
    let snap: HANDLE = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return out;
    }

    // SAFETY: `PROCESSENTRY32W` is POD and zero-initialized with valid `dwSize`.
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0);

    // SAFETY: `snap` is a valid snapshot handle and `entry` is initialized.
    if unsafe { Process32FirstW(snap, &raw mut entry) } != 0 {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            if end > 0 {
                let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase();
                if !name.is_empty() {
                    out.insert(name);
                }
            }
            // SAFETY: `snap` remains open and `entry` is valid until `Process32NextW` returns 0.
            if unsafe { Process32NextW(snap, &raw mut entry) } == 0 {
                break;
            }
        }
    }

    // SAFETY: `snap` is valid and non-null here and closed once before return.
    unsafe {
        let _ = CloseHandle(snap);
    }
    out
}

/// Lists local loopback / wildcard (`0.0.0.0` / `::`) TCP listener ports >= 1024 along with their
/// owning PID and lowercased executable filename.
#[allow(unsafe_code)]
pub(crate) fn list_loopback_tcp_listeners() -> Vec<(u16, u32, String)> {
    let mut results = Vec::new();
    let mut seen: HashSet<(u16, u32)> = HashSet::new();

    if let Some((buf, total_bytes)) =
        query_table_bytes(size_of::<MIB_TCPTABLE_OWNER_PID>(), |ptr, sz| {
            // SAFETY: `ptr` is either null (size probe) or points to a buffer of `*sz` bytes.
            unsafe {
                GetExtendedTcpTable(
                    ptr.cast(),
                    sz,
                    0,
                    u32::from(AF_INET),
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            }
        })
    {
        let rows = mib_table_rows::<MIB_TCPROW_OWNER_PID>(
            &buf,
            total_bytes,
            offset_of!(MIB_TCPTABLE_OWNER_PID, table),
        );
        for row in rows {
            let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
            if !(ip.is_loopback() || ip.is_unspecified()) {
                continue;
            }
            let port = port_from_be_dword(row.dwLocalPort);
            let pid = row.dwOwningPid;
            if port < 1024 || pid == 0 || pid == 4 || !seen.insert((port, pid)) {
                continue;
            }
            if let Some(exe) = query_process_exe_name(pid) {
                let lower = exe.trim().to_ascii_lowercase();
                if !lower.is_empty() {
                    results.push((port, pid, lower));
                }
            }
        }
    }

    if let Some((buf, total_bytes)) =
        query_table_bytes(size_of::<MIB_TCP6TABLE_OWNER_PID>(), |ptr, sz| {
            // SAFETY: `ptr` is either null (size probe) or points to a buffer of `*sz` bytes.
            unsafe {
                GetExtendedTcpTable(
                    ptr.cast(),
                    sz,
                    0,
                    u32::from(AF_INET6),
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            }
        })
    {
        let rows = mib_table_rows::<MIB_TCP6ROW_OWNER_PID>(
            &buf,
            total_bytes,
            offset_of!(MIB_TCP6TABLE_OWNER_PID, table),
        );
        for row in rows {
            let ip = Ipv6Addr::from(row.ucLocalAddr);
            if !(ip.is_loopback() || ip.is_unspecified()) {
                continue;
            }
            let port = port_from_be_dword(row.dwLocalPort);
            let pid = row.dwOwningPid;
            if port < 1024 || pid == 0 || pid == 4 || !seen.insert((port, pid)) {
                continue;
            }
            if let Some(exe) = query_process_exe_name(pid) {
                let lower = exe.trim().to_ascii_lowercase();
                if !lower.is_empty() {
                    results.push((port, pid, lower));
                }
            }
        }
    }

    results.sort_by_key(|(port, pid, _)| (*port, *pid));
    results
}
