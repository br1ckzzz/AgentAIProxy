use std::mem::size_of;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_LISTENER,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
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

    // SAFETY: `buf` holds a valid `MIB_UDPTABLE_OWNER_PID` header followed by `dwNumEntries` rows.
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>()) };
    let max_rows =
        (total_bytes.saturating_sub(size_of::<u32>())) / size_of::<MIB_UDPROW_OWNER_PID>();
    let count = (table.dwNumEntries as usize).min(max_rows);
    let rows_ptr = (&raw const table.table).cast::<MIB_UDPROW_OWNER_PID>();
    // SAFETY: `count <= max_rows`, so every element lies within `buf`.
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count) };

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

    // SAFETY: `buf` holds a valid `MIB_UDP6TABLE_OWNER_PID` header followed by `dwNumEntries` rows.
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>()) };
    let max_rows =
        (total_bytes.saturating_sub(size_of::<u32>())) / size_of::<MIB_UDP6ROW_OWNER_PID>();
    let count = (table.dwNumEntries as usize).min(max_rows);
    let rows_ptr = (&raw const table.table).cast::<MIB_UDP6ROW_OWNER_PID>();
    // SAFETY: `count <= max_rows`, so every element lies within `buf`.
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count) };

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

    // SAFETY: `buf` holds a valid `MIB_TCPTABLE_OWNER_PID` header followed by `dwNumEntries` rows.
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
    let max_rows =
        (total_bytes.saturating_sub(size_of::<u32>())) / size_of::<MIB_TCPROW_OWNER_PID>();
    let count = (table.dwNumEntries as usize).min(max_rows);
    let rows_ptr = (&raw const table.table).cast::<MIB_TCPROW_OWNER_PID>();
    // SAFETY: `count <= max_rows`, so every element lies within `buf`.
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count) };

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

    // SAFETY: `buf` holds a valid `MIB_TCP6TABLE_OWNER_PID` header followed by `dwNumEntries` rows.
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>()) };
    let max_rows =
        (total_bytes.saturating_sub(size_of::<u32>())) / size_of::<MIB_TCP6ROW_OWNER_PID>();
    let count = (table.dwNumEntries as usize).min(max_rows);
    let rows_ptr = (&raw const table.table).cast::<MIB_TCP6ROW_OWNER_PID>();
    // SAFETY: `count <= max_rows`, so every element lies within `buf`.
    let rows = unsafe { std::slice::from_raw_parts(rows_ptr, count) };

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
