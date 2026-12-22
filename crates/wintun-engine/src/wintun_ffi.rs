#[cfg(windows)]
mod imp {
    use std::cell::Cell;
    use std::ffi::c_void;
    use std::fs::OpenOptions;
    use std::marker::PhantomData;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::sync::Arc;

    use agent_ai_proxy_core::verify_reader_sha256;

    use windows_sys::Win32::Foundation::{
        ERROR_NO_MORE_ITEMS, FreeLibrary, GetLastError, HMODULE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_WITH_ALTERED_SEARCH_PATH, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
    use windows_sys::core::GUID;

    use crate::{Result, WintunError};

    /// Maximum IP packet size accepted from or sent to Wintun.
    const MAX_WINTUN_PACKET_BYTES: usize = 65_536;
    /// Minimum Wintun ring capacity (128 KiB).
    pub const MIN_RING_CAPACITY: u32 = 0x2_0000;
    /// Maximum Wintun ring capacity (64 MiB).
    pub const MAX_RING_CAPACITY: u32 = 0x400_0000;

    type WintunCreateAdapterFn = unsafe extern "system" fn(
        name: *const u16,
        tunnel_type: *const u16,
        requested_guid: *const GUID,
    ) -> *mut c_void;
    type WintunCloseAdapterFn = unsafe extern "system" fn(adapter: *mut c_void);
    type WintunGetAdapterLuidFn =
        unsafe extern "system" fn(adapter: *mut c_void, luid: *mut NET_LUID_LH);
    type WintunStartSessionFn =
        unsafe extern "system" fn(adapter: *mut c_void, capacity: u32) -> *mut c_void;
    type WintunEndSessionFn = unsafe extern "system" fn(session: *mut c_void);
    type WintunGetReadWaitEventFn = unsafe extern "system" fn(session: *mut c_void) -> *mut c_void;
    type WintunReceivePacketFn =
        unsafe extern "system" fn(session: *mut c_void, packet_size: *mut u32) -> *mut u8;
    type WintunReleaseReceivePacketFn =
        unsafe extern "system" fn(session: *mut c_void, packet: *const u8);
    type WintunAllocateSendPacketFn =
        unsafe extern "system" fn(session: *mut c_void, packet_size: u32) -> *mut u8;
    type WintunSendPacketFn = unsafe extern "system" fn(session: *mut c_void, packet: *const u8);

    #[derive(Clone, Copy)]
    struct WintunApi {
        create_adapter: WintunCreateAdapterFn,
        close_adapter: WintunCloseAdapterFn,
        get_adapter_luid: WintunGetAdapterLuidFn,
        start_session: WintunStartSessionFn,
        end_session: WintunEndSessionFn,
        get_read_wait_event: WintunGetReadWaitEventFn,
        receive_packet: WintunReceivePacketFn,
        release_receive_packet: WintunReleaseReceivePacketFn,
        allocate_send_packet: WintunAllocateSendPacketFn,
        send_packet: WintunSendPacketFn,
    }

    /// Dynamically loaded `wintun.dll` library handle and resolved function table.
    pub struct WintunLibrary {
        module: usize,
        api: WintunApi,
    }

    impl WintunLibrary {
        /// Loads `wintun.dll` strictly from an explicit absolute file path.
        ///
        /// Rejects bare filenames (such as `"wintun.dll"`), relative paths, and missing files
        /// so Windows DLL search paths (`PATH`, `System32`, CWD) are never consulted.
        pub fn load(dll_path: &Path) -> Result<Arc<Self>> {
            Self::load_verified(dll_path, None)
        }

        /// Rejects reparse points, opens `dll_path` with `FILE_SHARE_READ` only (blocking
        /// concurrent write/delete replacements), optionally verifies SHA-256 on that open
        /// handle, and calls `LoadLibraryExW` before releasing the share lock.
        pub fn load_verified(dll_path: &Path, expected_sha256: Option<&str>) -> Result<Arc<Self>> {
            if dll_path.as_os_str().is_empty() {
                return Err(WintunError::InvalidConfig(
                    "wintun_dll path must not be empty".into(),
                ));
            }
            if !dll_path.is_absolute() {
                return Err(WintunError::InvalidConfig(format!(
                    "wintun_dll must be an explicit absolute path, got `{}`",
                    dll_path.display()
                )));
            }
            let meta = std::fs::symlink_metadata(dll_path).map_err(|_| {
                WintunError::Dll(format!("wintun.dll not found at `{}`", dll_path.display()))
            })?;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 || !meta.is_file() {
                return Err(WintunError::Dll(format!(
                    "refusing symlink/reparse or non-file wintun.dll at `{}`",
                    dll_path.display()
                )));
            }

            // Keep read-only share lock (`FILE_SHARE_READ = 1`) open through `LoadLibraryExW`
            // so the file cannot be swapped or deleted between hash verification and load.
            let mut locked_file = OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(dll_path)
                .map_err(|e| {
                    WintunError::Dll(format!(
                        "failed to open `{}` exclusively for verification: {e}",
                        dll_path.display()
                    ))
                })?;

            if let Some(expected) = expected_sha256 {
                let ok = verify_reader_sha256(&mut locked_file, expected).map_err(|e| {
                    WintunError::Dll(format!("failed to hash `{}`: {e}", dll_path.display()))
                })?;
                if !ok {
                    return Err(WintunError::Dll(format!(
                        "wintun.dll SHA-256 verification failed at `{}`",
                        dll_path.display()
                    )));
                }
            }

            let wide = to_wide_null(&dll_path.as_os_str().to_string_lossy());
            load_library_explicit(&wide, dll_path)
        }
    }

    impl Drop for WintunLibrary {
        fn drop(&mut self) {
            free_library_handle(self.module);
        }
    }

    /// Owned Wintun virtual network adapter (`WINTUN_ADAPTER_HANDLE`).
    pub struct WintunAdapter {
        lib: Arc<WintunLibrary>,
        handle: usize,
    }

    impl WintunAdapter {
        /// Creates a new Wintun adapter with the given display name and tunnel type.
        pub fn create(lib: Arc<WintunLibrary>, name: &str, tunnel_type: &str) -> Result<Arc<Self>> {
            if name.trim().is_empty() || tunnel_type.trim().is_empty() {
                return Err(WintunError::InvalidConfig(
                    "adapter name and tunnel_type must be non-empty".into(),
                ));
            }
            let wide_name = to_wide_null(name);
            let wide_type = to_wide_null(tunnel_type);
            let handle = create_adapter_raw(&lib.api, &wide_name, &wide_type)?;
            Ok(Arc::new(Self { lib, handle }))
        }

        /// Returns the Windows `NET_LUID` raw value for this adapter.
        pub fn luid_raw(&self) -> u64 {
            get_adapter_luid_raw(&self.lib.api, self.handle)
        }

        /// Resolves the IPv4 interface index (`IfIndex`) for this adapter.
        pub fn interface_index(&self) -> Result<u32> {
            luid_to_interface_index(self.luid_raw())
        }

        /// Starts a Wintun packet ring session with `capacity` (power of two in `128 KiB ..= 64 MiB`).
        pub fn start_session(self: &Arc<Self>, capacity: u32) -> Result<WintunSession> {
            if !capacity.is_power_of_two()
                || !(MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&capacity)
            {
                return Err(WintunError::InvalidConfig(format!(
                    "invalid Wintun ring capacity {capacity}: expected power of 2 in {MIN_RING_CAPACITY}..={MAX_RING_CAPACITY}"
                )));
            }
            let session = start_session_raw(&self.lib.api, self.handle, capacity)?;
            Ok(WintunSession {
                adapter: Arc::clone(self),
                handle: session,
                _not_sync: PhantomData,
            })
        }
    }

    impl Drop for WintunAdapter {
        fn drop(&mut self) {
            close_adapter_raw(&self.lib.api, self.handle);
        }
    }

    /// Owned Wintun packet ring session (`WINTUN_SESSION_HANDLE`).
    ///
    /// `!Sync`: single-owner ring operations require `&mut self` to forbid concurrent unsynchronized access.
    pub struct WintunSession {
        adapter: Arc<WintunAdapter>,
        handle: usize,
        _not_sync: PhantomData<Cell<()>>,
    }

    impl WintunSession {
        /// Non-blocking receive of one IP packet from the TUN ring.
        pub fn receive_packet(&mut self) -> Result<Option<Vec<u8>>> {
            receive_packet_raw(&self.adapter.lib.api, self.handle)
        }

        /// Allocates and submits one IP packet into the TUN send ring.
        pub fn send_packet(&mut self, pkt: &[u8]) -> Result<()> {
            if pkt.is_empty() || pkt.len() > MAX_WINTUN_PACKET_BYTES {
                return Err(WintunError::Session(format!(
                    "invalid outbound packet length {}",
                    pkt.len()
                )));
            }
            send_packet_raw(&self.adapter.lib.api, self.handle, pkt)
        }

        /// Waits up to `timeout_ms` for Wintun's read-ready event to become signaled.
        pub fn wait_read_event(&self, timeout_ms: u32) -> bool {
            wait_read_event_raw(&self.adapter.lib.api, self.handle, timeout_ms)
        }
    }

    impl Drop for WintunSession {
        fn drop(&mut self) {
            end_session_raw(&self.adapter.lib.api, self.handle);
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[allow(unsafe_code)]
    fn load_library_explicit(wide_path: &[u16], display_path: &Path) -> Result<Arc<WintunLibrary>> {
        // SAFETY: `wide_path` is null-terminated UTF-16 pointing to a validated existing file path;
        // `LOAD_WITH_ALTERED_SEARCH_PATH` avoids global search-order resolution.
        let module: HMODULE = unsafe {
            LoadLibraryExW(
                wide_path.as_ptr(),
                null_mut(),
                LOAD_WITH_ALTERED_SEARCH_PATH,
            )
        };
        if module.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last-error value.
            let code = unsafe { GetLastError() };
            return Err(WintunError::Win32 {
                op: "LoadLibraryExW",
                code,
            });
        }

        let module_raw = module as usize;
        let api = match resolve_wintun_api(module, display_path) {
            Ok(api) => api,
            Err(err) => {
                free_library_handle(module_raw);
                return Err(err);
            }
        };

        Ok(Arc::new(WintunLibrary {
            module: module_raw,
            api,
        }))
    }

    #[allow(unsafe_code)]
    fn resolve_wintun_api(module: HMODULE, dll_path: &Path) -> Result<WintunApi> {
        // SAFETY: Each `GetProcAddress` looks up an exported symbol on a valid `HMODULE` using a
        // static null-terminated ASCII name, and `transmute` converts to its documented Wintun ABI fn pointer.
        unsafe {
            Ok(WintunApi {
                create_adapter: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunCreateAdapterFn,
                >(get_proc(
                    module,
                    b"WintunCreateAdapter\0",
                    dll_path,
                )?),
                close_adapter: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunCloseAdapterFn,
                >(get_proc(
                    module,
                    b"WintunCloseAdapter\0",
                    dll_path,
                )?),
                get_adapter_luid: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunGetAdapterLuidFn,
                >(get_proc(
                    module,
                    b"WintunGetAdapterLUID\0",
                    dll_path,
                )?),
                start_session: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunStartSessionFn,
                >(get_proc(
                    module,
                    b"WintunStartSession\0",
                    dll_path,
                )?),
                end_session: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunEndSessionFn,
                >(get_proc(module, b"WintunEndSession\0", dll_path)?),
                get_read_wait_event: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunGetReadWaitEventFn,
                >(get_proc(
                    module,
                    b"WintunGetReadWaitEvent\0",
                    dll_path,
                )?),
                receive_packet: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunReceivePacketFn,
                >(get_proc(
                    module,
                    b"WintunReceivePacket\0",
                    dll_path,
                )?),
                release_receive_packet: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunReleaseReceivePacketFn,
                >(get_proc(
                    module,
                    b"WintunReleaseReceivePacket\0",
                    dll_path,
                )?),
                allocate_send_packet: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunAllocateSendPacketFn,
                >(get_proc(
                    module,
                    b"WintunAllocateSendPacket\0",
                    dll_path,
                )?),
                send_packet: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    WintunSendPacketFn,
                >(get_proc(module, b"WintunSendPacket\0", dll_path)?),
            })
        }
    }

    #[allow(unsafe_code)]
    fn get_proc(
        module: HMODULE,
        symbol_nul: &[u8],
        dll_path: &Path,
    ) -> Result<unsafe extern "system" fn() -> isize> {
        // SAFETY: `module` is a valid loaded DLL and `symbol_nul` is a static null-terminated ASCII string.
        let proc = unsafe { GetProcAddress(module, symbol_nul.as_ptr()) };
        proc.ok_or_else(|| {
            let sym = String::from_utf8_lossy(symbol_nul.strip_suffix(b"\0").unwrap_or(symbol_nul));
            WintunError::Dll(format!(
                "missing required Wintun export `{sym}` in `{}`",
                dll_path.display()
            ))
        })
    }

    #[allow(unsafe_code)]
    fn free_library_handle(module: usize) {
        if module != 0 {
            // SAFETY: `module` is an owned `HMODULE` returned by `LoadLibraryExW` and freed once on drop.
            unsafe {
                FreeLibrary(module as HMODULE);
            }
        }
    }

    #[allow(unsafe_code)]
    fn create_adapter_raw(api: &WintunApi, name: &[u16], tunnel_type: &[u16]) -> Result<usize> {
        // SAFETY: `name` and `tunnel_type` are null-terminated UTF-16 slices; `null()` requests an OS GUID.
        let handle = unsafe { (api.create_adapter)(name.as_ptr(), tunnel_type.as_ptr(), null()) };
        if handle.is_null() {
            // SAFETY: Reads thread-local Win32 error code immediately after failed FFI call.
            let code = unsafe { GetLastError() };
            return Err(WintunError::Win32 {
                op: "WintunCreateAdapter",
                code,
            });
        }
        Ok(handle as usize)
    }

    #[allow(unsafe_code)]
    fn close_adapter_raw(api: &WintunApi, handle: usize) {
        if handle != 0 {
            // SAFETY: `handle` is a live `WINTUN_ADAPTER_HANDLE` closed once after all sessions drop.
            unsafe {
                (api.close_adapter)(handle as *mut c_void);
            }
        }
    }

    #[allow(unsafe_code)]
    fn get_adapter_luid_raw(api: &WintunApi, handle: usize) -> u64 {
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: `handle` is a valid adapter handle and `luid` points to stack-allocated `NET_LUID_LH`.
        unsafe {
            (api.get_adapter_luid)(handle as *mut c_void, &raw mut luid);
            luid.Value
        }
    }

    #[allow(unsafe_code)]
    fn luid_to_interface_index(luid_raw: u64) -> Result<u32> {
        let luid = NET_LUID_LH { Value: luid_raw };
        let mut index: u32 = 0;
        // SAFETY: `luid` and `index` are valid stack-allocated values passed to IP Helper.
        let err = unsafe { ConvertInterfaceLuidToIndex(&raw const luid, &raw mut index) };
        if err != 0 {
            return Err(WintunError::Win32 {
                op: "ConvertInterfaceLuidToIndex",
                code: err,
            });
        }
        Ok(index)
    }

    #[allow(unsafe_code)]
    fn start_session_raw(api: &WintunApi, adapter: usize, capacity: u32) -> Result<usize> {
        // SAFETY: `adapter` is a valid `WINTUN_ADAPTER_HANDLE` and `capacity` is validated power-of-2.
        let session = unsafe { (api.start_session)(adapter as *mut c_void, capacity) };
        if session.is_null() {
            // SAFETY: Reads thread-local Win32 error code immediately after failed FFI call.
            let code = unsafe { GetLastError() };
            return Err(WintunError::Win32 {
                op: "WintunStartSession",
                code,
            });
        }
        Ok(session as usize)
    }

    #[allow(unsafe_code)]
    fn end_session_raw(api: &WintunApi, session: usize) {
        if session != 0 {
            // SAFETY: `session` is a live `WINTUN_SESSION_HANDLE` ended once on drop.
            unsafe {
                (api.end_session)(session as *mut c_void);
            }
        }
    }

    #[allow(unsafe_code)]
    fn receive_packet_raw(api: &WintunApi, session: usize) -> Result<Option<Vec<u8>>> {
        let mut size: u32 = 0;
        // SAFETY: `session` is a live `WINTUN_SESSION_HANDLE` and `size` is a valid out parameter.
        let ptr = unsafe { (api.receive_packet)(session as *mut c_void, &raw mut size) };
        if ptr.is_null() {
            // SAFETY: Reads thread-local Win32 error code immediately after `WintunReceivePacket`.
            let code = unsafe { GetLastError() };
            if code == ERROR_NO_MORE_ITEMS {
                return Ok(None);
            }
            return Err(WintunError::Win32 {
                op: "WintunReceivePacket",
                code,
            });
        }

        let len = size as usize;
        let out = if len <= MAX_WINTUN_PACKET_BYTES {
            // SAFETY: Wintun guarantees `ptr` is valid for `size` bytes until `WintunReleaseReceivePacket`.
            let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
            Some(slice.to_vec())
        } else {
            None
        };

        // SAFETY: Every non-null `ptr` from `WintunReceivePacket` must be released with `WintunReleaseReceivePacket`.
        unsafe {
            (api.release_receive_packet)(session as *mut c_void, ptr);
        }

        out.map(Some)
            .ok_or_else(|| WintunError::Session(format!("oversized Wintun packet ({len} bytes)")))
    }

    #[allow(unsafe_code)]
    fn send_packet_raw(api: &WintunApi, session: usize, pkt: &[u8]) -> Result<()> {
        let size = u32::try_from(pkt.len())
            .map_err(|_| WintunError::Session("outbound packet exceeds u32::MAX".into()))?;
        // SAFETY: `session` is a live `WINTUN_SESSION_HANDLE`.
        let dst = unsafe { (api.allocate_send_packet)(session as *mut c_void, size) };
        if dst.is_null() {
            // SAFETY: Reads thread-local Win32 error code immediately after `WintunAllocateSendPacket`.
            let code = unsafe { GetLastError() };
            return Err(WintunError::Win32 {
                op: "WintunAllocateSendPacket",
                code,
            });
        }

        // SAFETY: `dst` was freshly allocated by Wintun for `pkt.len()` bytes and does not overlap `pkt`.
        unsafe {
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), dst, pkt.len());
            (api.send_packet)(session as *mut c_void, dst);
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    fn wait_read_event_raw(api: &WintunApi, session: usize, timeout_ms: u32) -> bool {
        // SAFETY: `session` is a live `WINTUN_SESSION_HANDLE`; the returned event handle is owned by Wintun.
        let event = unsafe { (api.get_read_wait_event)(session as *mut c_void) };
        if event.is_null() {
            return false;
        }
        let timeout = if timeout_ms == u32::MAX {
            INFINITE
        } else {
            timeout_ms
        };
        // SAFETY: `event` is a valid Win32 event handle for the active Wintun session.
        let status = unsafe { WaitForSingleObject(event, timeout) };
        status == WAIT_OBJECT_0
    }
}

#[cfg(not(windows))]
mod imp {
    use std::ffi::CString;
    use std::path::Path;
    use std::sync::Arc;

    use crate::{Result, WintunError};

    const MAX_TUN_PACKET_BYTES: usize = 65_536;
    pub const MIN_RING_CAPACITY: u32 = 0x2_0000;
    pub const MAX_RING_CAPACITY: u32 = 0x400_0000;

    /// Linux TUN backend placeholder matching the `WintunLibrary` interface.
    /// Kernel `/dev/net/tun` does not load an external DLL.
    pub struct WintunLibrary;

    impl WintunLibrary {
        pub fn load(dll_path: &Path) -> Result<Arc<Self>> {
            Self::load_verified(dll_path, None)
        }

        pub fn load_verified(
            _dll_path: &Path,
            _expected_sha256: Option<&str>,
        ) -> Result<Arc<Self>> {
            Ok(Arc::new(Self))
        }
    }

    /// Linux `/dev/net/tun` adapter owning the TUN file descriptor.
    pub struct WintunAdapter {
        fd: i32,
        name: String,
    }

    // SAFETY: The raw TUN file descriptor is owned solely by `WintunAdapter` and closed on drop;
    // concurrent I/O is synchronized via `WintunSession` borrow/ownership semantics.
    #[allow(unsafe_code)]
    unsafe impl Send for WintunAdapter {}
    #[allow(unsafe_code)]
    unsafe impl Sync for WintunAdapter {}

    impl WintunAdapter {
        #[allow(unsafe_code)]
        pub fn create(
            _lib: Arc<WintunLibrary>,
            name: &str,
            _tunnel_type: &str,
        ) -> Result<Arc<Self>> {
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed.len() >= 16 {
                return Err(WintunError::InvalidConfig(format!(
                    "Linux TUN interface name must be 1..=15 bytes, got `{trimmed}`"
                )));
            }
            let dev = CString::new("/dev/net/tun")
                .map_err(|_| WintunError::Session("invalid /dev/net/tun path".into()))?;
            // SAFETY: Opening the standard Linux TUN/TAP character device.
            let fd = unsafe {
                libc::open(
                    dev.as_ptr(),
                    libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(WintunError::Io(std::io::Error::last_os_error()));
            }

            #[repr(C)]
            struct IfReq {
                ifr_name: [u8; 16],
                ifr_flags: i16,
                _pad: [u8; 22],
            }

            const IFF_TUN: i16 = 0x0001;
            const IFF_NO_PI: i16 = 0x1000;
            const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

            let mut ifr = IfReq {
                ifr_name: [0u8; 16],
                ifr_flags: IFF_TUN | IFF_NO_PI,
                _pad: [0u8; 22],
            };
            let bytes = trimmed.as_bytes();
            ifr.ifr_name[..bytes.len()].copy_from_slice(bytes);

            // SAFETY: `fd` is a valid `/dev/net/tun` descriptor and `ifr` matches Linux `struct ifreq`.
            let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: Closing owned fd on ioctl error.
                unsafe {
                    libc::close(fd);
                }
                return Err(WintunError::Session(format!(
                    "TUNSETIFF failed for `{trimmed}`: {err}"
                )));
            }

            Ok(Arc::new(Self {
                fd,
                name: trimmed.to_string(),
            }))
        }

        pub fn luid_raw(&self) -> u64 {
            0
        }

        pub fn interface_index(&self) -> Result<u32> {
            let path = format!("/sys/class/net/{}/ifindex", self.name);
            let raw = std::fs::read_to_string(&path).map_err(WintunError::Io)?;
            raw.trim()
                .parse::<u32>()
                .map_err(|_| WintunError::Session(format!("invalid ifindex in {path}")))
        }

        pub fn start_session(self: &Arc<Self>, capacity: u32) -> Result<WintunSession> {
            if !(MIN_RING_CAPACITY..=MAX_RING_CAPACITY).contains(&capacity) {
                return Err(WintunError::InvalidConfig(format!(
                    "TUN capacity {capacity} outside valid bounds"
                )));
            }
            Ok(WintunSession {
                adapter: Arc::clone(self),
                buf: vec![0u8; MAX_TUN_PACKET_BYTES],
            })
        }
    }

    impl Drop for WintunAdapter {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if self.fd >= 0 {
                // SAFETY: `self.fd` is owned and closed once in `Drop`.
                unsafe {
                    libc::close(self.fd);
                }
                self.fd = -1;
            }
        }
    }

    /// Non-blocking packet session backed by a Linux `/dev/net/tun` file descriptor.
    pub struct WintunSession {
        adapter: Arc<WintunAdapter>,
        buf: Vec<u8>,
    }

    impl WintunSession {
        #[allow(unsafe_code)]
        pub fn receive_packet(&mut self) -> Result<Option<Vec<u8>>> {
            // SAFETY: Reading up to `self.buf.len()` bytes from the live TUN fd.
            let n = unsafe {
                libc::read(
                    self.adapter.fd,
                    self.buf.as_mut_ptr().cast(),
                    self.buf.len(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::Interrupted
                {
                    return Ok(None);
                }
                return Err(WintunError::Io(err));
            }
            if n == 0 {
                return Ok(None);
            }
            Ok(Some(self.buf[..n as usize].to_vec()))
        }

        #[allow(unsafe_code)]
        pub fn send_packet(&mut self, pkt: &[u8]) -> Result<()> {
            // SAFETY: Writing `pkt` bytes directly to the live TUN fd.
            let n = unsafe { libc::write(self.adapter.fd, pkt.as_ptr().cast(), pkt.len()) };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Ok(());
                }
                return Err(WintunError::Io(err));
            }
            Ok(())
        }

        #[allow(unsafe_code)]
        pub fn wait_read_event(&self, timeout_ms: u32) -> bool {
            let mut pfd = libc::pollfd {
                fd: self.adapter.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let timeout = i32::try_from(timeout_ms).unwrap_or(i32::MAX);
            // SAFETY: `pfd` is a valid stack-allocated `pollfd` struct with 1 entry.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout) };
            rc > 0 && (pfd.revents & libc::POLLIN) != 0
        }
    }
}

pub use imp::{MAX_RING_CAPACITY, MIN_RING_CAPACITY, WintunAdapter, WintunLibrary, WintunSession};
