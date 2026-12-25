//! Local, privacy-preserving network fingerprint detection (SHA-256 hash of default gateway
//! interface + gateway IP + gateway MAC — raw SSIDs/MACs are never stored or logged).

use sha2::{Digest, Sha256};

/// Returns an opaque 16-hex-char fingerprint (`net-<16hex>`) for the current active OS network,
/// or `None` if no default IPv4 route exists (offline).
pub fn detect_network_fingerprint() -> Option<String> {
    let raw_material = collect_network_identity_material()?;
    Some(hash_network_identity(&raw_material))
}

/// Deterministic SHA-256 truncation for network identity strings (never exposes raw SSID/MAC/IP).
pub fn hash_network_identity(material: &str) -> String {
    let digest = Sha256::digest(material.as_bytes());
    let mut hex = String::with_capacity(4 + 16);
    hex.push_str("net-");
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn collect_network_identity_material() -> Option<String> {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetBestRoute, MIB_IPFORWARDROW, SendARP,
    };

    // Route lookup to public IP 1.1.1.1 in network byte order (`0x01010101`).
    let dst = u32::from_ne_bytes(Ipv4Addr::new(1, 1, 1, 1).octets());
    let mut row: MIB_IPFORWARDROW = unsafe { std::mem::zeroed() };
    // SAFETY: `row` is a valid zero-initialized `MIB_IPFORWARDROW` out-parameter.
    let status = unsafe { GetBestRoute(dst, 0, &raw mut row) };
    if status != NO_ERROR {
        return None;
    }

    let if_index = row.dwForwardIfIndex;
    let gw_ip = Ipv4Addr::from(row.dwForwardNextHop.to_ne_bytes());

    // Best-effort ARP lookup of the default gateway MAC (differentiates two networks that both
    // use `192.168.1.1`, e.g. home router vs phone hotspot).
    let mut mac_buf = [0u8; 8];
    let mut mac_len: u32 = 6;
    let mut mac_str = String::new();
    if row.dwForwardNextHop != 0 {
        // SAFETY: `mac_buf` has 8 bytes and `mac_len` is initialized to 6.
        let arp_rc = unsafe {
            SendARP(
                row.dwForwardNextHop,
                0,
                mac_buf.as_mut_ptr().cast(),
                &raw mut mac_len,
            )
        };
        if arp_rc == NO_ERROR && (1..=8).contains(&mac_len) {
            for b in &mac_buf[..mac_len as usize] {
                use std::fmt::Write as _;
                let _ = write!(&mut mac_str, "{b:02x}");
            }
        }
    }

    Some(format!("win|if={if_index}|gw={gw_ip}|mac={mac_str}"))
}

#[cfg(target_os = "linux")]
fn collect_network_identity_material() -> Option<String> {
    let route_txt = std::fs::read_to_string("/proc/net/route").ok()?;
    let (iface, gw_ip) = parse_linux_default_route(&route_txt)?;
    let gw_mac = std::fs::read_to_string("/proc/net/arp")
        .ok()
        .and_then(|arp| parse_linux_arp_mac(&arp, &gw_ip, &iface))
        .unwrap_or_default();
    Some(format!("linux|if={iface}|gw={gw_ip}|mac={gw_mac}"))
}

#[cfg(not(any(windows, target_os = "linux")))]
fn collect_network_identity_material() -> Option<String> {
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_default_route(proc_net_route: &str) -> Option<(String, String)> {
    use std::net::Ipv4Addr;

    for line in proc_net_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let gw_hex = cols[2];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        // RTF_UP = 0x1, default route has destination 00000000.
        if dest == "00000000" && (flags & 0x1) != 0 && iface != "agentaiproxy0" {
            let gw_u32 = u32::from_str_radix(gw_hex, 16).ok()?;
            let gw_ip = Ipv4Addr::from(gw_u32.to_ne_bytes()).to_string();
            return Some((iface.to_string(), gw_ip));
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_arp_mac(proc_net_arp: &str, gw_ip: &str, iface: &str) -> Option<String> {
    for line in proc_net_arp.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6 && cols[0] == gw_ip && cols[5] == iface {
            let mac = cols[3].trim().to_ascii_lowercase();
            if mac != "00:00:00:00:00:00" {
                return Some(mac);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_network_identity_is_deterministic_and_opaque() {
        let a = hash_network_identity("win|if=12|gw=192.168.1.1|mac=aabbccddeeff");
        let b = hash_network_identity("win|if=12|gw=192.168.1.1|mac=aabbccddeeff");
        let c = hash_network_identity("win|if=12|gw=192.168.1.1|mac=112233445566");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("net-"));
        assert_eq!(a.len(), 20);
        assert!(!a.contains("192.168"));
        assert!(!a.contains("aabbcc"));
    }

    #[test]
    fn parses_linux_default_route_and_arp_mac() {
        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask
agentaiproxy0\t00000000\t010012C6\t0003\t0\t0\t50\t00000000
wlan0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000
";
        let (iface, gw) = parse_linux_default_route(route).expect("default route");
        assert_eq!(iface, "wlan0");
        assert!(!gw.is_empty());

        let arp = format!(
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             {gw}      0x1         0x2         aa:bb:cc:dd:ee:ff     *        wlan0\n"
        );
        let mac = parse_linux_arp_mac(&arp, &gw, "wlan0").expect("arp mac");
        assert_eq!(mac, "aa:bb:cc:dd:ee:ff");
    }
}
