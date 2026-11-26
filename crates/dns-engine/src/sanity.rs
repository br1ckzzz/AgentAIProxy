use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `true` if any returned IP is a loopback, unspecified, private, link-local,
/// CGNAT, or known sinkhole address for a public domain.
///
/// Local/internal domains (`localhost`, `.local`, `.lan`, `.internal`, or IP literals)
/// are never flagged as bogus.
pub fn is_bogus_answer(domain: &str, ips: &[IpAddr]) -> bool {
    if ips.is_empty() {
        return false;
    }

    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() || is_local_or_internal_domain(&normalized) {
        return false;
    }

    ips.iter().copied().any(is_bogus_public_ip)
}

fn is_local_or_internal_domain(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".lan")
        || host.ends_with(".internal")
        || host.parse::<IpAddr>().is_ok()
}

fn is_bogus_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_bogus_public_v4(v4),
        IpAddr::V6(v6) => is_bogus_public_v6(v6),
    }
}

fn is_bogus_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        // "This network" 0.0.0.0/8
        || a == 0
        // CGNAT 100.64.0.0/10
        || (a == 100 && (64..=127).contains(&b))
        // Benchmarking / Fake-IP range 198.18.0.0/15
        || (a == 198 && (18..=19).contains(&b))
        // IETF Protocol Assignments 192.0.0.0/24
        || (a == 192 && b == 0 && c == 0)
        // Reserved 240.0.0.0/4
        || a >= 240
}

fn is_bogus_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_bogus_public_v4(mapped);
    }
    let segs = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        // Unique local fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local unicast fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // Documentation 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}
