use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::RwLock;

/// First allocatable Fake-IP inside `198.18.0.0/15` (`198.18.0.2`).
const MIN_FAKE_IP: u32 = u32::from_be_bytes([198, 18, 0, 2]);
/// Last allocatable Fake-IP inside `198.18.0.0/15` (`198.19.255.254`).
const MAX_FAKE_IP: u32 = u32::from_be_bytes([198, 19, 255, 254]);

#[derive(Debug)]
struct FakeIpState {
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
    next_ip: u32,
}

impl Default for FakeIpState {
    fn default() -> Self {
        Self {
            domain_to_ip: HashMap::new(),
            ip_to_domain: HashMap::new(),
            next_ip: MIN_FAKE_IP,
        }
    }
}

/// Thread-safe bidirectional Fake-IP (`198.18.0.0/15`) allocator for Wintun DNS interception.
#[derive(Debug, Default)]
pub struct FakeIpTable {
    state: RwLock<FakeIpState>,
}

impl FakeIpTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Assigns (or returns the existing) synthetic `198.18.0.0/15` IPv4 address for `domain`.
    pub fn assign(&self, domain: &str) -> Ipv4Addr {
        let normalized = normalize_domain(domain);
        if normalized.is_empty() {
            return Ipv4Addr::from(MIN_FAKE_IP);
        }

        if let Some(existing) = self
            .state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .domain_to_ip
            .get(&normalized)
            .copied()
        {
            return existing;
        }

        let mut guard = self.state.write().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = guard.domain_to_ip.get(&normalized).copied() {
            return existing;
        }

        let raw = guard.next_ip;
        let ip = Ipv4Addr::from(raw);
        guard.next_ip = if raw >= MAX_FAKE_IP {
            MIN_FAKE_IP
        } else {
            raw + 1
        };

        if let Some(evicted_domain) = guard.ip_to_domain.insert(ip, normalized.clone()) {
            guard.domain_to_ip.remove(&evicted_domain);
        }
        guard.domain_to_ip.insert(normalized, ip);
        ip
    }

    /// Looks up the original domain name associated with a Fake-IP.
    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        self.state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .ip_to_domain
            .get(&ip)
            .cloned()
    }

    /// Clears all Fake-IP mappings and resets allocation cursor.
    pub fn clear(&self) {
        let mut guard = self.state.write().unwrap_or_else(|p| p.into_inner());
        guard.domain_to_ip.clear();
        guard.ip_to_domain.clear();
        guard.next_ip = MIN_FAKE_IP;
    }
}

fn normalize_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}
