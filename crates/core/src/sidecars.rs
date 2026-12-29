use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Result;

/// Kind of external sidecar binary verified by `AgentAIProxy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SidecarKind {
    Xray,
    Wintun,
    Wireproxy,
    Usque,
}

/// Release-pinned sidecar metadata and SHA-256 verification checksums.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinnedArtifact {
    pub id: &'static str,
    pub kind: SidecarKind,
    pub version: &'static str,
    pub file_name: &'static str,
    pub sha256: &'static str,
    pub archive_url: &'static str,
    pub archive_sha256: &'static str,
}

/// Official `Diniboy1123/usque v5.0.0` (MIT) pinned release artifacts across all 6 desktop targets.
pub const USQUE_WINDOWS_AMD64: PinnedArtifact = PinnedArtifact {
    id: "usque",
    kind: SidecarKind::Usque,
    version: "v5.0.0",
    file_name: "usque.exe",
    sha256: "e4e2dad55da5527b40a726d7baa22684ceb389f25ad25a1987052b04703e59ff",
    archive_url: "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_windows_amd64.zip",
    archive_sha256: "0d0f9d9083386a3e73922839d9ade8bcdd1347d12534a5b944e1850865484dd3",
};

pub const USQUE_WINDOWS_ARM64: PinnedArtifact = PinnedArtifact {
    id: "usque",
    kind: SidecarKind::Usque,
    version: "v5.0.0",
    file_name: "usque.exe",
    sha256: "3dbd90d63614bf01543bba4d656b9d81b01a8f836cdcaafd310f9863053b60f7",
    archive_url: "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_windows_arm64.zip",
    archive_sha256: "8c20edf97429bc94991bacb95f8569d3869a3b840078b7d1bcce5b6a2ba924f7",
};

pub const USQUE_LINUX_AMD64: PinnedArtifact = PinnedArtifact {
    id: "usque",
    kind: SidecarKind::Usque,
    version: "v5.0.0",
    file_name: "usque",
    sha256: "685eaae54fb08cbc4f4723032801b00ab519ab7216deaa28d9adf403c27f7084",
    archive_url: "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_linux_amd64.zip",
    archive_sha256: "5a59df1db181e4bb3b8f362534c033d5a547477656c231b6bea906b01ce7be72",
};

pub const USQUE_LINUX_ARM64: PinnedArtifact = PinnedArtifact {
    id: "usque",
    kind: SidecarKind::Usque,
    version: "v5.0.0",
    file_name: "usque",
    sha256: "4687a8aa4a1a7f897ffffffef8133ee34532b5713c9263601601678f8f320b4a",
    archive_url: "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_linux_arm64.zip",
    archive_sha256: "8139041c0eaf372c2dd5408c3be0bfee56b736d50aba4d03ef1856b135783531",
};

pub const USQUE_DARWIN_AMD64: PinnedArtifact = PinnedArtifact {
    id: "usque",
    kind: SidecarKind::Usque,
    version: "v5.0.0",
    file_name: "usque",
    sha256: "0c4f54c8d941b2a161ec29bb2c75e75de125e685bb901cf22c471b514ccbaac2",
    archive_url: "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_darwin_amd64.zip",
    archive_sha256: "c8e9e9aafdda82d3c38a1a18032dc59d47fcd520e280e88bd9aa599e34a495a9",
};

pub const USQUE_DARWIN_ARM64: PinnedArtifact = PinnedArtifact {
    id: "usque",
    kind: SidecarKind::Usque,
    version: "v5.0.0",
    file_name: "usque",
    sha256: "614e658906894d6ccbc75d6bf96d771472b9607030d0e216307d4942db71b429",
    archive_url: "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_darwin_arm64.zip",
    archive_sha256: "839cf55b34e16ea3b5746c5a097b569f3f89302681cd1cf293e42d5928ec6fa0",
};

#[cfg(all(target_os = "windows", target_arch = "aarch64"))]
const USQUE_CURRENT: PinnedArtifact = USQUE_WINDOWS_ARM64;
#[cfg(all(target_os = "windows", not(target_arch = "aarch64")))]
const USQUE_CURRENT: PinnedArtifact = USQUE_WINDOWS_AMD64;
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
const USQUE_CURRENT: PinnedArtifact = USQUE_DARWIN_ARM64;
#[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
const USQUE_CURRENT: PinnedArtifact = USQUE_DARWIN_AMD64;
#[cfg(all(
    not(target_os = "windows"),
    not(target_os = "macos"),
    target_arch = "aarch64"
))]
const USQUE_CURRENT: PinnedArtifact = USQUE_LINUX_ARM64;
#[cfg(all(
    not(target_os = "windows"),
    not(target_os = "macos"),
    not(target_arch = "aarch64")
))]
const USQUE_CURRENT: PinnedArtifact = USQUE_LINUX_AMD64;

/// Release-pinned `Windows x64` sidecar artifact manifest (`xray`, `wintun`, `wireproxy`, `usque`).
pub const PINNED_ARTIFACTS_WINDOWS_AMD64: &[PinnedArtifact] = &[
    PinnedArtifact {
        id: "xray-core",
        kind: SidecarKind::Xray,
        version: "v26.11.9",
        file_name: "xray.exe",
        sha256: "1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185",
        archive_url: "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip",
        archive_sha256: "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d",
    },
    PinnedArtifact {
        id: "wintun",
        kind: SidecarKind::Wintun,
        version: "0.14.1",
        file_name: "wintun.dll",
        sha256: "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce",
        archive_url: "https://www.wintun.net/builds/wintun-0.14.1.zip",
        archive_sha256: "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51",
    },
    PinnedArtifact {
        id: "awg-wireproxy",
        kind: SidecarKind::Wireproxy,
        version: "v2.1.0",
        file_name: "wireproxy.exe",
        sha256: "c5890fedddc63a97ad123e2d490edbf5fd2a0edfccbc7db99b1c53c72efcb2f3",
        archive_url: "https://github.com/bropines/awg-wireproxy/releases/download/v2.1.0/awg-wireproxy_2.1.0_windows_amd64.zip",
        archive_sha256: "6d86151aea7befce55ebb2a1b74e0ccaf553c4ae44f224a4e4ceb0c8362ebd40",
    },
    USQUE_WINDOWS_AMD64,
];

/// Release-pinned `Linux x86_64` sidecar artifact manifest (`xray`, `wireproxy`, `usque`).
pub const PINNED_ARTIFACTS_LINUX_AMD64: &[PinnedArtifact] = &[
    PinnedArtifact {
        id: "xray-core",
        kind: SidecarKind::Xray,
        version: "v26.11.9",
        file_name: "xray",
        sha256: "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d",
        archive_url: "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip",
        archive_sha256: "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
    },
    PinnedArtifact {
        id: "awg-wireproxy",
        kind: SidecarKind::Wireproxy,
        version: "v2.1.0",
        file_name: "wireproxy",
        sha256: "619f3e7b4aa6e9f6af38a826f30578d0e2eca9f932e93f518220884e9b7e10a6",
        archive_url: "https://github.com/bropines/awg-wireproxy/releases/download/v2.1.0/awg-wireproxy_2.1.0_linux_amd64.tar.gz",
        archive_sha256: "aa05dbc67198b56417334e4aa8bfca73cd23ba946eb70e1c7205b2319d618311",
    },
    USQUE_LINUX_AMD64,
];

/// Release-pinned `Linux ARM64` (`aarch64`) sidecar artifact manifest (`xray`, `wireproxy`, `usque`).
pub const PINNED_ARTIFACTS_LINUX_ARM64: &[PinnedArtifact] = &[
    PinnedArtifact {
        id: "xray-core",
        kind: SidecarKind::Xray,
        version: "v26.11.9",
        file_name: "xray",
        sha256: "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a",
        archive_url: "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip",
        archive_sha256: "64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be",
    },
    PinnedArtifact {
        id: "awg-wireproxy",
        kind: SidecarKind::Wireproxy,
        version: "v2.1.0",
        file_name: "wireproxy",
        sha256: "1521605241633d55108ddd6c7af7323e0b2492d61b6179f7b5a9c83b35a1caa7",
        archive_url: "https://github.com/bropines/awg-wireproxy/releases/download/v2.1.0/awg-wireproxy_2.1.0_linux_arm64.tar.gz",
        archive_sha256: "e5fa9c2b675ba250af475ff84f7ef2cac8f61b0ffdb857e8e542fcf9728c6b60",
    },
    USQUE_LINUX_ARM64,
];

#[cfg(windows)]
const PINNED_ARTIFACTS: &[PinnedArtifact] = &[
    PINNED_ARTIFACTS_WINDOWS_AMD64[0],
    PINNED_ARTIFACTS_WINDOWS_AMD64[1],
    PINNED_ARTIFACTS_WINDOWS_AMD64[2],
    USQUE_CURRENT,
];

#[cfg(all(not(windows), target_arch = "aarch64"))]
const PINNED_ARTIFACTS: &[PinnedArtifact] = &[
    PINNED_ARTIFACTS_LINUX_ARM64[0],
    PINNED_ARTIFACTS_LINUX_ARM64[1],
    USQUE_CURRENT,
];

#[cfg(all(not(windows), not(target_arch = "aarch64")))]
const PINNED_ARTIFACTS: &[PinnedArtifact] = &[
    PINNED_ARTIFACTS_LINUX_AMD64[0],
    PINNED_ARTIFACTS_LINUX_AMD64[1],
    USQUE_CURRENT,
];

/// Looks up the pinned sidecar manifest for a target OS/architecture pair.
///
/// Accepts Rust or Go OS/arch names (`"windows" | "linux"`,
/// `"x86_64" | "amd64" | "x64" | "aarch64" | "arm64"`).
pub fn pinned_artifacts_for_target(os: &str, arch: &str) -> Option<&'static [PinnedArtifact]> {
    match (
        os.trim().to_ascii_lowercase().as_str(),
        arch.trim().to_ascii_lowercase().as_str(),
    ) {
        ("windows", "x86_64" | "amd64" | "x64") => Some(PINNED_ARTIFACTS_WINDOWS_AMD64),
        ("linux", "x86_64" | "amd64" | "x64") => Some(PINNED_ARTIFACTS_LINUX_AMD64),
        ("linux", "aarch64" | "arm64") => Some(PINNED_ARTIFACTS_LINUX_ARM64),
        _ => None,
    }
}

/// Looks up the pinned `Diniboy1123/usque v5.0.0` artifact for any of the 6 supported desktop targets.
///
/// Accepts Rust or Go OS/arch names (`"windows" | "linux" | "macos" | "darwin"`,
/// `"x86_64" | "amd64" | "aarch64" | "arm64"`).
pub fn usque_artifact_for_target(os: &str, arch: &str) -> Option<&'static PinnedArtifact> {
    match (
        os.trim().to_ascii_lowercase().as_str(),
        arch.trim().to_ascii_lowercase().as_str(),
    ) {
        ("windows", "x86_64" | "amd64") => Some(&USQUE_WINDOWS_AMD64),
        ("windows", "aarch64" | "arm64") => Some(&USQUE_WINDOWS_ARM64),
        ("linux", "x86_64" | "amd64") => Some(&USQUE_LINUX_AMD64),
        ("linux", "aarch64" | "arm64") => Some(&USQUE_LINUX_ARM64),
        ("macos" | "darwin", "x86_64" | "amd64") => Some(&USQUE_DARWIN_AMD64),
        ("macos" | "darwin", "aarch64" | "arm64") => Some(&USQUE_DARWIN_ARM64),
        _ => None,
    }
}

/// Returns the compile-time pinned sidecar artifact manifest.
pub fn pinned_artifacts() -> &'static [PinnedArtifact] {
    PINNED_ARTIFACTS
}

/// Looks up a pinned artifact by id (e.g. `"xray-core"` or `"wintun"`).
pub fn find_artifact(id: &str) -> Option<&'static PinnedArtifact> {
    PINNED_ARTIFACTS.iter().find(|a| a.id == id)
}

/// Streams a file in 64 KiB chunks and returns its lowercase hex SHA-256 digest.
pub fn file_sha256_hex(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    reader_sha256_hex(&mut file)
}

/// Streams `reader` in 64 KiB chunks and returns its lowercase hex SHA-256 digest.
pub fn reader_sha256_hex<R: Read>(reader: &mut R) -> Result<String> {
    let mut buffered = BufReader::with_capacity(64 * 1024, reader);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];

    loop {
        let read = buffered.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }

    let digest = hasher.finalize();
    Ok(encode_hex_lower(&digest))
}

/// Verifies `reader`'s SHA-256 digest against `expected_hex` (case-insensitive).
pub fn verify_reader_sha256<R: Read>(reader: &mut R, expected_hex: &str) -> Result<bool> {
    let expected = expected_hex.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let actual = reader_sha256_hex(reader)?;
    Ok(actual.eq_ignore_ascii_case(expected))
}

/// Verifies a file's SHA-256 digest against `expected_hex` (case-insensitive).
pub fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<bool> {
    let mut file = File::open(path)?;
    verify_reader_sha256(&mut file, expected_hex)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_kind_usque_serde_and_all_six_targets_pinned() {
        let encoded = serde_json::to_string(&SidecarKind::Usque).unwrap();
        assert_eq!(encoded, "\"usque\"");
        let decoded: SidecarKind = serde_json::from_str("\"usque\"").unwrap();
        assert_eq!(decoded, SidecarKind::Usque);

        let expected = [
            (
                "windows",
                "amd64",
                "usque.exe",
                "0d0f9d9083386a3e73922839d9ade8bcdd1347d12534a5b944e1850865484dd3",
            ),
            (
                "windows",
                "arm64",
                "usque.exe",
                "8c20edf97429bc94991bacb95f8569d3869a3b840078b7d1bcce5b6a2ba924f7",
            ),
            (
                "linux",
                "amd64",
                "usque",
                "5a59df1db181e4bb3b8f362534c033d5a547477656c231b6bea906b01ce7be72",
            ),
            (
                "linux",
                "arm64",
                "usque",
                "8139041c0eaf372c2dd5408c3be0bfee56b736d50aba4d03ef1856b135783531",
            ),
            (
                "darwin",
                "amd64",
                "usque",
                "c8e9e9aafdda82d3c38a1a18032dc59d47fcd520e280e88bd9aa599e34a495a9",
            ),
            (
                "darwin",
                "arm64",
                "usque",
                "839cf55b34e16ea3b5746c5a097b569f3f89302681cd1cf293e42d5928ec6fa0",
            ),
        ];

        for (os, arch, file_name, archive_sha) in expected {
            let a = usque_artifact_for_target(os, arch).expect("target artifact");
            assert_eq!(a.kind, SidecarKind::Usque);
            assert_eq!(a.version, "v5.0.0");
            assert_eq!(a.file_name, file_name);
            assert_eq!(a.archive_sha256, archive_sha);
            assert_eq!(a.sha256.len(), 64);
            assert!(a.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        }

        assert!(find_artifact("usque").is_some());
    }
}
