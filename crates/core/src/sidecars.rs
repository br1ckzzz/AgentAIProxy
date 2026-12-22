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

#[cfg(windows)]
const PINNED_ARTIFACTS: &[PinnedArtifact] = &[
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
];

#[cfg(not(windows))]
const PINNED_ARTIFACTS: &[PinnedArtifact] = &[
    PinnedArtifact {
        id: "xray-core",
        kind: SidecarKind::Xray,
        version: "v26.11.9",
        file_name: "xray",
        // Archive SHA-256 verified via GitHub API; binary SHA-256 to be updated from verified archive on CI.
        sha256: "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82",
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
];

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
