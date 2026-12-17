//! SHA-256 helpers and the domain-separated source bundle digest.

use sha2::{Digest, Sha256};

pub const MAX_FILE_BYTES: usize = 1024 * 1024;
pub const SOURCE_BUNDLE_DOMAIN: &[u8] = b"mb-source-bundle-v1\0";

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}

pub fn hex_digits(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Canonical 256-bit hex encoding: `0x` plus 64 lowercase hex digits.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    out.push_str(&hex_digits(&sha256_bytes(bytes)));
    out
}

pub fn hex_of_digest(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(66);
    out.push_str("0x");
    out.push_str(&hex_digits(digest));
    out
}

/// Parse a 256-bit canonical hex string (`0x` + 64 lowercase hex digits).
pub fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 66 || bytes[0] != b'0' || bytes[1] != b'x' {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[2 + i * 2])?;
        let lo = hex_nibble(bytes[2 + i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

pub fn is_lower_hex_40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// `SHA-256("mb-source-bundle-v1\0" || for each source sorted by path:
/// u32_be(path.len()) || path || raw_file_sha256)`.
pub fn source_bundle_digest(sources: &[(String, [u8; 32])]) -> [u8; 32] {
    let mut sorted: Vec<&(String, [u8; 32])> = sources.iter().collect();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut hasher = Sha256::new();
    hasher.update(SOURCE_BUNDLE_DOMAIN);
    for (path, digest) in sorted {
        let len = u32::try_from(path.len()).expect("path length fits u32");
        hasher.update(len.to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update(digest);
    }
    let out = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&out);
    bytes
}
