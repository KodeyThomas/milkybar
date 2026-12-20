//! The embedded standard library (WS17 M1; README, "Modules (WS17 design)"): every
//! `lib/lang/*.mb` file and the bundle manifest `lib/lang/bundles.txt`.

/// Each `lib/lang` file, by name, in name order.
pub const FILES: &[(&str, &str)] = &[
    ("bip340.mb", include_str!("../../../lib/lang/bip340.mb")),
    (
        "chacha20_poly1305.mb",
        include_str!("../../../lib/lang/chacha20_poly1305.mb"),
    ),
    (
        "dhkem_x25519_hkdf_sha256.mb",
        include_str!("../../../lib/lang/dhkem_x25519_hkdf_sha256.mb"),
    ),
    (
        "ecdh_secp256k1.mb",
        include_str!("../../../lib/lang/ecdh_secp256k1.mb"),
    ),
    (
        "ecdsa_secp256k1.mb",
        include_str!("../../../lib/lang/ecdsa_secp256k1.mb"),
    ),
    ("ed25519.mb", include_str!("../../../lib/lang/ed25519.mb")),
    (
        "ed25519_sig.mb",
        include_str!("../../../lib/lang/ed25519_sig.mb"),
    ),
    (
        "hkdf_sha256.mb",
        include_str!("../../../lib/lang/hkdf_sha256.mb"),
    ),
    (
        "hmac_sha256.mb",
        include_str!("../../../lib/lang/hmac_sha256.mb"),
    ),
    ("keccak.mb", include_str!("../../../lib/lang/keccak.mb")),
    (
        "mb_protocol.mb",
        include_str!("../../../lib/lang/mb_protocol.mb"),
    ),
    (
        "mb_ristretto255.mb",
        include_str!("../../../lib/lang/mb_ristretto255.mb"),
    ),
    (
        "mb_secp256k1.mb",
        include_str!("../../../lib/lang/mb_secp256k1.mb"),
    ),
    (
        "mbs_bip340.mb",
        include_str!("../../../lib/lang/mbs_bip340.mb"),
    ),
    (
        "mbs_ed25519.mb",
        include_str!("../../../lib/lang/mbs_ed25519.mb"),
    ),
    ("prims.mb", include_str!("../../../lib/lang/prims.mb")),
    (
        "ristretto255.mb",
        include_str!("../../../lib/lang/ristretto255.mb"),
    ),
    (
        "secp256k1.mb",
        include_str!("../../../lib/lang/secp256k1.mb"),
    ),
    ("sha256.mb", include_str!("../../../lib/lang/sha256.mb")),
    ("sha512.mb", include_str!("../../../lib/lang/sha512.mb")),
    ("x25519.mb", include_str!("../../../lib/lang/x25519.mb")),
];

/// `lib/lang/bundles.txt`: `NAME: FILE...` lines, in order; `#` starts a comment line.
pub const MANIFEST: &str = include_str!("../../../lib/lang/bundles.txt");

/// The text of the `lib/lang` file `name`.
pub fn file(name: &str) -> Option<&'static str> {
    FILES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
}

/// The manifest's bundles, in order: each name and its files, in include order.
pub fn bundles() -> impl Iterator<Item = (&'static str, Vec<&'static str>)> {
    MANIFEST
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (name, files) = l.split_once(':').expect("manifest line is `NAME: FILE...`");
            (name, files.split_whitespace().collect())
        })
}

/// The files of the bundle `name`, in include order.
pub fn bundle(name: &str) -> Option<Vec<&'static str>> {
    bundles().find(|(n, _)| *n == name).map(|(_, files)| files)
}

/// `text` without its top-level `test` blocks, which open with `test "` and close with `}` in
/// column 0; every kept line ends in `\n`.
pub fn strip_tests(text: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for line in text.lines() {
        skip |= line.starts_with("test \"");
        if !skip {
            out.push_str(line);
            out.push('\n');
        }
        skip &= line != "}";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table lists exactly `lib/lang/*.mb`, and every bundle names files it holds.
    #[test]
    fn table_lists_every_library() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".mb"))
            .collect();
        on_disk.sort();
        let listed: Vec<&str> = FILES.iter().map(|(n, _)| *n).collect();
        assert_eq!(on_disk, listed);
        let names: Vec<&str> = bundles().map(|(n, _)| n).collect();
        for (name, files) in bundles() {
            assert_eq!(
                names.iter().filter(|n| **n == name).count(),
                1,
                "bundle {name} twice"
            );
            assert!(!files.is_empty(), "bundle {name} is empty");
            for f in files {
                assert!(file(f).is_some(), "bundle {name}: no lib/lang/{f}");
            }
        }
    }
}
