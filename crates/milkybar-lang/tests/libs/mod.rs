use std::collections::HashSet;

use milkybar_lang::ir::Program;
use milkybar_lang::{Label, SourceMap, Span, module, preview};

pub type Seeds = &'static [(&'static str, &'static [&'static str])];

/// What the unified frontend reads for a bundle: the module of its last file with everything that
/// it imports, the tests included, and the releases in the tests and properties of the imported
/// modules. The parameters named in `seeds` are secret.
pub fn unified(files: &[&str], seeds: Seeds) -> (SourceMap, Program, HashSet<Span>) {
    let root = format!("std/{}.mb", files.last().unwrap());
    let loaded = preview::check(&root, module::std_file);
    let checked = (loaded.checked).unwrap_or_else(|errors| panic!("{root}: {errors:?}"));
    let imported = checked.imported_releases();
    let mut program = checked.audited().into_owned();
    for (entry, secret) in seeds {
        let at = (program.funcs.iter().position(|f| f.name == *entry))
            .or_else(|| {
                let imported = |name: &str| name.rsplit_once("::").is_some_and(|n| n.1 == *entry);
                program.funcs.iter().position(|f| imported(&f.name))
            })
            .unwrap_or_else(|| panic!("{root}: {entry}"));
        let f = &mut program.funcs[at];
        for param in *secret {
            let at = f.params.iter().position(|(name, _)| name == param);
            let at = at.unwrap_or_else(|| panic!("{root}: {entry}.{param}"));
            f.labels.params[at].get_or_insert(Label::Secret);
        }
    }
    (loaded.sources, program, imported)
}

pub const BUNDLES: &[(&[&str], Seeds)] = &[
    (
        &["prims", "ed25519"],
        &[("emul", &["k"]), ("emul_base", &["k"]), ("encode", &["p"])],
    ),
    (
        &["prims", "secp256k1"],
        &[("pmul", &["k"]), ("pmul_base", &["k"]), ("encode", &["p"])],
    ),
    (
        &["prims", "ed25519", "ristretto255"],
        &[("rist_encode", &["p"]), ("rist_eq", &["a"])],
    ),
    (
        &["prims", "ed25519", "sha512", "ed25519_sig"],
        &[
            ("ed25519_sign", &["seed"]),
            ("ed25519_public_key", &["seed"]),
        ],
    ),
    (
        &["prims", "secp256k1", "sha256", "ecdsa_secp256k1"],
        &[("ecdsa_sign", &["sk"]), ("ecdsa_public_key", &["sk"])],
    ),
    (
        &["prims", "secp256k1", "sha256", "bip340"],
        &[("bip340_sign", &["sk", "aux"]), ("bip340_key", &["sk"])],
    ),
    (
        &["prims", "secp256k1", "ecdh_secp256k1"],
        &[("ecdh_shared", &["scalar"])],
    ),
    (
        &[
            "prims",
            "ed25519",
            "sha256",
            "sha512",
            "ristretto255",
            "mb_wire",
            "mb_ristretto255",
        ],
        PROTOCOL,
    ),
    (
        &["prims", "secp256k1", "sha256", "mb_wire", "mb_secp256k1"],
        PROTOCOL,
    ),
    (&["prims"], &[]),
    (&["keccak"], &[]),
    (&["sha256"], &[]),
    (&["sha512"], &[]),
    (
        &["chacha20_poly1305"],
        &[("enc", &["key", "m"]), ("dec", &["key"])],
    ),
];

const PROTOCOL: Seeds = &[
    ("mbg_mul", &["k"]),
    ("mbg_add", &["a", "b"]),
    ("mbg_neg", &["a"]),
    ("mbg_eq", &["a", "b"]),
    ("smul", &["a", "b"]),
    ("mbg_encode", &["p"]),
    ("mb_hash_scalar", &["payload"]),
    ("mbg_scalar_encode", &["k"]),
    ("mb_item_scalar", &["k"]),
];
