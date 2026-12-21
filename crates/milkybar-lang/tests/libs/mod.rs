pub const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

pub type Seeds = &'static [(&'static str, &'static [&'static str])];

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
