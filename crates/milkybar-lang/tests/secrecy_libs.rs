//! The secrecy checker over `lib/lang` (WS14 M2). The secret parameters of each bundle's
//! entry points are annotated `secret`, as in the design's §4. Every sink they reach is then
//! listed and compared with the golden list: the prototype's 30 lines, plus the two
//! precompile references that §3 expects to fail their contract.

use std::collections::BTreeSet;

use milkybar_lang::ast::Type;
use milkybar_lang::{Label, Span, lexer, parser, secrecy};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// (bundle files, [(entry, secret parameters)]), as in `scripts/measure-secret-taint.sh`.
/// Entry points with their secret parameters.
type Seeds = &'static [(&'static str, &'static [&'static str])];

const BUNDLES: &[(&[&str], Seeds)] = &[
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
            "mb_protocol",
            "mb_ristretto255",
        ],
        PROTOCOL,
    ),
    (
        &[
            "prims",
            "secp256k1",
            "sha256",
            "mb_protocol",
            "mb_secp256k1",
        ],
        PROTOCOL,
    ),
];

const PROTOCOL: Seeds = &[
    ("mbg_mul", &["k"]),
    ("mbg_encode", &["p"]),
    ("mb_hash_scalar", &["payload"]),
    ("mbg_scalar_encode", &["k"]),
    ("mb_item_scalar", &["k"]),
];

/// `pc_sw_mul` and `pc_te_mul`: the references behind `prim_*_smul` skip leading zero bits, so
/// they break the contract that the scalar may be secret (§3, decision 7). Found in every bundle.
const PRIM_REFERENCES: &[&str] = &["prims.mb:565", "prims.mb:711"];

/// The 30 lines of the design's §4.
const GOLDEN: &[&str] = &[
    "bip340.mb:112",
    "bip340.mb:137",
    "bip340.mb:75",
    "ecdsa_secp256k1.mb:122",
    "ecdsa_secp256k1.mb:146",
    "ecdsa_secp256k1.mb:149",
    "ecdsa_secp256k1.mb:152",
    "ecdsa_secp256k1.mb:157",
    "ecdsa_secp256k1.mb:54",
    "ecdsa_secp256k1.mb:73",
    "ecdsa_secp256k1.mb:82",
    "ed25519.mb:223",
    "ed25519.mb:232",
    "ed25519.mb:356",
    "ed25519.mb:379",
    "ed25519.mb:82",
    "ed25519.mb:84",
    "mb_ristretto255.mb:29",
    "mb_secp256k1.mb:38",
    "mb_secp256k1.mb:43",
    "secp256k1.mb:168",
    "secp256k1.mb:177",
    "secp256k1.mb:189",
    "secp256k1.mb:247",
    "secp256k1.mb:372",
    "secp256k1.mb:395",
    "secp256k1.mb:421",
    "secp256k1.mb:797",
    "secp256k1.mb:93",
    "secp256k1.mb:95",
];

#[test]
fn lib_sinks_match_the_golden_list() {
    let mut sites = BTreeSet::new();
    for (files, seeds) in BUNDLES {
        let mut parts = Vec::new();
        let mut source = String::new();
        for f in *files {
            parts.push((source.len(), format!("{f}.mb")));
            source += &std::fs::read_to_string(format!("{ROOT}/lib/lang/{f}.mb")).expect("lib");
            source.push('\n');
        }
        let mut ast = parser::parse(&lexer::lex(&source).expect("lex")).expect("parse");
        for (entry, secret) in *seeds {
            let f = ast
                .funcs
                .iter_mut()
                .find(|f| f.name == *entry)
                .expect("entry");
            for p in f
                .params
                .iter_mut()
                .filter(|p| secret.contains(&p.name.as_str()))
            {
                p.ty = Type::Qualified(Label::Secret, Box::new(p.ty.clone()));
            }
        }
        let program = milkybar_lang::check::check(&ast).expect("bundle checks");
        let at = |span: Span| {
            let (start, file) = parts.iter().rev().find(|(o, _)| *o <= span.start).unwrap();
            let line = source[*start..span.start].matches('\n').count() + 1;
            format!("{file}:{line}")
        };
        for d in secrecy::check(&program) {
            let sink = d.notes.iter().find_map(|n| n.1).unwrap_or(d.span);
            sites.insert(at(sink));
        }
    }
    assert_eq!(GOLDEN.len(), 30);
    let golden: BTreeSet<&str> = GOLDEN.iter().chain(PRIM_REFERENCES).copied().collect();
    assert_eq!(
        sites.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        golden
    );
}
