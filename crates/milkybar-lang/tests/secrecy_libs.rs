//! The secrecy checker over `lib/lang` (WS14 M2). The secret parameters of each bundle's
//! entry points are annotated `secret`, as in the design's §4. Every sink they reach is then
//! listed and compared with the golden list: the prototype's 30 lines, plus the two
//! precompile references that §3 expects to fail their contract.

use std::collections::BTreeSet;

use milkybar_lang::ast::Type;
use milkybar_lang::{Label, Span, lexer, parser, secrecy};

mod libs;

use libs::{BUNDLES, ROOT};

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
    "ed25519.mb:235",
    "ed25519.mb:244",
    "ed25519.mb:368",
    "ed25519.mb:391",
    "ed25519.mb:91",
    "ed25519.mb:93",
    "mb_ristretto255.mb:29",
    "mb_secp256k1.mb:38",
    "mb_secp256k1.mb:43",
    "secp256k1.mb:102",
    "secp256k1.mb:104",
    "secp256k1.mb:180",
    "secp256k1.mb:189",
    "secp256k1.mb:201",
    "secp256k1.mb:259",
    "secp256k1.mb:384",
    "secp256k1.mb:407",
    "secp256k1.mb:433",
    "secp256k1.mb:814",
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
