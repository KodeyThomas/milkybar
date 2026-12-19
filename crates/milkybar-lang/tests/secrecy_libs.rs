//! The secrecy checker over `lib/lang` (WS14 M2). The secret parameters of each bundle's
//! entry points are annotated `secret`, as in the design's §4. Every sink they reach is then
//! listed and compared with the golden list: what is left of the prototype's 30 lines and the
//! two precompile references as the M4 cleanup fixes or declassifies them.

use std::collections::BTreeSet;

use milkybar_lang::ast::Type;
use milkybar_lang::{Label, Span, lexer, parser, secrecy};

mod libs;

use libs::{BUNDLES, ROOT};

/// The sinks a secret still reaches. M4 A+C removed the dead generic `mulmod` arm under
/// `fe_mul` and `sinv`, the scalar range checks and the two `prim_*_smul` references.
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
    "ed25519.mb:91",
    "mb_ristretto255.mb:29",
    "mb_secp256k1.mb:38",
    "mb_secp256k1.mb:43",
    "secp256k1.mb:102",
    "secp256k1.mb:201",
    "secp256k1.mb:259",
    "secp256k1.mb:817",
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
    assert_eq!(
        sites.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        GOLDEN.iter().copied().collect()
    );
}
