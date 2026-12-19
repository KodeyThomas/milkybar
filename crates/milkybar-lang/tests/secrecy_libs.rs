//! The secrecy checker over `lib/lang` (WS14 M2). The secret parameters of each bundle's
//! entry points are annotated `secret`, as in the design's §4. Every sink they reach is then
//! listed. The M4 cleanup fixed or declassified all of the prototype's 30 lines and the two
//! precompile references, so the list must stay empty; `tests/audit/` pins the declassifications.

use std::collections::BTreeSet;

use milkybar_lang::ast::Type;
use milkybar_lang::{Label, Span, lexer, parser, secrecy, stdlib};

mod libs;

use libs::{BUNDLES, ROOT};

#[test]
fn no_secret_reaches_a_lib_sink() {
    let mut sites = BTreeSet::new();
    for (files, seeds) in BUNDLES {
        let mut parts = Vec::new();
        let mut source = String::new();
        for f in *files {
            parts.push((source.len(), format!("{f}.mb")));
            let text = std::fs::read_to_string(format!("{ROOT}/lib/lang/{f}.mb")).expect("lib");
            source += &stdlib::unimported(&text);
            source.push('\n');
        }
        let mut ast = parser::parse(&lexer::lex(&source).expect("lex")).expect("parse");
        for (entry, secret) in *seeds {
            let f = ast
                .funcs
                .iter_mut()
                .find(|f| f.name == *entry)
                .expect("entry");
            for p in f.params.iter_mut().filter(|p| {
                secret.contains(&p.name.as_str()) && !matches!(p.ty, Type::Qualified(..))
            }) {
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
    assert!(sites.is_empty(), "secret flows reach sinks: {sites:?}");
}
