use std::mem;

use milkybar_lang::ast::{Block, Expr, Program, Stmt, Type};
use milkybar_lang::{Label, check, lexer, parser, stdlib};
use milkybar_lower::lower_test_drivers;
use milkybar_vm::Profile;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn read(file: &str) -> String {
    std::fs::read_to_string(format!("{ROOT}/lib/lang/{file}")).expect("library source")
}

const LIB_ROOTS: &[(&str, &str)] = &[
    ("Curve25519", "ed25519.mb"),
    ("secp256k1", "secp256k1.mb"),
    ("ECDSA", "ecdsa_secp256k1.mb"),
    ("ECDH", "ecdh_secp256k1.mb"),
    ("BIP-340", "bip340.mb"),
    ("Ed25519", "ed25519_sig.mb"),
    ("Ristretto255", "ristretto255.mb"),
    ("Protocol-ristretto255", "mb_ristretto255.mb"),
    ("Protocol-secp256k1", "mb_secp256k1.mb"),
    ("Sig-ed25519", "mbs_ed25519.mb"),
    ("Sig-bip340", "mbs_bip340.mb"),
];

fn sources() -> Vec<(String, String)> {
    let mut paths: Vec<_> = std::fs::read_dir(format!("{ROOT}/lib/lang"))
        .expect("lib/lang")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .filter(|name| name.ends_with(".mb"))
        .collect();
    paths.sort();
    let mut out: Vec<_> = paths.into_iter().map(|p| (p.clone(), read(&p))).collect();
    for (name, root_file) in LIB_ROOTS {
        let files = stdlib::import_closure(&[*root_file]);
        let (last, parts) = files.split_last().expect("closure files");
        let mut source: String = parts
            .iter()
            .map(|p| stdlib::strip_tests(&stdlib::unimported(&read(p))))
            .collect();
        source.push_str(&stdlib::unimported(&read(last)));
        out.push((format!("root {name}"), source));
    }
    out
}

fn qualify(label: Label, ty: &mut Type) {
    if *ty != Type::Unit && !matches!(ty, Type::Qualified(..)) {
        *ty = Type::Qualified(label, Box::new(mem::replace(ty, Type::Unit)));
    }
}

fn declassify(e: &mut Expr) {
    let span = e.span();
    let value = Box::new(mem::replace(e, Expr::Unit { span }));
    *e = Expr::Declassify {
        value,
        reason: "bytecode is unchanged".into(),
        span,
    };
}

fn annotate_block(block: &mut Block) {
    block.stmts.iter_mut().for_each(annotate_stmt);
}

fn annotate_stmt(stmt: &mut Stmt) {
    match stmt {
        Stmt::Let { ty, value, .. } => {
            if let Some(ty) = ty {
                qualify(Label::Secret, ty);
            }
            declassify(value);
        }
        Stmt::Return { value: Some(e), .. } | Stmt::Assert { cond: e, .. } => declassify(e),
        Stmt::If {
            cond, then, els, ..
        } => {
            declassify(cond);
            annotate_block(then);
            if let Some(els) = els {
                annotate_stmt(els);
            }
        }
        Stmt::For { body, .. } | Stmt::Block(body) => annotate_block(body),
        Stmt::Assign { .. } | Stmt::Expr(_) | Stmt::Return { value: None, .. } => {}
    }
}

fn annotate(program: &mut Program) {
    for s in &mut program.structs {
        s.fields
            .iter_mut()
            .for_each(|(_, ty, _)| qualify(Label::Secret, ty));
    }
    for f in &mut program.funcs {
        f.params
            .iter_mut()
            .for_each(|p| qualify(Label::Secret, &mut p.ty));
        qualify(Label::Public, &mut f.ret);
        annotate_block(&mut f.body);
    }
    for t in &mut program.tests {
        annotate_block(&mut t.body);
    }
}

#[test]
fn qualifiers_and_declassify_leave_library_bytecode_unchanged() {
    let mut drivers = 0;
    for (label, source) in sources() {
        let tokens = lexer::lex(&source).expect("lex");
        let plain = parser::parse(&tokens).expect("parse");
        let Ok(plain_ir) = check(&plain) else {
            continue;
        };
        let mut annotated = plain.clone();
        annotate(&mut annotated);
        let annotated_ir = check(&annotated)
            .unwrap_or_else(|diags| panic!("{label}: annotated program rejected: {diags:?}"));
        let profile = Profile::researcher(1_000_000_000_000);
        let bytes = |ir| {
            lower_test_drivers(ir, &profile)
                .into_iter()
                .map(|d| {
                    (
                        d.name,
                        d.driver.map(|l| l.bytes).map_err(|e| format!("{e:?}")),
                    )
                })
                .collect::<Vec<_>>()
        };
        let expected = bytes(&plain_ir);
        assert_eq!(bytes(&annotated_ir), expected, "{label}");
        drivers += expected.iter().filter(|(_, d)| d.is_ok()).count();
    }
    assert!(drivers >= 120, "only {drivers} drivers lowered");
}
