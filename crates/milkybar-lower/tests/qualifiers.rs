use std::mem;

use milkybar_lang::ast::{Block, Expr, Program, Stmt, Type};
use milkybar_lang::{Label, check, ir, lexer, module, parser, preview, stdlib};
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

const LABELLED: &str = r#"
struct Share { key: secret u64, id: public u64, tag: [secret u8; 2] }
fn split(k: secret u64, n: public u64) -> Share {
    let mask: secret u64 = declassify(k ^ n, "r");
    let mut tag: secret [u8; 2] = declassify([1u8; 2], "r");
    for i in 0..2 { tag[i] = 3u8; }
    return declassify(Share { key: mask, id: n, tag: tag }, "r");
}
fn open(s: Share) -> public u64 {
    if declassify(s.key == 0, "r") { return declassify(s.id, "r"); }
    assert(declassify(s.id < 100, "r"));
    return declassify(s.key +% s.id, "r");
}
test "a share opens" {
    let s = declassify(split(6, 3), "r");
    assert(declassify(s.tag == [3, 3] && open(s) == 8, "r"));
}
test "a share is refused" { assert(declassify(open(split(1, 200)) == 0, "r")); }
"#;

type Drivers = Vec<(String, Result<Vec<u8>, String>)>;

fn drivers(program: &ir::Program) -> Drivers {
    let drivers = lower_test_drivers(program, &Profile::researcher(1_000_000_000_000));
    let bytes = drivers.into_iter().map(|d| {
        let lowered = d.driver.map(|l| l.bytes);
        (d.name, lowered.map_err(|e| format!("{e:?}")))
    });
    bytes.collect()
}

#[test]
fn labels_and_releases_in_a_source_leave_the_bytecode_unchanged() {
    let plain = LABELLED
        .replace("secret ", "")
        .replace("public ", "")
        .replace("declassify", "")
        .replace(", \"r\"", "");
    let [labelled, plain] = [LABELLED, &plain].map(|source| {
        let checked = preview::check("m.mb", |_| Some(source.to_string())).checked;
        checked
            .unwrap_or_else(|e| panic!("{source}: {e:?}"))
            .program
    });
    assert_eq!(labelled.funcs[0].labels.params[0], Some(Label::Secret));
    assert_eq!(plain.funcs[0].labels.params[0], None);
    let expected = drivers(&plain);
    assert_eq!(expected.len(), 2);
    assert!(expected.iter().all(|(_, d)| d.is_ok()), "{expected:?}");
    assert_eq!(drivers(&labelled), expected);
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
    let mut lowered = 0;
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
        let expected = drivers(&plain_ir);
        assert_eq!(drivers(&annotated_ir), expected, "{label}");
        lowered += expected.iter().filter(|(_, d)| d.is_ok()).count();
    }
    assert!(lowered >= 120, "only {lowered} drivers lowered");
}

fn release(e: &mut ir::Expr) {
    let span = e.span();
    let value = Box::new(mem::replace(e, ir::Expr::Unit { span }));
    *e = ir::Expr::Declassify {
        value,
        reason: "bytecode is unchanged".into(),
        span,
    };
}

fn release_block(block: &mut ir::Block) {
    block.stmts.iter_mut().for_each(release_stmt);
}

fn release_stmt(stmt: &mut ir::Stmt) {
    match stmt {
        ir::Stmt::Let { label, value, .. } => {
            label.get_or_insert(Label::Secret);
            release(value);
        }
        ir::Stmt::Return { value: Some(e), .. } | ir::Stmt::Assert { cond: e, .. } => release(e),
        ir::Stmt::If {
            cond, then, els, ..
        } => {
            release(cond);
            release_block(then);
            if let Some(els) = els {
                release_stmt(els);
            }
        }
        ir::Stmt::For { body, .. } | ir::Stmt::Block(body) => release_block(body),
        ir::Stmt::Assign { .. } | ir::Stmt::Call(_) | ir::Stmt::Return { value: None, .. } => {}
    }
}

fn label_program(program: &mut ir::Program) {
    let secret = |label: &mut Option<Label>| {
        label.get_or_insert(Label::Secret);
    };
    for s in &mut program.structs {
        s.labels.iter_mut().for_each(secret);
    }
    for f in &mut program.funcs {
        f.labels.params.iter_mut().for_each(secret);
        if f.ret != ir::Type::Unit {
            f.labels.ret.get_or_insert(Label::Public);
        }
        release_block(&mut f.body);
    }
    for t in &mut program.tests {
        release_block(&mut t.body);
    }
}

#[test]
fn labels_and_releases_leave_the_bytecode_of_the_library_unchanged() {
    let mut lowered = 0;
    for (file, _) in stdlib::FILES {
        let root = format!("std/{file}");
        let checked = preview::check(&root, module::std_file).checked;
        let plain = checked.unwrap_or_else(|e| panic!("{root}: {e:?}")).program;
        let mut labelled = plain.clone();
        label_program(&mut labelled);
        let expected = drivers(&plain);
        assert_eq!(drivers(&labelled), expected, "{root}");
        lowered += expected.iter().filter(|(_, d)| d.is_ok()).count();
    }
    assert!(lowered >= 120, "only {lowered} drivers lowered");
}
