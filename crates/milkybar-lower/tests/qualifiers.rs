//! Qualifiers and `declassify` change no bytecode (WS14 M1). Every `lib/lang`
//! library and bundle lowers to the same artifact bytes, at both ISAs, after
//! every declared type is qualified and every `let`, `return`, `if` and
//! `assert` operand is wrapped in `declassify`.

use std::mem;

use milkybar_lang::ast::{Block, Expr, Program, Stmt, Type};
use milkybar_lang::{Label, check, lexer, parser};
use milkybar_lower::lower_test_drivers;
use milkybar_vm::Profile;

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn read(file: &str) -> String {
    std::fs::read_to_string(format!("{ROOT}/lib/lang/{file}")).expect("library source")
}

/// Drop top-level `test` blocks, as `scripts/check-lower-libs.sh` does.
fn strip_tests(source: &str) -> String {
    let mut skip = false;
    let mut out = String::new();
    for line in source.lines() {
        skip |= line.starts_with("test \"");
        if !skip {
            out.extend([line, "\n"]);
        }
        skip &= line != "}";
    }
    out
}

/// Every library, and every bundle listed in `lib/lang/README.md` (the last file keeps its tests).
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
    let readme = read("README.md");
    let mut in_text = false;
    for line in readme.lines() {
        if line.starts_with("```") {
            in_text = line == "```text";
            continue;
        }
        let Some((name, files)) = line
            .split_once(':')
            .filter(|_| in_text && line.contains(".mb"))
        else {
            continue;
        };
        let files: Vec<_> = files.split_whitespace().collect();
        let (last, parts) = files.split_last().expect("bundle files");
        let mut source: String = parts.iter().map(|p| strip_tests(&read(p))).collect();
        source.push_str(&read(last));
        out.push((format!("bundle {name}"), source));
    }
    out
}

fn qualify(label: Label, ty: &mut Type) {
    // Entry parameters already carry `secret` (WS14 M4); qualifying twice is L0411.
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
            continue; // a library that compiles only inside its bundles
        };
        let mut annotated = plain.clone();
        annotate(&mut annotated);
        let annotated_ir = check(&annotated)
            .unwrap_or_else(|diags| panic!("{label}: annotated program rejected: {diags:?}"));
        for isa in [1, 2] {
            let profile = Profile {
                gas_schedule_id: isa,
                ..Profile::researcher(1_000_000_000_000)
            };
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
            assert_eq!(bytes(&annotated_ir), expected, "{label} at isa {isa}");
            drivers += expected.iter().filter(|(_, d)| d.is_ok()).count();
        }
    }
    assert!(drivers >= 200, "only {drivers} drivers lowered");
}
