use std::mem;

use milkybar_lang::{Label, ir, module, preview, stdlib};
use milkybar_lower::lower_test_drivers;
use milkybar_vm::Profile;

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
