#[path = "../../milkybar-lang/tests/common/frontends.rs"]
mod frontends;

use std::collections::HashMap;

use frontends::compile;
use milkybar_lang::{
    Diagnostic, InterpOptions, codes, ir, module, pretty_program, preview, stdlib,
};
use milkybar_lower::{
    LowerErrorKind, TestDifferentialRun, lower_program, lower_test_drivers, run_tests_differential,
};
use milkybar_source::scan::{Token, TokenKind, scan};
use milkybar_vm::Profile;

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

fn profile() -> Profile {
    Profile::researcher(1_000_000_000_000)
}

fn text(f: &str) -> String {
    stdlib::unimported(stdlib::file(f).unwrap())
}

fn concatenate(files: &[&str]) -> String {
    let (last, rest) = files.split_last().unwrap();
    let mut out: String = rest.iter().map(|f| stdlib::strip_tests(&text(f))).collect();
    out.extend(text(last).lines().map(|l| format!("{l}\n")));
    out
}

fn declares(token: &Token<'_>) -> bool {
    ["fn", "struct", "const", "table"].contains(&token.text)
}

fn items(text: &str) -> Vec<String> {
    let tokens = scan(text).unwrap();
    let begins_item = |k: usize| {
        k == 0
            || tokens[k - 1].text == "pub"
            || matches!(tokens[k - 1].kind, TokenKind::RBrace | TokenKind::Semicolon)
    };
    let names = tokens.iter().enumerate().zip(tokens.iter().skip(1));
    names
        .filter(|((k, token), _)| declares(token) && begins_item(*k))
        .map(|(_, name)| name.text.to_string())
        .collect()
}

fn edits(text: &str) -> Vec<(usize, Option<String>)> {
    let tokens = scan(text).unwrap();
    let kind = |k: Option<usize>| k.and_then(|k| tokens.get(k)).map(|t| &t.kind);
    let mut out = Vec::new();
    for (k, t) in tokens.iter().enumerate() {
        let start = t.span.start;
        match &t.kind {
            _ if declares(t) && (start == 0 || text.as_bytes()[start - 1] == b'\n') => {
                out.push((start, None));
            }
            TokenKind::Ident(name)
                if kind(k.checked_sub(1)) != Some(&TokenKind::Dot)
                    && kind(Some(k + 1)) != Some(&TokenKind::Colon) =>
            {
                out.push((start, Some(name.clone())));
            }
            _ => {}
        }
    }
    out
}

fn split(files: &[&str]) -> (HashMap<String, String>, String) {
    let owner: HashMap<String, usize> = files
        .iter()
        .enumerate()
        .flat_map(|(i, f)| items(&text(f)).into_iter().map(move |n| (n, i)))
        .collect();
    let mut groups: Vec<&[&str]> = Vec::new();
    let mut start = 0;
    let mut reach = 0;
    for (i, f) in files.iter().enumerate() {
        let refs = edits(&text(f)).into_iter();
        reach = refs
            .filter_map(|(_, n)| owner.get(&n?).copied())
            .fold(reach.max(i), usize::max);
        if reach == i {
            groups.push(&files[start..=i]);
            start = i + 1;
        }
    }
    let mut owner = HashMap::new();
    let mut out = HashMap::new();
    let mut path = String::new();
    for (i, group) in groups.iter().enumerate() {
        path = group.last().unwrap().to_string();
        let text = concatenate(group);
        let mut module: String = (0..i)
            .map(|j| format!("import \"{}\" as m{j};\n", groups[j].last().unwrap()))
            .collect();
        let mut at = 0;
        for (pos, name) in edits(&text) {
            let insert = match name {
                None => "pub ".to_string(),
                Some(n) => match owner.get(&n) {
                    Some(j) => format!("m{j}::"),
                    None => continue,
                },
            };
            module.push_str(&text[at..pos]);
            module.push_str(&insert);
            at = pos;
        }
        module.push_str(&text[at..]);
        owner.extend(items(&text).into_iter().map(|n| (n, i)));
        out.insert(path.clone(), module);
    }
    (out, path)
}

type Driver = (String, Vec<u8>, u64);

fn drivers(program: &milkybar_lang::ir::Program) -> Vec<Driver> {
    let profile = profile();
    lower_test_drivers(program, &profile)
        .into_iter()
        .map(|t| {
            let l = t.driver.expect("lowers");
            let gas = l
                .artifact
                .execute(l.entry, &[], &profile)
                .expect("runs")
                .gas_used();
            (t.name, l.bytes, gas)
        })
        .collect()
}

#[test]
fn every_bundle_lowers_as_its_concatenation() {
    for (name, root_file) in LIB_ROOTS {
        let files = stdlib::import_closure(&[*root_file]);
        let joined = compile(&concatenate(&files)).expect("the library compiles");
        let (modules, root) = split(&files);
        assert_eq!(modules.len(), files.len(), "{name}");
        let loaded = frontends::check(&root, |p| modules.get(p).cloned());
        let split = loaded.checked.unwrap_or_else(|ds| {
            let ds: Vec<_> = ds.iter().map(|d| loaded.sources.render(d)).collect();
            panic!("library {name} as modules:\n{}", ds.concat())
        });
        let split = split.program;
        assert!(
            (split.warnings.iter())
                .all(|w| [codes::UNUSED_IMPORT, codes::NEEDLESS_WRAP].contains(&w.code)),
            "{name}: {:?}",
            split.warnings
        );
        assert_eq!(split.funcs.len(), joined.funcs.len(), "{name}");
        let a = drivers(&joined);
        assert!(!a.is_empty(), "{name}: no tests");
        assert_eq!(a, drivers(&split), "library {name}");
    }
}

fn standalone() -> Vec<&'static str> {
    stdlib::FILES
        .iter()
        .map(|(f, _)| *f)
        .filter(|f| {
            milkybar_lang::compile_root(&format!("std/{f}"), module::std_file)
                .program
                .is_ok()
        })
        .collect()
}

fn with_imports(text: &str, extra: &[&str]) -> String {
    let imports = |ks: std::ops::Range<usize>| -> String {
        ks.map(|k| format!("import \"std/{}\" as zz{k};\n", extra[k]))
            .collect()
    };
    let half = extra.len() / 2;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let at = lines
        .iter()
        .rposition(|l| l.starts_with("import "))
        .map_or(0, |i| i + 1);
    format!(
        "{}{}{}{}",
        imports(0..half),
        lines[..at].concat(),
        imports(half..extra.len()),
        lines[at..].concat()
    )
}

fn artifacts(
    program: &milkybar_lang::ir::Program,
    root: &[String],
) -> (Vec<Result<Vec<u8>, usize>>, Vec<Driver>) {
    let entries = root
        .iter()
        .map(|f| {
            lower_program(program, f, &profile())
                .map(|l| l.bytes)
                .map_err(|e| e.len())
        })
        .collect();
    (entries, drivers(program))
}

#[test]
fn an_unused_import_changes_no_byte() {
    let standalone = standalone();
    assert!(standalone.len() >= 3, "{standalone:?}");
    let reserved = ["counter.mb", "groups/none.mb"];
    assert!(reserved.iter().all(|f| standalone.contains(f)));
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/lang");
    let mut cases: Vec<(String, HashMap<String, String>, String)> = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        let text = std::fs::read_to_string(&path).unwrap();
        cases.push((name.clone(), HashMap::from([(name.clone(), text)]), name));
    }
    for (name, root_file) in LIB_ROOTS {
        let (modules, root) = split(&stdlib::import_closure(&[*root_file]));
        cases.push((name.to_string(), modules, root));
    }
    let mut entries = 0;
    for (name, files, root) in cases {
        let find = |files: &HashMap<String, String>, p: &str| {
            files.get(p).cloned().or_else(|| module::std_file(p))
        };
        let checked = |loaded: preview::Loaded| {
            let checked = loaded.checked.unwrap_or_else(|ds| panic!("{name}: {ds:?}"));
            checked.program
        };
        let program = checked(frontends::check(&root, |p| find(&files, p)));
        let fns: Vec<String> = program
            .funcs
            .iter()
            .map(|f| f.name.clone())
            .filter(|f| !f.contains("::"))
            .collect();
        let extra: Vec<&str> = standalone
            .iter()
            .copied()
            .filter(|f| !files.contains_key(*f))
            .collect();
        let importable: Vec<&str> = (extra.iter().copied())
            .filter(|f| !reserved.contains(f))
            .collect();
        let a = artifacts(&program, &fns);
        entries += a.0.iter().filter(|e| e.is_ok()).count();
        let with = |extra: &[&str]| {
            let mut more = files.clone();
            more.insert(root.clone(), with_imports(&files[&root], extra));
            more
        };
        let reports_unused = |warnings: &[Diagnostic], extra: &[&str]| {
            let unused = warnings.iter().filter(|w| w.code == codes::UNUSED_IMPORT);
            assert!(unused.count() >= extra.len(), "{name}: {warnings:?}");
        };
        let more = with(&extra);
        let legacy = milkybar_lang::compile_root(&root, |p| find(&more, p));
        reports_unused(&legacy.warnings, &extra);
        let legacy = (legacy.program).unwrap_or_else(|ds| panic!("{name}: {ds:?}"));
        let more = with(&importable);
        let unified = checked(preview::check(&root, |p| find(&more, p)));
        reports_unused(&unified.warnings, &importable);
        for imported in [&legacy, &unified] {
            assert!(imported.funcs.len() > program.funcs.len(), "{name}");
            assert_eq!(a, artifacts(imported, &fns), "{name}");
        }
    }
    assert!(entries > 50, "{entries} entries lower");
}

#[test]
fn an_imported_function_is_not_an_entry() {
    let files = HashMap::from([
        (
            "m.mb",
            "import \"a.mb\" as a;\nfn f() -> u8 { return a::g(); }",
        ),
        ("a.mb", "pub fn g() -> u8 { return 1; }"),
    ]);
    let loaded = frontends::check("m.mb", |p| {
        files.get(p).map(std::string::ToString::to_string)
    });
    let program = loaded.checked.expect("checks").program;
    assert!(lower_program(&program, "f", &profile()).is_ok());
    let err = lower_program(&program, "a.mb::g", &profile()).unwrap_err();
    assert_eq!(err[0].kind, LowerErrorKind::ImportedEntry("a.mb::g".into()));
    assert!(err[0].kind.to_string().contains("L0449"));
}

#[test]
fn unified_and_legacy_frontends_agree_on_modules_of_types_and_statements() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let read = |path: &str| std::fs::read_to_string(format!("{root}/{path}")).ok();
    for path in [
        "examples/lang/keccak_f.mb",
        "examples/lang/keccak_flat.mb",
        "examples/lang/modmul256.mb",
        "examples/lang/modmul256_ct.mb",
        "lib/lang/collections/count.mb",
        "lib/lang/prims.mb",
    ] {
        let source = read(path).unwrap();
        let legacy = milkybar_lang::compile_root(path, read).program.unwrap();
        let unified = preview::check(path, read).checked.unwrap().program;
        let typed = |program: &ir::Program| {
            let text = pretty_program(program);
            let starts = |line: &str| match line.strip_suffix(" */") {
                Some(sited) => sited.rsplit_once(':').unwrap().0.to_string(),
                None => line.to_string(),
            };
            let lines: Vec<_> = text.lines().map(starts).collect();
            let warnings = program.warnings.iter();
            let warnings: Vec<_> = warnings
                .map(|w| (w.code, w.message.clone(), w.span.line_col(&source).0))
                .collect();
            (lines, warnings)
        };
        assert_eq!(typed(&legacy), typed(&unified), "{path}");
        let options = InterpOptions {
            fuel: u64::MAX,
            mem_bytes: u64::MAX,
            ..InterpOptions::default()
        };
        for profile in [Profile::default_profile(), profile()] {
            let run = |program| {
                let report = run_tests_differential(program, &profile, &options);
                assert_eq!(report.agree_count(), program.tests.len(), "{path}");
                let ends = |t: &TestDifferentialRun| {
                    format!("{} {:?} {:?}", t.name, t.interpreter, t.compiled)
                };
                report.tests.iter().map(ends).collect::<Vec<_>>()
            };
            assert!(!legacy.tests.is_empty(), "{path}");
            assert_eq!(run(&legacy), run(&unified), "{path}");
        }
    }
}

fn assert_vm_agrees(source: &str) {
    let program = preview::check("main.mb", |_| Some(source.to_string()));
    let program = program.checked.unwrap_or_else(|e| panic!("{e:?}")).program;
    for profile in [Profile::default_profile(), profile()] {
        let report = run_tests_differential(&program, &profile, &InterpOptions::default());
        assert_eq!(report.agree_count(), program.tests.len(), "{report:?}");
        for test in &report.tests {
            let outcome = format!("{:?}", test.interpreter);
            let trap = test.name.strip_prefix("traps: ");
            let expected = trap.map_or("Ok", |rest| rest.split(' ').next().unwrap());
            assert!(outcome.contains(expected), "{}: {outcome}", test.name);
        }
    }
}

#[test]
fn unified_built_ins_agree_with_the_vm() {
    assert_vm_agrees(
        "field F = 17u256;
field Q = 3329u256;
fn ratio(z: u64) -> u64 { return select(true, 1u64, 1u64 / z); }
fn zero_inverse(x: F) -> F { return inv(x); }
fn count(z: u64) -> u64 { return len([1u64 / z, 2]); }
test \"built-in results\" {
    let sum = checked_add(255u8, 1);
    assert(!sum.ok && sum.v == 0);
    assert(checked_sub(0u16, 1).v == 65535);
    assert(saturating_add(250u8, 10) == 255);
    assert(saturating_sub(3u8, 10) == 0);
    assert(select(false, 7u8, 9) == 9);
    assert(len([1u8, 2, 3]) == 3);
}
test \"more results\" {
    let product = checked_mul(1u256 << 128u8, 1u256 << 128u8);
    assert !product.ok && product.v == 0;
    assert !checked_mul(16u8, 17u8).ok && checked_mul(16u8, 17u8).v == 16;
    assert saturating_mul(1u128 << 127u8, 3) == ~0u128;
    assert select(true, false, true) == false && count(1) == 2 && target_isa() == 2;
    let one: F = 1;
    assert select(false, one, 3) == 3 && ratio(1) == 1;
}
test \"traps: DivisionByZero\" { let x = ratio(0); assert true; }
test \"traps: DivisionByZero in the operand of len\" { let x = count(0); assert true; }
test \"traps: DivisionByZero in inv\" { let x = zero_inverse(0); assert true; }
test \"field functions\" {
    let two: F = 2;
    let three: F = 3;
    let root = sqrt(two);
    assert root.ok && root.v == 6;
    let none = sqrt(three);
    assert !none.ok && none.v == 0;
    let zero: F = 0;
    let undefined = try_inv(zero);
    assert !undefined.ok && undefined.v == 0;
    let large = F::from_u256(17u256);
    assert !large.ok && large.v == 0 && F::from_u256(16).v == 16;
    assert inv(two) == 9 && try_inv(two).v == 9 && pow(three, 0) == 1 && pow(three, 16) == 1;
    assert to_u256(three) == 3 && F::reduce(35) == 1 && F::reduce_wide(1, 1) == 2;
}
test \"field bytes\" {
    let q = Q::reduce(258);
    assert to_be_bytes(q) == [1u8, 2] && to_le_bytes(q) == [2u8, 1];
    assert Q::from_be_bytes([1, 2]).v == q && Q::from_le_bytes([2, 1]).v == q;
    assert !Q::from_be_bytes([13, 1]).ok && Q::from_be_bytes([13, 1]).v == 0;
    assert Q::reduce_be_bytes([0, 0, 13, 2]) == 1 && Q::reduce_le_bytes([2, 13, 0, 0]) == 1;
}
",
    );
}
