#[path = "common/old_text.rs"]
mod old_text;
#[path = "../../milkybar-core/tests/common/trees.rs"]
mod trees;

use std::path::{Path, PathBuf};

use milkybar_core::runtime::OsRng;
use milkybar_core::{analyzer, ast, parser, span};
use milkybar_host::SplitMix64;
use milkybar_host::oracle::RunOptions;
use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, U256, call_function, module, preview, secrecy};
use milkybar_proto::plan::Program;
use milkybar_vm::u256::U256 as VmU256;
use milkybar_vm::{Outcome as VmOutcome, Profile};
use rand_core::RngCore;

const FRAGMENTS: &[&str] = &[
    "(", ")", "{", "}", "[", "]", ";", ",", ".", ":", "+", "-", "*", "/", "==", "=", "->", "=>",
    "!", "~", "<<", "&&", "..", " as u8", "if true ", " else ", "fn ", "let ", "return ", "G", "x",
    "1", "1u8", "0xff", "\"s\"", "b\"\"", "role ", "step ", "goal ", "secret ", "assert ",
];

fn sources(dirs: &[&str], form: fn(&Path) -> PathBuf) -> Vec<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut out: Vec<String> = dirs
        .iter()
        .flat_map(|dir| std::fs::read_dir(root.join(dir)).expect("source dir"))
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "mb"))
        .map(|path| std::fs::read_to_string(form(&path)).unwrap())
        .collect();
    out.sort();
    out
}

fn below(rng: &mut SplitMix64, n: usize) -> usize {
    (rng.next_u64() % n.max(1) as u64) as usize
}

fn mutate(rng: &mut SplitMix64, src: &str) -> String {
    let mut b = src.as_bytes().to_vec();
    for _ in 0..1 + below(rng, 4) {
        let at = below(rng, b.len() + 1);
        let fragment = FRAGMENTS[below(rng, FRAGMENTS.len())].as_bytes();
        match below(rng, 4) {
            0 => {
                let end = (at + below(rng, 16)).min(b.len());
                b.drain(at..end);
            }
            1 => {
                let end = (at + below(rng, 64)).min(b.len());
                let copy = b[at..end].to_vec();
                let to = below(rng, b.len() + 1);
                b.splice(to..to, copy);
            }
            2 => drop(b.splice(at..at, fragment.iter().copied())),
            _ => drop(b.splice(at..at, fragment.repeat(1 + below(rng, 2000)))),
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

fn check_lang(src: &str) {
    let _ = milkybar_lang::compile(src);
}

fn program(src: &str) -> Option<Program> {
    let loaded = preview::check("root.mb", |path| match path {
        "root.mb" => Some(src.to_string()),
        _ => module::std_file(path),
    });
    let checked = loaded.checked.ok()?;
    secrecy::check(&checked.audited());
    Program::new("root.mb", loaded.sources, checked).ok()
}

fn check_unified(src: &str) {
    program(src);
}

fn on_main_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(f)
        .expect("spawn")
        .join()
        .expect("front end survives");
}

#[test]
fn mutated_sources_never_panic() {
    on_main_stack(mutated_sources);
}

fn mutated_sources() {
    let mut rng = SplitMix64(0x6d69_6c6b_7962_6172);
    let unified = [
        "examples",
        "examples/lang",
        "examples/unified",
        "lib/lang",
        "lib/lang/unified/groups",
    ];
    let as_written: fn(&Path) -> PathBuf = Path::to_path_buf;
    for (front_end, dirs, form) in [
        (
            check_unified as fn(&str),
            &["examples"][..],
            old_text::legacy_form as fn(&Path) -> PathBuf,
        ),
        (check_lang, &["examples/lang", "lib/lang"], as_written),
        (check_unified, &unified, as_written),
    ] {
        let seeds = sources(dirs, form);
        for _ in 0..2000 {
            let seed = &seeds[below(&mut rng, seeds.len())];
            let src = mutate(&mut rng, seed);
            assert!(
                !std::panic::catch_unwind(|| front_end(&src)).is_err(),
                "front end panicked on:\n{src}"
            );
        }
    }
}

fn findings(source: &str, tree: &ast::Protocol) -> (Vec<&'static str>, String) {
    let errors: Vec<_> = (analyzer::analyze(tree).into_iter())
        .filter(|d| d.severity == span::Severity::Error)
        .collect();
    let codes = errors.iter().map(|d| d.code).collect();
    let shown: Vec<_> = (errors.iter())
        .map(|d| {
            let at = source.get(d.span.start..d.span.end).unwrap_or_default();
            format!("{} `{}`", d.code, at.lines().next().unwrap_or_default())
        })
        .collect();
    let shown = match shown.is_empty() {
        true => "accepted".to_string(),
        false => shown.join("; "),
    };
    (codes, shown)
}

/// What the legacy parser read of the mutated texts that this test gave it before #525, and of the
/// next ones of the same seed.
#[test]
fn write_the_answer_to_an_escaped_character_of_two_bytes() {
    for value in ["b\"\\é\"", "\"\\é\""] {
        let src = format!("test \"t\" {{ assert {value} == {value}; }}");
        let found = std::panic::catch_unwind(|| {
            let loaded = preview::check("root.mb", |_| Some(src.clone()));
            let errors = loaded.checked.err().unwrap_or_default();
            let spans = errors.iter().map(|d| (d.code, d.span.start, d.span.end));
            let spans: Vec<_> = spans.collect();
            let is_whole = |&(_, start, end): &(_, usize, usize)| src.get(start..end).is_some();
            format!(
                "{spans:?}, whole characters: {}",
                spans.iter().all(is_whole)
            )
        });
        println!("escaped {value}: {:?}", found.map_err(|_| "PANIC"));
    }
}

#[test]
fn write_the_mutated_protocols() {
    on_main_stack(record_the_mutated_protocols);
}

fn record_the_mutated_protocols() {
    use milkybar_proto::manifest::sha256_hex;
    use std::collections::{BTreeMap, BTreeSet};
    const END: &str = "\n%%%%\n";
    let mut rng = SplitMix64(0x6d69_6c6b_7962_6172);
    let seeds = sources(&["examples"], old_text::legacy_form);
    let mut kept: BTreeMap<&str, usize> = BTreeMap::new();
    let mut codes = BTreeSet::new();
    let (mut read, mut refused, mut unified) = (0, 0, 0);
    let (mut texts, mut trees_text) = (String::new(), String::new());
    for n in 0..60_000 {
        if n == 2000 {
            println!(
                "before #525: {read} of 2000 texts read, {refused} with errors, {unified} programs"
            );
            println!("before #525: {} codes: {codes:?}", codes.len());
        }
        let seed = &seeds[below(&mut rng, seeds.len())];
        let src = mutate(&mut rng, seed);
        let Ok(parsed) = std::panic::catch_unwind(|| parser::parse_str(&src)) else {
            let unified = std::panic::catch_unwind(|| program(&src).is_some());
            println!("text {n} stops the legacy lexer; the unified frontend: {unified:?}");
            continue;
        };
        let Ok(tree) = parsed else {
            continue;
        };
        if n < 2000 {
            read += 1;
            unified += usize::from(program(&src).is_some());
            codes.extend(analyzer::analyze(&tree).iter().map(|d| d.code));
        }
        let (mut found, name) = findings(&src, &tree);
        if n < 2000 {
            refused += usize::from(!found.is_empty());
        }
        if src.len() > 3000 || src.contains("%%%%") || src.contains("\n== ") {
            continue;
        }
        if found.is_empty() {
            found.push("accepted");
        }
        if found
            .iter()
            .all(|code| kept.get(code).is_some_and(|&n| n >= 2))
        {
            continue;
        }
        for code in found.into_iter().collect::<BTreeSet<_>>() {
            *kept.entry(code).or_default() += 1;
        }
        let sha256 = sha256_hex(src.as_bytes());
        texts += &format!("{src}{END}");
        trees_text += &format!("== {name} {sha256}\n{}\n", trees::write(&tree));
    }
    println!("kept: {} codes: {kept:?}", kept.len());
    let records = PathBuf::from(std::env::var_os("RECORDS").expect("RECORDS"));
    std::fs::write(records.join("mutated_sources.txt"), texts).unwrap();
    std::fs::write(records.join("mutated.txt"), trees_text).unwrap();
}

fn too_deep(src: &str) {
    let loaded = preview::check("root.mb", |path| {
        (path == "root.mb").then(|| src.to_string())
    });
    let diags = loaded.checked.expect_err("a source that nests too deeply");
    assert_eq!(diags.len(), 1, "{diags:?}");
    let message = &diags[0].message;
    assert!(message.contains("nesting exceeds"), "{message}");
}

#[test]
fn nesting_bombs_are_diagnosed() {
    on_main_stack(nesting_bombs);
}

fn nesting_bombs() {
    let n = 100_000;
    let protocol =
        |e: &str| format!("protocol P {{ group G = Ristretto255; role A {{ let x = {e}; }} }}");
    for src in [
        protocol(&format!("{}G{}", "(".repeat(n), ")".repeat(n))),
        protocol(&vec!["G"; n].join("+")),
        protocol(&format!("{}G", "-".repeat(n))),
    ] {
        too_deep(&src);
    }
    let lang = |body: &str| format!("fn f(a: [u8; 1]) -> u8 {{ {body} }}");
    for src in [
        lang(&format!("return {}1u8{};", "(".repeat(n), ")".repeat(n))),
        lang(&format!("return {};", vec!["1u8"; n].join("+"))),
        lang(&format!("return {}1u8;", "!".repeat(n))),
        lang(&format!("return a{};", "[0]".repeat(n))),
        lang(&format!("return 1u8{};", " as u8".repeat(n))),
        lang(&format!(
            "{}return 1u8;{}",
            "if true { ".repeat(n),
            "}".repeat(n)
        )),
        lang(&format!(
            "if true {{}}{} return 1u8;",
            " else if true {}".repeat(n)
        )),
        lang(&format!(
            "{}return 1u8;{}",
            "for i in 0..1 { ".repeat(n),
            "}".repeat(n)
        )),
        lang(&format!("{}return 1u8;{}", "{ ".repeat(n), "}".repeat(n))),
        lang(&format!(
            "let y: {}u8{} = 0; return 1u8;",
            "[".repeat(n),
            "; 1]".repeat(n)
        )),
    ] {
        too_deep(&src);
        let diags = milkybar_lang::compile(&src).unwrap_err();
        assert_eq!(diags.len(), 1, "{diags:?}");
        assert!(
            diags[0].message.contains("nesting exceeds"),
            "{}",
            diags[0].message
        );
    }
}

fn run_lang(body: &str, expected: u64) {
    let src = format!("fn f(x: u64) -> u64 {{ {body} }}");
    let program = milkybar_lang::compile(&src).unwrap_or_else(|d| panic!("{d:?}"));
    let args = vec![Value::Int(U256::from_u64(1))];
    let interpreted = call_function(&program, "f", args, &InterpOptions::default());
    assert!(matches!(interpreted, Ok(Value::Int(v)) if v == U256::from_u64(expected)));
    let profile = Profile::researcher(10_000_000);
    let lowered = milkybar_lower::lower_program(&program, "f", &profile).expect("lowers");
    let executed = lowered
        .artifact
        .execute(lowered.entry, &[VmU256::from_u64(1)], &profile);
    assert!(
        matches!(executed, Ok(VmOutcome::Success { ref output, .. }) if *output == VmU256::from_u64(expected).to_be_bytes()),
        "{executed:?}"
    );
}

#[test]
fn trees_at_the_depth_limit_pass_later_stages() {
    on_main_stack(at_the_limit);
}

fn at_the_limit() {
    let n = milkybar_lang::parser::MAX_DEPTH - 4;
    run_lang(
        &format!("return {}x{};", "(".repeat(n), " + 1u64)".repeat(n)),
        1 + n as u64,
    );
    run_lang(&format!("return {};", vec!["x"; n].join(" + ")), n as u64);
    let ifs = n / 2 - 1;
    run_lang(
        &format!(
            "{}return x;{} return 0u64;",
            "if x == 1u64 { ".repeat(ifs),
            " }".repeat(ifs)
        ),
        1,
    );

    let n = milkybar_source::scan::MAX_DEPTH - 4;
    for e in [
        format!("{}s * G{}", "(".repeat(n), " + G)".repeat(n)),
        vec!["s * G"; n].join(" + "),
    ] {
        let src = format!(
            "protocol P {{ group G = Ristretto255; role A {{ secret s = random(Scalar); let x = {e}; }} }}"
        );
        let program = program(&src).expect("a program");
        let input = &program.plan().expect("a plan").engine_input;
        milkybar_core::analyzer::analyze(input);
        milkybar_host::oracle::run(input, &RunOptions::default(), &mut OsRng).expect("runs");
    }
}
