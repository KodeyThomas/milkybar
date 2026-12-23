#[path = "common/old_text.rs"]
mod old_text;

use std::path::{Path, PathBuf};

use milkybar_core::runtime::OsRng;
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

fn check_protocol(src: &str) {
    if let Ok(proto) = milkybar_core::parser::parse_str(src) {
        milkybar_core::analyzer::analyze(&proto);
    }
}

fn check_lang(src: &str) {
    let _ = milkybar_lang::compile(src);
}

fn check_unified(src: &str) {
    let loaded = preview::check("root.mb", |path| match path {
        "root.mb" => Some(src.to_string()),
        _ => module::std_file(path),
    });
    if let Ok(checked) = loaded.checked {
        secrecy::check(&checked.audited());
        let _ = Program::new("root.mb", loaded.sources, checked);
    }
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
            check_protocol as fn(&str),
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
        let diags = milkybar_core::parser::parse_str(&src).unwrap_err();
        too_deep(&src);
        assert!(
            diags[0].message.contains("nesting exceeds"),
            "{}",
            diags[0].message
        );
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

    let n = milkybar_core::parser::MAX_DEPTH - 4;
    for e in [
        format!("{}s * G{}", "(".repeat(n), " + G)".repeat(n)),
        vec!["s * G"; n].join(" + "),
    ] {
        let src = format!(
            "protocol P {{ group G = Ristretto255; role A {{ secret s = random(Scalar); let x = {e}; }} }}"
        );
        let proto = milkybar_core::parser::parse_str(&src).expect("parses");
        milkybar_core::analyzer::analyze(&proto);
        milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut OsRng).expect("runs");
    }
}
