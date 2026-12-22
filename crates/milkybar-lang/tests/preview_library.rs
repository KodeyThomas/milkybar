use milkybar_lang::{compile_root, module, pretty_program, preview, stdlib};

const EXAMPLES: [&str; 4] = ["keccak_f", "keccak_flat", "modmul256", "modmul256_ct"];

fn without_spans(program: &str) -> String {
    let mut parts = program.split(" /* @");
    let first = parts.next().unwrap_or_default().to_string();
    parts.fold(first, |text, part| {
        text + part.split_once(" */").expect("a span ends").1
    })
}

#[test]
fn every_module_is_the_same_program_in_both_frontends() {
    let library = stdlib::FILES.iter().map(|(name, _)| format!("std/{name}"));
    let examples = EXAMPLES.map(|name| format!("examples/lang/{name}.mb"));
    for root in library.chain(examples) {
        let source = |path: &str| {
            let file = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
            module::std_file(path).or_else(|| std::fs::read_to_string(file).ok())
        };
        let legacy = compile_root(&root, source).program;
        let legacy = legacy.unwrap_or_else(|errors| panic!("{root}: {errors:?}"));
        let unified = preview::check(&root, source).checked;
        let unified = unified.unwrap_or_else(|errors| panic!("{root}: {errors:?}"));
        assert!(
            !legacy.funcs.is_empty() && !legacy.tests.is_empty(),
            "{root}"
        );
        let [legacy, unified] =
            [&legacy, &unified.program].map(|program| without_spans(&pretty_program(program)));
        for (old, new) in legacy.lines().zip(unified.lines()) {
            assert_eq!(old, new, "{root}");
        }
        assert_eq!(legacy.lines().count(), unified.lines().count(), "{root}");
    }
}
