//! Prints what the plan of a protocol gives the engine.
use milkybar_lang::{module, preview};
use milkybar_proto::plan::Program;

/// The length and a hash of `text`, with the only set in it in order.
fn digest(text: &str) -> (usize, u64) {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    let mut parts = text.split("operator_calls: {");
    parts.next().hash(&mut hasher);
    for part in parts {
        let (set, rest) = part.split_once("encodings").expect("the next field");
        let mut calls: Vec<&str> = set.split("Span").collect();
        calls.iter_mut().for_each(|c| *c = c.trim_end_matches([',', ' ', '}']));
        calls.sort_unstable();
        (calls, rest).hash(&mut hasher);
    }
    (text.len(), hasher.finish())
}

fn main() {
    let root = std::env::args().nth(1).expect("a path");
    let read = |path: &str| {
        let own = std::fs::read_to_string(path).ok();
        own.or_else(|| module::std_file(path))
    };
    let loaded = preview::check(&root, read);
    let checked = match loaded.checked {
        Ok(checked) => checked,
        Err(errors) => return println!("refused: {errors:#?}"),
    };
    match Program::with_leaks(&root, loaded.sources, checked) {
        Err(rejected) => println!("rejected: {:#?}", rejected.diagnostics),
        Ok(program) => {
            println!("{program}");
            match program.direct() {
                Ok(direct) => println!("lowered: {:?}", direct.map(|direct| digest(&format!("{direct:?}")))),
                Err(errors) => println!("not lowered: {errors:#?}"),
            }
            match program.events() {
                Ok(events) => println!("handlers: {}", events.is_some()),
                Err(errors) => println!("no handlers: {errors:#?}"),
            }
            let Some(plan) = program.plan() else {
                return println!("no protocol");
            };
            println!("{:#?}", plan.engine_input);
            println!("{:#?}", plan.unrepresented);
            println!("{:#?} {:#?}", plan.leaks, plan.warnings);
        }
    }
}
