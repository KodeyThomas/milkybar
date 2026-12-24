//! Prints what the plan of a protocol gives the engine.
use milkybar_lang::{module, preview};
use milkybar_proto::plan::Program;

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
            let Some(plan) = program.plan() else {
                return println!("no protocol");
            };
            println!("{:#?}", plan.engine_input);
            println!("{:#?}", plan.unrepresented);
            println!("{:#?} {:#?}", plan.leaks, plan.warnings);
        }
    }
}
