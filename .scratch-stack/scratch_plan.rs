//! Prints what the plan of a protocol gives the engine.
use milkybar_lang::{ir, module, preview};
use milkybar_proto::plan::Program;

/// The functions of the lowered program that come from the root file, and the names of all.
fn print_lowered(root: &str, program: &Program, lowered: &ir::Program) {
    for function in &lowered.funcs {
        println!("lowered {}", function.name);
        if program.sources().file(function.span.start).1 == root {
            println!("{function:?}");
        }
    }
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
            if let Some(plan) = program.plan() {
                println!("{:#?}", plan.engine_input);
                println!("{:#?}", plan.unrepresented);
                println!("{:#?} {:#?}", plan.leaks, plan.warnings);
            }
            if std::env::var_os("ENGINE_ONLY").is_some() {
                return;
            }
            match program.direct() {
                Ok(direct) => {
                    if let Some(direct) = direct {
                        print_lowered(&root, &program, direct.program());
                    }
                }
                Err(errors) => println!("not lowered: {errors:#?}"),
            }
            match program.events() {
                Ok(events) => {
                    if let Some(events) = events {
                        print_lowered(&root, &program, events.program());
                    }
                }
                Err(errors) => println!("no handlers: {errors:#?}"),
            }
        }
    }
}
