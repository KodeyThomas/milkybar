use std::env;
use std::process;

use rand_core::RngCore;

mod attack_header;
mod attack_json;
mod attack_view;
mod chart;
mod confirm_vm;
mod ct;
mod debug;
mod debug_trace;
mod diag;
mod engine;
mod exec;
mod flags;
mod fmt;
mod fuzz;
mod json;
mod lower;
mod lsp;
mod options;
mod pipe;
mod root;
mod run_view;
mod scan;
mod style;
mod timing;
mod tty;
mod unified;

fn main() {
    pipe::exit_quietly_when_closed();
    let argv: Vec<String> = env::args().collect();
    let (cmd, args) = flags::parse_cli(&argv);
    match cmd {
        "debug" => debug::main(&args),
        "explain" => diag::explain_main(&args.operands[0]),
        "fmt" => fmt::main(&args),
        "fuzz" => fuzz::fuzz_main(&args),
        "lower" => lower::lower_main(&args),
        "lsp" => lsp::main(),
        "scan" => unified::scan(&args),
        _ => unified::main(cmd, &args),
    }
}

fn exit_with(diags: &[milkybar_core::span::Diagnostic], path: &str, source: &str) -> ! {
    for d in diags {
        eprint!("{}", diag::render(d, path, source));
    }
    process::exit(1);
}

pub(crate) fn resolve_seed(seed: Option<[u8; 32]>) -> [u8; 32] {
    let seed = seed.unwrap_or_else(|| {
        let mut seed = [0u8; 32];
        milkybar_core::runtime::OsRng.fill_bytes(&mut seed);
        seed
    });
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    eprintln!("seed: 0x{hex}");
    seed
}
