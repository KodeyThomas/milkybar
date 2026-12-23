use std::env;
use std::path::PathBuf;
use std::process;

use milkybar_record::{RecordOptions, default_master_seed, parse_seed_arg, record};

fn usage() -> ! {
    eprintln!(
        "usage: milkybar-record --root <dir> --source <rel-path> --out <certificate> --engine-binary <path> --commit <40-hex> [--goal-index N] [--budget N] [--seed <0x64-hex>] [--unified]"
    );
    process::exit(2);
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut root = PathBuf::from(".");
    let mut source: Option<String> = None;
    let mut out: Option<PathBuf> = None;
    let mut engine_binary: Option<PathBuf> = None;
    let mut commit: Option<String> = None;
    let mut goal_index = 0usize;
    let mut budget = 20000usize;
    let mut master = default_master_seed();
    let mut unified = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--root" => {
                let Some(v) = it.next() else { usage() };
                root = PathBuf::from(v);
            }
            "--source" => {
                let Some(v) = it.next() else { usage() };
                source = Some(v.clone());
            }
            "--out" => {
                let Some(v) = it.next() else { usage() };
                out = Some(PathBuf::from(v));
            }
            "--engine-binary" => {
                let Some(v) = it.next() else { usage() };
                engine_binary = Some(PathBuf::from(v));
            }
            "--commit" => {
                let Some(v) = it.next() else { usage() };
                commit = Some(v.clone());
            }
            "--goal-index" => {
                let Some(v) = it.next() else { usage() };
                goal_index = match v.parse::<usize>() {
                    Ok(n) => n,
                    Err(_) => usage(),
                };
            }
            "--budget" => {
                let Some(v) = it.next() else { usage() };
                budget = match v.parse::<usize>() {
                    Ok(n) if n > 0 => n,
                    _ => usage(),
                };
            }
            "--seed" => {
                let Some(v) = it.next() else { usage() };
                master = match parse_seed_arg(v) {
                    Ok(seed) => seed,
                    Err(e) => {
                        eprintln!("error: {e}");
                        process::exit(2);
                    }
                };
            }
            "--unified" => unified = true,
            _ => usage(),
        }
    }
    let Some(source) = source else { usage() };
    let Some(out) = out else { usage() };
    let Some(engine_binary) = engine_binary else {
        usage()
    };
    let Some(commit) = commit else { usage() };

    let options = RecordOptions {
        root,
        source_rel: source,
        unified,
        goal_index,
        budget,
        master,
        engine_binary,
        source_commit: commit,
        out,
    };
    match record(&options) {
        Ok(output) => {
            println!(
                "recorded {} goal `{}` at {} ({} slot(s), {} configuration(s), exhaustive={})",
                output.source_sha256,
                output.goal_text,
                options.out.display(),
                output.slots,
                output.configs,
                output.exhaustive
            );
            println!("digest {}", output.certificate_digest);
        }
        Err(e) => {
            eprintln!("refused: {e}");
            process::exit(1);
        }
    }
}
