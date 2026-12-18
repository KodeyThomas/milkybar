//! `milkybar compile <file.mb> --emit-source-only --out DIR`: generate the implementation-language
//! program for every role of a protocol (`crates/milkybar-proto`) and check that it type-checks.

use std::fs;
use std::path::Path;
use std::process;

const USAGE: &str = "usage: milkybar compile <file.mb> --emit-source-only --out DIR";

fn fail(message: &str, code: i32) -> ! {
    eprintln!("error: {message}");
    eprintln!("{USAGE}");
    process::exit(code);
}

pub fn compile_main(args: &[String]) {
    let Some(path) = args.get(2) else {
        fail("missing protocol file", 2)
    };
    let (mut source_only, mut out) = (false, None);
    let mut it = args[3..].iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--emit-source-only" => source_only = true,
            "--out" => {
                out = Some(
                    it.next()
                        .unwrap_or_else(|| fail("--out needs a directory", 2)),
                )
            }
            other => fail(&format!("unknown flag '{other}'"), 2),
        }
    }
    let Some(out) = out else {
        fail("missing --out DIR", 2)
    };
    if !source_only {
        fail(
            "lowering to artifacts is not available yet; pass --emit-source-only",
            2,
        );
    }
    let source = fs::read_to_string(path)
        .unwrap_or_else(|e| fail(&format!("failed to read {path}: {e}"), 1));
    let proto = milkybar_core::parser::parse_str(&source).unwrap_or_else(|diags| {
        diags
            .iter()
            .for_each(|d| eprint!("{}", d.render(path, &source)));
        process::exit(1);
    });
    let generated = milkybar_proto::generate(&proto).unwrap_or_else(|d| {
        eprint!("{}", d.render(path, &source));
        process::exit(1);
    });
    let program = generated.program();
    if let Err(diags) = milkybar_lang::compile(&program) {
        // A generator bug, never a protocol property: refuse rather than write unchecked source.
        fail(
            &format!("generated source does not type-check: {}", diags[0].message),
            1,
        );
    }
    let file = Path::new(out).join(format!("{}.mb", generated.protocol));
    if let Err(e) = fs::create_dir_all(out).and_then(|()| fs::write(&file, &program)) {
        fail(&format!("failed to write {}: {e}", file.display()), 1);
    }
    println!("protocol {}: wrote {}", generated.protocol, file.display());
    for role in &generated.roles {
        let entries: Vec<&str> = role.entries.iter().map(|e| e.symbol.as_str()).collect();
        println!(
            "  role {}: state {} bytes; {}",
            role.name,
            role.state_len,
            entries.join(", ")
        );
    }
    if let Some(g) = &generated.global_verify {
        println!("  {}", g.symbol);
    }
}
