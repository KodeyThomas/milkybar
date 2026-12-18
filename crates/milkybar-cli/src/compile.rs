//! `milkybar compile <file.mb> --profile P --out DIR`: generate the implementation-language program
//! for every role of a protocol (`crates/milkybar-proto`), lower each entry to a verified artifact
//! and write the protocol manifest. `--emit-source-only` stops after the type-checked source.

use std::fs;
use std::path::Path;
use std::process;

use milkybar_vm::Profile;

use crate::exec::{sidecar_json, sidecar_path};

const USAGE: &str = "usage: milkybar compile <file.mb> (--profile <default|researcher> [--gas N] | --emit-source-only) --out DIR";

fn fail(message: &str, code: i32) -> ! {
    eprintln!("error: {message}");
    eprintln!("{USAGE}");
    process::exit(code);
}

fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    let dir = path.parent().expect("output paths have a directory");
    if let Err(e) = fs::create_dir_all(dir).and_then(|()| fs::write(path, bytes)) {
        fail(&format!("failed to write {}: {e}", path.display()), 1);
    }
}

fn profile(name: Option<&str>, gas: Option<u64>) -> Profile {
    let profile = match (name, gas) {
        (Some("default"), None) => Profile::default_profile(),
        (Some("researcher"), Some(gas)) => Profile::researcher(gas),
        (Some("researcher"), None) => fail("`--profile researcher` needs --gas N", 2),
        (Some("default"), Some(_)) => fail("`--profile default` takes no --gas", 2),
        (Some(other), _) => fail(&format!("unknown profile '{other}'"), 2),
        (None, _) => fail("--profile is required unless --emit-source-only", 2),
    };
    profile
        .validate()
        .unwrap_or_else(|e| fail(&format!("invalid profile: {e}"), 2));
    profile
}

pub fn compile_main(args: &[String]) {
    let Some(path) = args.get(2) else {
        fail("missing protocol file", 2)
    };
    let (mut source_only, mut out, mut name, mut gas) = (false, None, None, None);
    let mut it = args[3..].iter();
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .unwrap_or_else(|| fail(&format!("{flag} needs a value"), 2))
        };
        match flag.as_str() {
            "--emit-source-only" => source_only = true,
            "--out" => out = Some(value()),
            "--profile" => name = Some(value().as_str()),
            "--gas" => {
                let raw = value();
                gas = Some(raw.parse::<u64>().unwrap_or_else(|_| {
                    fail(
                        &format!("--gas needs a non-negative integer, got `{raw}`"),
                        2,
                    )
                }));
            }
            other => fail(&format!("unknown flag '{other}'"), 2),
        }
    }
    let Some(out) = out.map(Path::new) else {
        fail("missing --out DIR", 2)
    };
    let profile = match (source_only, name) {
        (true, None) if gas.is_none() => None,
        (true, _) => fail("--emit-source-only takes no --profile or --gas", 2),
        (false, name) => Some(profile(name, gas)),
    };
    let source = fs::read_to_string(path)
        .unwrap_or_else(|e| fail(&format!("failed to read {path}: {e}"), 1));
    let proto = milkybar_core::parser::parse_str(&source).unwrap_or_else(|diags| {
        diags
            .iter()
            .for_each(|d| eprint!("{}", d.render(path, &source)));
        process::exit(1);
    });
    let g = milkybar_proto::generate(&proto).unwrap_or_else(|d| {
        eprint!("{}", d.render(path, &source));
        process::exit(1);
    });
    let program = g.program();
    if let Err(diags) = milkybar_lang::compile(&program) {
        // A generator bug, never a protocol property: refuse rather than write unchecked source.
        fail(
            &format!("generated source does not type-check: {}", diags[0].message),
            1,
        );
    }
    let program_path = out.join(format!("{}.mb", g.protocol));
    write(&program_path, &program);
    println!("protocol {}: wrote {}", g.protocol, program_path.display());

    let Some(profile) = profile else {
        for role in &g.roles {
            let entries: Vec<&str> = role.entries.iter().map(|e| e.symbol.as_str()).collect();
            println!(
                "  role {}: state {} bytes; {}",
                role.name,
                role.state_len,
                entries.join(", ")
            );
        }
        if let Some(v) = &g.global_verify {
            println!("  {}", v.symbol);
        }
        return;
    };
    let artifacts = milkybar_proto::artifact::lower(&g, &profile)
        .unwrap_or_else(|e| fail(&format!("lowering failed: {e}"), 1));
    let source_path = program_path.display().to_string();
    let emit = |role: Option<&str>, symbol: &str| {
        let lowered = artifacts.get(symbol).expect("every entry is lowered");
        let file = out.join(milkybar_proto::manifest::artifact_path(role, symbol));
        write(&file, &lowered.bytes);
        let sidecar = sidecar_path(&file.display().to_string());
        write(
            Path::new(&sidecar),
            sidecar_json(lowered, &program, &source_path),
        );
    };
    for role in &g.roles {
        for e in &role.entries {
            emit(Some(&role.name), &e.symbol);
        }
        let largest = role
            .entries
            .iter()
            .map(|e| e.inbox_len.max(e.outbox_len))
            .max()
            .unwrap_or(0);
        println!(
            "  role {}: state {} bytes, largest message block {largest} bytes, {} artifact(s) in {}/",
            role.name,
            role.state_len,
            role.entries.len(),
            out.join(&role.name).display()
        );
    }
    if let Some(v) = &g.global_verify {
        emit(None, &v.symbol);
        println!("  {}: 1 artifact", v.symbol);
    }
    let manifest = out.join(format!("{}.manifest.json", g.protocol));
    write(
        &manifest,
        milkybar_proto::manifest::to_json(&g, &artifacts, &profile, &source),
    );
    println!("  manifest {}", manifest.display());
}
