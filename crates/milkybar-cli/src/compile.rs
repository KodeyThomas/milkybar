//! `milkybar compile <file.mb> --profile P --out DIR`: generate the implementation-language program
//! for every role of a protocol (`crates/milkybar-proto`), lower each role to one verified artifact
//! holding its entries and write the protocol manifest. `--emit-source-only` stops after the
//! type-checked source. `--isa 2` lowers for `vm-isa-2` on gas schedule 2, and the manifest
//! records the ISA.

use std::fs;
use std::path::Path;
use std::process;

use milkybar_core::span::Severity;
use milkybar_lower::LoweredSet;
use milkybar_vm::Profile;

use crate::exec::{sidecar_json, sidecar_path};

const USAGE: &str = "usage: milkybar compile <file.mb> (--profile <default|researcher> [--gas N] [--isa 1|2] | --emit-source-only) --out DIR";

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

fn profile(name: Option<&str>, gas: Option<u64>, isa: Option<u16>) -> Profile {
    let profile = match (name, gas) {
        (Some("default"), None) => Profile::default_profile(),
        (Some("researcher"), Some(gas)) => Profile::researcher(gas),
        (Some("researcher"), None) => fail("`--profile researcher` needs --gas N", 2),
        (Some("default"), Some(_)) => fail("`--profile default` takes no --gas", 2),
        (Some(other), _) => fail(&format!("unknown profile '{other}'"), 2),
        (None, _) => fail("--profile is required unless --emit-source-only", 2),
    };
    let profile = crate::isa::apply(profile, isa.unwrap_or(crate::isa::DEFAULT));
    profile
        .validate()
        .unwrap_or_else(|e| fail(&format!("invalid profile: {e}"), 2));
    profile
}

pub fn compile_main(args: &[String]) {
    let Some(path) = args.get(2) else {
        fail("missing protocol file", 2)
    };
    let (mut source_only, mut out, mut name, mut gas, mut isa) = (false, None, None, None, None);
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
            "--isa" => {
                isa =
                    Some(crate::isa::parse(Some(value().as_str())).unwrap_or_else(|e| fail(e, 2)));
            }
            other => fail(&format!("unknown flag '{other}'"), 2),
        }
    }
    let Some(out) = out.map(Path::new) else {
        fail("missing --out DIR", 2)
    };
    let profile = match (source_only, name) {
        (true, None) if gas.is_none() && isa.is_none() => None,
        (true, _) => fail("--emit-source-only takes no --profile, --gas or --isa", 2),
        (false, name) => Some(profile(name, gas, isa)),
    };
    let source = fs::read_to_string(path)
        .unwrap_or_else(|e| fail(&format!("failed to read {path}: {e}"), 1));
    let proto = milkybar_core::parser::parse_str(&source).unwrap_or_else(|diags| {
        diags
            .iter()
            .for_each(|d| eprint!("{}", crate::diag::render(d, path, &source)));
        process::exit(1);
    });
    // As `milkybar run`: a protocol with static errors is never compiled.
    let diags = milkybar_core::analyzer::analyze(&proto);
    diags
        .iter()
        .for_each(|d| eprint!("{}", crate::diag::render(d, path, &source)));
    let errors = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    if errors > 0 {
        eprintln!("\nrefusing to compile: {errors} static error(s)");
        process::exit(1);
    }
    let g = milkybar_proto::generate(&proto).unwrap_or_else(|d| {
        eprint!("{}", crate::diag::render(&d, path, &source));
        process::exit(1);
    });
    let program = g.program();
    let typed = milkybar_lang::compile(&program).unwrap_or_else(|diags| {
        // A generator bug, never a protocol property: refuse rather than write unchecked source.
        fail(
            &format!("generated source does not type-check: {}", diags[0].message),
            1,
        )
    });
    // WS14 M5: a secret reaching a sink in the generated program or its libraries is refused.
    if let Some(d) = milkybar_lang::secrecy::check(&typed)
        .iter()
        .find(|d| d.severity == milkybar_lang::Severity::Error)
    {
        fail(
            &format!("generated source fails the secrecy check: {}", d.message),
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
    let mut sources = milkybar_lang::SourceMap::default();
    sources.add(&source_path, &program);
    // The artifact, then one `lower exec` sidecar per entry, so each entry also runs on its own.
    let emit = |role: Option<&str>, set: &LoweredSet| {
        let file = out.join(milkybar_proto::manifest::artifact_path(&g, role));
        write(&file, &set.bytes);
        let file = file.display().to_string();
        for m in &set.entries {
            let sidecar = sidecar_path(&file, Some(&m.symbol));
            let json = sidecar_json(
                &set.artifact,
                &set.functions,
                &set.source_map,
                m,
                &sources,
                &source_path,
            );
            write(Path::new(&sidecar), json);
        }
        format!("{} bytes in {file}", set.bytes.len())
    };
    for (role, set) in g.roles.iter().zip(&artifacts.roles) {
        let largest = role
            .entries
            .iter()
            .map(|e| e.inbox_len.max(e.outbox_len))
            .max()
            .unwrap_or(0);
        let artifact = set.as_ref().map_or("no artifact".into(), |set| {
            let written = emit(Some(&role.name), set);
            format!("{} entries, {written}", set.entries.len())
        });
        println!(
            "  role {}: state {} bytes, largest message block {largest} bytes, {artifact}",
            role.name, role.state_len,
        );
    }
    if let Some(set) = &artifacts.global_verify {
        println!("  verify_global: {}", emit(None, set));
    }
    let manifest = out.join(format!("{}.manifest.json", g.protocol));
    write(
        &manifest,
        milkybar_proto::manifest::to_json(
            &g,
            &artifacts,
            &profile,
            &Path::new(path)
                .file_name()
                .map_or(path.into(), |f| f.to_string_lossy()),
            &source,
        ),
    );
    println!("  manifest {}", manifest.display());
}
