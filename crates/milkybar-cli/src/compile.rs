//! `milkybar compile <file.mb> --profile P --out DIR`: generate the implementation-language program
//! for every role of a protocol (`crates/milkybar-proto`), lower each role to one verified artifact
//! holding its entries and write the protocol manifest. `--emit-source-only` stops after the
//! type-checked source. Roles lower for `vm-isa-2` on gas schedule 2, and the manifest records
//! the ISA.

use std::fs;
use std::path::Path;
use std::process;

use milkybar_lower::LoweredSet;

use crate::exec::{sidecar_json, sidecar_path};
use crate::vm_run::{CheckPolicy, fail, load_protocol, named_profile};

fn usage(message: &str) -> ! {
    crate::flags::usage("compile", message)
}

fn write(path: &Path, bytes: impl AsRef<[u8]>) {
    let dir = path.parent().expect("output paths have a directory");
    if let Err(e) = fs::create_dir_all(dir).and_then(|()| fs::write(path, bytes)) {
        fail(&format!("failed to write {}: {e}", path.display()), 1);
    }
}

pub fn compile_main(args: &crate::flags::Args) {
    let path = &args.operands[0];
    let (source_only, name, gas) = (
        args.has("--emit-source-only"),
        args.value("--profile"),
        args.value("--gas"),
    );
    let Some(out) = args.value("--out").map(Path::new) else {
        usage("missing --out DIR")
    };
    let profile = match (source_only, name, gas) {
        (true, None, None) => None,
        (true, _, _) => usage("--emit-source-only takes no --profile or --gas"),
        (false, name, gas) => Some(named_profile(
            "compile",
            name,
            gas,
            Some("--profile is required unless --emit-source-only"),
        )),
    };
    // As `milkybar run`: a protocol with static errors is never compiled.
    let (source, proto) = load_protocol(path, CheckPolicy::Refuse("compile"));
    let g = milkybar_proto::generate(&proto).unwrap_or_else(|d| {
        eprint!("{}", crate::diag::render(&d, path, &source));
        process::exit(1);
    });
    // A generator bug, never a protocol property: refuse rather than write unchecked source.
    let prepared = milkybar_proto::artifact::prepare(&g).unwrap_or_else(|e| fail(&e, 1));
    // WS14 M5: a secret reaching a sink in the generated program or its libraries is refused,
    // except at a known library gap (WS14 M8, `milkybar_proto::gaps`), which is a warning.
    for d in milkybar_lang::secrecy::check(prepared.program())
        .iter()
        .filter(|d| d.severity == milkybar_lang::Severity::Error)
    {
        if !milkybar_proto::gaps::known_gap(&g, d) {
            fail(
                &format!("generated source fails the secrecy check: {}", d.message),
                1,
            );
        }
        eprintln!("warning: known library secrecy gap: {}", d.message);
    }
    let program_path = out.join(format!("{}.mb", g.protocol));
    write(&program_path, prepared.source());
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
    let artifacts = prepared
        .lower(&profile)
        .unwrap_or_else(|e| fail(&format!("lowering failed: {e}"), 1));
    let source_path = program_path.display().to_string();
    // A root that imports `lib/lang` modules; their spans have line 0 in the sidecars.
    let sources = &artifacts.sources;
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
                sources,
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
