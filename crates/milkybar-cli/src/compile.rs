use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

use milkybar_lower::LoweredSet;

use crate::exec::{ArtifactSidecar, line_tables_built, map_path, sidecar_json, sidecar_path};
use crate::vm_run::{CheckPolicy, fail, load_protocol, named_profile};

fn usage(message: &str) -> ! {
    crate::flags::usage("compile", message)
}

struct Planned {
    dest: PathBuf,
    bytes: Vec<u8>,
}

#[cfg(unix)]
pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = (fs::metadata(a), fs::metadata(b));
    a.and_then(|x| b.map(|y| x.dev() == y.dev() && x.ino() == y.ino()))
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub(crate) fn same_file(a: &Path, b: &Path) -> bool {
    fs::canonicalize(a).ok() == fs::canonicalize(b).ok()
}

fn check_plan(input: &Path, plan: &[Planned]) {
    for item in plan {
        let dest = &item.dest;
        if same_file(input, dest) {
            fail(
                &format!(
                    "refusing to write {dest}: it is the same file as the input {input}",
                    dest = dest.display(),
                    input = input.display()
                ),
                1,
            );
        }
        match fs::symlink_metadata(dest) {
            Ok(md) if md.is_dir() => fail(
                &format!(
                    "refusing to write {dest}: it is a directory",
                    dest = dest.display()
                ),
                1,
            ),
            Ok(_) => fail(
                &format!(
                    "refusing to overwrite existing file {dest} (input: {input})",
                    dest = dest.display(),
                    input = input.display()
                ),
                1,
            ),
            Err(_) => {}
        }
    }
}

fn timing_enabled() -> bool {
    std::env::var_os("MILKYBAR_TIMING").is_some_and(|v| v != "0")
}

fn phase(label: &str, started: Instant) {
    if timing_enabled() {
        eprintln!("timing {label} {} ms", started.elapsed().as_millis());
    }
}

pub(crate) fn staging_directory(parent: &Path, purpose: &str) -> Result<PathBuf, String> {
    fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    let mut attempt = 0;
    loop {
        let candidate = parent.join(format!(".milkybar-{purpose}-{}-{attempt}", process::id()));
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => attempt += 1,
            Err(e) => {
                return Err(format!(
                    "failed to create staging directory {}: {e}",
                    candidate.display()
                ));
            }
        }
    }
}

fn publish(out: &Path, plan: &[Planned]) {
    let stage = staging_directory(out, "compile").unwrap_or_else(|e| fail(&e, 1));
    let write = |dest: &Path, bytes: &[u8]| -> std::io::Result<()> {
        fs::File::create_new(stage.join(dest.file_name().unwrap()))?.write_all(bytes)
    };
    let mut result = Ok(());
    for item in plan {
        if let Err(e) = write(&item.dest, &item.bytes) {
            let dest = item.dest.display();
            result = Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("{dest} names two outputs on this file system")
            } else {
                format!("{dest}: {e}")
            });
            break;
        }
    }
    if result.is_ok() {
        for item in plan {
            let staged = stage.join(item.dest.file_name().unwrap());
            if let Err(e) = fs::rename(&staged, &item.dest) {
                result = Err(format!("{}: {e}", item.dest.display()));
                break;
            }
        }
    }
    let _ = fs::remove_dir_all(&stage);
    if let Err(e) = result {
        fail(&format!("failed to write output: {e}"), 1);
    }
}

struct Emitter<'a> {
    out: &'a Path,
    generated: &'a milkybar_proto::Generated,
    sources: &'a milkybar_lang::SourceMap,
    source_path: &'a str,
    legacy_sidecars: bool,
}

impl Emitter<'_> {
    fn plan(&self, set: &LoweredSet, role: Option<&str>, plan: &mut Vec<Planned>) -> String {
        let rel = milkybar_proto::manifest::artifact_path(&self.generated.protocol, role);
        let dest = self.out.join(&rel);
        plan.push(Planned {
            dest: dest.clone(),
            bytes: set.bytes.clone(),
        });
        let file = dest.display().to_string();
        let shared = if self.legacy_sidecars {
            ArtifactSidecar::inline(self.sources, &set.artifact, &set.functions, &set.source_map)
        } else {
            let (shared, map) = ArtifactSidecar::with_shared_map(
                self.sources,
                &set.artifact,
                &set.functions,
                &set.source_map,
            );
            plan.push(Planned {
                dest: map_path(&file).into(),
                bytes: map.into_bytes(),
            });
            shared
        };
        for m in &set.entries {
            plan.push(Planned {
                dest: sidecar_path(&file, Some(&m.symbol)).into(),
                bytes: sidecar_json(&shared, m, self.source_path).into_bytes(),
            });
        }
        format!("{} bytes in {file}", set.bytes.len())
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
    let legacy_sidecars = args.has("--legacy-sidecars");
    if source_only && legacy_sidecars {
        usage("--emit-source-only takes no --legacy-sidecars");
    }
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
    let started = Instant::now();
    let (source, proto) = load_protocol(path, CheckPolicy::Refuse("compile"));
    let g = milkybar_proto::generate(&proto).unwrap_or_else(|d| {
        eprint!("{}", crate::diag::render(&d, path, &source));
        process::exit(1);
    });
    phase("generate", started);
    let started = Instant::now();
    let prepared = milkybar_proto::artifact::prepare(&g).unwrap_or_else(|e| fail(&e, 1));
    phase("prepare", started);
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
    let Some(profile) = profile else {
        let plan = vec![Planned {
            bytes: prepared.source().as_bytes().to_vec(),
            dest: program_path.clone(),
        }];
        check_plan(Path::new(path), &plan);
        publish(out, &plan);
        println!("protocol {}: wrote {}", g.protocol, program_path.display());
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
    let generated_source = prepared.source().as_bytes().to_vec();
    let started = Instant::now();
    let artifacts = prepared
        .lower(&profile)
        .unwrap_or_else(|e| fail(&format!("lowering failed: {e}"), 1));
    phase("lower", started);
    let started = Instant::now();
    let source_path = program_path.display().to_string();
    let mut plan = vec![Planned {
        bytes: generated_source,
        dest: program_path.clone(),
    }];
    let emitter = Emitter {
        out,
        generated: &g,
        sources: &artifacts.sources,
        source_path: &source_path,
        legacy_sidecars,
    };
    let mut summaries: Vec<String> = Vec::new();
    for (role, set) in g.roles.iter().zip(&artifacts.roles) {
        let largest = role
            .entries
            .iter()
            .map(|e| e.inbox_len.max(e.outbox_len))
            .max()
            .unwrap_or(0);
        let artifact = set.as_ref().map_or("no artifact".into(), |set| {
            let written = emitter.plan(set, Some(&role.name), &mut plan);
            format!("{} entries, {written}", set.entries.len())
        });
        summaries.push(format!(
            "  role {}: state {} bytes, largest message block {largest} bytes, {artifact}",
            role.name, role.state_len,
        ));
    }
    if let Some(set) = &artifacts.global_verify {
        let written = emitter.plan(set, None, &mut plan);
        summaries.push(format!("  verify_global: {written}"));
    }
    let manifest_path = out.join(format!("{}.manifest.json", g.protocol));
    plan.push(Planned {
        bytes: milkybar_proto::manifest::to_json(
            &g,
            &artifacts,
            &profile,
            &Path::new(path)
                .file_name()
                .map_or(path.into(), |f| f.to_string_lossy()),
            &source,
        )
        .into_bytes(),
        dest: manifest_path.clone(),
    });
    check_plan(Path::new(path), &plan);
    publish(out, &plan);
    println!("protocol {}: wrote {}", g.protocol, program_path.display());
    for line in summaries {
        println!("{line}");
    }
    println!("  manifest {}", manifest_path.display());
    phase("emit", started);
    if timing_enabled() {
        eprintln!("count line-tables {}", line_tables_built());
        eprintln!(
            "count reachability-traversals {}",
            milkybar_lower::reachability_traversals()
        );
    }
}
