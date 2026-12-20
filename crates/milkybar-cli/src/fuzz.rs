//! `milkybar fuzz <file.mb> --role R [--profile P] [--gas N] [--iterations N]
//! [--seed HEX] [--replay SCRIPT] [--unchecked]`: the implementation-level attacker of
//! `milkybar-fuzz` on one role.

use std::fs;
use std::process;

use milkybar_fuzz::script::Script;
use milkybar_fuzz::{Config, Fuzzer};

use crate::vm_run::{CheckPolicy, fail, load_protocol, named_profile};

/// The CLI's exit codes: 1 usage or parse error, 2 a finding, 3 the protocol cannot be fuzzed.
const ERROR: i32 = 1;
const FINDINGS: i32 = 2;
const CANNOT_FUZZ: i32 = 3;

fn usage(message: &str) -> ! {
    crate::flags::usage("fuzz", message)
}

pub fn fuzz_main(args: &crate::flags::Args) {
    let path = &args.operands[0];
    let role = args.value("--role").map(str::to_string);
    let replay = args.value("--replay");
    let unchecked = args.has("--unchecked");
    let profile = named_profile("fuzz", args.value("--profile"), args.value("--gas"), None);
    let seed = args.value("--seed").map(|value| {
        u64::from_str_radix(value.trim_start_matches("0x"), 16)
            .unwrap_or_else(|_| usage(&format!("bad --seed `{value}`")))
    });
    let iterations = args.value("--iterations").map_or(500, |value| {
        value
            .parse::<u64>()
            .unwrap_or_else(|_| usage(&format!("bad --iterations `{value}`"))) as usize
    });
    if replay.is_some() && role.is_some() {
        usage("--replay takes its role from the script");
    }
    if replay.is_none() && role.is_none() {
        usage("--role is required");
    }
    let script = replay.map(|p| {
        let text = fs::read_to_string(p).unwrap_or_else(|e| fail(&format!("{p}: {e}"), ERROR));
        Script::parse(&text).unwrap_or_else(|e| fail(&e, ERROR))
    });
    let (role, seed) = match (&script, role) {
        (Some(s), None) => (s.role.clone(), s.seed),
        (None, Some(role)) => (role, seed.unwrap_or(0)),
        _ => unreachable!("checked --role / --replay conflict above"),
    };
    let check = if unchecked {
        CheckPolicy::Skip
    } else {
        CheckPolicy::ErrorsOnly
    };
    let (source, proto) = load_protocol(path, check);
    let g = milkybar_proto::generate(&proto).unwrap_or_else(|d| {
        eprint!("{}", crate::diag::render(&d, path, &source));
        process::exit(ERROR);
    });
    let artifacts = milkybar_proto::artifact::lower(&g, &profile)
        .unwrap_or_else(|e| fail(&format!("lowering failed: {e}"), CANNOT_FUZZ));
    if !g.roles.iter().any(|r| r.name == role) {
        usage(&format!("no role `{role}` in {}", g.protocol));
    }
    let config = Config::new(&role, seed);
    let f = Fuzzer::new(&proto, &g, &artifacts, profile, config)
        .unwrap_or_else(|e| fail(&format!("cannot fuzz: {e}"), CANNOT_FUZZ));
    if let Some(script) = script {
        let case = script.case(&f).unwrap_or_else(|e| fail(&e, ERROR));
        let t = f.trial(&case);
        let says = |a: bool| if a { "accepts" } else { "rejects" };
        println!("replay: role {role} {} on the VM", says(t.accepted));
        println!(
            "  reference runtime: {}",
            t.reference.map_or("no verdict", |a| says(a))
        );
        if let Some((line, gas)) = t.rejection {
            println!("  verify rejects at generated line {line} with {gas} gas");
        }
        match t.verdict {
            Some(v) => {
                println!("  {}: {}", v.class.name(), v.summary);
                process::exit(FINDINGS);
            }
            None => println!("  no finding"),
        }
        return;
    }
    let targets: Vec<String> = f
        .targets
        .iter()
        .map(|&m| format!("{} ({})", f.label(m), g.messages[m].ty.name()))
        .collect();
    println!(
        "fuzz {} role {role} seed {seed:#x}: {}",
        g.protocol,
        targets.join(", ")
    );
    let report = f.fuzz(iterations);
    println!(
        "  {} cases, {} accepted, {} finding(s)",
        report.cases,
        report.accepted,
        report.findings.len()
    );
    for (i, finding) in report.findings.iter().enumerate() {
        println!(
            "finding {}: {}: {}",
            i + 1,
            finding.class.name(),
            finding.summary
        );
        for case in &finding.cases {
            for line in Script::new(&f, case).to_string().lines() {
                println!("    {line}");
            }
        }
    }
    if !report.findings.is_empty() {
        process::exit(FINDINGS);
    }
}
