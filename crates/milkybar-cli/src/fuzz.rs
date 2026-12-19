//! `milkybar fuzz <file.mb> --role R [--profile P] [--gas N] [--isa 1|2] [--iterations N]
//! [--seed HEX] [--replay SCRIPT] [--unchecked]`: the implementation-level attacker of
//! `milkybar-fuzz` on one role.

use std::fs;
use std::process;

use milkybar_core::span::Severity;
use milkybar_fuzz::script::Script;
use milkybar_fuzz::{Config, Fuzzer};
use milkybar_vm::Profile;

/// The CLI's exit codes: 1 usage or parse error, 2 a finding, 3 the protocol cannot be fuzzed.
const ERROR: i32 = 1;
const FINDINGS: i32 = 2;
const CANNOT_FUZZ: i32 = 3;

const USAGE: &str = "usage: milkybar fuzz <file.mb> --role R [--profile <default|researcher>] [--gas N] [--isa 1|2] [--iterations N] [--seed HEX] [--replay SCRIPT] [--unchecked]";

fn fail(message: &str, code: i32) -> ! {
    eprintln!("error: {message}");
    process::exit(code);
}

fn usage(message: &str) -> ! {
    eprintln!("error: {message}\n{USAGE}");
    process::exit(ERROR);
}

pub fn fuzz_main(args: &[String]) {
    let Some(path) = args.get(2) else {
        usage("missing protocol file")
    };
    let (mut role, mut name, mut gas, mut seed) = (None, "default", None, None);
    let (mut iterations, mut replay, mut unchecked) = (500, None, false);
    let mut isa = crate::isa::DEFAULT;
    let mut it = args[3..].iter();
    while let Some(flag) = it.next() {
        if flag == "--unchecked" {
            unchecked = true;
            continue;
        }
        let value = it
            .next()
            .unwrap_or_else(|| usage(&format!("{flag} needs a value")));
        let number = |radix| {
            u64::from_str_radix(value.trim_start_matches("0x"), radix)
                .unwrap_or_else(|_| usage(&format!("bad {flag} `{value}`")))
        };
        match flag.as_str() {
            "--role" => role = Some(value.clone()),
            "--profile" => name = value,
            "--gas" => gas = Some(number(10)),
            "--isa" => isa = crate::isa::parse(Some(value)).unwrap_or_else(|e| usage(e)),
            "--seed" => seed = Some(number(16)),
            "--iterations" => iterations = number(10) as usize,
            "--replay" => replay = Some(value),
            other => usage(&format!("unknown flag '{other}'")),
        }
    }
    let profile = match (name, gas) {
        ("default", None) => Profile::default_profile(),
        ("researcher", Some(gas)) => Profile::researcher(gas),
        ("researcher", None) => usage("`--profile researcher` needs --gas N"),
        ("default", Some(_)) => usage("`--profile default` takes no --gas"),
        (other, _) => usage(&format!("unknown profile '{other}'")),
    };
    let profile = crate::isa::apply(profile, isa);
    let read =
        |p: &str| fs::read_to_string(p).unwrap_or_else(|e| fail(&format!("{p}: {e}"), ERROR));
    let script = replay.map(|p| Script::parse(&read(p)).unwrap_or_else(|e| fail(&e, ERROR)));
    let (role, seed) = match (&script, role) {
        (Some(s), None) => (s.role.clone(), s.seed),
        (None, Some(role)) => (role, seed.unwrap_or(0)),
        (Some(_), Some(_)) => usage("--replay takes its role from the script"),
        (None, None) => usage("--role is required"),
    };
    let source = read(path);
    let exit = |diags: &[milkybar_core::span::Diagnostic]| -> ! {
        diags
            .iter()
            .for_each(|d| eprint!("{}", crate::diag::render(d, path, &source)));
        process::exit(ERROR);
    };
    let proto = milkybar_core::parser::parse_str(&source).unwrap_or_else(|d| exit(&d));
    let errors: Vec<_> = milkybar_core::analyzer::analyze(&proto)
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    if !unchecked && !errors.is_empty() {
        exit(&errors);
    }
    let g = milkybar_proto::generate(&proto).unwrap_or_else(|d| exit(&[d]));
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
