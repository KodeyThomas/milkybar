//! `milkybar vm-run <file.mb> --profile P [--gas N] [--isa 1|2] [--tamper VAR]... [--drop VAR]...
//! [--seed S] [--unchecked] [--trace]`: `milkybar run` on the lowered roles, one session on the VM
//! through `milkybar-host`, printing the same lines so the two can be diffed.

use std::fs;
use std::process;

use milkybar_core::runtime::{Fault, OsRng};
use milkybar_core::span::Severity;
use milkybar_host::{FaultNetwork, Host, RngDraws, SplitMix64};
use milkybar_record::{Sha256CtrDrbg, parse_seed_arg};
use milkybar_vm::Profile;
use rand_core::RngCore;

const USAGE: &str = "usage: milkybar vm-run <file.mb> --profile <default|researcher> [--gas N] [--isa 1|2] [--tamper VAR]... [--drop VAR]... [--seed HEX|N] [--unchecked] [--trace]";

fn fail(message: &str, code: i32) -> ! {
    eprintln!("error: {message}");
    process::exit(code);
}

fn usage(message: &str) -> ! {
    eprintln!("error: {message}\n{USAGE}");
    process::exit(2);
}

fn number(flag: &str, raw: &str) -> u64 {
    raw.parse()
        .unwrap_or_else(|_| usage(&format!("{flag} needs a non-negative integer, got `{raw}`")))
}

/// `0x` plus 64 hex digits seeds the DRBG `run` and `attack` use, so `run --seed` with the same
/// seed draws the same values; a decimal number seeds `SplitMix64`, as it always has.
fn seeded(raw: &str) -> Box<dyn RngCore> {
    if raw.starts_with("0x") {
        let seed = parse_seed_arg(raw).unwrap_or_else(|e| usage(&format!("--seed: {e}")));
        Box::new(Sha256CtrDrbg::new(seed))
    } else {
        Box::new(SplitMix64(number("--seed", raw)))
    }
}

pub fn vm_run_main(args: &[String]) {
    let Some(path) = args.get(2) else {
        usage("missing protocol file")
    };
    let (mut name, mut gas, mut seed, mut isa) = (None, None, None, crate::isa::DEFAULT);
    let (mut faults, mut unchecked, mut trace) = (Vec::new(), false, false);
    let mut it = args[3..].iter();
    while let Some(flag) = it.next() {
        let mut value = || {
            it.next()
                .unwrap_or_else(|| usage(&format!("{flag} needs a value")))
        };
        match flag.as_str() {
            "--profile" => name = Some(value().as_str()),
            "--gas" => gas = Some(number(flag, value())),
            "--isa" => isa = crate::isa::parse(Some(value())).unwrap_or_else(|e| usage(e)),
            "--seed" => seed = Some(seeded(value())),
            "--tamper" => faults.push(Fault::Tamper(value().clone())),
            "--drop" => faults.push(Fault::Drop(value().clone())),
            "--unchecked" => unchecked = true,
            "--trace" => trace = true,
            other => usage(&format!("unknown flag '{other}'")),
        }
    }
    let profile = match (name, gas) {
        (Some("default"), None) => Profile::default_profile(),
        (Some("researcher"), Some(gas)) => Profile::researcher(gas),
        (Some("researcher"), None) => usage("`--profile researcher` needs --gas N"),
        (Some("default"), Some(_)) => usage("`--profile default` takes no --gas"),
        (Some(other), _) => usage(&format!("unknown profile '{other}'")),
        (None, _) => usage("--profile is required"),
    };
    let profile = crate::isa::apply(profile, isa);
    if let Err(e) = profile.validate() {
        usage(&format!("invalid profile: {e}"));
    }
    let source = fs::read_to_string(path)
        .unwrap_or_else(|e| fail(&format!("failed to read {path}: {e}"), 1));
    let exit = |diags: &[milkybar_core::span::Diagnostic]| -> ! {
        diags
            .iter()
            .for_each(|d| eprint!("{}", crate::diag::render(d, path, &source)));
        process::exit(1);
    };
    let proto = milkybar_core::parser::parse_str(&source).unwrap_or_else(|d| exit(&d));
    if !unchecked {
        let diags = milkybar_core::analyzer::analyze(&proto);
        diags
            .iter()
            .for_each(|d| eprint!("{}", crate::diag::render(d, path, &source)));
        let errors = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count();
        if errors > 0 {
            fail(
                &format!("refusing to run: {errors} static error(s) (use --unchecked to override)"),
                1,
            );
        }
    }
    let g = milkybar_proto::generate(&proto).unwrap_or_else(|d| exit(&[d]));
    let artifacts = milkybar_proto::artifact::lower(&g, &profile)
        .unwrap_or_else(|e| fail(&format!("lowering failed: {e}"), 1));
    let host = Host::new(&g, &artifacts, profile);
    let mut net = FaultNetwork {
        messages: &g.messages,
        group: g.backend.profile.group,
        faults,
    };
    let mut rng = seed.unwrap_or_else(|| Box::new(OsRng));
    let run = host
        .run(&mut RngDraws(rng.as_mut()), &mut net)
        .unwrap_or_else(|u| {
            eprintln!("{u}");
            process::exit(3);
        });
    let out = milkybar_host::report::host_output(&host, &proto, &source, &run, trace)
        .unwrap_or_else(|e| fail(&e, 1));
    print!("{}", out.stdout);
    if trace {
        for step in &run.steps {
            eprintln!("  gas {:>12} {}", step.gas(), step.symbol);
        }
        eprintln!("  gas {:>12} total", run.gas());
    }
    if out.failed > 0 {
        eprintln!("{} assertion(s) failed", out.failed);
        process::exit(1);
    }
    if !out.ok {
        fail("a role stopped before the end of the session", 1);
    }
}
