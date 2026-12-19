//! `milkybar vm-run <file.mb> --profile P [--gas N] [--isa 1|2] [--tamper VAR]... [--drop VAR]...
//! [--seed HEX] [--unchecked] [--trace]`: `milkybar run` on the lowered roles, one session on the VM
//! through `milkybar-host`, printing the same lines so the two can be diffed. `milkybar run` runs
//! [`session`] under the default profile.

use std::fs;
use std::process;

use milkybar_core::ast::Protocol;
use milkybar_core::runtime::{Fault, OsRng};
use milkybar_core::span::{Diagnostic, Severity};
use milkybar_host::{FaultNetwork, Host, RngDraws, Unknown};
use milkybar_record::{Sha256CtrDrbg, parse_seed_arg};
use milkybar_vm::Profile;
use rand_core::RngCore;

fn fail(message: &str, code: i32) -> ! {
    eprintln!("error: {message}");
    process::exit(code);
}

fn usage(message: &str) -> ! {
    crate::flags::usage("vm-run", message)
}

fn number(flag: &str, raw: &str) -> u64 {
    raw.parse()
        .unwrap_or_else(|_| usage(&format!("{flag} needs a non-negative integer, got `{raw}`")))
}

/// The `--tamper VAR` and `--drop VAR` faults of `run` and `vm-run`, in command-line order.
pub(crate) fn faults(args: &crate::flags::Args) -> Vec<Fault> {
    args.flags()
        .filter_map(|(flag, var)| match flag {
            "--tamper" => Some(Fault::Tamper(var?.to_string())),
            "--drop" => Some(Fault::Drop(var?.to_string())),
            _ => None,
        })
        .collect()
}

pub fn vm_run_main(args: &crate::flags::Args) {
    let path = &args.operands[0];
    let name = args.value("--profile");
    let gas = args.value("--gas").map(|raw| number("--gas", raw));
    let isa = args
        .value("--isa")
        .map_or(Ok(crate::isa::DEFAULT), |v| crate::isa::parse(Some(v)));
    let isa = isa.unwrap_or_else(|e| usage(e));
    // The DRBG `run` and `attack` use, so `run --seed` with the same seed draws the same values.
    let seed = args.value("--seed").map(|raw| {
        Sha256CtrDrbg::new(parse_seed_arg(raw).unwrap_or_else(|e| usage(&format!("--seed: {e}"))))
    });
    let (faults, unchecked, trace) = (faults(args), args.has("--unchecked"), args.has("--trace"));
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
    let mut rng: Box<dyn RngCore> = match seed {
        Some(drbg) => Box::new(drbg),
        None => Box::new(OsRng),
    };
    // As `run`: a trap exits 1, running out of gas 3.
    if let Err(u) = session(path, &source, &proto, profile, faults, rng.as_mut(), trace) {
        process::exit(if u.exhausted { 3 } else { 1 });
    }
}

/// Lower `proto` and run one session on the VM, printing `milkybar run`'s report. A trap or
/// exhaustion is printed, at the protocol code its line maps to, and returned; any other failure
/// exits.
pub(crate) fn session(
    path: &str,
    source: &str,
    proto: &Protocol,
    profile: Profile,
    faults: Vec<Fault>,
    rng: &mut dyn RngCore,
    trace: bool,
) -> Result<(), Unknown> {
    let g = milkybar_proto::generate(proto).unwrap_or_else(|d| {
        eprint!("{}", crate::diag::render(&d, path, source));
        process::exit(1);
    });
    let artifacts = milkybar_proto::artifact::lower(&g, &profile)
        .unwrap_or_else(|e| fail(&format!("lowering failed: {e}"), 1));
    let host = Host::new(&g, &artifacts, profile);
    let mut net = FaultNetwork {
        messages: &g.messages,
        group: g.backend.profile.group,
        faults,
    };
    let run = host.run(&mut RngDraws(rng), &mut net).inspect_err(|u| {
        match u.line.and_then(|line| g.span_at(line)) {
            Some(span) => {
                let d = Diagnostic::error(milkybar_core::codes::VM_STOPPED, u.to_string(), span);
                eprint!("{}", crate::diag::render(&d, path, source));
            }
            None => eprintln!("{u}"),
        }
    })?;
    let out = milkybar_host::report::host_output(&host, proto, source, &run, trace)
        .unwrap_or_else(|e| fail(&e, 1));
    print!("{}", out.stdout);
    if trace {
        if crate::tty::stderr_is_tty() {
            let steps: Vec<_> = run
                .steps
                .iter()
                .map(|s| (s.symbol.as_str(), s.gas()))
                .collect();
            for bar in crate::tty::gas_bars(&steps, None) {
                eprintln!("  {bar}");
            }
        } else {
            for step in &run.steps {
                eprintln!("  gas {:>12} {}", step.gas(), step.symbol);
            }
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
    Ok(())
}
