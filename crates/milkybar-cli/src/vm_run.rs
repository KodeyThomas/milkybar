//! `milkybar vm-run <file.mb> --profile P [--gas N] [--tamper VAR]... [--drop VAR]...
//! [--seed HEX] [--unchecked] [--trace]`: `milkybar run` on the lowered roles, one session on the VM
//! through `milkybar-host`, printing the same lines so the two can be diffed. `milkybar run` runs
//! [`session`] under the default profile unless `--profile` is given.

use std::fs;
use std::process;

use milkybar_core::ast::Protocol;
use milkybar_core::drbg::{Sha256CtrDrbg, parse_seed_arg};
use milkybar_core::runtime::{Fault, OsRng};
use milkybar_core::span::{Diagnostic, Severity};
use milkybar_host::{FaultNetwork, Host, RngDraws, Unknown};
use milkybar_vm::Profile;
use rand_core::RngCore;

pub(crate) fn fail(message: &str, code: i32) -> ! {
    eprintln!("error: {message}");
    process::exit(code);
}

/// Build and validate a named VM profile (`default` or `researcher`) from `--profile`/`--gas`.
pub(crate) fn named_profile(
    cmd: &str,
    name: Option<&str>,
    gas: Option<&str>,
    missing_msg: Option<&str>,
) -> Profile {
    let usage = |m: &str| -> ! { crate::flags::usage(cmd, m) };
    let gas = gas.map(|raw| {
        raw.parse::<u64>()
            .unwrap_or_else(|_| usage(&format!("--gas needs a non-negative integer, got `{raw}`")))
    });
    let selected = match (name, missing_msg) {
        (Some(n), _) => n,
        (None, None) => "default",
        (None, Some(msg)) => usage(msg),
    };
    let profile = match (selected, gas) {
        ("default", None) => Profile::default_profile(),
        ("researcher", Some(gas)) => Profile::researcher(gas),
        ("researcher", None) => usage("`--profile researcher` needs --gas N"),
        ("default", Some(_)) => usage("`--profile default` takes no --gas"),
        (other, _) => usage(&format!("unknown profile '{other}'")),
    };
    profile
        .validate()
        .unwrap_or_else(|e| usage(&format!("invalid profile: {e}")));
    profile
}

/// How [`load_protocol`] handles static analysis diagnostics.
#[derive(Clone, Copy)]
pub(crate) enum CheckPolicy {
    /// Run analysis, print all diagnostics, and refuse with an action line if any error exists.
    Refuse(&'static str),
    /// Run analysis and exit 1 printing only error diagnostics if any error exists.
    ErrorsOnly,
    /// Skip static analysis (`--unchecked`).
    Skip,
}

/// Read, parse, and optionally analyze `path`. Exits 1 on any read, parse, or policy-rejected
/// static error.
pub(crate) fn load_protocol(path: &str, check: CheckPolicy) -> (String, Protocol) {
    let source = fs::read_to_string(path)
        .unwrap_or_else(|e| fail(&format!("failed to read {path}: {e}"), 1));
    let exit_diags = |diags: &[Diagnostic]| -> ! {
        diags
            .iter()
            .for_each(|d| eprint!("{}", crate::diag::render(d, path, &source)));
        process::exit(1);
    };
    let proto = milkybar_core::parser::parse_str(&source).unwrap_or_else(|d| exit_diags(&d));
    match check {
        CheckPolicy::Skip => {}
        CheckPolicy::ErrorsOnly => {
            let errors: Vec<_> = milkybar_core::analyzer::analyze(&proto)
                .into_iter()
                .filter(|d| d.severity == Severity::Error)
                .collect();
            if !errors.is_empty() {
                exit_diags(&errors);
            }
        }
        CheckPolicy::Refuse(action) => {
            let diags = milkybar_core::analyzer::analyze(&proto);
            diags
                .iter()
                .for_each(|d| eprint!("{}", crate::diag::render(d, path, &source)));
            let errors = diags
                .iter()
                .filter(|d| d.severity == Severity::Error)
                .count();
            if errors > 0 {
                let hint = if action == "run" {
                    " (use --unchecked to override)"
                } else {
                    ""
                };
                eprintln!("\nrefusing to {action}: {errors} static error(s){hint}");
                process::exit(1);
            }
        }
    }
    (source, proto)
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

fn check_policy(args: &crate::flags::Args) -> CheckPolicy {
    if args.has("--unchecked") {
        CheckPolicy::Skip
    } else {
        CheckPolicy::Refuse("run")
    }
}

fn run_loaded(
    path: &str,
    source: &str,
    proto: &Protocol,
    args: &crate::flags::Args,
    profile: Profile,
    rng: &mut dyn RngCore,
) {
    // As `run`: a trap exits 1, running out of gas 3.
    if let Err(u) = session(
        path,
        source,
        proto,
        profile,
        faults(args),
        rng,
        args.has("--trace"),
    ) {
        process::exit(if u.exhausted { 3 } else { 1 });
    }
}

/// `milkybar run <file.mb> [--profile P] [--gas N] [--tamper VAR]... [--drop VAR]...
/// [--seed HEX] [--unchecked] [--trace]`: runs one session on the VM (defaulting to `default`)
/// and prints the seed to stderr so any run can be reproduced.
pub(crate) fn run_main(path: &str, args: &crate::flags::Args) {
    let usage = |m: &str| -> ! { crate::flags::usage("run", m) };
    let seed = args.value("--seed").map(|v| {
        parse_seed_arg(v).unwrap_or_else(|_| usage("--seed needs 0x plus 64 lowercase hex digits"))
    });
    // Hidden: the AST runtime is a test oracle only (`milkybar-oracle`, WS18 M5).
    if args.value("--engine").is_some_and(|e| e != "vm") {
        usage("--engine needs `vm`");
    }
    let profile = named_profile("run", args.value("--profile"), args.value("--gas"), None);
    let (source, proto) = load_protocol(path, check_policy(args));
    let mut rng = Sha256CtrDrbg::new(crate::resolve_seed(seed));
    run_loaded(path, &source, &proto, args, profile, &mut rng);
}

pub fn vm_run_main(args: &crate::flags::Args) {
    let path = &args.operands[0];
    let profile = named_profile(
        "vm-run",
        args.value("--profile"),
        args.value("--gas"),
        Some("--profile is required"),
    );
    // The DRBG `run` and `attack` use, so `run --seed` with the same seed draws the same values.
    let seed = args.value("--seed").map(|raw| {
        Sha256CtrDrbg::new(
            parse_seed_arg(raw)
                .unwrap_or_else(|e| crate::flags::usage("vm-run", &format!("--seed: {e}"))),
        )
    });
    let (source, proto) = load_protocol(path, check_policy(args));
    let mut rng: Box<dyn RngCore> = match seed {
        Some(drbg) => Box::new(drbg),
        None => Box::new(OsRng),
    };
    run_loaded(path, &source, &proto, args, profile, rng.as_mut());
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
