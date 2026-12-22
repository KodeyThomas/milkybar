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

#[derive(Clone, Copy)]
pub(crate) enum CheckPolicy {
    Refuse(&'static str),
    ErrorsOnly,
    Skip,
}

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
    if let Err(u) = session(
        path,
        source,
        proto,
        profile,
        faults(args),
        rng,
        Show {
            trace: args.has("--trace"),
            full_values: args.has("--full-values"),
        },
    ) {
        process::exit(if u.exhausted { 3 } else { 1 });
    }
}

pub(crate) fn run_main(path: &str, args: &crate::flags::Args) {
    let usage = |m: &str| -> ! { crate::flags::usage("run", m) };
    let seed = args.value("--seed").map(|v| {
        parse_seed_arg(v).unwrap_or_else(|_| usage("--seed needs 0x plus 64 lowercase hex digits"))
    });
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

/// Prints the gas of each entry of a session, and their sum, to stderr.
pub(crate) fn print_gas(steps: &[(&str, u64)]) {
    if crate::tty::stderr_is_tty() {
        for bar in crate::tty::gas_bars(steps, None) {
            eprintln!("  {bar}");
        }
    } else {
        for (symbol, gas) in steps {
            eprintln!("  gas {gas:>12} {symbol}");
        }
    }
    let total: u64 = steps.iter().map(|(_, gas)| gas).sum();
    eprintln!("  gas {total:>12} total");
}

#[derive(Clone, Copy)]
pub(crate) struct Show {
    pub trace: bool,
    pub full_values: bool,
}

pub(crate) fn session(
    path: &str,
    source: &str,
    proto: &Protocol,
    profile: Profile,
    faults: Vec<Fault>,
    rng: &mut dyn RngCore,
    show: Show,
) -> Result<(), Unknown> {
    let Show { trace, full_values } = show;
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
        match u.generated_line().and_then(|line| g.span_at(line)) {
            Some(span) => {
                let d = Diagnostic::error(milkybar_core::codes::VM_STOPPED, u.to_string(), span);
                eprint!("{}", crate::diag::render(&d, path, source));
            }
            None => eprintln!("{u}"),
        }
    })?;
    let out = milkybar_host::report::host_output(&host, proto, source, &run, trace)
        .unwrap_or_else(|e| fail(&e, 1));
    if crate::tty::stdout_is_tty() {
        print!("{}", crate::run_view::render(&out.stdout, full_values));
    } else {
        print!("{}", out.stdout);
    }
    if trace {
        let steps: Vec<_> = run
            .steps
            .iter()
            .map(|s| (s.symbol.as_str(), s.gas()))
            .collect();
        print_gas(&steps);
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
