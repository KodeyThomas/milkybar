use std::env;
use std::fs;
use std::process;

use milkybar_record::{Sha256CtrDrbg, parse_seed_arg};
use rand_core::RngCore;

mod attack_header;
mod attack_json;
mod compile;
mod confirm_vm;
mod ct;
mod diag;
mod exec;
mod fuzz;
mod isa;
mod json;
mod lang_audit;
mod lower;
mod root;
mod vm_run;

/// Help for each subcommand: its usage line, then what it does. `lower` has its own.
const HELP: &[(&str, &str)] = &[
    ("lex", "milkybar lex <file.mb>\n  Print the tokens of a protocol."),
    ("parse", "milkybar parse <file.mb>\n  Print the syntax tree of a protocol."),
    (
        "check",
        "milkybar check <file.mb>\n  Run the static analyzer. Exits 1 on any error.",
    ),
    (
        "run",
        "milkybar run <file.mb> [--tamper VAR]... [--drop VAR]... [--unchecked] [--trace] [--seed HEX]
  Run the protocol's lowered roles on the VM, one session on concrete values, and check
  every assert. Exits 1 if one fails or a role traps, 3 if the VM runs out of gas.
  --tamper VAR   corrupt every message carrying VAR
  --drop VAR     drop every message carrying VAR
  --unchecked    run despite static errors
  --trace        print each role's bindings
  --seed HEX     0x plus 64 hex digits; the seed used is printed to stderr",
    ),
    (
        "vm-run",
        "milkybar vm-run <file.mb> --profile <default|researcher> [--gas N] [--isa 1|2] [--tamper VAR]... [--drop VAR]... [--seed N] [--unchecked] [--trace]
  `milkybar run` on the lowered roles, one session on the VM, printing the same lines.
  --isa 1|2      lower for vm-isa-N on gas schedule N (default 2)",
    ),
    (
        "attack",
        "milkybar attack <file.mb> [--budget N] [--seed HEX] [--json] [--no-confirm-vm | [--profile P] [--gas N] [--isa 1|2]]
  Search for an attack on every goal. Exits 0 if every goal HOLDS or is VACUOUS, 1 on an
  error, 2 on any ATTACK, 3 otherwise (UNKNOWN, UNSUPPORTED or no goals), and 4 when
  the VM cannot reproduce an attack. Each ATTACK is replayed on the lowered roles; a protocol
  that does not compile keeps its verdict, marked unconfirmed.
  --budget N     attacker configurations to search (default 20000)
  --seed HEX     0x plus 64 hex digits; the seed used is printed to stderr
  --json         one JSON object per goal (see crates/milkybar-cli/README.md)
  --no-confirm-vm
                 skip the VM replay (--confirm-vm, the default, is a no-op)
  --profile P    the replay's VM profile, with --gas N as for vm-run
  --isa 1|2      the replay lowers for vm-isa-N on gas schedule N (default 2)",
    ),
    (
        "explain",
        "milkybar explain <CODE>\n  Explain a diagnostic code, such as M0004.",
    ),
    (
        "lang",
        "milkybar lang <check|run|ir> <file.mb> [--bundle NAME] [--secrecy] [--fuel N] [--mem N] [--depth N]
       milkybar lang audit <file.mb>... [--secret FN.PARAM]...
  Type-check an implementation-language file, run its `test` blocks or print its IR.
  --bundle NAME compiles the file after the files of that lib/lang/bundles.txt bundle.
  --secrecy (check only) reports every sink a secret reaches, as warnings.
  The limits apply to `run`.
  `audit` compiles the files as one program and lists every `declassify` and every sink a
  secret reaches, one per line; --secret marks a parameter `secret`. Exits 1 on an error.",
    ),
    (
        "compile",
        "milkybar compile <file.mb> (--profile <default|researcher> [--gas N] [--isa 1|2] | --emit-source-only) --out DIR
  Generate the implementation of every role and lower each entry to a verified artifact.
  --isa 1|2      lower for vm-isa-N on gas schedule N (default 2)",
    ),
    (
        "fuzz",
        "milkybar fuzz <file.mb> --role R [--profile <default|researcher>] [--gas N] [--isa 1|2] [--iterations N] [--seed HEX] [--replay SCRIPT] [--unchecked]
  Fuzz one role's lowered implementation on the VM. Exits 1 on an error, 2 on a finding,
  3 when the protocol cannot be fuzzed.
  --isa 1|2      lower for vm-isa-N on gas schedule N (default 2)",
    ),
];

fn help(cmd: &str) -> Option<String> {
    match cmd {
        "lower" => Some(lower::usage().to_string()),
        _ => HELP
            .iter()
            .find(|(name, _)| *name == cmd)
            .map(|(_, text)| format!("Usage: {text}")),
    }
}

fn usage() -> String {
    let lines: Vec<&str> = HELP
        .iter()
        .flat_map(|(_, text)| text.lines().map(str::trim_start))
        .filter(|line| line.starts_with("milkybar "))
        .collect();
    format!(
        "Usage: {}\n{}\nRun `milkybar <command> --help` for details.",
        lines.join("\n       "),
        lower::usage().replacen("Usage:", "      ", 1)
    )
}

fn main() {
    let mut args: Vec<String> = env::args().collect();
    diag::take_color_flag(&mut args);
    let cmd = args.get(1).map_or("", String::as_str);
    if matches!(cmd, "-h" | "--help" | "help") {
        let topic = args.get(2).map_or("", String::as_str);
        println!("{}", help(topic).unwrap_or_else(usage));
        return;
    }
    if args
        .iter()
        .skip(2)
        .any(|a| matches!(a.as_str(), "-h" | "--help"))
        && let Some(text) = help(cmd)
    {
        println!("{text}");
        return;
    }
    if args.len() < 3 {
        eprintln!("{}", usage());
        process::exit(1);
    }

    if cmd == "vm-run" {
        return vm_run::vm_run_main(&args);
    }
    if cmd == "fuzz" {
        return fuzz::fuzz_main(&args);
    }
    if cmd == "compile" {
        return compile::compile_main(&args);
    }
    if cmd == "explain" {
        return diag::explain_main(&args);
    }
    if cmd == "lower" {
        lower::lower_main(&args);
        return;
    }

    if cmd == "lang" && args[2] == "audit" {
        return lang_audit::audit_main(&args[3..]);
    }
    if cmd == "lang" {
        lang_main(&args);
        return;
    }

    let path = &args[2];
    let source = read_source(path);

    match cmd {
        "lex" => match milkybar_core::lexer::lex(&source) {
            Ok(tokens) => {
                for tok in tokens {
                    let (line, col) = tok.span.line_col(&source);
                    println!("{line:>3}:{col:<3} {:?}", tok.kind);
                }
            }
            Err(diags) => exit_with(&diags, path, &source),
        },
        "parse" => println!("{:#?}", parse_or_exit(path, &source)),
        "check" => {
            let ast = parse_or_exit(path, &source);
            // Informational: never counted, never affects the exit status.
            for n in milkybar_core::analyzer::alias_notes(&ast) {
                let r = n.render(path, &source);
                eprint!("note: {}", r.strip_prefix("warning: ").unwrap_or(&r));
            }
            let diags = milkybar_core::analyzer::analyze(&ast);
            // Informational, like the alias notes: the points every run uses, as the manifest's
            // `group.generators` records them (none if the protocol does not generate).
            let points = || {
                let Ok(g) = milkybar_proto::generate(&ast) else {
                    return;
                };
                let domain = match g.backend.profile.domain() {
                    milkybar_core::group::Domain::V1 => "milkybar/generator/v1",
                    milkybar_core::group::Domain::V2 => "milkybar/generator/v2",
                };
                for p in &g.curve.generators {
                    let how = match p.index {
                        0 => "the group's standard generator".to_string(),
                        i => format!(
                            "derived under `{domain}` from index {i}, its `group` line's position"
                        ),
                    };
                    let hex: String = p.encoding.iter().map(|b| format!("{b:02x}")).collect();
                    println!("generator {} = Point({hex}) ({how})", p.name);
                }
            };
            if diags.is_empty() {
                println!("ok: `{}` passes static analysis", ast.name.name);
                points();
            } else {
                points();
                let mut errors = 0usize;
                let mut warnings = 0usize;
                for d in &diags {
                    eprint!("{}", diag::render(d, path, &source));
                    match d.severity {
                        milkybar_core::span::Severity::Error => errors += 1,
                        milkybar_core::span::Severity::Warning => warnings += 1,
                    }
                }
                eprintln!("\n{errors} error(s), {warnings} warning(s)");
                if errors > 0 {
                    process::exit(1);
                }
            }
        }
        "run" => run_cmd(path, &source, &args[3..]),
        "attack" => attack_cmd(path, &source, &args[3..]),
        other => {
            eprintln!("error: unknown command '{other}'");
            process::exit(1);
        }
    }
}

fn read_source(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| {
        eprintln!("error: failed to read {path}: {err}");
        process::exit(1);
    })
}

fn exit_with(diags: &[milkybar_core::span::Diagnostic], path: &str, source: &str) -> ! {
    for d in diags {
        eprint!("{}", diag::render(d, path, source));
    }
    process::exit(1);
}

fn parse_or_exit(path: &str, source: &str) -> milkybar_core::ast::Protocol {
    milkybar_core::parser::parse_str(source).unwrap_or_else(|d| exit_with(&d, path, source))
}

/// The RNG for `run` and `attack`: seeded by `--seed`, else from the OS. The seed
/// goes to stderr so any run can be reproduced.
fn seeded_rng(seed: Option<[u8; 32]>) -> Sha256CtrDrbg {
    let seed = seed.unwrap_or_else(|| {
        let mut seed = [0u8; 32];
        milkybar_core::runtime::OsRng.fill_bytes(&mut seed);
        seed
    });
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    eprintln!("seed: 0x{hex}");
    Sha256CtrDrbg::new(seed)
}

fn run_cmd(path: &str, source: &str, flags: &[String]) {
    use milkybar_core::runtime::{Fault, RunOptions};

    let mut options = RunOptions::default();
    let mut unchecked = false;
    let mut trace = false;
    let mut seed = None;
    let mut runtime = false;
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            // Hidden: the AST runtime, the oracle the VM run is checked against (WS18 M2).
            "--engine" => match it.next().map(String::as_str) {
                Some("vm") => runtime = false,
                Some("runtime") => runtime = true,
                _ => {
                    eprintln!("error: --engine needs `vm` or `runtime`");
                    process::exit(2);
                }
            },
            "--tamper" | "--drop" => {
                let Some(var) = it.next() else {
                    eprintln!("error: {flag} needs a variable name");
                    process::exit(2);
                };
                options.faults.push(if flag == "--tamper" {
                    Fault::Tamper(var.clone())
                } else {
                    Fault::Drop(var.clone())
                });
            }
            "--unchecked" => unchecked = true,
            "--trace" => trace = true,
            "--seed" => match it.next().map(|v| parse_seed_arg(v)) {
                Some(Ok(s)) => seed = Some(s),
                _ => {
                    eprintln!("error: --seed needs 0x plus 64 lowercase hex digits");
                    process::exit(2);
                }
            },
            other => {
                eprintln!("error: unknown flag '{other}'");
                process::exit(2);
            }
        }
    }

    let ast = parse_or_exit(path, source);

    if !unchecked {
        let diags = milkybar_core::analyzer::analyze(&ast);
        let mut errors = 0;
        for d in &diags {
            eprint!("{}", diag::render(d, path, source));
            if d.severity == milkybar_core::span::Severity::Error {
                errors += 1;
            }
        }
        if errors > 0 {
            eprintln!("\nrefusing to run: {errors} static error(s) (use --unchecked to override)");
            process::exit(1);
        }
    }

    if !runtime {
        let profile = isa::apply(milkybar_vm::Profile::default_profile(), isa::DEFAULT);
        let mut rng = seeded_rng(seed);
        let faults = options.faults;
        if let Err(u) = vm_run::session(path, source, &ast, profile, faults, &mut rng, trace) {
            process::exit(if u.exhausted { 3 } else { 1 });
        }
        return;
    }
    let report = match milkybar_core::runtime::run(&ast, &options, &mut seeded_rng(seed)) {
        Ok(r) => r,
        Err(d) => {
            eprint!("{}", diag::render(&d, path, source));
            process::exit(1);
        }
    };

    println!("protocol {}", ast.name.name);
    for m in &report.wire {
        let kind = if m.revealed { "reveal" } else { "send" };
        match &m.delivered {
            None => println!(
                "  [{}] {} -> {} {kind} {}: DROPPED",
                m.step, m.from, m.to, m.var
            ),
            Some(d) if *d != m.sent => println!(
                "  [{}] {} -> {} {kind} {}: {}  (TAMPERED, sent {})",
                m.step,
                m.from,
                m.to,
                m.var,
                d.display(),
                m.sent.display()
            ),
            Some(d) => println!(
                "  [{}] {} -> {} {kind} {}: {}",
                m.step,
                m.from,
                m.to,
                m.var,
                d.display()
            ),
        }
    }
    if trace {
        for (role, vars) in &report.roles {
            println!("  role {role}:");
            for (k, v) in vars {
                println!("    {k} = {}", v.display());
            }
        }
    }
    let mut failed = 0;
    for c in &report.checks {
        let (line, _) = c.span.line_col(source);
        println!(
            "  {} line {line}: {}",
            c.scope,
            if c.passed { "PASS" } else { "FAIL" }
        );
        if !c.passed {
            failed += 1;
        }
    }
    if failed > 0 {
        eprintln!("{failed} assertion(s) failed");
        process::exit(1);
    }
}

fn attack_cmd(path: &str, source: &str, flags: &[String]) {
    use milkybar_core::attack::{AttackOptions, Verdict};

    let usage = || -> ! {
        eprintln!(
            "error: usage: milkybar attack <file.mb> [--budget N] [--seed HEX] [--json] [--no-confirm-vm | [--profile P] [--gas N] [--isa 1|2]]"
        );
        process::exit(1);
    };
    let mut options = AttackOptions::default();
    let (mut vm, flags) = confirm_vm::ConfirmVm::from_flags(flags);
    let mut seed = None;
    let mut json = false;
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--json" => json = true,
            "--budget" => match it.next().and_then(|v| v.parse().ok()) {
                Some(n) if n > 0 => options.budget = n,
                _ => usage(),
            },
            "--seed" => match it.next().map(|v| parse_seed_arg(v)) {
                Some(Ok(s)) => seed = Some(s),
                _ => usage(),
            },
            _ => usage(),
        }
    }
    let ast = parse_or_exit(path, source);

    let errors: Vec<_> = milkybar_core::analyzer::analyze(&ast)
        .into_iter()
        .filter(|d| d.severity == milkybar_core::span::Severity::Error)
        .collect();
    let static_errors = errors.len();
    // A discipline error still compiles for analysis; an ill-formed protocol never does.
    if let Some(vm) = vm.as_mut() {
        let ill_formed: Vec<_> = errors.iter().filter(|d| !d.discipline).cloned().collect();
        vm.ill_formed(&ill_formed);
    }

    let report = match milkybar_core::attack::attack(&ast, &options, &mut seeded_rng(seed)) {
        Ok(r) => r,
        // The analyzer names the root cause of a protocol the engine cannot run.
        Err(_) if static_errors > 0 => exit_with(&errors, path, source),
        Err(d) => {
            eprint!("{}", diag::render(&d, path, source));
            process::exit(1);
        }
    };

    let header = attack_header::lines(&ast, report.sessions);
    if json {
        for h in &header {
            eprintln!("note: {h}");
        }
        if static_errors > 0 {
            eprintln!("note: the static analyzer reports {static_errors} error(s)");
        }
        for n in &report.notes {
            eprintln!("note: {n}");
        }
        for r in &report.results {
            let replay = match (&r.verdict, vm.as_mut()) {
                (Verdict::Attack { attack_trace, .. }, Some(vm)) => {
                    Some((vm.confirm(&ast, source, attack_trace), vm.isa()))
                }
                _ => None,
            };
            let line = r.span.line_col(source).0;
            println!("{}", attack_json::goal(line, r, replay.as_ref()));
        }
        if let Some(vm) = &vm {
            vm.exit_if_not_reproduced();
        }
        attack_exit(&report);
    }
    println!("protocol {}", ast.name.name);
    for h in &header {
        println!("  {h}");
    }
    if static_errors > 0 {
        println!(
            "  note: the static analyzer reports {static_errors} error(s); run `milkybar check` for details"
        );
    }
    for n in &report.notes {
        println!("  note: {n}");
    }
    for r in &report.results {
        let (line, _) = r.span.line_col(source);
        match &r.verdict {
            Verdict::Holds(m) => println!("  line {line}: {}  HOLDS\n      {m}", r.goal),
            Verdict::Attack {
                summary,
                trace,
                derivation,
                attack_trace,
            } => {
                println!("  line {line}: {}  ATTACK\n      {summary}", r.goal);
                if let Some(vm) = vm.as_mut() {
                    let replay = vm.confirm(&ast, source, attack_trace);
                    println!("      vm: {}", replay.line(vm.isa()));
                }
                for d in derivation {
                    println!("        attacker derivation: {d}");
                }
                for t in trace {
                    println!("        {t}");
                }
            }
            Verdict::Unknown(m) => println!("  line {line}: {}  UNKNOWN\n      {m}", r.goal),
            Verdict::Unsupported(m) => {
                println!("  line {line}: {}  UNSUPPORTED\n      {m}", r.goal)
            }
            Verdict::Vacuous(m) => println!("  line {line}: {}  VACUOUS\n      {m}", r.goal),
        }
    }
    if let Some(vm) = &vm {
        vm.exit_if_not_reproduced();
    }
    attack_exit(&report);
}

/// Exit 0 when every goal HOLDS or is VACUOUS, 2 on any ATTACK, else 3.
fn attack_exit(report: &milkybar_core::attack::AttackReport) -> ! {
    use milkybar_core::attack::Verdict;

    let undecided = report.results.is_empty()
        || report
            .results
            .iter()
            .any(|r| matches!(r.verdict, Verdict::Unknown(_) | Verdict::Unsupported(_)));
    process::exit(match (report.has_attack(), undecided) {
        (true, _) => 2,
        (false, true) => 3,
        (false, false) => 0,
    })
}

/// `milkybar lang <check|run|ir> <file.mb> [--bundle NAME] [--fuel N] [--mem N] [--depth N]`.
fn lang_main(args: &[String]) {
    let usage = || -> ! {
        eprintln!("error: usage: milkybar lang <check|run|ir> <file.mb>");
        process::exit(2);
    };
    let Some(action) = args.get(2) else { usage() };
    let Some(path) = args.get(3) else { usage() };
    let mut options = milkybar_lang::InterpOptions::default();
    let mut secrecy = false;
    let mut bundle = None;
    let mut rest = args[4..].iter();
    while let Some(flag) = rest.next() {
        if flag == "--secrecy" && action == "check" {
            secrecy = true;
            continue;
        }
        if flag == "--bundle" {
            bundle = Some(root::bundle_flag(rest.next()));
            continue;
        }
        if !matches!(flag.as_str(), "--fuel" | "--mem" | "--depth") {
            eprintln!("error: unknown `lang` option '{flag}' (expected --fuel, --mem, or --depth)");
            process::exit(2);
        }
        if action != "run" {
            eprintln!("error: `{flag}` only applies to `milkybar lang run`");
            process::exit(2);
        }
        let value = match rest.next().and_then(|v| v.parse::<u64>().ok()) {
            Some(v) if v > 0 => v,
            _ => {
                eprintln!("error: `{flag}` needs a positive integer value");
                process::exit(2);
            }
        };
        match flag.as_str() {
            "--fuel" => options.fuel = value,
            "--mem" => options.mem_bytes = value,
            _ => options.call_depth = value.min(u32::MAX as u64) as u32,
        }
    }
    lang_cmd(action, path, bundle.as_deref(), &options, secrecy);
}

fn lang_cmd(
    action: &str,
    path: &str,
    bundle: Option<&str>,
    options: &milkybar_lang::InterpOptions,
    secrecy: bool,
) {
    let (program, sources) = root::compile(path, bundle);

    match action {
        "check" => {
            if secrecy {
                let warnings = milkybar_lang::secrecy::check(&program);
                for w in &warnings {
                    eprintln!("{}", sources.render(w));
                }
                eprintln!("secrecy: {} warning(s) (report-only)", warnings.len());
            }
            println!(
                "ok: typed IR built ({} function(s), {} test(s))",
                program.funcs.len(),
                program.tests.len()
            );
        }
        "ir" => print!("{}", milkybar_lang::pretty_program(&program)),
        "run" => {
            let results = milkybar_lang::run_tests(&program, options);
            if results.is_empty() {
                println!("ok: no `test` blocks to run");
                return;
            }
            let mut failures = 0usize;
            for t in &results {
                let line = t
                    .outcome
                    .span()
                    .map_or("0".to_string(), |span| root::site(&sources, span).line());
                match &t.outcome {
                    milkybar_lang::Outcome::Ok {
                        fuel_used,
                        mem_used,
                    } => println!("ok: {} (fuel {fuel_used}, allocated {mem_used} B)", t.name),
                    milkybar_lang::Outcome::Reject { .. } => {
                        failures += 1;
                        println!("FAIL {} (assert failed at line {line})", t.name);
                    }
                    milkybar_lang::Outcome::Trap { kind, .. } => {
                        failures += 1;
                        println!(
                            "FAIL {} (sticky trap {} at line {line})",
                            t.name,
                            kind.name()
                        );
                    }
                    milkybar_lang::Outcome::OutOfGas { fuel_used, .. } => {
                        failures += 1;
                        println!("FAIL {} (sticky OutOfGas after fuel {fuel_used})", t.name);
                    }
                }
            }
            if failures > 0 {
                eprintln!("{failures} test(s) failed");
                process::exit(1);
            }
        }
        other => {
            eprintln!("error: unknown `lang` action '{other}' (expected check, run, or ir)");
            process::exit(2);
        }
    }
}
