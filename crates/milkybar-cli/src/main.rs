use std::env;
use std::fs;
use std::process;

use milkybar_record::{Sha256CtrDrbg, parse_seed_arg};
use rand_core::RngCore;

mod attack_header;
mod attack_json;
mod chart;
mod compile;
mod confirm_vm;
mod ct;
mod diag;
mod engine;
mod exec;
mod flags;
mod fuzz;
mod json;
mod lang_audit;
mod lower;
mod root;
mod tty;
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
        "milkybar vm-run <file.mb> --profile <default|researcher> [--gas N] [--tamper VAR]... [--drop VAR]... [--seed HEX] [--unchecked] [--trace]
  `milkybar run` on the lowered roles, one session on the VM, printing the same lines.
  Exits as `run` does.",
    ),
    (
        "attack",
        "milkybar attack <file.mb> [--engine ast|vm|both] [--budget N] [--seed HEX] [--json] [--no-confirm-vm | [--profile P] [--gas N]]
  Search for an attack on every goal. Exits 0 if every goal HOLDS or is VACUOUS, 1 on an
  error, 2 on any ATTACK, 3 otherwise (UNKNOWN, UNSUPPORTED or no goals), and 4 when
  the VM cannot reproduce an attack. Each ATTACK is replayed on the lowered roles; a protocol
  that does not compile keeps its verdict, marked unconfirmed.
  --budget N     attacker configurations to search (default 20000)
  --seed HEX     0x plus 64 hex digits; the seed used is printed to stderr
  --engine E     ast (the default), vm (the attack engine over the symbolic VM's entry
                 summaries, at vm-isa-2) or both (each goal's more conservative verdict; a
                 goal one engine proves and the other attacks is UNKNOWN and exits 5)
  --json         one JSON object per goal (see crates/milkybar-cli/README.md)
  --no-confirm-vm
                 skip the VM replay (--confirm-vm, the default, is a no-op)
  --profile P    the replay's VM profile, with --gas N as for vm-run",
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
  `check` fails on a secret reaching a sink; --secrecy also fails on a secrecy warning and
  prints the counts. The limits apply to `run`.
  `audit` compiles the files as one program and lists every `declassify` and every sink a
  secret reaches, one per line; --secret marks a parameter `secret`. Exits 1 on an error.",
    ),
    (
        "compile",
        "milkybar compile <file.mb> (--profile <default|researcher> [--gas N] | --emit-source-only) --out DIR
  Generate the implementation of every role and lower each entry to a verified artifact.",
    ),
    (
        "fuzz",
        "milkybar fuzz <file.mb> --role R [--profile <default|researcher>] [--gas N] [--iterations N] [--seed HEX] [--replay SCRIPT] [--unchecked]
  Fuzz one role's lowered implementation on the VM. Exits 1 on an error, 2 on a finding,
  3 when the protocol cannot be fuzzed.",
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
        "Usage: {}\n{}\n       milkybar --version\nRun `milkybar <command> --help` for details.",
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
    if cmd == "--version" {
        println!("milkybar {}", env!("CARGO_PKG_VERSION"));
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
    if args.len() < 2 {
        eprintln!("{}", usage());
        process::exit(1);
    }
    // Every usage error, an unknown command or flag among them, exits 1 before any file is read.
    let args = flags::parse(cmd, &args[2..]);
    let path = &args.operands[0];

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
        return diag::explain_main(path);
    }
    if cmd == "lower" {
        lower::lower_main(&args);
        return;
    }

    if cmd == "lang" && args.operands[0] == "audit" {
        return lang_audit::audit_main(&args);
    }
    if cmd == "lang" {
        lang_main(&args);
        return;
    }
    if cmd == "run" {
        return run_cmd(path, &args);
    }
    if cmd == "attack" {
        return attack_cmd(path, &args);
    }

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
                eprint!("note{}", r.strip_prefix("warning").unwrap_or(&r));
            }
            // WS20 part a, phase W: the silent default group warns (never counted either).
            if let Some(w) = milkybar_core::analyzer::default_group_warning(&ast) {
                eprint!("{}", w.render(path, &source));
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
        _ => unreachable!("flags::parse knows every command"),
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
    Sha256CtrDrbg::new(resolve_seed(seed))
}

/// `--seed`'s value, else one from the OS; printed to stderr either way.
fn resolve_seed(seed: Option<[u8; 32]>) -> [u8; 32] {
    let seed = seed.unwrap_or_else(|| {
        let mut seed = [0u8; 32];
        milkybar_core::runtime::OsRng.fill_bytes(&mut seed);
        seed
    });
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    eprintln!("seed: 0x{hex}");
    seed
}

fn run_cmd(path: &str, args: &flags::Args) {
    let usage = |m: &str| -> ! { flags::usage("run", m) };
    let faults = vm_run::faults(args);
    let (unchecked, trace) = (args.has("--unchecked"), args.has("--trace"));
    let seed = args.value("--seed").map(|v| {
        parse_seed_arg(v).unwrap_or_else(|_| usage("--seed needs 0x plus 64 lowercase hex digits"))
    });
    // Hidden: the AST runtime is a test oracle only (`milkybar-oracle`, WS18 M5).
    if args.value("--engine").is_some_and(|e| e != "vm") {
        usage("--engine needs `vm`");
    }
    let source = &read_source(path);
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

    let profile = milkybar_vm::Profile::default_profile();
    let mut rng = seeded_rng(seed);
    if let Err(u) = vm_run::session(path, source, &ast, profile, faults, &mut rng, trace) {
        process::exit(if u.exhausted { 3 } else { 1 });
    }
}

fn attack_cmd(path: &str, args: &flags::Args) {
    use milkybar_core::attack::{AttackOptions, Verdict};

    let usage = |m: &str| -> ! { flags::usage("attack", m) };
    let mut options = AttackOptions::default();
    let mut vm = confirm_vm::ConfirmVm::from_flags(args);
    if let Some(v) = args.value("--budget") {
        options.budget = v
            .parse()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| usage("--budget needs a positive integer"));
    }
    let seed = args.value("--seed").map(|v| {
        parse_seed_arg(v).unwrap_or_else(|_| usage("--seed needs 0x plus 64 lowercase hex digits"))
    });
    let json = args.has("--json");
    let engine = args.value("--engine").map_or(engine::Engine::Ast, |v| {
        engine::Engine::parse(v).unwrap_or_else(|| usage("--engine needs ast, vm or both"))
    });
    let source = &read_source(path);
    let ast = parse_or_exit(path, source);
    // WS20 primitives are computed by their `lib/lang` modules, so their attacks can replay. If
    // the modules do not compile, the engine falls back to ideal stand-ins, whose attacks are
    // never reported as ATTACK.
    if !ast.prims.is_empty() || !ast.psks.is_empty() {
        match milkybar_proto::schemes::LangSchemes::new() {
            Ok(s) => options.schemes = Some(std::sync::Arc::new(s)),
            Err(e) => eprintln!("warning: the lib/lang schemes do not compile ({e})"),
        }
    }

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

    let vm_profile = vm
        .as_ref()
        .map_or_else(milkybar_vm::Profile::default_profile, |vm| {
            vm.profile().clone()
        });
    // Both engines draw from the same seed.
    let seed = resolve_seed(seed);
    let rng = || Sha256CtrDrbg::new(seed);
    let searched = {
        let goals = ast.goals.len();
        let _progress = tty::Progress::start(format!(
            "searching {goals} goal(s), budget {}",
            options.budget
        ));
        match engine {
            engine::Engine::Vm => engine::vm_report(&ast, &vm_profile, &options, &mut rng()),
            _ => milkybar_core::attack::attack(&ast, &options, &mut rng()),
        }
    };
    let report = match searched {
        Ok(r) => r,
        // The analyzer names the root cause of a protocol the engine cannot run.
        Err(_) if static_errors > 0 => exit_with(&errors, path, source),
        Err(d) => {
            eprint!("{}", diag::render(&d, path, source));
            process::exit(1);
        }
    };
    // Under `both`, the VM engine runs with the same seed and each goal takes the more
    // conservative verdict.
    let (mut report, disagreements) = match engine {
        engine::Engine::Both => {
            let other = engine::vm_report(&ast, &vm_profile, &options, &mut rng());
            match other {
                Ok(other) if engine::same_goals(&report.results, &other.results) => {
                    engine::merge(report, &other)
                }
                Ok(_) => {
                    eprintln!("error: the engines report different goals");
                    process::exit(1);
                }
                Err(d) => {
                    eprint!("{}", diag::render(&d, path, source));
                    process::exit(1);
                }
            }
        }
        _ => {
            let none = report.results.iter().map(|_| None).collect();
            (report, none)
        }
    };
    let conflicts = engine::conflicts(&disagreements);

    // Each ATTACK replays once, before anything is printed: an attack through a WS20 primitive
    // stands only if its replay confirms it (part a decision 6).
    let replays: Vec<Option<(confirm_vm::Replay, u16)>> = report
        .results
        .iter()
        .map(|r| match (&r.verdict, vm.as_mut()) {
            (Verdict::Attack { attack_trace, .. }, Some(vm)) => {
                Some((vm.confirm(&ast, source, attack_trace), vm.isa()))
            }
            _ => None,
        })
        .collect();
    if report.replay_required {
        for (r, replay) in report.results.iter_mut().zip(&replays) {
            confirm_vm::require_replay(&mut r.verdict, replay.as_ref());
        }
    }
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
        for ((r, replay), d) in (report.results.iter().zip(&replays)).zip(&disagreements) {
            let line = r.span.line_col(source).0;
            let goal = attack_json::goal(line, r, replay.as_ref());
            println!("{}", attack_json::with_engine(goal, engine, d.as_ref()));
        }
        if let Some(vm) = &vm {
            vm.exit_if_not_reproduced();
        }
        engine_exit(conflicts);
        attack_exit(&report);
    }
    println!("protocol {}", ast.name.name);
    for h in &header {
        println!("  {h}");
    }
    if engine != engine::Engine::Ast {
        println!("  engine: {}", engine.name());
    }
    if static_errors > 0 {
        println!(
            "  note: the static analyzer reports {static_errors} error(s); run `milkybar check` for details"
        );
    }
    for n in &report.notes {
        println!("  note: {n}");
    }
    for ((r, replay), d) in (report.results.iter().zip(&replays)).zip(&disagreements) {
        let (line, _) = r.span.line_col(source);
        let verdict = |label| tty::verdict_line(line, &r.goal, label);
        let differ = d.as_ref().map(|d| {
            let (a, v) = (engine::kind(&d.ast), engine::kind(&d.vm));
            let what = if d.conflict { "CONFLICT" } else { "differ" };
            format!(
                "\n      engines {what}: ast {a} ({}); vm {v} ({})",
                engine::reason(&d.ast),
                engine::reason(&d.vm)
            )
        });
        let differ = differ.unwrap_or_default();
        match &r.verdict {
            Verdict::Holds(m) => println!("{}\n      {m}{differ}", verdict("HOLDS")),
            Verdict::Attack {
                summary,
                trace,
                derivation,
                attack_trace,
            } => {
                println!("{}\n      {summary}{differ}", verdict("ATTACK"));
                let tty = tty::stdout_is_tty();
                if let Some((replay, isa)) = replay {
                    println!("      vm: {}", replay.line(*isa));
                    if let (true, confirm_vm::Replay::Confirmed { steps, .. }) = (tty, replay) {
                        let steps: Vec<_> = steps.iter().map(|(s, g)| (s.as_str(), *g)).collect();
                        for bar in tty::gas_bars(&steps, None) {
                            println!("        {bar}");
                        }
                    }
                }
                for d in derivation {
                    println!("        attacker derivation: {d}");
                }
                let chart = || chart::draw(attack_trace, tty::unicode(), diag::use_color());
                let lines = if tty { chart() } else { trace.clone() };
                for t in lines {
                    println!("        {t}");
                }
            }
            Verdict::Unknown(m) => println!("{}\n      {m}{differ}", verdict("UNKNOWN")),
            Verdict::Unsupported(m) => {
                println!("{}\n      {m}{differ}", verdict("UNSUPPORTED"))
            }
            Verdict::Vacuous(m) => println!("{}\n      {m}{differ}", verdict("VACUOUS")),
        }
    }
    if let Some(vm) = &vm {
        vm.exit_if_not_reproduced();
    }
    engine_exit(conflicts);
    attack_exit(&report);
}

/// Exit with [`ENGINE_CONFLICT`] if the engines conflict on any goal.
fn engine_exit(conflicts: usize) {
    if conflicts > 0 {
        eprintln!(
            "error: the AST and VM engines conflict on {conflicts} goal(s): one proves what the other attacks"
        );
        process::exit(ENGINE_CONFLICT);
    }
}

/// `milkybar attack --engine both`: a goal one engine proves and the other attacks.
const ENGINE_CONFLICT: i32 = 5;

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

/// `milkybar lang <check|run|ir> <file.mb> [--secrecy] [--bundle NAME] [--fuel N] [--mem N] [--depth N]`.
fn lang_main(args: &flags::Args) {
    let usage = |m: &str| -> ! { flags::usage("lang", m) };
    let [action, path] = &args.operands[..] else {
        unreachable!("`lang` takes two operands")
    };
    if !matches!(action.as_str(), "check" | "run" | "ir") {
        usage(&format!(
            "unknown `lang` action '{action}' (expected check, run, or ir)"
        ));
    }
    let mut options = milkybar_lang::InterpOptions::default();
    let secrecy = args.has("--secrecy");
    if secrecy && action != "check" {
        usage("`--secrecy` only applies to `milkybar lang check`");
    }
    let bundle = args.value("--bundle").map(str::to_string);
    for (flag, value) in args
        .flags()
        .filter(|(f, _)| !matches!(*f, "--secrecy" | "--bundle"))
    {
        if action != "run" {
            usage(&format!("`{flag}` only applies to `milkybar lang run`"));
        }
        let value = match value.and_then(|v| v.parse::<u64>().ok()) {
            Some(v) if v > 0 => v,
            _ => usage(&format!("`{flag}` needs a positive integer value")),
        };
        match flag {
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
            for w in &program.warnings {
                eprintln!("{}", sources.render(w));
            }
            lower::enforce_secrecy(&sources, &program, secrecy);
            if secrecy {
                eprintln!("secrecy: 0 error(s), 0 warning(s)");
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
        _ => unreachable!("lang_main checks the action"),
    }
}
