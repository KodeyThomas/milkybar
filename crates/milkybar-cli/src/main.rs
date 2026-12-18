use std::env;
use std::fs;
use std::process;

mod lower;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "Usage: milkybar <lex|parse|check> <file.mb>\n       milkybar attack <file.mb> [--budget N]\n       milkybar run <file.mb> [--tamper VAR]... [--drop VAR]... [--unchecked] [--trace]\n       milkybar lang <check|run|ir> <file.mb> [--fuel N] [--mem N] [--depth N]\n{}",
            lower::usage()
        );
        process::exit(1);
    }

    let cmd = args[1].as_str();
    if cmd == "lower" {
        lower::lower_main(&args);
        return;
    }

    // `milkybar lang <check|run|ir> <file.mb>` drives the VM-independent
    // implementation-tier front end in `milkybar-lang`. It shares no code with
    // the protocol pipeline below, so it dispatches before the file is read.
    if cmd == "lang" {
        let Some(action) = args.get(2) else {
            eprintln!("error: usage: milkybar lang <check|run|ir> <file.mb>");
            process::exit(2);
        };
        let Some(path) = args.get(3) else {
            eprintln!("error: usage: milkybar lang <check|run|ir> <file.mb>");
            process::exit(2);
        };
        let source = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("error: failed to read {path}: {err}");
                process::exit(1);
            }
        };
        let mut options = milkybar_lang::InterpOptions::default();
        let mut rest = args[4..].iter();
        while let Some(flag) = rest.next() {
            if !matches!(flag.as_str(), "--fuel" | "--mem" | "--depth") {
                eprintln!(
                    "error: unknown `lang` option '{flag}' (expected --fuel, --mem, or --depth)"
                );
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
        lang_cmd(action, path, &source, &options);
        return;
    }

    let path = &args[2];
    let source = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to read {path}: {err}");
            process::exit(1);
        }
    };

    match cmd {
        "lex" => match milkybar_core::lexer::lex(&source) {
            Ok(tokens) => {
                for tok in tokens {
                    let (line, col) = tok.span.line_col(&source);
                    println!("{line:>3}:{col:<3} {:?}", tok.kind);
                }
            }
            Err(diags) => {
                for d in diags {
                    eprint!("{}", d.render(path, &source));
                }
                process::exit(1);
            }
        },
        "parse" => match milkybar_core::parser::parse_str(&source) {
            Ok(ast) => println!("{ast:#?}"),
            Err(diags) => {
                for d in diags {
                    eprint!("{}", d.render(path, &source));
                }
                process::exit(1);
            }
        },
        "check" => match milkybar_core::parser::parse_str(&source) {
            Ok(ast) => {
                let diags = milkybar_core::analyzer::analyze(&ast);
                if diags.is_empty() {
                    println!("ok: `{}` passes static analysis", ast.name.name);
                } else {
                    let mut errors = 0usize;
                    let mut warnings = 0usize;
                    for d in &diags {
                        eprint!("{}", d.render(path, &source));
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
            Err(diags) => {
                for d in diags {
                    eprint!("{}", d.render(path, &source));
                }
                process::exit(1);
            }
        },
        "run" => run_cmd(path, &source, &args[3..]),
        "attack" => attack_cmd(path, &source, &args[3..]),
        other => {
            eprintln!("error: unknown command '{other}'");
            process::exit(1);
        }
    }
}

fn run_cmd(path: &str, source: &str, flags: &[String]) {
    use milkybar_core::runtime::{Fault, RunOptions};

    let mut options = RunOptions::default();
    let mut unchecked = false;
    let mut trace = false;
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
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
            other => {
                eprintln!("error: unknown flag '{other}'");
                process::exit(2);
            }
        }
    }

    let ast = match milkybar_core::parser::parse_str(source) {
        Ok(ast) => ast,
        Err(diags) => {
            for d in diags {
                eprint!("{}", d.render(path, source));
            }
            process::exit(1);
        }
    };

    if !unchecked {
        let diags = milkybar_core::analyzer::analyze(&ast);
        let mut errors = 0;
        for d in &diags {
            eprint!("{}", d.render(path, source));
            if d.severity == milkybar_core::span::Severity::Error {
                errors += 1;
            }
        }
        if errors > 0 {
            eprintln!("\nrefusing to run: {errors} static error(s) (use --unchecked to override)");
            process::exit(1);
        }
    }

    let report =
        match milkybar_core::runtime::run(&ast, &options, &mut milkybar_core::runtime::OsRng) {
            Ok(r) => r,
            Err(d) => {
                eprint!("{}", d.render(path, source));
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

    let mut options = AttackOptions::default();
    let mut it = flags.iter();
    while let Some(flag) = it.next() {
        match (
            flag.as_str(),
            it.next().and_then(|v| v.parse::<usize>().ok()),
        ) {
            ("--budget", Some(n)) if n > 0 => options.budget = n,
            _ => {
                eprintln!("error: usage: milkybar attack <file.mb> [--budget N]");
                process::exit(2);
            }
        }
    }

    let ast = match milkybar_core::parser::parse_str(source) {
        Ok(ast) => ast,
        Err(diags) => {
            for d in diags {
                eprint!("{}", d.render(path, source));
            }
            process::exit(1);
        }
    };

    let static_errors = milkybar_core::analyzer::analyze(&ast)
        .iter()
        .filter(|d| d.severity == milkybar_core::span::Severity::Error)
        .count();

    let report =
        match milkybar_core::attack::attack(&ast, &options, &mut milkybar_core::runtime::OsRng) {
            Ok(r) => r,
            Err(d) => {
                eprint!("{}", d.render(path, source));
                process::exit(2);
            }
        };

    println!("protocol {}", ast.name.name);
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
            } => {
                println!("  line {line}: {}  ATTACK\n      {summary}", r.goal);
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
    if report.has_attack() {
        process::exit(1);
    }
}

/// `milkybar lang <check|run|ir> <file.mb>`: the VM-independent implementation-tier
/// front end (`crates/milkybar-lang`). `check` type-checks, `ir` prints the typed
/// IR, `run` executes the `test` blocks under the reference interpreter. No
/// bytecode is produced; that milestone is gated on the machine-model comparison.
fn lang_cmd(action: &str, path: &str, source: &str, options: &milkybar_lang::InterpOptions) {
    let program = match milkybar_lang::compile(source) {
        Ok(p) => p,
        Err(diags) => {
            for d in &diags {
                eprint!("{}", d.render(path, source));
            }
            eprintln!("\n{} error(s)", diags.len());
            process::exit(1);
        }
    };

    match action {
        "check" => {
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
                let line = match t.outcome.span() {
                    Some(span) => span.line_col(source).0,
                    None => 0,
                };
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
