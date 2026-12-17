use std::env;
use std::fs;
use std::process;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!(
            "Usage: milkybar <lex|parse|check> <file.mb>\n       milkybar attack <file.mb> [--budget N]\n       milkybar run <file.mb> [--tamper VAR]... [--drop VAR]... [--unchecked] [--trace]"
        );
        process::exit(1);
    }

    let cmd = args[1].as_str();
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
