use std::env;
use std::fs;
use std::process;

use milkybar_lang::wide::DEFAULT_INTEGER_BITS;
use rand_core::RngCore;

mod attack_header;
mod attack_json;
mod attack_view;
mod chart;
mod compile;
mod confirm_vm;
mod ct;
mod diag;
mod engine;
mod exec;
mod flags;
mod fmt;
mod fuzz;
mod json;
mod lang_audit;
mod lower;
mod lsp;
mod root;
mod run_view;
mod scan;
mod style;
mod timing;
mod tty;
mod unified;
mod vm_run;

fn main() {
    let argv: Vec<String> = env::args().collect();
    let (cmd, args) = flags::parse_cli(&argv);
    if cmd == "fmt" {
        fmt::main(&args);
    }
    if cmd == "lsp" {
        if !args.has("--unified") {
            flags::usage(cmd, "`lsp` is a preview command and needs --unified");
        }
        lsp::main();
    }
    if unified::requested(cmd, &args) {
        unified::main(cmd, &args);
    }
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
        return vm_run::run_main(path, &args);
    }
    if cmd == "scan" {
        scan::main(path, &args);
    }
    if cmd == "check" {
        return check_cmd(path, &args);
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
        _ => unreachable!("flags::parse knows every command"),
    }
}

fn check_cmd(path: &str, args: &flags::Args) {
    let stdin_filename = args.value("--stdin-filename");
    if stdin_filename.is_some() && path != "-" {
        flags::usage("check", "--stdin-filename can only be used with `-`");
    }
    let json = args.has("--json");
    let (display_path, source) = root::read_input(path, stdin_filename).unwrap_or_else(|msg| {
        eprintln!("error: {msg}");
        process::exit(1);
    });
    let ast = match milkybar_core::parser::parse_str(&source) {
        Ok(ast) => ast,
        Err(diags) => {
            let wrong = diag::looks_like_lang(&source);
            let target = diag::suggested_target(path, stdin_filename);
            if json {
                let mut errors = 0usize;
                let mut warnings = 0usize;
                for d in &diags {
                    println!("{}", diag::json_core_diagnostic(d, &display_path, &source));
                    match d.severity {
                        milkybar_core::span::Severity::Error => errors += 1,
                        milkybar_core::span::Severity::Warning => warnings += 1,
                    }
                }
                if wrong {
                    println!(
                        "{}",
                        diag::json_note(&diag::wrong_dialect_hint(
                            "implementation",
                            "lang check",
                            &target
                        ))
                    );
                }
                println!("{}", diag::json_summary(false, errors, warnings));
            } else if wrong && tty::stderr_is_tty() {
                eprintln!(
                    "{}",
                    diag::wrong_dialect_tty("implementation", "lang check", &target)
                );
            } else {
                for d in &diags {
                    eprint!("{}", diag::render(d, &display_path, &source));
                }
                if wrong {
                    eprintln!(
                        "hint: {}",
                        diag::wrong_dialect_hint("implementation", "lang check", &target)
                    );
                }
            }
            process::exit(1);
        }
    };
    let alias_notes = milkybar_core::analyzer::alias_notes(&ast);
    let default_group = milkybar_core::analyzer::default_group_warning(&ast);
    let diags = milkybar_core::analyzer::analyze(&ast);
    if json {
        for n in &alias_notes {
            println!("{}", diag::json_note(&n.message));
        }
        if let Some(w) = &default_group {
            println!("{}", diag::json_note(&w.message));
        }
        let mut errors = 0usize;
        let mut warnings = 0usize;
        for d in &diags {
            println!("{}", diag::json_core_diagnostic(d, &display_path, &source));
            match d.severity {
                milkybar_core::span::Severity::Error => errors += 1,
                milkybar_core::span::Severity::Warning => warnings += 1,
            }
        }
        let ok = errors == 0;
        println!("{}", diag::json_summary(ok, errors, warnings));
        if !ok {
            process::exit(1);
        }
        return;
    }
    for n in &alias_notes {
        let r = n.render(&display_path, &source);
        eprint!("note{}", r.strip_prefix("warning").unwrap_or(&r));
    }
    if let Some(w) = &default_group {
        eprint!("{}", w.render(&display_path, &source));
    }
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
                i => {
                    format!("derived under `{domain}` from index {i}, its `group` line's position")
                }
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
            eprint!("{}", diag::render(d, &display_path, &source));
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

pub(crate) fn resolve_seed(seed: Option<[u8; 32]>) -> [u8; 32] {
    let seed = seed.unwrap_or_else(|| {
        let mut seed = [0u8; 32];
        milkybar_core::runtime::OsRng.fill_bytes(&mut seed);
        seed
    });
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    eprintln!("seed: 0x{hex}");
    seed
}

fn lang_main(args: &flags::Args) {
    let action = args.operands[0].as_str();
    let topic = format!("lang {action}");
    let usage = |m: &str| -> ! { flags::usage(&topic, m) };
    let mut options = milkybar_lang::InterpOptions::default();
    let secrecy = args.has("--secrecy");
    let json = args.has("--json");
    let stdin_filename = args.value("--stdin-filename");
    let interpreter = args.has("--interpreter");
    let profile_name = args.value("--profile");
    let gas_raw = args.value("--gas");
    for (flag, value) in args.flags().filter(|(f, _)| {
        !matches!(
            *f,
            "--secrecy" | "--json" | "--stdin-filename" | "--interpreter" | "--profile" | "--gas"
        )
    }) {
        if action == "test" && !interpreter {
            usage(&format!("`{flag}` requires --interpreter"));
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
    if action == "test" {
        if interpreter && (profile_name.is_some() || gas_raw.is_some()) {
            usage("`--profile` and `--gas` cannot be used with --interpreter");
        }
        let vm_profile =
            (!interpreter).then(|| vm_run::named_profile("lang test", profile_name, gas_raw, None));
        return lang_test(&args.operands[1..], vm_profile.as_ref(), &options);
    }
    let [_, path] = &args.operands[..] else {
        unreachable!("`lang` action takes one file operand")
    };
    if action == "check" {
        if stdin_filename.is_some() && path != "-" {
            flags::usage("lang check", "--stdin-filename can only be used with `-`");
        }
        return lang_check(path, stdin_filename, secrecy, json);
    }
    lang_cmd(action, path, &options);
}

fn run_program_tests(
    program: &milkybar_lang::ir::Program,
    sources: &milkybar_lang::SourceMap,
    options: &milkybar_lang::InterpOptions,
) -> (usize, usize) {
    let results = milkybar_lang::run_tests(program, options);
    let mut passed = 0usize;
    let mut failed = 0usize;
    for t in &results {
        let line = t
            .outcome
            .span()
            .map_or("0".to_string(), |span| root::site(sources, span).line());
        match &t.outcome {
            milkybar_lang::Outcome::Ok {
                fuel_used,
                mem_used,
            } => {
                passed += 1;
                tty::pass(
                    &t.name,
                    &format!("fuel {fuel_used}, allocated {mem_used} B"),
                );
            }
            milkybar_lang::Outcome::Reject { .. } => {
                failed += 1;
                tty::fail(&t.name, &format!("assert failed at line {line}"));
            }
            milkybar_lang::Outcome::Trap { kind, .. } => {
                failed += 1;
                tty::fail(
                    &t.name,
                    &format!("sticky trap {} at line {line}", kind.name()),
                );
            }
            milkybar_lang::Outcome::OutOfGas { fuel_used, .. } => {
                failed += 1;
                tty::fail(&t.name, &format!("sticky OutOfGas after fuel {fuel_used}"));
            }
        }
    }
    (passed, failed)
}

fn run_program_tests_vm(
    program: &milkybar_lang::ir::Program,
    sources: &milkybar_lang::SourceMap,
    profile: &milkybar_vm::Profile,
) -> (usize, usize) {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let started = std::time::Instant::now();
    let drivers = milkybar_lower::lower_test_drivers(program, profile);
    timing::phase("lower", started);
    let started = std::time::Instant::now();
    for t in drivers {
        let lowered = match t.driver {
            Ok(l) => l,
            Err(errors) => {
                failed += 1;
                let msg = errors
                    .first()
                    .map_or_else(|| "unsupported".to_string(), |e| e.kind.to_string());
                tty::fail(&t.name, &format!("lowering failed: {msg}"));
                continue;
            }
        };
        match lowered.artifact.execute(lowered.entry, &[], profile) {
            Ok(milkybar_vm::Outcome::Success { gas_used, .. }) => {
                passed += 1;
                tty::pass(&t.name, &format!("gas {gas_used}"));
            }
            Ok(milkybar_vm::Outcome::Revert { output, origin, .. }) => {
                failed += 1;
                let line = lowered
                    .manifest
                    .rejection_tag_from_output(origin, &output)
                    .map_or("0".to_string(), |tag| root::site(sources, tag.span).line());
                tty::fail(&t.name, &format!("assert failed at line {line}"));
            }
            Ok(milkybar_vm::Outcome::Trap { kind, pc, .. }) => {
                failed += 1;
                let line = lowered
                    .span_at(pc)
                    .map_or("0".to_string(), |span| root::site(sources, span).line());
                tty::fail(&t.name, &format!("sticky trap {kind} at line {line}"));
            }
            Ok(milkybar_vm::Outcome::OutOfGas { gas_used, .. }) => {
                failed += 1;
                tty::fail(&t.name, &format!("OutOfGas after gas {gas_used}"));
            }
            Err(err) => {
                failed += 1;
                tty::fail(&t.name, &format!("vm error: {err:?}"));
            }
        }
    }
    timing::phase("execute", started);
    (passed, failed)
}

fn lang_test(
    paths: &[String],
    vm_profile: Option<&milkybar_vm::Profile>,
    options: &milkybar_lang::InterpOptions,
) {
    let started = std::time::Instant::now();
    let mut files_ok = 0usize;
    let mut files_failed = 0usize;
    let mut tests_passed = 0usize;
    let mut tests_failed = 0usize;
    let max_integer_bits =
        vm_profile.map_or(DEFAULT_INTEGER_BITS, milkybar_vm::Profile::max_integer_bits);
    for path in paths {
        let checking = std::time::Instant::now();
        let (program, sources) = if let Ok(pair) = root::try_compile(path, max_integer_bits) {
            pair
        } else {
            tty::file_failed(path, "compile failed");
            files_failed += 1;
            continue;
        };
        for w in &program.warnings {
            eprintln!("{}", diag::render_lang(w, &sources));
        }
        if lower::check_secrecy(&sources, &program, false).is_err() {
            tty::file_failed(path, "secrecy check failed");
            files_failed += 1;
            continue;
        }
        if program.tests.is_empty() {
            tty::file_failed(path, "no `test` blocks to run");
            files_failed += 1;
            continue;
        }
        timing::phase("check", checking);
        tty::file_header(path);
        let (passed, failed) = match vm_profile {
            Some(profile) => run_program_tests_vm(&program, &sources, profile),
            None => run_program_tests(&program, &sources, options),
        };
        tests_passed += passed;
        tests_failed += failed;
        if failed > 0 {
            files_failed += 1;
        } else {
            files_ok += 1;
        }
    }
    timing::work_counts();
    if tty::stdout_is_tty() {
        let parts = [
            (tests_passed, "passed", style::GREEN),
            (tests_failed, "failed", style::RED),
            (files_ok, "file(s) ok", style::GREEN),
            (files_failed, "file(s) failed", style::RED),
        ];
        println!("\n{}", tty::tally(&parts, started.elapsed()));
    } else {
        println!(
            "summary: {files_ok}/{} file(s) passed, {tests_passed} test(s) passed, {tests_failed} failed",
            paths.len()
        );
    }
    if files_failed > 0 {
        process::exit(1);
    }
}

fn lang_check(path: &str, stdin_filename: Option<&str>, secrecy: bool, json: bool) {
    let (_, source, loaded) = match root::load_source(path, stdin_filename, DEFAULT_INTEGER_BITS) {
        Ok(loaded) => loaded,
        Err(code) => process::exit(code),
    };
    let count = |d: &milkybar_lang::Diagnostic, errors: &mut usize, warnings: &mut usize| match d
        .severity
    {
        milkybar_lang::Severity::Error => *errors += 1,
        milkybar_lang::Severity::Warning => *warnings += 1,
    };
    match loaded.program {
        Ok(program) => {
            let secrecy_diags = milkybar_lang::secrecy::check(&program);
            if json {
                let mut errors = 0usize;
                let mut warnings = 0usize;
                for w in &loaded.warnings {
                    println!("{}", diag::json_lang_diagnostic(w, &loaded.sources));
                    count(w, &mut errors, &mut warnings);
                }
                for w in &program.warnings {
                    println!("{}", diag::json_lang_diagnostic(w, &loaded.sources));
                    count(w, &mut errors, &mut warnings);
                }
                let mut secrecy_warnings = 0usize;
                for d in &secrecy_diags {
                    println!("{}", diag::json_lang_diagnostic(d, &loaded.sources));
                    count(d, &mut errors, &mut warnings);
                    if d.severity == milkybar_lang::Severity::Warning {
                        secrecy_warnings += 1;
                    }
                }
                let ok = errors == 0 && !(secrecy && secrecy_warnings > 0);
                println!("{}", diag::json_summary(ok, errors, warnings));
                if !ok {
                    process::exit(1);
                }
                return;
            }
            for w in &loaded.warnings {
                eprint!("{}", diag::render_lang(w, &loaded.sources));
            }
            for w in &program.warnings {
                eprintln!("{}", diag::render_lang(w, &loaded.sources));
            }
            lower::enforce_secrecy(&loaded.sources, &program, secrecy);
            if secrecy {
                eprintln!("secrecy: 0 error(s), 0 warning(s)");
            }
            println!(
                "ok: typed IR built ({} function(s), {} test(s))",
                program.funcs.len(),
                program.tests.len()
            );
        }
        Err(diags) => {
            let wrong = diag::is_lang_root_parse_failure(&loaded.sources, &diags)
                && diag::looks_like_protocol(&source);
            let target = diag::suggested_target(path, stdin_filename);
            if json {
                let mut errors = 0usize;
                let mut warnings = 0usize;
                for w in &loaded.warnings {
                    println!("{}", diag::json_lang_diagnostic(w, &loaded.sources));
                    count(w, &mut errors, &mut warnings);
                }
                for d in &diags {
                    println!("{}", diag::json_lang_diagnostic(d, &loaded.sources));
                    count(d, &mut errors, &mut warnings);
                }
                if wrong {
                    println!(
                        "{}",
                        diag::json_note(&diag::wrong_dialect_hint("protocol", "check", &target))
                    );
                }
                println!("{}", diag::json_summary(false, errors, warnings));
            } else if wrong && tty::stderr_is_tty() {
                eprintln!("{}", diag::wrong_dialect_tty("protocol", "check", &target));
            } else {
                for w in &loaded.warnings {
                    eprint!("{}", diag::render_lang(w, &loaded.sources));
                }
                for d in &diags {
                    eprint!("{}", diag::render_lang(d, &loaded.sources));
                }
                eprintln!("\n{} error(s)", diags.len());
                if wrong {
                    eprintln!(
                        "hint: {}",
                        diag::wrong_dialect_hint("protocol", "check", &target)
                    );
                }
            }
            process::exit(1);
        }
    }
}

fn lang_cmd(action: &str, path: &str, options: &milkybar_lang::InterpOptions) {
    let (program, sources) = root::compile(path, DEFAULT_INTEGER_BITS);

    match action {
        "ir" => print!("{}", milkybar_lang::pretty_program(&program)),
        "run" => {
            let started = std::time::Instant::now();
            let (passed, failures) = run_program_tests(&program, &sources, options);
            if tty::stdout_is_tty() && passed + failures > 0 {
                let parts = [
                    (passed, "passed", style::GREEN),
                    (failures, "failed", style::RED),
                ];
                println!("\n{}", tty::tally(&parts, started.elapsed()));
            }
            if passed == 0 && failures == 0 {
                println!("ok: no `test` blocks to run");
                return;
            }
            if failures > 0 {
                eprintln!("{failures} test(s) failed");
                process::exit(1);
            }
        }
        _ => unreachable!("lang_main checks the action"),
    }
}
