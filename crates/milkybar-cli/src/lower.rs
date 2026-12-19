//! `milkybar lower <compile|run|run-tests|exec|ct>`: lower to `vm-isa-2` (`--isa 1` for
//! `vm-isa-1`) and run on the reference VM.
//! Requires an explicit `--profile`; reports execution outcomes only, never a protocol verdict.

use std::fs;
use std::process;

use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, Type, U256};
use milkybar_lower::{
    ArgLayout, ArgSpec, CompiledTestOutcome, DifferentialVerdict, EntryShape, InterpTestOutcome,
    LowerError, LowerErrorKind, Lowered, Manifest, RejectTag, ResultLayout, run_tests_differential,
};
use milkybar_vm::outcome::TrapKind as VmTrapKind;
use milkybar_vm::{Outcome as VmOutcome, Profile};

pub fn usage() -> &'static str {
    "Usage: milkybar lower compile <file.mb> --entry NAME --profile <default|researcher|custom> [profile flags] --out ARTIFACT [--bytes-arg NAME=K]... [--bytes-result K]\n       milkybar lower run <file.mb> --entry NAME --profile <default|researcher|custom> [profile flags] [--arg VALUE]... [--bytes-arg NAME=K]... [--bytes-result K]\n       milkybar lower exec <artifact.mbvm> [--entry NAME] --profile <default|researcher|custom> [profile flags] [--arg VALUE]...\n       milkybar lower ct <file.mb> --entry NAME --profile <default|researcher|custom> [profile flags] --secret-arg NAME... [--arg NAME=VALUE]... [--samples N] [--seed N] [--bytes-arg NAME=K]...\n       milkybar lower run-tests <file.mb> --profile <default|researcher|custom> [profile flags] [--fuel N] [--interp-mem N] [--interp-depth N]\n       profile flags: --gas N (researcher, custom); --mem N, --stack N, --depth N, --allow-over-hard-cap (custom); --isa 1|2 (any profile: vm-isa-N and gas schedule N, default 2)"
}

pub(crate) struct Parsed {
    action: String,
    pub(crate) path: String,
    pub(crate) entry: Option<String>,
    profile: Option<String>,
    gas: Option<u64>,
    mem: Option<u64>,
    stack: Option<u64>,
    depth: Option<u64>,
    allow_over_hard_cap: bool,
    bytes_args: Vec<(String, u64)>,
    bytes_result: Option<u64>,
    pub(crate) values: Vec<String>,
    out: Option<String>,
    fuel: Option<u64>,
    interp_mem: Option<u64>,
    interp_depth: Option<u32>,
    pub(crate) secret_args: Vec<String>,
    pub(crate) samples: Option<usize>,
    pub(crate) seed: Option<u64>,
    isa: u16,
}

fn fail_usage(message: &str) -> ! {
    eprintln!("error: {message}");
    eprintln!("{}", usage());
    process::exit(2);
}

fn parse_u64(flag: &str, raw: Option<&String>) -> u64 {
    let Some(raw) = raw else {
        fail_usage(&format!("{flag} needs a value"));
    };
    match raw.parse::<u64>() {
        Ok(v) => v,
        Err(_) => fail_usage(&format!(
            "{flag} needs a non-negative integer value, got `{raw}`"
        )),
    }
}

fn parse_positive_u64(flag: &str, raw: Option<&String>) -> u64 {
    let v = parse_u64(flag, raw);
    if v == 0 {
        fail_usage(&format!("{flag} needs a positive integer value"));
    }
    v
}

fn parse_args(args: &[String]) -> Parsed {
    let Some(action) = args.get(2) else {
        fail_usage("missing `lower` action (expected compile, run, run-tests, exec, or ct)");
    };
    if matches!(action.as_str(), "--help" | "-h" | "help") {
        println!("{}", usage());
        process::exit(0);
    }
    if !matches!(
        action.as_str(),
        "compile" | "run" | "run-tests" | "exec" | "ct"
    ) {
        fail_usage(&format!(
            "unknown `lower` action '{action}' (expected compile, run, run-tests, exec, or ct)"
        ));
    }
    let Some(path) = args.get(3) else {
        if action == "exec" {
            fail_usage("missing artifact file");
        }
        fail_usage("missing source file");
    };
    let mut parsed = Parsed {
        action: action.clone(),
        path: path.clone(),
        entry: None,
        profile: None,
        gas: None,
        mem: None,
        stack: None,
        depth: None,
        allow_over_hard_cap: false,
        bytes_args: Vec::new(),
        bytes_result: None,
        values: Vec::new(),
        out: None,
        fuel: None,
        interp_mem: None,
        interp_depth: None,
        secret_args: Vec::new(),
        samples: None,
        seed: None,
        isa: crate::isa::DEFAULT,
    };
    let mut rest = args[4..].iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--entry" => {
                let Some(value) = rest.next() else {
                    fail_usage("--entry needs a function name");
                };
                parsed.entry = Some(value.clone());
            }
            "--profile" => {
                let Some(value) = rest.next() else {
                    fail_usage("--profile needs default, researcher, or custom");
                };
                if parsed.profile.is_some() {
                    fail_usage("--profile was given more than once");
                }
                parsed.profile = Some(value.clone());
            }
            "--gas" => parsed.gas = Some(parse_positive_u64("--gas", rest.next())),
            "--mem" => parsed.mem = Some(parse_positive_u64("--mem", rest.next())),
            "--stack" => parsed.stack = Some(parse_positive_u64("--stack", rest.next())),
            "--depth" => parsed.depth = Some(parse_positive_u64("--depth", rest.next())),
            "--allow-over-hard-cap" => parsed.allow_over_hard_cap = true,
            "--bytes-arg" => {
                let Some(value) = rest.next() else {
                    fail_usage("--bytes-arg needs NAME=WORDS");
                };
                let Some((name, words)) = value.split_once('=') else {
                    fail_usage("--bytes-arg needs NAME=WORDS");
                };
                if name.is_empty() {
                    fail_usage("--bytes-arg needs a parameter name before `=`");
                }
                let words = match words.parse::<u64>() {
                    Ok(v) => v,
                    Err(_) => fail_usage(&format!(
                        "--bytes-arg word count must be a non-negative integer, got `{words}`"
                    )),
                };
                parsed.bytes_args.push((name.to_string(), words));
            }
            "--bytes-result" => {
                parsed.bytes_result = Some(parse_u64("--bytes-result", rest.next()));
            }
            "--arg" => {
                let Some(value) = rest.next() else {
                    fail_usage("--arg needs a value");
                };
                parsed.values.push(value.clone());
            }
            "--out" => {
                let Some(value) = rest.next() else {
                    fail_usage("--out needs a path");
                };
                parsed.out = Some(value.clone());
            }
            "--fuel" => parsed.fuel = Some(parse_positive_u64("--fuel", rest.next())),
            "--interp-mem" => {
                parsed.interp_mem = Some(parse_positive_u64("--interp-mem", rest.next()));
            }
            "--interp-depth" => {
                let v = parse_positive_u64("--interp-depth", rest.next());
                parsed.interp_depth = Some(v.min(u32::MAX as u64) as u32);
            }
            "--secret-arg" => {
                let Some(value) = rest.next() else {
                    fail_usage("--secret-arg needs a parameter name");
                };
                parsed.secret_args.push(value.clone());
            }
            "--samples" => {
                parsed.samples = Some(parse_positive_u64("--samples", rest.next()) as usize);
            }
            "--seed" => parsed.seed = Some(parse_u64("--seed", rest.next())),
            "--isa" => {
                parsed.isa = crate::isa::parse(rest.next().map(String::as_str))
                    .unwrap_or_else(|e| fail_usage(e));
            }
            other => fail_usage(&format!("unknown `lower` option '{other}'")),
        }
    }
    parsed
}

fn validate_action(parsed: &Parsed) {
    let ct_flags =
        !parsed.secret_args.is_empty() || parsed.samples.is_some() || parsed.seed.is_some();
    if ct_flags && parsed.action != "ct" {
        fail_usage("`--secret-arg`, `--samples` and `--seed` only apply to `lower ct`");
    }
    match parsed.action.as_str() {
        "ct" => {
            if parsed.entry.is_none() || parsed.secret_args.is_empty() {
                fail_usage("`lower ct` needs --entry NAME and at least one --secret-arg NAME");
            }
            if parsed.out.is_some()
                || parsed.fuel.is_some()
                || parsed.interp_mem.is_some()
                || parsed.interp_depth.is_some()
            {
                fail_usage("`lower ct` takes no --out, --fuel, --interp-mem or --interp-depth");
            }
        }
        "compile" => {
            if parsed.entry.is_none() {
                fail_usage("`lower compile` needs --entry NAME");
            }
            if parsed.out.is_none() {
                fail_usage("`lower compile` needs --out PATH");
            }
            if !parsed.values.is_empty() {
                fail_usage("`--arg` only applies to `lower run`");
            }
            if parsed.fuel.is_some() || parsed.interp_mem.is_some() || parsed.interp_depth.is_some()
            {
                fail_usage(
                    "`--fuel`, `--interp-mem`, and `--interp-depth` only apply to `lower run-tests`",
                );
            }
        }
        "run" => {
            if parsed.entry.is_none() {
                fail_usage("`lower run` needs --entry NAME");
            }
            if parsed.out.is_some() {
                fail_usage("`--out` only applies to `lower compile`");
            }
            if parsed.fuel.is_some() || parsed.interp_mem.is_some() || parsed.interp_depth.is_some()
            {
                fail_usage(
                    "`--fuel`, `--interp-mem`, and `--interp-depth` only apply to `lower run-tests`",
                );
            }
        }
        "exec" => {
            if !parsed.bytes_args.is_empty() || parsed.bytes_result.is_some() {
                fail_usage(
                    "`--bytes-arg` and `--bytes-result` do not apply to `lower exec`; the manifest fixes them",
                );
            }
            if parsed.out.is_some() {
                fail_usage("`--out` only applies to `lower compile`");
            }
            if parsed.fuel.is_some() || parsed.interp_mem.is_some() || parsed.interp_depth.is_some()
            {
                fail_usage(
                    "`--fuel`, `--interp-mem`, and `--interp-depth` only apply to `lower run-tests`",
                );
            }
        }
        "run-tests" => {
            if parsed.entry.is_some() {
                fail_usage("`--entry` does not apply to `lower run-tests`");
            }
            if !parsed.values.is_empty() {
                fail_usage("`--arg` does not apply to `lower run-tests`");
            }
            if !parsed.bytes_args.is_empty() || parsed.bytes_result.is_some() {
                fail_usage("`--bytes-arg` and `--bytes-result` do not apply to `lower run-tests`");
            }
            if parsed.out.is_some() {
                fail_usage("`--out` only applies to `lower compile`");
            }
        }
        _ => unreachable!(),
    }
}

/// The profile the flags name, on the gas schedule of the `--isa` version
/// (`vm-isa-1` pairs with schedule 1, `vm-isa-2` with schedule 2).
fn build_profile(parsed: &Parsed) -> Profile {
    crate::isa::apply(named_profile(parsed), parsed.isa)
}

fn named_profile(parsed: &Parsed) -> Profile {
    let Some(name) = parsed.profile.as_deref() else {
        fail_usage("--profile is required (default, researcher, or custom)");
    };
    let has_overrides = parsed.gas.is_some()
        || parsed.mem.is_some()
        || parsed.stack.is_some()
        || parsed.depth.is_some();
    match name {
        "default" => {
            if has_overrides || parsed.allow_over_hard_cap {
                fail_usage(
                    "`--profile default` uses the VM's existing default caps and takes no limit overrides",
                );
            }
            Profile::default_profile()
        }
        "researcher" => {
            if parsed.mem.is_some()
                || parsed.stack.is_some()
                || parsed.depth.is_some()
                || parsed.allow_over_hard_cap
            {
                fail_usage(
                    "`--profile researcher` takes only --gas N; its memory, stack, and depth caps are fixed",
                );
            }
            let Some(gas) = parsed.gas else {
                fail_usage("`--profile researcher` needs an explicit --gas N");
            };
            match Profile::researcher(gas).validate() {
                Ok(()) => Profile::researcher(gas),
                Err(error) => fail_usage(&format!("invalid researcher profile: {error}")),
            }
        }
        "custom" => {
            match Profile::custom(
                &Profile::default_profile(),
                parsed.stack,
                parsed.depth,
                parsed.mem,
                parsed.gas,
                parsed.allow_over_hard_cap,
            ) {
                Ok(profile) => profile,
                Err(error) => fail_usage(&format!("invalid custom profile: {error}")),
            }
        }
        other => fail_usage(&format!(
            "unknown profile '{other}' (expected default, researcher, or custom)"
        )),
    }
}

fn parse_hex_bytes(raw: &str, what: &str) -> Result<Vec<u8>, String> {
    let digits = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!(
            "{what}: `{raw}` is not a hex value (expected 0x-prefixed or bare hex digits)"
        ));
    }
    if !digits.len().is_multiple_of(2) {
        return Err(format!("{what}: hex value has an odd number of digits"));
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    for i in (0..digits.len()).step_by(2) {
        let byte = u8::from_str_radix(&digits[i..i + 2], 16)
            .expect("validated ASCII hex digits are two per byte");
        out.push(byte);
    }
    Ok(out)
}

fn parse_int(raw: &str, what: &str) -> Result<U256, String> {
    let (digits, radix) = match raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        Some(hex) => (hex, 16),
        None => (raw, 10),
    };
    U256::parse(digits, radix).ok_or_else(|| {
        format!(
            "{what}: `{raw}` is not a valid unsigned integer (decimal or 0x hex, at most 256 bits)"
        )
    })
}

pub(crate) fn hex_of(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{digits}")
}

pub(crate) fn parse_arg(spec: &ArgSpec, raw: &str) -> Result<Value, String> {
    let what = format!("argument `{}`", spec.name);
    match &spec.layout {
        ArgLayout::Scalar { ty } => match ty {
            Type::Bool => match raw {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                other => Err(format!("{what}: expected `true` or `false`, got `{other}`")),
            },
            Type::U(bits) => {
                let value = parse_int(raw, &what)?;
                if value.truncate(bits.width()) != value {
                    return Err(format!("{what}: value does not fit `{}`", bits.name()));
                }
                Ok(Value::Int(value))
            }
            other => Err(format!("{what}: unsupported scalar type `{other}`")),
        },
        ArgLayout::FixedBytes { len, .. } => {
            let bytes = parse_hex_bytes(raw, &what)?;
            if bytes.len() as u64 != *len {
                return Err(format!(
                    "{what}: expected exactly {len} byte(s), got {}",
                    bytes.len()
                ));
            }
            Ok(Value::Array(
                bytes
                    .into_iter()
                    .map(|byte| Value::Int(U256::from_u64(u64::from(byte))))
                    .collect(),
            ))
        }
        ArgLayout::Bytes { message_words } => {
            let bytes = parse_hex_bytes(raw, &what)?;
            let words = bytes.len().div_ceil(32) as u64;
            if words != *message_words {
                return Err(format!(
                    "{what}: {} byte(s) need {words} message word(s), but the declared shape has {message_words}",
                    bytes.len()
                ));
            }
            Ok(Value::Bytes(bytes))
        }
    }
}

/// `line L, column C: <error>`, or just the error when it has no source span.
fn located(error: &LowerError, source: &str) -> String {
    match error.source_span() {
        Some(span) => {
            let (line, col) = span.line_col(source);
            format!("line {line}, column {col}: {error}")
        }
        None => error.to_string(),
    }
}

fn report_lower_errors(errors: &[LowerError], source: &str) -> ! {
    let mut profile_errors = 0usize;
    for error in errors {
        if let LowerErrorKind::Verification(reason) = &error.kind {
            eprintln!("error: the declared profile cannot verify the lowered artifact: {reason}");
            profile_errors += 1;
        } else {
            eprintln!("error: {}", located(error, source));
        }
    }
    if profile_errors == errors.len() {
        eprintln!("\nthe declared profile cannot verify the lowered artifact");
        process::exit(2);
    }
    eprintln!("\n{} lowering error(s)", errors.len());
    process::exit(1);
}

fn format_value(layout: &ResultLayout, value: &Value) -> String {
    match (layout, value) {
        (ResultLayout::Unit, _) => "()".to_string(),
        (_, Value::Int(v)) => v.to_string(),
        (_, Value::Bool(b)) => b.to_string(),
        (_, Value::Bytes(bytes)) => hex_of(bytes),
        (_, Value::Array(items)) => {
            let mut bytes = Vec::with_capacity(items.len());
            for item in items {
                if let Value::Int(v) = item
                    && let Some(byte) = v.to_u64().and_then(|n| u8::try_from(n).ok())
                {
                    bytes.push(byte);
                    continue;
                }
                return format!("{value:?}");
            }
            hex_of(&bytes)
        }
        (_, other) => format!("{other:?}"),
    }
}

pub(crate) fn function_at(lowered: &Lowered, pc: u32) -> Option<&str> {
    lowered.functions.iter().find_map(|func| {
        let start = lowered.artifact.funcs()[func.vm_index].entry_pc;
        let end = lowered.artifact.region_end(func.vm_index);
        (pc >= start && pc < end).then_some(func.name.as_str())
    })
}

pub(crate) fn compile_source(path: &str, source: &str) -> milkybar_lang::ir::Program {
    match milkybar_lang::compile(source) {
        Ok(program) => program,
        Err(diags) => {
            for d in &diags {
                eprint!("{}", d.render(path, source));
            }
            eprintln!("\n{} error(s)", diags.len());
            process::exit(1);
        }
    }
}

/// Print the secrecy diagnostics of `program` (WS14 M5) and exit 1 on an error, or on any
/// diagnostic when `deny_warnings`.
pub(crate) fn enforce_secrecy(
    path: &str,
    source: &str,
    program: &milkybar_lang::ir::Program,
    deny_warnings: bool,
) {
    let diags = milkybar_lang::secrecy::check(program);
    let errors = diags
        .iter()
        .filter(|d| d.severity == milkybar_lang::Severity::Error)
        .count();
    for d in &diags {
        eprint!("{}", d.render(path, source));
    }
    if errors > 0 || deny_warnings && !diags.is_empty() {
        eprintln!(
            "\nsecrecy: {errors} error(s), {} warning(s)",
            diags.len() - errors
        );
        process::exit(1);
    }
}

pub fn lower_main(args: &[String]) {
    let parsed = parse_args(args);
    validate_action(&parsed);
    let profile = build_profile(&parsed);
    if parsed.action == "exec" {
        crate::exec::lower_exec(&parsed, &profile);
        return;
    }

    let source = crate::read_source(&parsed.path);
    let program = compile_source(&parsed.path, &source);
    enforce_secrecy(&parsed.path, &source, &program, false);

    match parsed.action.as_str() {
        "compile" => lower_compile(&parsed, &source, &program, &profile),
        "run" => lower_run(&parsed, &source, &program, &profile),
        "run-tests" => lower_run_tests(&parsed, &source, &program, &profile),
        "ct" => {
            let entry = parsed.entry.as_deref().expect("validated entry");
            let lowered = run_lower(&program, &source, entry, &parsed, &profile);
            crate::ct::lower_ct(&parsed, &source, &lowered, &profile);
        }
        _ => unreachable!(),
    }
}

fn run_lower(
    program: &milkybar_lang::ir::Program,
    source: &str,
    entry: &str,
    parsed: &Parsed,
    profile: &Profile,
) -> Lowered {
    let mut shape = EntryShape::new();
    for (name, words) in &parsed.bytes_args {
        shape = shape.with_bytes_arg(name, *words);
    }
    if let Some(words) = parsed.bytes_result {
        shape = shape.with_bytes_result(words);
    }
    match milkybar_lower::lower_program_with_shape(program, entry, profile, &shape) {
        Ok(lowered) => lowered,
        Err(errors) => report_lower_errors(&errors, source),
    }
}

fn lower_compile(
    parsed: &Parsed,
    source: &str,
    program: &milkybar_lang::ir::Program,
    profile: &Profile,
) {
    let entry = parsed.entry.as_deref().expect("validated entry");
    let lowered = run_lower(program, source, entry, parsed, profile);
    match milkybar_vm::verify(&lowered.bytes, profile, Some(lowered.entry)) {
        Ok(verified) => {
            if verified.artifact_hash() != lowered.artifact.artifact_hash() {
                eprintln!("error: re-verified artifact hash differs from the lowered artifact");
                process::exit(1);
            }
        }
        Err(reason) => {
            eprintln!("error: serialized artifact failed verification: {reason}");
            process::exit(1);
        }
    }
    let out = parsed.out.as_deref().expect("validated --out");
    if let Err(err) = fs::write(out, &lowered.bytes) {
        eprintln!("error: failed to write artifact {out}: {err}");
        process::exit(1);
    }
    let manifest_path = crate::exec::sidecar_path(out, None);
    let manifest = crate::exec::sidecar_json(
        &lowered.artifact,
        &lowered.functions,
        &lowered.source_map,
        &lowered.manifest,
        source,
        &parsed.path,
    );
    if let Err(err) = fs::write(&manifest_path, manifest) {
        eprintln!("error: failed to write manifest {manifest_path}: {err}");
        process::exit(1);
    }
    println!("{}", summary_header(&lowered, entry, profile));
    println!("wrote: {out}");
    println!("wrote: {manifest_path}");
}

fn summary_header(lowered: &Lowered, entry: &str, profile: &Profile) -> String {
    format!(
        "profile: {}\nentry: {entry} (nargs {}, source function {})\nartifact: {} bytes sha256={}",
        profile.record(),
        lowered.manifest.nargs,
        lowered.source_entry,
        lowered.bytes.len(),
        &hex_of(&lowered.artifact.artifact_hash())[2..]
    )
}

fn lower_run(
    parsed: &Parsed,
    source: &str,
    program: &milkybar_lang::ir::Program,
    profile: &Profile,
) {
    let entry = parsed.entry.as_deref().expect("validated entry");
    let lowered = run_lower(program, source, entry, parsed, profile);
    let args = encode_cli_args(&lowered.manifest, entry, &parsed.values);
    println!("{}", summary_header(&lowered, entry, profile));
    let outcome = match lowered.artifact.execute(lowered.entry, &args, profile) {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("error: VM host refused execution: {error}");
            process::exit(1);
        }
    };
    let sites = LoweredSites {
        lowered: &lowered,
        source,
    };
    let code = report_outcome(outcome, &lowered.manifest, &sites, profile);
    if code != 0 {
        process::exit(code);
    }
}

/// Parse and encode `--arg` values against an entry manifest; exits 2 on a mismatch.
pub(crate) fn encode_cli_args(
    manifest: &Manifest,
    entry: &str,
    raw_values: &[String],
) -> Vec<milkybar_vm::U256> {
    if raw_values.len() != manifest.args.len() {
        let signature: Vec<String> = manifest
            .args
            .iter()
            .map(|arg| format!("{}: {}", arg.name, arg.ty))
            .collect();
        eprintln!(
            "error: entry `{entry}` takes {} argument(s) [{}], got {} --arg value(s)",
            manifest.args.len(),
            signature.join(", "),
            raw_values.len()
        );
        process::exit(2);
    }
    let mut values = Vec::with_capacity(raw_values.len());
    for (spec, raw) in manifest.args.iter().zip(raw_values) {
        match parse_arg(spec, raw) {
            Ok(value) => values.push(value),
            Err(message) => {
                eprintln!("error: {message}");
                process::exit(2);
            }
        }
    }
    match manifest.encode_args(&values) {
        Ok(words) => words,
        Err(error) => {
            eprintln!("error: argument encoding failed: {error}");
            process::exit(2);
        }
    }
}

/// Source-site lookups for outcome reports: from a fresh lowering (`run`) or from a
/// sidecar manifest (`exec`).
pub(crate) trait ReportSites {
    /// Source line of an `assert` rejection tag.
    fn reject_line(&self, tag: &RejectTag) -> usize;
    /// Function name and source line of a trap pc.
    fn trap_site(&self, pc: u32) -> Option<(String, usize)>;
}

struct LoweredSites<'a> {
    lowered: &'a Lowered,
    source: &'a str,
}

impl ReportSites for LoweredSites<'_> {
    fn reject_line(&self, tag: &RejectTag) -> usize {
        tag.span.line_col(self.source).0
    }

    fn trap_site(&self, pc: u32) -> Option<(String, usize)> {
        let span = self.lowered.span_at(pc)?;
        let line = span.line_col(self.source).0;
        let site = function_at(self.lowered, pc).unwrap_or("<unknown>");
        Some((site.to_string(), line))
    }
}

/// Print an execution outcome in the `lower run` format; returns the process exit code.
pub(crate) fn report_outcome(
    outcome: VmOutcome,
    manifest: &Manifest,
    sites: &dyn ReportSites,
    profile: &Profile,
) -> i32 {
    let gas_used = outcome.gas_used();
    let mut exit_code = 0;
    match outcome {
        VmOutcome::Success { output, .. } => {
            println!("outcome: RETURN");
            println!("class: RETURN");
            match manifest.decode_result(&output) {
                Ok(value) => println!("result: {}", format_value(&manifest.result.layout, &value)),
                Err(error) => {
                    println!("result: <decode failed: {error}>");
                    exit_code = 1;
                }
            }
        }
        VmOutcome::Revert { output, .. } => {
            exit_code = 1;
            println!("outcome: REVERT");
            println!("class: REJECTION");
            match manifest.rejection_tag_from_output(&output) {
                Some(tag) => {
                    let line = sites.reject_line(tag);
                    println!(
                        "rejection: assert in {} at line {line} (tag {})",
                        tag.function, tag.tag
                    );
                }
                None => println!("revert_output: {}", hex_of(&output)),
            }
        }
        VmOutcome::Trap { kind, pc, .. } => {
            exit_code = 1;
            let exhaustion = matches!(
                kind,
                VmTrapKind::StackOverflow | VmTrapKind::CallDepth | VmTrapKind::MemoryLimit
            );
            println!("outcome: TRAP {kind} at pc {pc}");
            println!("class: UNKNOWN");
            println!("exhaustion: {exhaustion}");
            if let Some((site, line)) = sites.trap_site(pc) {
                println!("trap_site: {site} line {line}");
            }
        }
        VmOutcome::OutOfGas { .. } => {
            exit_code = 1;
            println!("outcome: OutOfGas");
            println!("class: UNKNOWN");
            println!("exhaustion: true");
        }
    }
    println!("gas_used: {gas_used}");
    println!("gas_limit: {}", profile.gas_limit);
    exit_code
}

fn describe_compiled(outcome: &CompiledTestOutcome, source: &str) -> String {
    match outcome {
        CompiledTestOutcome::Return => "RETURN".to_string(),
        CompiledTestOutcome::Reject { tag, .. } => match tag {
            Some(tag) => format!(
                "REVERT (assert in {} at line {}, tag {})",
                tag.function,
                tag.span.line_col(source).0,
                tag.tag
            ),
            None => "REVERT".to_string(),
        },
        CompiledTestOutcome::Trap { kind, pc, span, .. } => match span {
            Some(span) => format!("TRAP {kind} at pc {pc} (line {})", span.line_col(source).0),
            None => format!("TRAP {kind} at pc {pc}"),
        },
        CompiledTestOutcome::OutOfGas => "OutOfGas".to_string(),
        CompiledTestOutcome::Malformed { detail } => format!("malformed RETURN: {detail}"),
        CompiledTestOutcome::LowerRejected { errors } => {
            format!("lowering failed ({} error(s))", errors.len())
        }
        CompiledTestOutcome::HostError { message } => format!("host error: {message}"),
    }
}

fn describe_interp(outcome: &InterpTestOutcome, source: &str) -> String {
    match outcome {
        InterpTestOutcome::Ok { .. } => "Ok".to_string(),
        InterpTestOutcome::Reject { span, .. } => {
            format!("Reject (assert failed at line {})", span.line_col(source).0)
        }
        InterpTestOutcome::Trap { kind, span, .. } => {
            format!("Trap {kind:?} at line {}", span.line_col(source).0)
        }
        InterpTestOutcome::OutOfGas { .. } => "OutOfGas".to_string(),
    }
}

fn lower_run_tests(
    parsed: &Parsed,
    source: &str,
    program: &milkybar_lang::ir::Program,
    profile: &Profile,
) {
    let defaults = InterpOptions::default();
    let interp_options = InterpOptions {
        fuel: parsed.fuel.unwrap_or(defaults.fuel),
        mem_bytes: parsed.interp_mem.unwrap_or(defaults.mem_bytes),
        call_depth: parsed.interp_depth.unwrap_or(defaults.call_depth),
        isa: parsed.isa,
    };
    println!("profile: {}", profile.record());
    println!(
        "interpreter profile: fuel={} mem_bytes={} call_depth={}",
        interp_options.fuel, interp_options.mem_bytes, interp_options.call_depth
    );
    if program.tests.is_empty() {
        println!("ok: no `test` blocks to run");
        return;
    }
    let report = run_tests_differential(program, profile, &interp_options);
    let mut lowering_errors = 0usize;
    for run in &report.tests {
        let interp_desc = run
            .interpreter
            .as_ref()
            .map(|o| describe_interp(o, source))
            .unwrap_or_else(|| "no outcome".to_string());
        let compiled_desc = describe_compiled(&run.compiled, source);
        let fuel = run.interpreter.as_ref().map(|o| o.fuel_used()).unwrap_or(0);
        let mem = run.interpreter.as_ref().map(|o| o.mem_used()).unwrap_or(0);
        match &run.verdict {
            DifferentialVerdict::Agree if run.compiled.is_return() => {
                println!(
                    "ok: {} (class RETURN; interpreter fuel {fuel}, mem {mem} B; compiled gas {})",
                    run.name, run.gas_used
                );
            }
            DifferentialVerdict::Agree => {
                let class = match &run.compiled {
                    CompiledTestOutcome::Reject { .. } => "REJECTION",
                    CompiledTestOutcome::Trap { .. } | CompiledTestOutcome::OutOfGas => "UNKNOWN",
                    _ => "RETURN",
                };
                let label = if class == "REJECTION" {
                    "FAIL"
                } else {
                    "UNKNOWN"
                };
                println!(
                    "{label} {} (class {class}; agree: interpreter {interp_desc}, compiled {compiled_desc}; interpreter fuel {fuel}, mem {mem} B; compiled gas {})",
                    run.name, run.gas_used
                );
            }
            DifferentialVerdict::Disagree { detail } => {
                if matches!(run.compiled, CompiledTestOutcome::LowerRejected { .. }) {
                    lowering_errors += 1;
                    println!("UNSUPPORTED {} (compiled lowering failed)", run.name);
                } else {
                    println!(
                        "DIFF {} (differential mismatch: {detail}; interpreter {interp_desc}; compiled {compiled_desc}; interpreter fuel {fuel}, mem {mem} B; compiled gas {})",
                        run.name, run.gas_used
                    );
                }
            }
        }
        if let CompiledTestOutcome::LowerRejected { errors } = &run.compiled {
            for error in errors {
                println!("  lowering error {}", located(error, source));
            }
        }
    }
    let total = report.tests.len();
    let passed = report.passed_count();
    println!(
        "differential: {total} test(s), {} agree, {} disagree, {lowering_errors} lowering error(s); {passed} passed",
        report.agree_count(),
        report.disagree_count()
    );
    if passed != total || report.disagree_count() != 0 {
        eprintln!("{} test(s) did not pass or did not agree", total - passed);
        process::exit(1);
    }
}
