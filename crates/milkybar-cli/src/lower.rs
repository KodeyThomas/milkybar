use std::process;

use milkybar_lang::integer::Integer;
use milkybar_lang::value::Value;
use milkybar_lang::{IntType, SourceMap, Span, Type, U256, Wide};
use milkybar_lower::{
    ArgLayout, ArgSpec, EntryShape, LowerError, LowerErrorKind, Lowered, Manifest, ResultLayout,
    Sites, ceil_words,
};
use milkybar_vm::outcome::TrapKind as VmTrapKind;
use milkybar_vm::{Outcome as VmOutcome, Profile};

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
    pub(crate) secret_args: Vec<String>,
    pub(crate) samples: Option<usize>,
    pub(crate) seed: Option<u64>,
}

fn fail_usage(action: &str, message: &str) -> ! {
    crate::flags::usage(&format!("lower {action}"), message)
}

fn parse_u64(action: &str, flag: &str, raw: &str) -> u64 {
    match raw.parse::<u64>() {
        Ok(v) => v,
        Err(_) => fail_usage(
            action,
            &format!("{flag} needs a non-negative integer value, got `{raw}`"),
        ),
    }
}

fn parse_positive_u64(action: &str, flag: &str, raw: &str) -> u64 {
    let v = parse_u64(action, flag, raw);
    if v == 0 {
        fail_usage(action, &format!("{flag} needs a positive integer value"));
    }
    v
}

fn parse_args(args: &crate::flags::Args) -> Parsed {
    let [action, path] = &args.operands[..] else {
        unreachable!("`flags` enforces one operand per `lower` action")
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
        secret_args: Vec::new(),
        samples: None,
        seed: None,
    };
    for (flag, value) in args.flags() {
        let value = value.unwrap_or_default();
        match flag {
            "--entry" => parsed.entry = Some(value.to_string()),
            "--profile" => {
                if parsed.profile.is_some() {
                    fail_usage(action, "--profile was given more than once");
                }
                parsed.profile = Some(value.to_string());
            }
            "--gas" => parsed.gas = Some(parse_positive_u64(action, flag, value)),
            "--mem" => parsed.mem = Some(parse_positive_u64(action, flag, value)),
            "--stack" => parsed.stack = Some(parse_positive_u64(action, flag, value)),
            "--depth" => parsed.depth = Some(parse_positive_u64(action, flag, value)),
            "--allow-over-hard-cap" => parsed.allow_over_hard_cap = true,
            "--bytes-arg" => {
                let Some((name, words)) = value.split_once('=') else {
                    fail_usage(action, "--bytes-arg needs NAME=WORDS");
                };
                if name.is_empty() {
                    fail_usage(action, "--bytes-arg needs a parameter name before `=`");
                }
                let words = words.parse::<u64>().unwrap_or_else(|_| {
                    fail_usage(
                        action,
                        &format!(
                            "--bytes-arg word count must be a non-negative integer, got `{words}`"
                        ),
                    )
                });
                parsed.bytes_args.push((name.to_string(), words));
            }
            "--bytes-result" => parsed.bytes_result = Some(parse_u64(action, flag, value)),
            "--arg" => parsed.values.push(value.to_string()),
            "--secret-arg" => parsed.secret_args.push(value.to_string()),
            "--samples" => parsed.samples = Some(parse_positive_u64(action, flag, value) as usize),
            "--seed" => parsed.seed = Some(parse_u64(action, flag, value)),
            _ => unreachable!("`flags` enforces per-action `lower` flags"),
        }
    }
    parsed
}

fn named_profile(parsed: &Parsed) -> Profile {
    let action = parsed.action.as_str();
    let Some(name) = parsed.profile.as_deref() else {
        fail_usage(
            action,
            "--profile is required (default, researcher, or custom)",
        );
    };
    let has_overrides = parsed.gas.is_some()
        || parsed.mem.is_some()
        || parsed.stack.is_some()
        || parsed.depth.is_some();
    match name {
        "default" => {
            if has_overrides || parsed.allow_over_hard_cap {
                fail_usage(
                    action,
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
                    action,
                    "`--profile researcher` takes only --gas N; its memory, stack, and depth caps are fixed",
                );
            }
            let Some(gas) = parsed.gas else {
                fail_usage(action, "`--profile researcher` needs an explicit --gas N");
            };
            match Profile::researcher(gas).validate() {
                Ok(()) => Profile::researcher(gas),
                Err(error) => fail_usage(action, &format!("invalid researcher profile: {error}")),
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
                Err(error) => fail_usage(action, &format!("invalid custom profile: {error}")),
            }
        }
        other => fail_usage(
            action,
            &format!("unknown profile '{other}' (expected default, researcher, or custom)"),
        ),
    }
}

/// Refuses `raw` if a character of `digits`, its end, is not a digit. An argument can be secret, so
/// no message repeats one.
fn check_digits(raw: &str, digits: &str, radix: u32, what: &str) -> Result<(), String> {
    let Some(at) = digits.chars().position(|c| !c.is_digit(radix)) else {
        return Ok(());
    };
    let before = raw.chars().count() - digits.chars().count();
    let kind = if radix == 16 { "hex" } else { "decimal" };
    let at = before + at + 1;
    Err(format!("{what}: character {at} is not a {kind} digit"))
}

fn without_prefix(raw: &str) -> Option<&str> {
    raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
}

pub(crate) fn parse_hex_bytes(raw: &str, what: &str) -> Result<Vec<u8>, String> {
    let digits = without_prefix(raw).unwrap_or(raw);
    check_digits(raw, digits, 16, what)?;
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

/// The integer in `raw`, or none if it is too large for every type.
fn parse_integer(raw: &str, what: &str) -> Result<Option<Integer>, String> {
    let Some(magnitude) = raw.strip_prefix('-') else {
        return parse_magnitude(raw, raw, what);
    };
    Ok(parse_magnitude(raw, magnitude, what)?.map(|value| -value))
}

fn parse_magnitude(raw: &str, magnitude: &str, what: &str) -> Result<Option<Integer>, String> {
    let (digits, radix) = match without_prefix(magnitude) {
        Some(digits) => (digits, 16),
        None => (magnitude, 10),
    };
    check_digits(raw, digits, radix, what)?;
    if digits.is_empty() {
        return Err(format!("{what}: an integer needs a digit"));
    }
    Ok(Integer::parse(digits, radix))
}

pub(crate) fn hex_of(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{digits}")
}

pub(crate) fn parse_arg(spec: &ArgSpec, raw: &str) -> Result<Value, String> {
    let what = format!("argument `{}`", spec.name);
    let does_not_fit = |ty: &Type| format!("{what}: value does not fit `{ty}`");
    match &spec.layout {
        ArgLayout::Scalar { ty } => match ty {
            Type::Bool => match raw {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                _ => Err(format!("{what}: expected `true` or `false`")),
            },
            Type::I(bits) => parse_integer(raw, &what)?
                .and_then(|value| IntType::signed(*bits).word(&value))
                .map(Value::Int)
                .ok_or_else(|| does_not_fit(ty)),
            Type::U(bits) => parse_magnitude(raw, raw, &what)?
                .and_then(|value| value.to_u256())
                .filter(|value| bits.contains(*value))
                .map(Value::Int)
                .ok_or_else(|| does_not_fit(ty)),
            other => Err(format!("{what}: unsupported scalar type `{other}`")),
        },
        ArgLayout::Wide { int } => {
            let value = parse_integer(raw, &what)?
                .filter(|value| int.contains(value))
                .ok_or_else(|| does_not_fit(&spec.ty))?;
            let words = int.words();
            Ok(Value::Wide(Wide { value, words }))
        }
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
            let words = ceil_words(bytes.len() as u64);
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

fn located(error: &LowerError, sources: &SourceMap) -> String {
    match error.source_span() {
        Some(span) => {
            let site = crate::root::site(sources, span);
            let file = site.module.map(|p| format!(" in {p}")).unwrap_or_default();
            format!("line {}, column {}{file}: {error}", site.line, site.col)
        }
        None => error.to_string(),
    }
}

fn report_lower_errors(errors: &[LowerError], sources: &SourceMap) -> ! {
    let mut profile_errors = 0usize;
    for error in errors {
        if let LowerErrorKind::Verification(reason) = &error.kind {
            eprintln!("error: the declared profile cannot verify the lowered artifact: {reason}");
            profile_errors += 1;
        } else {
            eprintln!("error: {}", located(error, sources));
        }
    }
    if profile_errors == errors.len() {
        eprintln!("\nthe declared profile cannot verify the lowered artifact");
        process::exit(1);
    }
    eprintln!("\n{} lowering error(s)", errors.len());
    process::exit(1);
}

fn format_value(layout: &ResultLayout, value: &Value) -> String {
    match (layout, value) {
        (ResultLayout::Unit, _) => "()".to_string(),
        (ResultLayout::Scalar { ty: Type::I(bits) }, Value::Int(v)) => {
            IntType::signed(*bits).value(*v).to_string()
        }
        (_, Value::Int(v)) => v.to_string(),
        (_, Value::Wide(wide)) => wide.value.to_string(),
        (_, Value::Bool(b)) => b.to_string(),
        (_, Value::Bytes(bytes)) => hex_of(bytes),
        (ResultLayout::ByteStruct { name, fields, .. }, Value::Struct(items)) => {
            let fields: Vec<String> = fields
                .iter()
                .zip(items)
                .map(|((field, _), item)| format!("{field}: {}", format_value(layout, item)))
                .collect();
            format!("{name} {{ {} }}", fields.join(", "))
        }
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

pub fn lower_main(args: &crate::flags::Args) {
    let parsed = parse_args(args);
    match parsed.action.as_str() {
        "exec" => crate::exec::lower_exec(&parsed, &named_profile(&parsed)),
        "ct" => lower_ct(&parsed),
        _ => unreachable!("`flags` knows every `lower` action"),
    }
}

fn lower_ct(parsed: &Parsed) {
    let Some(entry) = parsed.entry.as_deref() else {
        fail_usage("ct", "`lower ct` needs --entry NAME");
    };
    let profile = named_profile(parsed);
    let checked = crate::unified::functions(&parsed.path, profile.max_integer_bits());
    let (program, sources) = (&checked.checked().program, checked.sources());
    let lowered = run_lower(program, sources, entry, parsed, &profile);
    crate::ct::lower_ct(parsed, program, sources, &lowered, &profile);
}

fn run_lower(
    program: &milkybar_lang::ir::Program,
    sources: &SourceMap,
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
        Err(errors) => report_lower_errors(&errors, sources),
    }
}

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
        process::exit(1);
    }
    let mut values = Vec::with_capacity(raw_values.len());
    for (spec, raw) in manifest.args.iter().zip(raw_values) {
        match parse_arg(spec, raw) {
            Ok(value) => values.push(value),
            Err(message) => {
                eprintln!("error: {message}");
                process::exit(1);
            }
        }
    }
    match manifest.encode_args(&values) {
        Ok(words) => words,
        Err(error) => {
            eprintln!("error: argument encoding failed: {error}");
            process::exit(1);
        }
    }
}

pub(crate) struct ReportSites<'a> {
    pub(crate) code: Sites<'a>,
    pub(crate) sources: &'a SourceMap,
}

impl<'a> ReportSites<'a> {
    fn line(&self, span: Span) -> String {
        crate::root::site(self.sources, span).line()
    }

    pub(crate) fn trap_site(&self, pc: u32) -> Option<(&'a str, String)> {
        let line = self.line(self.code.span_at(pc)?);
        Some((&self.code.function_at(pc)?.name, line))
    }
}

pub(crate) fn report_outcome(
    outcome: VmOutcome,
    manifest: &Manifest,
    sites: &ReportSites<'_>,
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
        VmOutcome::Revert { output, origin, .. } => {
            exit_code = 1;
            println!("outcome: REVERT");
            println!("class: REJECTION");
            match manifest.rejection_tag_from_output(origin, &output) {
                Some(tag) => {
                    let line = sites.line(tag.span);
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
    if crate::tty::stdout_is_tty() {
        let bar = crate::tty::gas_bars(&[("gas", gas_used)], Some(profile.gas_limit));
        println!("{}", bar[0]);
    }
    exit_code
}
