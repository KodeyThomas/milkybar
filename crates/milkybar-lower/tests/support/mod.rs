//! Shared helpers: compile, lower, and compare a compiled entry against the
//! reference interpreter through the entry manifest.
#![allow(dead_code)]

use milkybar_lang::ir::Program;
use milkybar_lang::u256::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, InterpOptions, Outcome as LangOutcome, TrapKind as LangTrapKind, call_function,
    compile,
};
use milkybar_lower::{EntryShape, Lowered, TRAP_INDEX_OUT_OF_BOUNDS, lower_program_with_shape};
use milkybar_vm::{Outcome as VmOutcome, OutcomeClass, Profile, TrapKind as VmTrapKind};

pub fn compile_ok(source: &str) -> Program {
    compile(source).unwrap_or_else(|diagnostics| {
        let rendered: Vec<String> = diagnostics
            .iter()
            .map(|diagnostic| diagnostic.render("<test>", source))
            .collect();
        panic!("compile failed:\n{}", rendered.join("\n"))
    })
}

pub fn lower(program: &Program, entry: &str, profile: &Profile, shape: &EntryShape) -> Lowered {
    lower_program_with_shape(program, entry, profile, shape)
        .unwrap_or_else(|errors| panic!("lowering {entry} failed: {errors:?}"))
}

pub fn int(value: u64, bits: u32) -> Value {
    Value::Int(LangU256::from_u64(value).truncate(bits))
}

pub fn wide(limbs: [u64; 4]) -> Value {
    Value::Int(LangU256 { limbs })
}

pub fn int128(value: u128) -> Value {
    Value::Int(LangU256::from_u128(value))
}

pub fn byte_array(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|b| int(u64::from(*b), 8)).collect())
}

/// Every `(a, b)` argument pair over `values` as `u{bits}`.
pub fn pairs(values: &[u64], bits: u32) -> Vec<Vec<Value>> {
    let mut cases = Vec::new();
    for &a in values {
        for &b in values {
            cases.push(vec![int(a, bits), int(b, bits)]);
        }
    }
    cases
}

/// One `u{bits}` argument per case.
pub fn singles(values: impl IntoIterator<Item = u64>, bits: u32) -> Vec<Vec<Value>> {
    values.into_iter().map(|v| vec![int(v, bits)]).collect()
}

/// Lowers `entry` with the default shape and checks every case.
pub fn diff(program: &Program, entry: &str, profile: &Profile, cases: &[Vec<Value>]) {
    let lowered = lower(program, entry, profile, &EntryShape::new());
    for args in cases {
        check(&lowered, program, entry, args, profile);
    }
}

/// Runs both sides and requires the same value, rejection site or bounds-trap
/// site. Returns the compiled outcome.
pub fn check(
    lowered: &Lowered,
    program: &Program,
    entry: &str,
    args: &[Value],
    profile: &Profile,
) -> VmOutcome {
    let manifest = &lowered.manifest;
    assert_eq!(manifest.symbol, entry);
    assert_eq!(manifest.function_index, lowered.entry);
    assert_eq!(manifest.source_function, lowered.source_entry);
    assert_eq!(manifest.nrets, 0);
    let funcs = lowered.artifact.funcs();
    assert_eq!(manifest.nargs, funcs[lowered.entry].nargs);
    assert_eq!(manifest.nargs, funcs[lowered.source_entry].nargs);

    let words = manifest
        .encode_args(args)
        .unwrap_or_else(|error| panic!("encoding failed for {entry}: {error}"));
    assert_eq!(words.len(), manifest.nargs as usize);
    let executed = lowered
        .artifact
        .execute(lowered.entry, &words, profile)
        .unwrap_or_else(|error| panic!("host error for {entry}: {error}"));
    let interpreted = call_function(program, entry, args.to_vec(), &InterpOptions::default());

    match (interpreted, &executed) {
        (Ok(expected), VmOutcome::Success { output, .. }) => {
            let decoded = manifest
                .decode_result(output)
                .unwrap_or_else(|error| panic!("result decode failed for {entry}: {error}"));
            assert_eq!(
                decoded, expected,
                "result mismatch for {entry} with {args:?}"
            );
        }
        (
            Err(CallFailure::Exit(LangOutcome::Reject { span, .. })),
            VmOutcome::Revert { output, .. },
        ) => {
            let tag = manifest
                .rejection_tag_from_output(output)
                .unwrap_or_else(|| panic!("no rejection tag for {entry}: {output:?}"));
            assert_eq!(tag.span, span, "rejection site mismatch for {entry}");
            assert!(lowered.rejection_tags.iter().any(|t| t.tag == tag.tag));
        }
        (
            Err(CallFailure::Exit(LangOutcome::Trap { kind, span, .. })),
            VmOutcome::Trap {
                kind: VmTrapKind::User(reason),
                pc,
                ..
            },
        ) => {
            assert_eq!(kind, LangTrapKind::IndexOutOfBounds);
            assert_eq!(*reason, TRAP_INDEX_OUT_OF_BOUNDS);
            assert_eq!(executed.class(), OutcomeClass::Unknown);
            assert_eq!(
                lowered.span_at(*pc),
                Some(span),
                "trap site mismatch for {entry} with {args:?}"
            );
        }
        (other_interp, other_vm) => {
            panic!("outcome mismatch for {entry}: {other_interp:?} vs {other_vm:?}")
        }
    }
    executed
}

/// [`check`] for a case that must end in a sticky bounds trap.
pub fn check_trap(
    lowered: &Lowered,
    program: &Program,
    entry: &str,
    args: &[Value],
    profile: &Profile,
) {
    let outcome = check(lowered, program, entry, args, profile);
    assert!(
        matches!(outcome, VmOutcome::Trap { .. }),
        "{entry}: {outcome:?}"
    );
}

/// Runs each `(entry, cases)` row of `source` through [`diff`].
pub fn run(source: &str, profile: &Profile, rows: &[(&str, Vec<Vec<Value>>)]) {
    let program = compile_ok(source);
    for (entry, cases) in rows {
        diff(&program, entry, profile, cases);
    }
}

/// Every assignment of `n` boolean arguments.
pub fn bools(n: usize) -> Vec<Vec<Value>> {
    (0..1usize << n)
        .map(|bits| {
            (0..n)
                .map(|i| Value::Bool(bits >> (n - 1 - i) & 1 == 1))
                .collect()
        })
        .collect()
}

/// Requires a sticky bounds trap for each `u64` argument.
pub fn traps(program: &Program, entry: &str, profile: &Profile, values: &[u64]) {
    let lowered = lower(program, entry, profile, &EntryShape::new());
    for &a in values {
        check_trap(&lowered, program, entry, &[int(a, 64)], profile);
    }
}
