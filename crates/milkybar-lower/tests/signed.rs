mod common;

use std::collections::BTreeSet;

use common::compile_ok;
use milkybar_lang::ir::Program;
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, IntType, InterpOptions, Outcome, Span, TrapKind, U256, call_function,
};
use milkybar_lower::{
    DifferentialVerdict, EncodeError, Lowered, lower_program, run_tests_differential, source_trap,
};
use milkybar_vm::outcome::TrapKind as VmTrapKind;
use milkybar_vm::{Outcome as VmOutcome, Profile, TraceDigest};

const SIGNED: [&str; 6] = ["i8", "i16", "i32", "i64", "i128", "i256"];
const UNSIGNED: [&str; 6] = ["u8", "u16", "u32", "u64", "u128", "u256"];

type End = Result<Value, (TrapKind, Span)>;

fn int(name: &str) -> IntType {
    IntType::from_name(name).unwrap()
}

fn boundaries(int: IntType) -> Vec<U256> {
    let mut words = BTreeSet::new();
    for shift in 0..int.width() {
        let power = U256::ONE.wrapping_shl(shift);
        for near in [power.wrapping_sub(U256::ONE), power] {
            words.extend([near, near.wrapping_neg()]);
        }
    }
    let near_the_ends = |word: &U256| {
        let distance = |end: U256| word.wrapping_sub(end).min(end.wrapping_sub(*word));
        let ends = [U256::ZERO, int.min(), int.max()];
        ends.into_iter()
            .any(|end| distance(end) < U256::from_u64(4))
    };
    let half = int.width() / 2;
    let root = [half - 1, half].map(|shift| U256::ONE.wrapping_shl(shift));
    words.retain(|word| int.contains(*word) && near_the_ends(word));
    words.extend(root);
    words.extend(
        root.map(U256::wrapping_neg)
            .into_iter()
            .filter(|w| int.contains(*w)),
    );
    words.into_iter().collect()
}

fn on_vm(lowered: &Lowered, args: &[Value], profile: &Profile) -> End {
    let words = lowered.manifest.encode_args(args).unwrap();
    match lowered.artifact.execute(lowered.entry, &words, profile) {
        Ok(VmOutcome::Success { output, .. }) => {
            Ok(lowered.manifest.decode_result(&output).unwrap())
        }
        Ok(VmOutcome::Trap {
            kind: VmTrapKind::User(reason),
            pc,
            ..
        }) => Err((source_trap(reason).unwrap(), lowered.span_at(pc).unwrap())),
        other => panic!("{other:?}"),
    }
}

fn agree(program: &Program, lowered: &Lowered, args: &[Value], profile: &Profile) -> End {
    let entry = &lowered.manifest.symbol;
    let interpreted = match call_function(program, entry, args.to_vec(), &InterpOptions::default())
    {
        Ok(value) => Ok(value),
        Err(CallFailure::Exit(Outcome::Trap { kind, span, .. })) => Err((kind, span)),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        on_vm(lowered, args, profile),
        interpreted,
        "{entry} {args:?}"
    );
    interpreted
}

#[test]
fn every_operator_agrees_with_the_interpreter_at_every_boundary() {
    let profile = Profile::default_profile();
    let operators = [
        ("add", "+"),
        ("sub", "-"),
        ("mul", "*"),
        ("div", "/"),
        ("rem", "%"),
        ("wrap_add", "+%"),
        ("wrap_sub", "-%"),
        ("wrap_mul", "*%"),
        ("lt", "<"),
        ("le", "<="),
        ("gt", ">"),
        ("ge", ">="),
        ("eq", "=="),
        ("ne", "!="),
    ];
    for ty in SIGNED {
        let int = int(ty);
        let words = boundaries(int);
        assert!(words.contains(&int.min()) && words.contains(&int.max()));
        let source: String = (operators.iter())
            .map(|(name, op)| {
                let compares = name.len() == 2;
                let ret = if compares { "bool" } else { ty };
                format!("fn {name}(a: {ty}, b: {ty}) -> {ret} {{ return a {op} b; }}\n")
            })
            .chain([format!("fn neg(a: {ty}) -> {ty} {{ return -a; }}\n")])
            .collect();
        let program = compile_ok(&source);
        let mut trapped = BTreeSet::new();
        for (name, _) in operators {
            let lowered = lower_program(&program, name, &profile).unwrap();
            for &a in &words {
                for &b in &words {
                    let end = agree(&program, &lowered, &[a, b].map(Value::Int), &profile);
                    if let Err((kind, _)) = end {
                        trapped.insert((name, kind.name()));
                    }
                }
            }
        }
        let expected = [
            ("add", "ArithmeticOverflow"),
            ("div", "ArithmeticOverflow"),
            ("div", "DivisionByZero"),
            ("mul", "ArithmeticOverflow"),
            ("rem", "DivisionByZero"),
            ("sub", "ArithmeticOverflow"),
        ];
        assert_eq!(trapped, BTreeSet::from(expected), "{ty}");
        let lowered = lower_program(&program, "neg", &profile).unwrap();
        for &a in &words {
            let end = agree(&program, &lowered, &[Value::Int(a)], &profile);
            assert_eq!(end.is_err(), a == int.min(), "-{a:?}");
        }
    }
}

#[test]
fn a_cast_between_any_two_types_keeps_the_value_or_traps() {
    let profile = Profile::default_profile();
    let types = || SIGNED.into_iter().chain(UNSIGNED);
    for from in types() {
        for to in types() {
            let source = format!("fn cast(x: {from}) -> {to} {{ return x as {to}; }}");
            let program = compile_ok(&source);
            let lowered = lower_program(&program, "cast", &profile).unwrap();
            for word in boundaries(int(from)) {
                let value = int(from).value(word);
                let fits =
                    value >= int(to).value(int(to).min()) && value <= int(to).value(int(to).max());
                match agree(&program, &lowered, &[Value::Int(word)], &profile) {
                    Ok(Value::Int(cast)) => {
                        assert!(fits, "{value} as {to}");
                        assert_eq!(int(to).value(cast), value, "{from} as {to}");
                    }
                    Err((kind, span)) => {
                        assert!(!fits, "{value} as {to}");
                        assert_eq!(kind, TrapKind::ArithmeticOverflow);
                        assert_eq!(&source[span.start..span.end], format!("x as {to}"));
                    }
                    other => panic!("{other:?}"),
                }
            }
        }
    }
}

#[test]
fn a_constant_divisor_is_checked_only_when_it_can_overflow() {
    let profile = Profile::default_profile();
    for ty in ["i8", "i256"] {
        for divisor in ["-1", "1", "2", "-2"] {
            let source = format!("fn f(x: {ty}) -> {ty} {{ return x / {divisor}; }}");
            let program = compile_ok(&source);
            let lowered = lower_program(&program, "f", &profile).unwrap();
            for word in boundaries(int(ty)) {
                let end = agree(&program, &lowered, &[Value::Int(word)], &profile);
                let overflows = divisor == "-1" && word == int(ty).min();
                assert_eq!(end.is_err(), overflows, "{word:?} / {divisor}");
            }
        }
    }
}

#[test]
fn values_in_loops_arrays_structs_and_constants_agree() {
    let source = "
const LOW: i8 = -128;
table STEPS: [i16; 3] = [-300, 0, 300];
struct Point { x: i32, on: bool, y: i256 }
fn negated(p: Point) -> Point { return Point { x: -p.x, on: !p.on, y: -p.y }; }
fn total(xs: [i16; 3]) -> i16 {
    let mut sum = 0i16;
    for i in 0u8..3 { sum = sum + xs[i]; }
    return sum;
}
test \"signed loop\" {
    let mut seen = [0i8; 4];
    let mut at = 0u8;
    for i in -2i8..2 { seen[at] = i; at = at + 1; }
    assert(seen == [-2, -1, 0, 1]);
    for i in 1i8..-1 { assert(false); }
}
test \"bounds of a loop\" {
    let mut n = 0u16;
    for i in LOW..127 { n = n + 1; }
    assert(n == 255);
}
test \"aggregates\" {
    let p = negated(Point { x: 5, on: false, y: -7 });
    assert(p.x == -5 && p.on && p.y == 7);
    assert(total(STEPS) == 0);
    let mut steps = STEPS;
    steps[1u8] = -1;
    assert(total(steps) == -1);
    assert(steps != STEPS);
}
test \"rejects\" { assert(LOW > 0); }
test \"traps\" { let x = LOW; let y = x - 1; }
";
    let program = compile_ok(source);
    let options = InterpOptions::default();
    let report = run_tests_differential(&program, &Profile::default_profile(), &options);
    let passed: Vec<_> = (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{}", test.name);
            test.interpreter.as_ref().is_some_and(|run| run.is_ok())
        })
        .collect();
    assert_eq!(passed, [true, true, true, false, false]);
}

#[test]
fn an_entry_takes_and_returns_the_sign_extended_word() {
    let profile = Profile::default_profile();
    let program = compile_ok("fn f(x: i8) -> i8 { return x; }");
    let lowered = lower_program(&program, "f", &profile).unwrap();
    let minus_one = Value::Int(U256::MAX);
    let words = lowered
        .manifest
        .encode_args(std::slice::from_ref(&minus_one));
    assert_eq!(words.unwrap()[0].0, [u64::MAX; 4]);
    assert_eq!(lowered.manifest.decode_result(&[0xff; 32]), Ok(minus_one));
    let mut zero_extended = [0; 32];
    zero_extended[31] = 0xff;
    assert!(lowered.manifest.decode_result(&zero_extended).is_err());
    for outside in [U256::from_u64(128), U256::from_u64(129).wrapping_neg()] {
        assert!(matches!(
            lowered.manifest.encode_args(&[Value::Int(outside)]),
            Err(EncodeError::OutOfRange { .. })
        ));
    }
}

#[test]
fn an_entry_without_a_stable_layout_is_refused() {
    for source in [
        "fn f(x: [i8; 32]) -> bool { return true; }",
        "fn f() -> [i8; 32] { return [-1; 32]; }",
    ] {
        let errors = lower_program(&compile_ok(source), "f", &Profile::default_profile());
        assert_eq!(errors.unwrap_err().len(), 1, "{source}");
    }
}

#[test]
fn operations_on_secrets_run_the_same_trace_for_every_value() {
    let profile = Profile::default_profile();
    for ty in SIGNED {
        let wide = if ty == "i256" { ty } else { "i256" };
        let source = format!(
            "fn f(a: secret {ty}, b: secret {ty}) -> {wide} {{
                let c = (a *% b) -% (a +% b);
                return ((c == a) as {wide}) +% (c as {wide});
            }}"
        );
        let program = compile_ok(&source);
        assert!(milkybar_lang::secrecy::check(&program).is_empty(), "{ty}");
        let lowered = lower_program(&program, "f", &profile).unwrap();
        let mut traces = BTreeSet::new();
        for &a in &boundaries(int(ty)) {
            for &b in &boundaries(int(ty)) {
                let args = [a, b].map(Value::Int);
                agree(&program, &lowered, &args, &profile).unwrap();
                let words = lowered.manifest.encode_args(&args).unwrap();
                let mut digest = TraceDigest::new();
                let run = (lowered.artifact)
                    .execute_observed(lowered.entry, &words, &profile, &mut digest)
                    .unwrap();
                let VmOutcome::Success { gas_used, .. } = run else {
                    panic!("{run:?}");
                };
                traces.insert((gas_used, format!("{:?}", digest.finish())));
            }
        }
        assert_eq!(traces.len(), 1, "{ty}");
    }
}
