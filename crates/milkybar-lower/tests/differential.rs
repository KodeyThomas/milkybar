//! Differential checks against the reference interpreter.
//!
//! The interpreter is the semantic oracle for concrete values and normal
//! rejections; compiled gas and memory are deliberately not compared.

mod common;

use common::compile_ok;
use milkybar_lang::ir::Program;
use milkybar_lang::u256::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, InterpOptions, Outcome as LangOutcome, TrapKind as LangTrapKind, call_function,
};
use milkybar_lower::{Lowered, TRAP_ARITHMETIC_OVERFLOW, TRAP_DIVISION_BY_ZERO, lower_program};
use milkybar_vm::u256::U256 as VmU256;
use milkybar_vm::{Outcome as VmOutcome, TrapKind as VmTrapKind};
use milkybar_vm::{Profile, opcode};

fn profile() -> Profile {
    Profile::researcher(10_000_000)
}

fn lower_ok(program: &Program, entry: &str) -> Lowered {
    match lower_program(program, entry, &profile()) {
        Ok(lowered) => lowered,
        Err(errors) => panic!("lowering failed: {errors:?}"),
    }
}

fn narrow_arg(value: u64, bits: u32) -> Value {
    Value::Int(LangU256::from_u64(value).truncate(bits))
}

fn wide_arg(limbs: [u64; 4]) -> Value {
    Value::Int(LangU256 { limbs })
}

fn u128_arg(value: u128) -> Value {
    Value::Int(LangU256::from_u128(value))
}

fn word(value: u64) -> VmU256 {
    VmU256::from_u64(value)
}

fn wide_word(limbs: [u64; 4]) -> VmU256 {
    VmU256(limbs)
}

fn u128_word(value: u128) -> VmU256 {
    VmU256::from_u128(value)
}

fn check(lowered: &Lowered, program: &Program, entry: &str, args: &[Value], vm_args: &[VmU256]) {
    check_at(lowered, program, entry, args, vm_args, &profile());
}

fn check_at(
    lowered: &Lowered,
    program: &Program,
    entry: &str,
    args: &[Value],
    vm_args: &[VmU256],
    profile: &Profile,
) {
    let interpreted = call_function(program, entry, args.to_vec(), &InterpOptions::default());
    let executed = match lowered.artifact.execute(lowered.entry, vm_args, profile) {
        Ok(outcome) => outcome,
        Err(error) => panic!("host error for {entry}: {error}"),
    };

    match (interpreted, executed) {
        (Ok(Value::Int(expected)), VmOutcome::Success { output, .. }) => {
            assert_eq!(output.len(), 32, "a scalar result is one word");
            let got = VmU256::from_be_slice(&output);
            assert_eq!(
                got.0, expected.limbs,
                "integer mismatch for {entry} with {args:?}"
            );
        }
        (Ok(Value::Bool(expected)), VmOutcome::Success { output, .. }) => {
            assert_eq!(output.len(), 32, "a bool result is one word");
            let got = VmU256::from_be_slice(&output);
            assert_eq!(got, word(u64::from(expected)), "bool mismatch for {entry}");
        }
        (Ok(Value::Unit), VmOutcome::Success { output, .. }) => {
            assert!(output.is_empty(), "a unit result has empty output");
        }
        (
            Err(CallFailure::Exit(LangOutcome::Reject { span, .. })),
            VmOutcome::Revert { output, origin, .. },
        ) => {
            assert_eq!(output.len(), 32, "a rejection is one tag word");
            let tag_word = VmU256::from_be_slice(&output);
            let tag = lowered
                .rejection_tag(origin, tag_word)
                .expect("compiled rejection tag");
            assert_eq!(tag.span, span, "rejection site mismatch for {entry}");
        }
        (
            Err(CallFailure::Exit(LangOutcome::Trap {
                kind: LangTrapKind::DivisionByZero,
                span,
                ..
            })),
            VmOutcome::Trap {
                kind: VmTrapKind::User(TRAP_DIVISION_BY_ZERO),
                pc,
                ..
            },
        ) => assert_eq!(
            lowered.span_at(pc),
            Some(span),
            "trap site mismatch for {entry}"
        ),
        (
            Err(CallFailure::Exit(LangOutcome::Trap {
                kind: LangTrapKind::ArithmeticOverflow,
                span,
                ..
            })),
            VmOutcome::Trap {
                kind: VmTrapKind::User(TRAP_ARITHMETIC_OVERFLOW),
                pc,
                ..
            },
        ) => assert_eq!(
            lowered.span_at(pc),
            Some(span),
            "overflow trap site mismatch for {entry}"
        ),
        (other_interp, other_vm) => {
            panic!("outcome mismatch for {entry}: {other_interp:?} vs {other_vm:?}");
        }
    }
}

#[test]
fn mix_u64_differential() {
    let source = r#"
fn mix(a: u64, b: u64) -> u64 {
    let c = a * 3u64 + b;
    if c > 100u64 {
        return c - 100u64;
    } else {
        return c + 7u64;
    }
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "mix");
    let values = [
        0,
        1,
        2,
        3,
        7,
        8,
        15,
        16,
        31,
        32,
        33,
        34,
        64,
        99,
        100,
        101,
        127,
        128,
        255,
        256,
        1_000,
        u32::MAX as u64,
        u64::MAX,
    ];
    for &a in &values {
        for &b in &values {
            check(
                &lowered,
                &program,
                "mix",
                &[narrow_arg(a, 64), narrow_arg(b, 64)],
                &[word(a), word(b)],
            );
        }
    }
}

#[test]
fn narrow_u8_differential() {
    let source = r#"
fn narrow(a: u8, b: u8) -> u8 {
    let s = a + b;
    let p = a * b;
    let d = s - p;
    let n = ~d;
    let q = (n ^ s) + (a << 3u8);
    let r = q / (b | 1u8);
    let w = 8u8;
    let sat = (a << w) + (a >> w);
    return (r % 251u8) + (a >> 2u8) + sat;
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "narrow");
    let values = [
        0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 200, 254, 255,
    ];
    for &a in &values {
        for &b in &values {
            let args = [narrow_arg(a, 8), narrow_arg(b, 8)];
            let vm_args = [word(a), word(b)];
            check(&lowered, &program, "narrow", &args, &vm_args);
        }
    }
}

#[test]
fn divmix_u32_differential() {
    let source = r#"
fn divmix(a: u32, b: u32) -> u64 {
    let q = (a / b) as u64;
    let r = (a % b) as u64;
    return (q << 32u64) + r;
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "divmix");
    let values: [u64; 10] = [0, 1, 2, 3, 10, 255, 256, 65_535, 65_536, u32::MAX as u64];
    for &a in &values {
        for &b in &values {
            let args = [narrow_arg(a, 32), narrow_arg(b, 32)];
            let vm_args = [word(a), word(b)];
            check(&lowered, &program, "divmix", &args, &vm_args);
        }
    }
}

/// `+% -% *%` wrap, and agree with the interpreter at both ISAs.
#[test]
fn wrapping_operators_differential_at_both_isas() {
    let source = r#"
fn w8(a: u8, b: u8) -> u8 { return (a +% b) ^ (a -% b) ^ (a *% b) ^ (b -% a *% b); }
fn w64(a: u64, b: u64) -> u64 { return (a +% b) ^ (a -% b) ^ (a *% b) ^ (b -% a *% b); }
fn w128(a: u128, b: u128) -> u128 { return (a +% b) ^ (a -% b) ^ (a *% b) ^ (b -% a *% b); }
fn w256(a: u256, b: u256) -> u256 { return (a +% b) ^ (a -% b) ^ (a *% b) ^ (b -% a *% b); }
"#;
    let program = compile_ok(source);
    let limbs = [0, 1, 2, 0xFF, 0x100, u64::MAX];
    for isa in [1, 2] {
        let profile = Profile {
            gas_schedule_id: isa,
            ..profile()
        };
        for (entry, bits) in [("w8", 8), ("w64", 64), ("w128", 128), ("w256", 256)] {
            let lower = |program| match lower_program(program, entry, &profile) {
                Ok(lowered) => lowered,
                Err(errors) => panic!("lowering failed: {errors:?}"),
            };
            let lowered = lower(&program);
            for a in limbs {
                for b in limbs {
                    let word = |x: u64| [x, x >> 3, x, x >> 7];
                    let [a, b] = [word(a), word(b)].map(|w| {
                        let v = LangU256 { limbs: w }.truncate(bits);
                        (Value::Int(v), VmU256(v.limbs))
                    });
                    check_at(
                        &lowered,
                        &program,
                        entry,
                        &[a.0, b.0],
                        &[a.1, b.1],
                        &profile,
                    );
                }
            }
        }
    }
}

#[test]
fn cast_and_u128_differential() {
    let source = r#"
fn cast64(a: u64) -> u8 { return a as u8; }
fn cast128(a: u128) -> u64 { return (a as u64) ^ 0xFFFFu64; }
fn u128_ops(a: u128, b: u128) -> u128 {
    return (a * b) + (a << 64u128) + (b >> 65u128);
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "cast64");
    for value in [0u64, 1, 2, 255, 256, 65_535, 65_536, u64::MAX] {
        check(
            &lowered,
            &program,
            "cast64",
            &[narrow_arg(value, 64)],
            &[word(value)],
        );
    }
    let lowered = lower_ok(&program, "cast128");
    let u128_values: [u128; 6] = [0, 1, 0xFFFF, 1 << 64, 1 << 127, u128::MAX];
    for value in u128_values {
        check(
            &lowered,
            &program,
            "cast128",
            &[u128_arg(value)],
            &[u128_word(value)],
        );
    }
    let lowered = lower_ok(&program, "u128_ops");
    for a in u128_values {
        for b in u128_values {
            check(
                &lowered,
                &program,
                "u128_ops",
                &[u128_arg(a), u128_arg(b)],
                &[u128_word(a), u128_word(b)],
            );
        }
    }
}

#[test]
fn comparison_and_mutable_local_differential() {
    let source = r#"
fn cmp(a: u8, b: u8) -> u8 {
    let mut out: u8 = 0u8;
    if a < b { out = out + 1u8; }
    if a <= b { out = out + 2u8; }
    if a > b { out = out + 4u8; }
    if a >= b { out = out + 8u8; }
    if a == b { out = out + 16u8; }
    if a != b { out = out + 32u8; }
    return out;
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "cmp");
    let values = [0, 1, 2, 3, 7, 8, 63, 64, 127, 128, 200, 254, 255];
    for &a in &values {
        for &b in &values {
            let args = [narrow_arg(a, 8), narrow_arg(b, 8)];
            let vm_args = [word(a), word(b)];
            check(&lowered, &program, "cmp", &args, &vm_args);
        }
    }
}

#[test]
fn bool_short_circuit_and_not_differential() {
    let source = r#"
fn always_false() -> bool { return false; }
fn always_true() -> bool { return true; }
fn boom() -> bool { assert(false); return true; }
fn and_gate(a: bool) -> bool { return a && boom(); }
fn and_true(a: bool) -> bool { return a && always_true(); }
fn or_short(a: bool) -> bool { return a || boom(); }
fn or_false(a: bool) -> bool { return a || always_false(); }
fn not_gate(a: bool) -> bool { return !a; }
fn eq_gate(a: bool, b: bool) -> bool { return a == b; }
"#;
    let program = compile_ok(source);
    for (entry, value) in [("and_gate", false), ("and_gate", true)] {
        let lowered = lower_ok(&program, entry);
        check(
            &lowered,
            &program,
            entry,
            &[Value::Bool(value)],
            &[word(u64::from(value))],
        );
    }
    for entry in ["and_true", "or_false"] {
        for value in [false, true] {
            let lowered = lower_ok(&program, entry);
            check(
                &lowered,
                &program,
                entry,
                &[Value::Bool(value)],
                &[word(u64::from(value))],
            );
        }
    }
    for (entry, value) in [("or_short", false), ("or_short", true)] {
        let lowered = lower_ok(&program, entry);
        check(
            &lowered,
            &program,
            entry,
            &[Value::Bool(value)],
            &[word(u64::from(value))],
        );
    }
    for value in [false, true] {
        let lowered = lower_ok(&program, "not_gate");
        check(
            &lowered,
            &program,
            "not_gate",
            &[Value::Bool(value)],
            &[word(u64::from(value))],
        );
    }
    let lowered = lower_ok(&program, "eq_gate");
    for a in [false, true] {
        for b in [false, true] {
            check(
                &lowered,
                &program,
                "eq_gate",
                &[Value::Bool(a), Value::Bool(b)],
                &[word(u64::from(a)), word(u64::from(b))],
            );
        }
    }
}

/// WS14 decision 12: `bool as uN` is 0 or 1 and lowers to nothing, at both isas.
#[test]
fn bool_casts_differential_at_both_isas() {
    let source = r#"
const ONE: u8 = true as u8;
fn same(x: bool) -> bool { return x; }
fn to8(x: bool) -> u8 { return x as u8; }
fn to256(x: bool) -> u256 { return x as u256; }
fn mask(a: u8, b: u8) -> u256 { return 0u256 -% ((a < b) as u256); }
fn mix(a: u8, b: u8) -> u8 {
    let lt = (a < b) as u8;
    let eq = (a == b) as u8;
    let odd = (!(a > b) && (a & ONE) == ONE) as u8;
    return lt + eq * 2u8 + odd * 4u8 + (false as u8) * 8u8;
}
"#;
    let program = compile_ok(source);
    for isa in [1, 2] {
        let profile = Profile {
            gas_schedule_id: isa,
            ..profile()
        };
        let lower = |entry| match lower_program(&program, entry, &profile) {
            Ok(lowered) => lowered,
            Err(errors) => panic!("lowering failed: {errors:?}"),
        };
        let same = lower("same");
        for entry in ["to8", "to256"] {
            let lowered = lower(entry);
            assert_eq!(lowered.bytes, same.bytes, "{entry} at isa {isa}");
            for x in [false, true] {
                let (args, vm) = ([Value::Bool(x)], [word(x.into())]);
                check_at(&lowered, &program, entry, &args, &vm, &profile);
            }
        }
        for entry in ["mask", "mix"] {
            let lowered = lower(entry);
            for a in [0u64, 1, 2, 3, 255] {
                for b in [0u64, 1, 2, 3, 255] {
                    let (args, vm) = ([narrow_arg(a, 8), narrow_arg(b, 8)], [word(a), word(b)]);
                    check_at(&lowered, &program, entry, &args, &vm, &profile);
                }
            }
        }
    }
}

#[test]
fn calls_and_argument_order_differential() {
    let source = r#"
fn sub(a: u64, b: u64) -> u64 { return a - b; }
fn swapsub(a: u64, b: u64) -> u64 { return sub(b, a); }
fn chain(a: u64) -> u64 { return sub(sub(a, 1u64), 2u64); }
fn tag_a() -> u64 { assert(false); return 1u64; }
fn tag_b() -> u64 { assert(false); return 2u64; }
fn first_rejects() -> u64 { return tag_a() + tag_b(); }
"#;
    let program = compile_ok(source);
    let values = [0, 1, 2, 7, 64, 255, 256, u64::MAX];
    let lowered = lower_ok(&program, "swapsub");
    for &a in &values {
        for &b in &values {
            check(
                &lowered,
                &program,
                "swapsub",
                &[narrow_arg(a, 64), narrow_arg(b, 64)],
                &[word(a), word(b)],
            );
        }
    }
    let lowered = lower_ok(&program, "chain");
    for &a in &values {
        check(
            &lowered,
            &program,
            "chain",
            &[narrow_arg(a, 64)],
            &[word(a)],
        );
    }
    let lowered = lower_ok(&program, "first_rejects");
    check(&lowered, &program, "first_rejects", &[], &[]);
}

/// `vm-isa-1` numbers asserts across the artifact and re-raises a callee's
/// rejection; `vm-isa-2` numbers them within each function, and the VM's
/// revert origin names the function. Both resolve every rejection to its
/// source site.
#[test]
fn assert_tags_and_propagation_differential() {
    let source = r#"
fn check(a: u64) -> u64 {
    assert(a != 0u64);
    assert(a < 100u64);
    return a + 1u64;
}
fn entry(a: u64) -> u64 {
    let b: u64 = check(a);
    assert(b != 50u64);
    return b;
}
"#;
    let program = compile_ok(source);
    for isa in [1, 2] {
        let profile = Profile {
            gas_schedule_id: isa,
            ..profile()
        };
        let lowered = match lower_program(&program, "entry", &profile) {
            Ok(lowered) => lowered,
            Err(errors) => panic!("lowering failed: {errors:?}"),
        };
        let index = |name| lowered.function(name).unwrap().vm_index;
        let tags: Vec<_> = lowered
            .rejection_tags
            .iter()
            .map(|t| (t.function.as_str(), t.tag, t.scope))
            .collect();
        let want = match isa {
            1 => vec![("check", 1, None), ("check", 2, None), ("entry", 3, None)],
            _ => vec![
                ("check", 1, Some(index("check"))),
                ("check", 2, Some(index("check"))),
                ("entry", 1, Some(index("entry"))),
            ],
        };
        assert_eq!(tags, want, "isa {isa}");
        // `vm-isa-2` has no re-raise: no call site reads the return data.
        let code = lowered.artifact.code();
        let mut pc = 0;
        let mut reads = 0;
        while pc < code.len() {
            reads += usize::from(code[pc] == opcode::RETURNDATASIZE);
            pc += lowered.artifact.isa().info(code[pc]).map_or(3, |i| i.len);
        }
        assert_eq!(reads, if isa == 1 { 4 } else { 0 }, "isa {isa}");

        let mut values: Vec<u64> = (0..=105).collect();
        values.push(u64::MAX);
        for value in values {
            check_at(
                &lowered,
                &program,
                "entry",
                &[narrow_arg(value, 64)],
                &[word(value)],
                &profile,
            );
        }
    }
}

#[test]
fn bounded_loop_differential() {
    let source = r#"
fn sum(n: u8) -> u32 {
    let mut acc: u32 = 0u32;
    for i in 0u8..n {
        acc = acc + (i as u32);
    }
    return acc;
}
fn find(n: u8) -> u8 {
    for i in 0u8..n {
        if i == 3u8 {
            return i;
        }
    }
    return n;
}
fn nested(n: u8) -> u8 {
    let mut out: u8 = 0u8;
    for i in 0u8..n {
        for j in 0u8..i {
            out = out + 1u8;
        }
    }
    return out;
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "sum");
    for n in 0..=255u64 {
        check(&lowered, &program, "sum", &[narrow_arg(n, 8)], &[word(n)]);
    }
    let lowered = lower_ok(&program, "find");
    for n in 0..=255u64 {
        check(&lowered, &program, "find", &[narrow_arg(n, 8)], &[word(n)]);
    }
    let lowered = lower_ok(&program, "nested");
    for n in 0..=20u64 {
        check(
            &lowered,
            &program,
            "nested",
            &[narrow_arg(n, 8)],
            &[word(n)],
        );
    }
    check(
        &lowered,
        &program,
        "nested",
        &[narrow_arg(255, 8)],
        &[word(255)],
    );
}

#[test]
fn control_flow_shapes_differential() {
    let source = r#"
fn shadow(a: u64) -> u64 {
    let x = a + 1u64;
    let mut out: u64 = 0u64;
    {
        let x = x * 2u64;
        out = x;
    }
    return out + x;
}
fn classify(a: u8) -> u8 {
    if a < 10u8 { return 1u8; }
    else if a < 100u8 { return 2u8; }
    else { return 3u8; }
}
fn first(n: u8) -> u8 {
    for i in 0u8..n {
        return 7u8;
    }
    return n;
}
fn id(a: u64) -> u64 { return a; }
fn discard(a: u64) -> u64 { id(a); return a + 1u64; }
fn touch(a: u64) -> () { assert(a > 0u64); }
fn caller(a: u64) -> u64 { touch(a); return a; }
fn guarded(a: u64) -> u64 {
    if a > 0u64 { assert(a < 10u64); }
    return a;
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "shadow");
    for value in [0u64, 1, 2, 5, 100, u64::MAX] {
        check(
            &lowered,
            &program,
            "shadow",
            &[narrow_arg(value, 64)],
            &[word(value)],
        );
    }
    let lowered = lower_ok(&program, "classify");
    for value in 0..=255u64 {
        check(
            &lowered,
            &program,
            "classify",
            &[narrow_arg(value, 8)],
            &[word(value)],
        );
    }
    let lowered = lower_ok(&program, "first");
    for value in 0..=255u64 {
        check(
            &lowered,
            &program,
            "first",
            &[narrow_arg(value, 8)],
            &[word(value)],
        );
    }
    let lowered = lower_ok(&program, "discard");
    for value in [0u64, 1, 2, 100, u64::MAX] {
        check(
            &lowered,
            &program,
            "discard",
            &[narrow_arg(value, 64)],
            &[word(value)],
        );
    }
    let lowered = lower_ok(&program, "caller");
    for value in [0u64, 1, 2, 100] {
        check(
            &lowered,
            &program,
            "caller",
            &[narrow_arg(value, 64)],
            &[word(value)],
        );
    }
    let lowered = lower_ok(&program, "guarded");
    for value in [0u64, 1, 5, 9, 10, 11, 100] {
        check(
            &lowered,
            &program,
            "guarded",
            &[narrow_arg(value, 64)],
            &[word(value)],
        );
    }
}

#[test]
fn unit_call_positions_are_preserved() {
    let source = r#"
fn g() -> () { return; }
fn as_statement() -> u64 { g(); return 1u64; }
fn as_return() -> () { return g(); }
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "as_statement");
    check(&lowered, &program, "as_statement", &[], &[]);
    let lowered = lower_ok(&program, "as_return");
    check(&lowered, &program, "as_return", &[], &[]);
}

#[test]
fn unit_entry_differential() {
    let source = r#"
fn run(a: u64) -> () {
    assert(a > 0u64);
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "run");
    for value in [0u64, 1, 2, 100] {
        check(
            &lowered,
            &program,
            "run",
            &[narrow_arg(value, 64)],
            &[word(value)],
        );
    }
}

#[test]
fn scalar_constants_differential() {
    let source = r#"
const K: u64 = 0xFFFFFFFFFFFFFFFFu64;
const B: bool = true;
const K8: u8 = 200u8 +% 100u8;
fn konst(a: u64) -> u64 { return a & K; }
fn konst_bool() -> bool { return B; }
fn konst8() -> u8 { return K8; }
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "konst");
    for value in [0u64, 1, 255, u64::MAX] {
        check(
            &lowered,
            &program,
            "konst",
            &[narrow_arg(value, 64)],
            &[word(value)],
        );
    }
    let lowered = lower_ok(&program, "konst_bool");
    check(&lowered, &program, "konst_bool", &[], &[]);
    let lowered = lower_ok(&program, "konst8");
    check(&lowered, &program, "konst8", &[], &[]);
}

#[test]
fn u256_differential() {
    let source = r#"
const M: u256 = 0x0123456789ABCDEFu256;
fn wide(a: u256, b: u256) -> u256 {
    return (((a * b) + (a / (b | 1u256))) ^ ~a) + M;
}
fn wide_shift(a: u256) -> u256 {
    let w = 256u256;
    return (a << w) + (a >> w);
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "wide");
    let values: [[u64; 4]; 7] = [
        [0, 0, 0, 0],
        [1, 0, 0, 0],
        [2, 0, 0, 0],
        [0, 1, 0, 0],
        [0, 0, 1, 0],
        [0, 0, 0, 1 << 63],
        [u64::MAX; 4],
    ];
    for a in values {
        for b in values {
            check(
                &lowered,
                &program,
                "wide",
                &[wide_arg(a), wide_arg(b)],
                &[wide_word(a), wide_word(b)],
            );
        }
    }
    let lowered = lower_ok(&program, "wide_shift");
    for value in values {
        check(
            &lowered,
            &program,
            "wide_shift",
            &[wide_arg(value)],
            &[wide_word(value)],
        );
    }
}

/// Checked `+ - *` and narrowing `as` trap (`TRAP_ARITHMETIC_OVERFLOW`) at the same span as
/// the interpreter's `ArithmeticOverflow`, at every width and both ISAs (WS16 M4).
#[test]
fn checked_arithmetic_traps_at_the_same_span_at_both_isas() {
    let source = r#"
fn c8(a: u8, b: u8) -> u8 { return ((a + b) ^ (a - b)) ^ ((a * b) ^ ((a as u256) as u8)); }
fn c64(a: u64, b: u64) -> u64 { return ((a + b) ^ (a - b)) ^ (a * b); }
fn c128(a: u128, b: u128) -> u64 { return (((a + b) ^ (a - b)) ^ (a * b)) as u64; }
fn c256(a: u256, b: u256) -> u256 { return ((a + b) ^ (a - b)) ^ (a * b); }
"#;
    let program = compile_ok(source);
    let limbs = [0, 1, 2, 0xFF, 0x100, u64::MAX];
    for isa in [1, 2] {
        let profile = Profile {
            gas_schedule_id: isa,
            ..profile()
        };
        for (entry, bits) in [("c8", 8), ("c64", 64), ("c128", 128), ("c256", 256)] {
            let lowered = lower_program(&program, entry, &profile).expect("lowers");
            let (mut ok, mut trapped) = (0, 0);
            for a in limbs {
                for b in limbs {
                    let word = |x: u64| [x, x >> 3, x, x >> 7];
                    let [a, b] = [word(a), word(b)].map(|w| {
                        let v = LangU256 { limbs: w }.truncate(bits);
                        (Value::Int(v), VmU256(v.limbs))
                    });
                    let args = [a.0, b.0];
                    match call_function(&program, entry, args.to_vec(), &InterpOptions::default()) {
                        Ok(_) => ok += 1,
                        Err(_) => trapped += 1,
                    }
                    check_at(&lowered, &program, entry, &args, &[a.1, b.1], &profile);
                }
            }
            assert!(
                ok > 0 && trapped > 0,
                "{entry}: {ok} ran, {trapped} trapped"
            );
        }
    }
}

/// An operation the bounds prove emits no check: it lowers to the bytes of its wrapping form,
/// and a proven narrowing `as` costs nothing at all.
#[test]
fn proven_operations_are_not_checked() {
    let lower = |source: &str| {
        let program = compile_ok(source);
        lower_ok(&program, "f").bytes
    };
    assert_eq!(
        lower("fn f(a: u64, b: u64) -> u128 { return ((a as u128) * (b as u128)) >> 1u128; }"),
        lower("fn f(a: u64, b: u64) -> u128 { return ((a as u128) *% (b as u128)) >> 1u128; }"),
    );
    assert_eq!(
        lower("fn f(a: u256) -> u64 { return (a & 0xFFFFFFFFFFFFFFFFu256) as u64; }"),
        lower("fn f(a: u256) -> u256 { return a & 0xFFFFFFFFFFFFFFFFu256; }"),
    );
    assert!(
        lower("fn f(a: u256) -> u64 { return (a & 0xFFFFFFFFFFFFFFFFu256) as u64; }").len()
            < lower("fn f(a: u256) -> u64 { return a as u64; }").len()
    );
}

/// `checked_*` and `saturating_*` never trap, agree with the interpreter at every width and both
/// ISAs, and the interpreter agrees with `u128` arithmetic below 64 bits (WS16 M5).
#[test]
fn checked_and_saturating_builtins_differential_at_both_isas() {
    let ops = ["add", "sub", "mul"];
    let widths = [8, 64, 128, 256];
    let mut source = String::new();
    for w in widths {
        for op in ops {
            source += &format!(
                "fn v_{op}_{w}(a: u{w}, b: u{w}) -> u{w} {{ return checked_{op}(a, b).v; }}\n\
                 fn ok_{op}_{w}(a: u{w}, b: u{w}) -> bool {{ return checked_{op}(a, b).ok; }}\n\
                 fn sat_{op}_{w}(a: u{w}, b: u{w}) -> u{w} {{ return saturating_{op}(a, b); }}\n"
            );
        }
    }
    let program = compile_ok(&source);
    let limbs = [0, 1, 2, 0xFF, 0x100, u64::MAX];
    for isa in [1, 2] {
        let profile = Profile {
            gas_schedule_id: isa,
            ..profile()
        };
        for w in widths {
            for (i, op) in ops.into_iter().enumerate() {
                for kind in ["v", "ok", "sat"] {
                    let entry = format!("{kind}_{op}_{w}");
                    let lowered = lower_program(&program, &entry, &profile).expect("lowers");
                    for a in limbs {
                        for b in limbs {
                            let word = |x: u64| [x, x >> 3, x, x >> 7];
                            let [a, b] = [word(a), word(b)].map(|w64| {
                                let v = LangU256 { limbs: w64 }.truncate(w);
                                (Value::Int(v), VmU256(v.limbs))
                            });
                            let args = [a.0.clone(), b.0.clone()];
                            if w <= 64 && isa == 1 {
                                let (Value::Int(x), Value::Int(y)) = (&a.0, &b.0) else {
                                    unreachable!()
                                };
                                let (x, y) = (x.limbs[0] as u128, y.limbs[0] as u128);
                                let exact = [x + y, x.wrapping_sub(y), x * y][i];
                                let fits = exact < 1 << w;
                                let wrapped = exact & ((1 << w) - 1);
                                let clamped = match (fits, op) {
                                    (true, _) => wrapped,
                                    (false, "sub") => 0,
                                    (false, _) => (1 << w) - 1,
                                };
                                let expected = match kind {
                                    "v" => Value::Int(LangU256::from_u128(wrapped)),
                                    "ok" => Value::Bool(fits),
                                    _ => Value::Int(LangU256::from_u128(clamped)),
                                };
                                let got = call_function(
                                    &program,
                                    &entry,
                                    args.to_vec(),
                                    &InterpOptions::default(),
                                );
                                assert_eq!(got.ok(), Some(expected), "{entry}({x}, {y})");
                            }
                            check_at(&lowered, &program, &entry, &args, &[a.1, b.1], &profile);
                        }
                    }
                }
            }
        }
    }
}
