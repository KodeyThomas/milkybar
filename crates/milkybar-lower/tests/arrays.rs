mod common;

use common::compile_ok;
use milkybar_lang::ir::Program;
use milkybar_lang::u256::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, InterpOptions, Outcome as LangOutcome, TrapKind as LangTrapKind, call_function,
};
use milkybar_lower::{Lowered, TRAP_ARITHMETIC_OVERFLOW, TRAP_INDEX_OUT_OF_BOUNDS, lower_program};
use milkybar_vm::u256::U256 as VmU256;
use milkybar_vm::{Outcome as VmOutcome, OutcomeClass, Profile, TrapKind as VmTrapKind};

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

fn word(value: u64) -> VmU256 {
    VmU256::from_u64(value)
}

fn wide_word(limbs: [u64; 4]) -> VmU256 {
    VmU256(limbs)
}

fn check(lowered: &Lowered, program: &Program, entry: &str, args: &[Value], vm_args: &[VmU256]) {
    let interpreted = call_function(program, entry, args.to_vec(), &InterpOptions::default());
    let executed = match lowered.artifact.execute(lowered.entry, vm_args, &profile()) {
        Ok(outcome) => outcome,
        Err(error) => panic!("host error for {entry}: {error}"),
    };

    match (interpreted, executed) {
        (Ok(Value::Int(expected)), VmOutcome::Success { output, .. }) => {
            assert_eq!(output.len(), 32, "a scalar result is one word");
            assert_eq!(
                VmU256::from_be_slice(&output).0,
                expected.limbs,
                "integer mismatch for {entry} with {args:?}"
            );
        }
        (Ok(Value::Bool(expected)), VmOutcome::Success { output, .. }) => {
            assert_eq!(output.len(), 32, "a bool result is one word");
            assert_eq!(
                VmU256::from_be_slice(&output),
                word(u64::from(expected)),
                "bool mismatch for {entry}"
            );
        }
        (Ok(Value::Unit), VmOutcome::Success { output, .. }) => {
            assert!(output.is_empty(), "a unit result has empty output");
        }
        (
            Err(CallFailure::Exit(LangOutcome::Reject { span, .. })),
            VmOutcome::Revert { output, origin, .. },
        ) => {
            assert_eq!(output.len(), 32, "a rejection is one tag word");
            let tag = lowered
                .rejection_tag(origin, VmU256::from_be_slice(&output))
                .expect("compiled rejection tag");
            assert_eq!(tag.span, span, "rejection site mismatch for {entry}");
        }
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
        ) => assert_eq!(lowered.span_at(pc), Some(span), "overflow site for {entry}"),
        (other_interp, other_vm) => {
            panic!("outcome mismatch for {entry}: {other_interp:?} vs {other_vm:?}");
        }
    }
}

fn check_bounds_trap(
    lowered: &Lowered,
    program: &Program,
    entry: &str,
    args: &[Value],
    vm_args: &[VmU256],
) {
    let interpreted = call_function(program, entry, args.to_vec(), &InterpOptions::default());
    let executed = match lowered.artifact.execute(lowered.entry, vm_args, &profile()) {
        Ok(outcome) => outcome,
        Err(error) => panic!("host error for {entry}: {error}"),
    };
    assert_eq!(
        executed.class(),
        OutcomeClass::Unknown,
        "a bounds failure is a sticky trap, never an accept or rejection: {executed:?}"
    );

    match (interpreted, executed) {
        (
            Err(CallFailure::Exit(LangOutcome::Trap { kind, span, .. })),
            VmOutcome::Trap {
                kind: VmTrapKind::User(reason),
                pc,
                ..
            },
        ) => {
            assert_eq!(kind, LangTrapKind::IndexOutOfBounds);
            assert_eq!(reason, TRAP_INDEX_OUT_OF_BOUNDS);
            assert_eq!(
                lowered.span_at(pc),
                Some(span),
                "trap site mismatch for {entry} with {args:?}"
            );
        }
        (other_interp, other_vm) => {
            panic!("trap mismatch for {entry}: {other_interp:?} vs {other_vm:?}");
        }
    }
}

#[test]
fn construction_read_and_len_differential() {
    let source = r"
fn list(a: u8) -> u32 {
    let xs = [1u8, a, 3u8];
    let ys = [a; 4];
    return (xs[0] as u32)
        + (xs[1] as u32) * 10u32
        + (xs[2] as u32) * 100u32
        + (ys[2] as u32) * 1000u32
        + (len(xs) as u32) * 10000u32
        + (len(ys) as u32) * 100000u32;
}
fn flags(a: bool) -> bool {
    let xs = [a, true, false];
    return xs[0] && (!xs[2]) && xs[1];
}
fn wide(a: u256) -> u256 {
    let xs = [a, a + 1u256];
    return xs[0] ^ xs[1];
}
";
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "list");
    for a in [0u64, 1, 2, 7, 128, 255] {
        check(&lowered, &program, "list", &[narrow_arg(a, 8)], &[word(a)]);
    }
    let lowered = lower_ok(&program, "flags");
    for a in [false, true] {
        check(
            &lowered,
            &program,
            "flags",
            &[Value::Bool(a)],
            &[word(u64::from(a))],
        );
    }
    let lowered = lower_ok(&program, "wide");
    let values: [[u64; 4]; 4] = [[0, 0, 0, 0], [1, 0, 0, 0], [0, 0, 0, 1], [u64::MAX; 4]];
    for value in values {
        check(
            &lowered,
            &program,
            "wide",
            &[wide_arg(value)],
            &[wide_word(value)],
        );
    }
}

#[test]
fn copy_and_value_semantics_differential() {
    let source = r"
fn copy(a: u8) -> u32 {
    let mut xs = [1u8, a, 3u8];
    let mut ys = xs;
    ys[0] = 9u8;
    let zs = [0u8; 3];
    let mut ws = zs;
    ws[1] = a;
    return (xs[0] as u32)
        + (ys[0] as u32) * 10u32
        + (zs[1] as u32) * 100u32
        + (ws[1] as u32) * 1000u32;
}
fn reassign(a: u8) -> u32 {
    let mut xs = [1u8, 2u8];
    let mut ys = [3u8, 4u8];
    ys = xs;
    xs[0] = 7u8;
    return (ys[0] as u32) + (ys[1] as u32) * 10u32;
}
fn alias(a: u8) -> u32 {
    let mut xs = [1u8, a, 3u8];
    let ys = xs;
    let mut zs = ys;
    zs[2] = 9u8;
    return (xs[2] as u32) + (ys[2] as u32) * 10u32 + (zs[2] as u32) * 100u32;
}
fn empty_copy() -> u64 {
    let xs = [7u8; 0];
    let ys = xs;
    return len(ys);
}
";
    let program = compile_ok(source);
    for entry in ["copy", "reassign", "alias"] {
        let lowered = lower_ok(&program, entry);
        for a in [0u64, 1, 2, 42, 255] {
            check(&lowered, &program, entry, &[narrow_arg(a, 8)], &[word(a)]);
        }
    }
    let lowered = lower_ok(&program, "empty_copy");
    check(&lowered, &program, "empty_copy", &[], &[]);
}

#[test]
fn evaluation_order_and_repeat_once_differential() {
    let source = r"
fn reject_first() -> u8 { assert(false); return 1u8; }
fn reject_second() -> u8 { assert(false); return 2u8; }
fn reject_index() -> u64 { assert(false); return 0u64; }
fn literal_order() -> u8 {
    let xs = [reject_first(), reject_second()];
    return xs[0];
}
fn repeat_zero_still_evaluates() -> u64 {
    let xs = [reject_first(); 0];
    return len(xs);
}
fn write_order() -> u8 {
    let mut xs = [1u8, 2u8];
    xs[reject_index()] = reject_first();
    return xs[0];
}
fn read_base_before_index() -> u8 {
    return [reject_first(), 2u8][reject_index()];
}
";
    let program = compile_ok(source);
    for entry in [
        "literal_order",
        "repeat_zero_still_evaluates",
        "write_order",
        "read_base_before_index",
    ] {
        let lowered = lower_ok(&program, entry);
        check(&lowered, &program, entry, &[], &[]);
    }
}

#[test]
fn bounds_traps_map_to_the_source_site() {
    let source = r"
fn read(a: u64) -> u8 {
    let xs = [1u8, 2u8, 3u8];
    return xs[a];
}
fn write(a: u64) -> u8 {
    let mut xs = [1u8, 2u8, 3u8];
    xs[a] = 9u8;
    return xs[0];
}
fn empty(a: u64) -> u8 {
    let xs = [0u8; 0];
    return xs[a];
}
fn at(a: u64) -> u8 {
    let xs = [1u8, 2u8];
    return xs[a];
}
fn entry(a: u64) -> u8 {
    return at(a);
}
";
    let program = compile_ok(source);
    let read = lower_ok(&program, "read");
    let write = lower_ok(&program, "write");
    let empty = lower_ok(&program, "empty");
    let entry = lower_ok(&program, "entry");
    for a in [0u64, 1, 2] {
        check(&read, &program, "read", &[narrow_arg(a, 64)], &[word(a)]);
        check(&write, &program, "write", &[narrow_arg(a, 64)], &[word(a)]);
    }
    check(&entry, &program, "entry", &[narrow_arg(1, 64)], &[word(1)]);
    for a in [3u64, 4, 100, u64::MAX] {
        check_bounds_trap(&read, &program, "read", &[narrow_arg(a, 64)], &[word(a)]);
    }
    for a in [3u64, 4, 100, u64::MAX] {
        check_bounds_trap(&write, &program, "write", &[narrow_arg(a, 64)], &[word(a)]);
    }
    for a in [0u64, 1, u64::MAX] {
        check_bounds_trap(&empty, &program, "empty", &[narrow_arg(a, 64)], &[word(a)]);
    }
    for a in [2u64, 3, u64::MAX] {
        check_bounds_trap(&entry, &program, "entry", &[narrow_arg(a, 64)], &[word(a)]);
    }
}

#[test]
fn keccak_shaped_lane_traversal_differential() {
    let source = r"
fn lane_mix(seed: u64) -> u64 {
    let mut lanes = [0u64; 25];
    for i in 0u64..25u64 {
        lanes[i] = seed ^ (i * 0x9E3779B97F4A7C15u64);
    }
    let mut copy = lanes;
    for i in 0u64..25u64 {
        let lane = copy[i];
        copy[i] = (lane << 7u64) | (lane >> 57u64);
    }
    let mut acc: u64 = 0u64;
    for row in 0u64..5u64 {
        for col in 0u64..5u64 {
            acc = acc ^ copy[row * 5u64 + col];
        }
    }
    return acc ^ lanes[0] ^ copy[24];
}
";
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "lane_mix");
    for seed in [
        0u64,
        1,
        2,
        7,
        42,
        0x9E37_79B9_7F4A_7C15,
        0xFFFF_FFFF_FFFF_FFFF,
    ] {
        check(
            &lowered,
            &program,
            "lane_mix",
            &[narrow_arg(seed, 64)],
            &[word(seed)],
        );
    }
}

#[test]
fn arrays_in_callees_and_nested_loops_differential() {
    let source = r"
fn row_sum(a: u64) -> u64 {
    let xs = [a, a + 1u64, a + 2u64];
    let mut acc: u64 = 0u64;
    for i in 0u64..3u64 {
        acc = acc + xs[i];
    }
    return acc;
}
fn entry(a: u64) -> u64 {
    return row_sum(a) + row_sum(a + 10u64);
}
fn pick(a: u8) -> u8 {
    let xs = [10u8, 20u8, 30u8, 40u8];
    return xs[(a + 251u8) % 4u8];
}
fn toggle(a: bool) -> bool {
    let mut xs = [false, a];
    xs[0] = !xs[1];
    return xs[0];
}
";
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "entry");
    for a in [0u64, 1, 2, 7, 100, u64::MAX] {
        check(
            &lowered,
            &program,
            "entry",
            &[narrow_arg(a, 64)],
            &[word(a)],
        );
    }
    let lowered = lower_ok(&program, "pick");
    for a in 0..=255u64 {
        check(&lowered, &program, "pick", &[narrow_arg(a, 8)], &[word(a)]);
    }
    let lowered = lower_ok(&program, "toggle");
    for a in [false, true] {
        check(
            &lowered,
            &program,
            "toggle",
            &[Value::Bool(a)],
            &[word(u64::from(a))],
        );
    }
}

#[test]
fn literal_index_shadowing_and_loop_local_differential() {
    let source = r"
fn literal_index(a: u64) -> u8 {
    return [10u8, 20u8][a];
}
fn shadow(a: u8) -> u32 {
    let xs = [1u8, 2u8];
    let mut out = xs[1] as u32;
    {
        let xs = [a, 9u8];
        out = out + (xs[0] as u32) * 10u32;
    }
    return out + (xs[0] as u32) * 100u32;
}
fn loop_local(n: u8) -> u64 {
    let mut acc: u64 = 0u64;
    for i in 0u8..n {
        let mut xs = [7u64; 2];
        xs[0] = i as u64;
        acc = acc + xs[0] + xs[1];
    }
    return acc;
}
";
    let program = compile_ok(source);
    let literal = lower_ok(&program, "literal_index");
    for a in [0u64, 1] {
        check(
            &literal,
            &program,
            "literal_index",
            &[narrow_arg(a, 64)],
            &[word(a)],
        );
    }
    for a in [2u64, 3, u64::MAX] {
        check_bounds_trap(
            &literal,
            &program,
            "literal_index",
            &[narrow_arg(a, 64)],
            &[word(a)],
        );
    }
    let shadow = lower_ok(&program, "shadow");
    for a in [0u64, 1, 2, 42, 255] {
        check(&shadow, &program, "shadow", &[narrow_arg(a, 8)], &[word(a)]);
    }
    let loop_local = lower_ok(&program, "loop_local");
    for n in 0..=12u64 {
        check(
            &loop_local,
            &program,
            "loop_local",
            &[narrow_arg(n, 8)],
            &[word(n)],
        );
    }
}

#[test]
fn len_of_array_expressions_differential() {
    let source = r"
fn lens(a: u8) -> u64 {
    return len([a, a, a]) + len([a; 4]) + len([0u8; 0]);
}
fn local_len(a: u8) -> u64 {
    let xs = [a; 3];
    return len(xs) + len(xs);
}
fn empty_literal() -> u64 {
    let xs: [u8; 0] = [];
    return len(xs);
}
";
    let program = compile_ok(source);
    for entry in ["lens", "local_len"] {
        let lowered = lower_ok(&program, entry);
        for a in [0u64, 1, 2, 255] {
            check(&lowered, &program, entry, &[narrow_arg(a, 8)], &[word(a)]);
        }
    }
    let lowered = lower_ok(&program, "empty_literal");
    check(&lowered, &program, "empty_literal", &[], &[]);
}

#[test]
fn named_lengths_agree_with_literal_ones_on_both_backends() {
    let source = r"
fn mix(a: u8) -> u64 {
    let mut grid: [[u64; N]; N + 1u64] = [[a as u64; N]; N + 1u64];
    grid[N][1] = FILL[a as u64 & 1];
    let s = Sums { total: [0; N] };
    return sum(grid, s).total[N - 1u64];
}
struct Sums { total: [u64; N] }
const N: u64 = 2u64;
table FILL: [u64; N] = [40u64; N];
fn sum(grid: [[u64; N]; N + 1u64], start: Sums) -> Sums {
    let mut s = start;
    for row in 0..len(grid) {
        for i in 0..N {
            s.total[i] = s.total[i] + grid[row][i];
        }
    }
    return s;
}
fn at(i: u64) -> u64 {
    let xs = [7u64; N];
    return xs[i];
}
";
    let literal = source
        .replace("; N]", "; 2]")
        .replace("; N + 1u64]", "; 3]");
    let program = compile_ok(source);
    let twin = compile_ok(&literal);
    let mix = lower_ok(&program, "mix");
    let at = lower_ok(&program, "at");
    assert_eq!(mix.bytes, lower_ok(&twin, "mix").bytes);
    assert_eq!(at.bytes, lower_ok(&twin, "at").bytes);
    for a in [0u64, 1, 255] {
        check(&mix, &program, "mix", &[narrow_arg(a, 8)], &[word(a)]);
    }
    check(&at, &program, "at", &[narrow_arg(1, 64)], &[word(1)]);
    check_bounds_trap(&at, &program, "at", &[narrow_arg(2, 64)], &[word(2)]);
}

#[test]
fn an_instance_agrees_with_the_written_function_on_both_backends() {
    let source = r"
struct Pad<const N: usize, const M: usize> { head: [u64; N], tail: [u64; M] }
fn join<const N: usize, const M: usize>(p: Pad<N, M>) -> [u64; N + M] {
    let mut out = [0u64; N + M];
    for i in 0..N { out[i] = p.head[i]; }
    for i in 0..M { out[N + i] = p.tail[i]; }
    return out;
}
fn at<const L: usize>(xs: [u64; L], i: u64) -> u64 { return xs[i]; }
fn pick(a: u64, i: u64) -> u64 {
    return at(join(Pad { head: [a, a + 1u64], tail: [a + 2u64] }), i);
}
fn empty(i: u64) -> u64 { let none: [u64; 0] = []; return at(none, i); }
fn shift<const N: usize>(x: u64) -> u64 { return x << N; }
fn low(x: u64) -> u64 { return shift::<63>(x); }
fn gone(x: u64) -> u64 { return shift::<64>(x); }
fn below<const M: nat>(x: u64) -> u64 { return x % M; }
fn hour(x: u64) -> u64 { return below::<12>(x); }
fn first<const N: usize>(xs: [u64; N]) -> u64 { return xs[N - 1]; }
fn wraps(i: u64) -> u64 { return first([0u64; 0]) + i; }
";
    let written = r"
struct Pad { head: [u64; 2], tail: [u64; 1] }
fn pick(a: u64, i: u64) -> u64 {
    return at(join(Pad { head: [a, a + 1u64], tail: [a + 2u64] }), i);
}
fn at(xs: [u64; 3], i: u64) -> u64 { return xs[i]; }
fn join(p: Pad) -> [u64; 3] {
    let mut out = [0u64; 3];
    for i in 0..2 { out[i] = p.head[i]; }
    for i in 0..1 { out[2 + i] = p.tail[i]; }
    return out;
}
";
    let program = compile_ok(source);
    let pick = lower_ok(&program, "pick");
    assert_eq!(pick.bytes, lower_ok(&compile_ok(written), "pick").bytes);
    let args = |a: u64, i: u64| ([narrow_arg(a, 64), narrow_arg(i, 64)], [word(a), word(i)]);
    for i in 0..3 {
        let (values, words) = args(7, i);
        check(&pick, &program, "pick", &values, &words);
    }
    let (values, words) = args(7, 3);
    check_bounds_trap(&pick, &program, "pick", &values, &words);
    let empty = lower_ok(&program, "empty");
    check_bounds_trap(&empty, &program, "empty", &[narrow_arg(0, 64)], &[word(0)]);
    for (entry, x) in [
        ("low", 1),
        ("low", 3),
        ("gone", 5),
        ("hour", 14),
        ("wraps", 1),
    ] {
        let lowered = lower_ok(&program, entry);
        check(&lowered, &program, entry, &[narrow_arg(x, 64)], &[word(x)]);
    }
}
