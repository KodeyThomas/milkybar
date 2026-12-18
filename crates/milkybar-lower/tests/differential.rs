//! Scalar programs against the reference interpreter.

mod support;

use milkybar_lang::value::Value;
use milkybar_lower::EntryShape;
use milkybar_vm::Profile;
use support::*;

fn profile() -> Profile {
    Profile::researcher(10_000_000)
}

fn run(source: &str, rows: &[(&str, Vec<Vec<Value>>)]) {
    support::run(source, &profile(), rows);
}

#[test]
fn integer_arithmetic_differential() {
    let source = r#"
fn mix(a: u64, b: u64) -> u64 {
    let c = a * 3u64 + b;
    if c > 100u64 {
        return c - 100u64;
    } else {
        return c + 7u64;
    }
}
fn narrow(a: u8, b: u8) -> u8 {
    let s = a + b;
    let p = a * b;
    let d = s - p;
    let n = ~d;
    let q = (n ^ s) + (a << 3u8);
    let r = q / (b | 1u8);
    let sat = (a << 8u8) + (a >> 8u8);
    return (r % 251u8) + (a >> 2u8) + sat;
}
fn divmix(a: u32, b: u32) -> u64 {
    let q = (a / b) as u64;
    let r = (a % b) as u64;
    return (q << 32u64) + r;
}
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
    let mix = [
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
    let narrow = [
        0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64, 127, 128, 200, 254, 255,
    ];
    let divmix = [0, 1, 2, 3, 10, 255, 256, 65_535, 65_536, u32::MAX as u64];
    let cmp = [0, 1, 2, 3, 7, 8, 63, 64, 127, 128, 200, 254, 255];
    run(
        source,
        &[
            ("mix", pairs(&mix, 64)),
            ("narrow", pairs(&narrow, 8)),
            ("divmix", pairs(&divmix, 32)),
            ("cmp", pairs(&cmp, 8)),
        ],
    );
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
    let values: [u128; 6] = [0, 1, 0xFFFF, 1 << 64, 1 << 127, u128::MAX];
    let mut ops = Vec::new();
    for a in values {
        for b in values {
            ops.push(vec![int128(a), int128(b)]);
        }
    }
    run(
        source,
        &[
            (
                "cast64",
                singles([0, 1, 2, 255, 256, 65_535, 65_536, u64::MAX], 64),
            ),
            ("cast128", values.iter().map(|v| vec![int128(*v)]).collect()),
            ("u128_ops", ops),
        ],
    );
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
    let rows: Vec<_> = ["and_gate", "and_true", "or_short", "or_false", "not_gate"]
        .into_iter()
        .map(|entry| (entry, bools(1)))
        .chain([("eq_gate", bools(2))])
        .collect();
    run(source, &rows);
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
    let values = [0, 1, 2, 7, 64, 255, 256, u64::MAX];
    run(
        source,
        &[
            ("swapsub", pairs(&values, 64)),
            ("chain", singles(values, 64)),
            ("first_rejects", vec![vec![]]),
        ],
    );
}

#[test]
fn assert_tags_and_propagation_differential() {
    let source = r#"
fn check(a: u64) -> u64 {
    assert(a != 0u64);
    assert(a < 100u64);
    return a + 1u64;
}
fn entry(a: u64) -> u64 { return check(a); }
"#;
    let program = compile_ok(source);
    let lowered = lower(&program, "entry", &profile(), &EntryShape::new());
    let tags: Vec<_> = lowered
        .rejection_tags
        .iter()
        .map(|t| (t.tag, t.function.as_str()))
        .collect();
    assert_eq!(tags, [(1, "check"), (2, "check")]);
    run(
        source,
        &[("entry", singles((0..=105).chain([u64::MAX]), 64))],
    );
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
    run(
        source,
        &[
            ("sum", singles(0..=255, 8)),
            ("find", singles(0..=255, 8)),
            ("nested", singles((0..=20).chain([255]), 8)),
        ],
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
    run(
        source,
        &[
            ("shadow", singles([0, 1, 2, 5, 100, u64::MAX], 64)),
            ("classify", singles(0..=255, 8)),
            ("first", singles(0..=255, 8)),
            ("discard", singles([0, 1, 2, 100, u64::MAX], 64)),
            ("caller", singles([0, 1, 2, 100], 64)),
            ("guarded", singles([0, 1, 5, 9, 10, 11, 100], 64)),
        ],
    );
}

#[test]
fn unit_calls_entries_and_constants_differential() {
    let source = r#"
const K: u64 = 0xFFFFFFFFFFFFFFFFu64;
const B: bool = true;
const K8: u8 = 200u8 + 100u8;
fn g() -> () { return; }
fn as_statement() -> u64 { g(); return 1u64; }
fn as_return() -> () { return g(); }
fn run(a: u64) -> () {
    assert(a > 0u64);
}
fn konst(a: u64) -> u64 { return a & K; }
fn konst_bool() -> bool { return B; }
fn konst8() -> u8 { return K8; }
"#;
    run(
        source,
        &[
            ("as_statement", vec![vec![]]),
            ("as_return", vec![vec![]]),
            ("run", singles([0, 1, 2, 100], 64)),
            ("konst", singles([0, 1, 255, u64::MAX], 64)),
            ("konst_bool", vec![vec![]]),
            ("konst8", vec![vec![]]),
        ],
    );
}

#[test]
fn u256_differential() {
    let source = r#"
const M: u256 = 0x0123456789ABCDEFu256;
fn wide(a: u256, b: u256) -> u256 {
    return (((a * b) + (a / (b | 1u256))) ^ ~a) + M;
}
fn wide_shift(a: u256) -> u256 {
    return (a << 256u256) + (a >> 256u256);
}
"#;
    let values: [[u64; 4]; 7] = [
        [0, 0, 0, 0],
        [1, 0, 0, 0],
        [2, 0, 0, 0],
        [0, 1, 0, 0],
        [0, 0, 1, 0],
        [0, 0, 0, 1 << 63],
        [u64::MAX; 4],
    ];
    let mut both = Vec::new();
    for a in values {
        for b in values {
            both.push(vec![wide(a), wide(b)]);
        }
    }
    run(
        source,
        &[
            ("wide", both),
            (
                "wide_shift",
                values.iter().map(|v| vec![wide(*v)]).collect(),
            ),
        ],
    );
}
