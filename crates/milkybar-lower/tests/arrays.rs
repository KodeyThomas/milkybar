//! Fixed-size scalar arrays against the reference interpreter, including
//! sticky bounds traps resolved to their source site.

mod support;

use milkybar_lang::value::Value;
use milkybar_vm::Profile;
use support::*;

fn profile() -> Profile {
    Profile::researcher(10_000_000)
}

fn run(source: &str, rows: &[(&str, Vec<Vec<Value>>)]) {
    support::run(source, &profile(), rows);
}

fn wides(values: &[[u64; 4]]) -> Vec<Vec<Value>> {
    values.iter().map(|v| vec![wide(*v)]).collect()
}

#[test]
fn construction_read_and_len_differential() {
    let source = r#"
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
"#;
    run(
        source,
        &[
            ("list", singles([0, 1, 2, 7, 128, 255], 8)),
            ("flags", bools(1)),
            (
                "wide",
                wides(&[[0, 0, 0, 0], [1, 0, 0, 0], [0, 0, 0, 1], [u64::MAX; 4]]),
            ),
        ],
    );
}

#[test]
fn copy_and_value_semantics_differential() {
    let source = r#"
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
"#;
    let values = || singles([0, 1, 2, 42, 255], 8);
    run(
        source,
        &[
            ("copy", values()),
            ("reassign", values()),
            ("alias", values()),
            ("empty_copy", vec![vec![]]),
        ],
    );
}

#[test]
fn evaluation_order_and_repeat_once_differential() {
    let source = r#"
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
"#;
    let rows: Vec<_> = [
        "literal_order",
        "repeat_zero_still_evaluates",
        "write_order",
        "read_base_before_index",
    ]
    .into_iter()
    .map(|entry| (entry, vec![vec![]]))
    .collect();
    run(source, &rows);
}

#[test]
fn bounds_traps_map_to_the_source_site() {
    let source = r#"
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
fn literal_index(a: u64) -> u8 {
    return [10u8, 20u8][a];
}
"#;
    run(
        source,
        &[
            ("read", singles([0, 1, 2], 64)),
            ("write", singles([0, 1, 2], 64)),
            ("entry", singles([1], 64)),
            ("literal_index", singles([0, 1], 64)),
        ],
    );
    let program = compile_ok(source);
    for (entry, values) in [
        ("read", &[3, 4, 100, u64::MAX][..]),
        ("write", &[3, 4, 100, u64::MAX]),
        ("empty", &[0, 1, u64::MAX]),
        ("entry", &[2, 3, u64::MAX]),
        ("literal_index", &[2, 3, u64::MAX]),
    ] {
        traps(&program, entry, &profile(), values);
    }
}

#[test]
fn lane_traversal_and_callee_arrays_differential() {
    let source = r#"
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
"#;
    let seeds = [0, 1, 2, 7, 42, 0x9E37_79B9_7F4A_7C15, u64::MAX];
    run(
        source,
        &[
            ("lane_mix", singles(seeds, 64)),
            ("entry", singles([0, 1, 2, 7, 100, u64::MAX], 64)),
            ("pick", singles(0..=255, 8)),
            ("toggle", bools(1)),
        ],
    );
}

#[test]
fn shadowing_loop_locals_and_len_differential() {
    let source = r#"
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
"#;
    run(
        source,
        &[
            ("shadow", singles([0, 1, 2, 42, 255], 8)),
            ("loop_local", singles(0..=12, 8)),
            ("lens", singles([0, 1, 2, 255], 8)),
            ("local_len", singles([0, 1, 2, 255], 8)),
            ("empty_literal", vec![vec![]]),
        ],
    );
}
