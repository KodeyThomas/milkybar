//! Differential checks for structs: every `test` block runs on the interpreter
//! (the semantic oracle) and as a lowered driver on the VM, and the outcome
//! classes and values must agree. Gas and memory are not compared.

use milkybar_lang::{InterpOptions, compile};
use milkybar_lower::{CompiledTestOutcome, run_tests_differential};
use milkybar_vm::Profile;

const STRUCTS: &str = r#"
struct Point { x: u256, y: u256 }
struct Key { ok: bool, b: [u8; 4] }
struct Pair { p: Point, k: Key, n: u64 }

fn point(x: u256, y: u256) -> Point { return Point { y: y, x: x }; }
fn swap(p: Point) -> Point { return Point { x: p.y, y: p.x }; }
fn bad() -> Key { return Key { ok: false, b: [0u8; 4] }; }
fn sum(k: Key) -> u64 {
    let mut s = 0u64;
    for i in 0..4u64 { s = s + (k.b[i] as u64); }
    return s;
}
fn mutate(p: Pair) -> u64 {
    let mut q = p;
    q.p.x = 99u256;
    q.k.b[3] = 7u8;
    return q.n;
}
fn reject(v: u64) -> u64 { assert(false); return v; }

test "literal and field reads" {
    let p = point(1u256, 2u256);
    assert(p.x == 1u256 && p.y == 2u256);
    assert(swap(p).x == 2u256);
    assert(point(5u256, 6u256).y == 6u256);
}

test "nested fields and array fields" {
    let pair = Pair { n: 3u64, p: point(4u256, 5u256), k: Key { ok: true, b: [1u8, 2u8, 3u8, 4u8] } };
    assert(pair.p.y == 5u256);
    assert(pair.k.b[2] == 3u8 && len(pair.k.b) == 4u64);
    assert(sum(pair.k) == 10u64);
    assert(!bad().ok && bad().b[1] == 0u8);
}

test "field writes have value semantics" {
    let mut pair = Pair { p: point(1u256, 2u256), k: bad(), n: 8u64 };
    let copy = pair;
    pair.p.x = 10u256;
    pair.k.b[1] = 9u8;
    pair.k.ok = true;
    assert(copy.p.x == 1u256 && copy.k.b[1] == 0u8 && !copy.k.ok);
    assert(pair.p.x == 10u256 && pair.k.b[1] == 9u8 && pair.k.ok);
    assert(mutate(pair) == 8u64 && pair.p.x == 10u256 && pair.k.b[3] == 0u8);
    pair.p = swap(pair.p);
    assert(pair.p.x == 2u256 && pair.p.y == 10u256);
    pair.k = copy.k;
    assert(pair.k.b[1] == 0u8);
}

test "struct and array equality" {
    let a = point(1u256, 2u256);
    let b = swap(swap(a));
    assert(a == b);
    assert(a != swap(a));
    assert(bad() == Key { ok: false, b: [0u8; 4] });
    assert(bad().b != [0u8, 0u8, 1u8, 0u8]);
}

test "literal fields evaluate in source order" {
    let p = Point { y: reject(1u64) as u256, x: reject(2u64) as u256 };
    assert(p.x == 0u256);
}

test "an out-of-bounds field write traps" {
    let mut k = bad();
    let i = 4u64;
    k.b[i] = 1u8;
}
"#;

#[test]
fn structs_agree_with_the_interpreter() {
    let program = compile(STRUCTS).unwrap_or_else(|d| panic!("compile failed: {d:?}"));
    let report = run_tests_differential(
        &program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    assert_eq!(report.tests.len(), 6);
    for run in &report.tests {
        assert!(run.agreed(), "{}: {:?}", run.name, run.verdict);
    }
    let outcomes: Vec<_> = report.tests.iter().map(|run| &run.compiled).collect();
    assert!(outcomes[..4].iter().all(|o| o.is_return()), "{outcomes:?}");
    assert!(
        matches!(outcomes[4], CompiledTestOutcome::Reject { .. }),
        "{:?}",
        outcomes[4]
    );
    assert!(
        matches!(outcomes[5], CompiledTestOutcome::Trap { .. }),
        "{:?}",
        outcomes[5]
    );
}
