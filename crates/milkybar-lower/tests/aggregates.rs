#[path = "../../milkybar-lang/tests/common/frontends.rs"]
mod frontends;

use frontends::compile;
use milkybar_lang::ir::Program;
use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, codes, preview};
use milkybar_lower::{
    CompiledTestOutcome as Out, EntryShape, lower_program_with_shape, run_tests_differential,
};
use milkybar_vm::{Outcome, Profile};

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
    assert(true);
}
"#;

const NESTED: &str = r#"
struct P { x: u64, inf: bool }
struct Curve { g: P, pts: [P; 3], rows: [[u8; 2]; 2] }

const G: P = P { x: 7u64, inf: false };
const TABLE: [P; 3] = [P { x: 1u64, inf: false }, P { x: 2u64, inf: false }, P { x: 0u64, inf: true }];
const GRID: [[u8; 2]; 2] = [[1u8, 2u8], [3u8, 4u8]];

fn grid() -> [[u8; 2]; 2] { return [[5u8, 6u8], [7u8, 8u8]]; }
fn total(t: [P; 3]) -> u64 {
    let mut s = 0u64;
    for i in 0..3u64 { if !t[i].inf { s = s + t[i].x; } }
    return s;
}
fn curve() -> Curve { return Curve { g: G, pts: TABLE, rows: GRID }; }
fn reject(v: u64) -> u64 { assert(false); return v; }

test "nested arrays" {
    let mut a = grid();
    assert(a[1][0] == 7u8 && len(a) == 2u64 && len(a[0]) == 2u64);
    let row = a[1];
    a[1][1] = 9u8;
    assert(row[1] == 8u8 && a[1][1] == 9u8);
    a[0] = row;
    assert(a[0][0] == 7u8 && a == [[7u8, 8u8], [7u8, 9u8]]);
}

test "arrays of structs and repeats" {
    let mut ps = [P { x: 3u64, inf: false }; 3];
    ps[1].x = 4u64;
    ps[2] = P { x: 0u64, inf: true };
    assert(total(ps) == 7u64 && ps[0].x == 3u64);
    let mut rows = [[0u64; 2]; 3];
    rows[2][1] = 5u64;
    assert(rows[2][1] == 5u64 && rows[0][1] == 0u64);
}

test "aggregate constants are copied on read" {
    let mut t = TABLE;
    t[0].x = 100u64;
    assert(TABLE[0].x == 1u64 && t[0].x == 100u64);
    assert(G.x == 7u64 && GRID[1][1] == 4u8 && total(TABLE) == 3u64);
    let mut c = curve();
    c.pts[2].inf = false;
    c.rows[0][1] = 0u8;
    assert(total(c.pts) == 3u64 && c.rows[0] == [1u8, 0u8] && curve().rows == GRID);
}

test "nested writes evaluate the outer index first" {
    let mut a = GRID;
    a[reject(0u64)][reject(1u64)] = 1u8;
    assert(true);
}

test "nested writes check the inner index first" {
    let mut a = GRID;
    let i = 2u64;
    let j = 5u64;
    a[i][j] = 1u8;
    assert(true);
}
"#;

const LITERALS: &str = r#"
struct Point { x: u64, y: u64 }
struct Key { ok: bool, b: [u8; 4] }
struct Pair { p: Point, k: Key, n: u64 }
struct Grid { rows: [[Point; 2]; 2], last: [Key; 1] }

fn reject(v: u64) -> u64 { assert(false); return v; }
fn pair(n: u64) -> Pair {
    return Pair { p: Point { x: n, y: n + 1u64 }, k: Key { ok: n == 0u64, b: [n as u8; 4] }, n: n };
}

test "a literal in a loop starts afresh" {
    let mut sum = 0u64;
    let mut kept = pair(9u64);
    for i in 0..3u64 {
        let mut now = Pair { p: Point { x: i, y: 0u64 }, k: Key { ok: i == 0u64, b: [0u8; 4] }, n: i };
        assert(now.p.y == 0u64 && now.k.b == [0u8; 4] && now.k.ok == (i == 0u64));
        assert(i == 0u64 || kept.n + 1u64 == i && kept.k.b[3] == 7u8);
        now.p.y = 5u64;
        now.k.b[3] = 7u8;
        kept = now;
        sum = sum + now.p.x + now.p.y;
    }
    assert(sum == 18u64);
}

test "an assignment reads the value that it replaces" {
    let mut a = Pair { p: Point { x: 1u64, y: 2u64 }, k: Key { ok: true, b: [1u8, 2u8, 3u8, 4u8] }, n: 3u64 };
    a = Pair {
        p: Point { x: a.p.y, y: a.p.x },
        k: Key { ok: !a.k.ok, b: [a.k.b[3], a.k.b[2], a.k.b[1], a.k.b[0]] },
        n: a.p.x + a.p.y + a.n
    };
    assert(a.p == Point { x: 2u64, y: 1u64 } && a.n == 6u64);
    assert(!a.k.ok && a.k.b == [4u8, 3u8, 2u8, 1u8]);
    let mut rows = [[1u8, 2u8], [3u8, 4u8]];
    rows = [[rows[1][1], rows[1][0]], rows[0]];
    assert(rows == [[4u8, 3u8], [1u8, 2u8]]);
}

test "literals of one expression are apart" {
    let pairs = [pair(1u64), Pair { n: 2u64, p: pair(1u64).p, k: Key { ok: false, b: pair(2u64).k.b } }];
    assert(pairs[0] == pair(1u64) && pairs[1].p.y == 2u64 && pairs[1].k.b[0] == 2u8);
    assert(Point { x: 1u64, y: 2u64 } != Point { x: 2u64, y: 1u64 });
}

test "repeats of literals" {
    let mut g = Grid { rows: [[Point { x: 1u64, y: 2u64 }; 2]; 2], last: [Key { ok: true, b: [3u8; 4] }; 1] };
    assert(g.rows[1][1] == g.rows[0][0] && g.rows[1][0].y == 2u64);
    assert(g.last[0].ok && g.last[0].b == [3u8, 3u8, 3u8, 3u8]);
    g.rows[0][1].x = 9u64;
    assert(g.rows[0][0].x == 1u64 && g.rows[1][1].x == 1u64);
}

test "a repeat of no elements evaluates its element" {
    let none = [Point { x: reject(1u64), y: 0u64 }; 0];
    assert(len(none) == 0u64);
}

test "an earlier part rejects before a nested part traps" {
    let zero = 0u64;
    let a = Pair { n: reject(1u64), p: Point { x: 1u64 / zero, y: 0u64 }, k: pair(0u64).k };
    assert(a.n == 1u64);
}

test "a nested part traps before a later part rejects" {
    let zero = 0u64;
    let a = Pair { p: Point { x: 1u64 / zero, y: 0u64 }, n: reject(1u64), k: pair(0u64).k };
    assert(a.n == 1u64);
}
"#;

const BYTES: &str = r#"
const TAG: bytes = b"BIP0340/aux";
fn twice(b: bytes) -> bytes { return b + b; }
fn append(b: bytes) -> bytes { return b + b"x"; }
fn tail(b: bytes, n: u64) -> bytes { return b[n..len(b)]; }

test "concatenation" {
    let a: bytes = b"ab";
    let c = a + b"" + b"cd";
    assert(len(c) == 4u64 && c[0] == 0x61u8 && c[3] == 0x64u8);
    assert(twice(c) == b"abcdabcd");
    let mut t = TAG + TAG;
    t[0] = 0x62u8;
    assert(len(t) == 22u64 && t[11] == 0x42u8 && TAG[0] == 0x42u8);
    let mut m: bytes = b"";
    for i in 0..100u64 { m = m + b"x"; }
    assert(len(m) == 100u64 && m[99] == 0x78u8);
    // A literal appended by a callee counts once per call-site loop trip.
    let mut n: bytes = b"";
    for i in 0..40u64 { n = append(n); }
    assert(len(n) == 40u64);
}

test "equality" {
    let empty: bytes = b"";
    let abc: bytes = b"abc";
    let ab: bytes = b"ab";
    assert(empty == b"" && abc == b"abc");
    assert(abc != b"abd" && abc != ab && ab != abc);
}

test "slices" {
    let b: bytes = b"0123456789";
    assert(b[2..5] == b"234" && b[0..0] == b"" && b[0..10] == b);
    assert(b[2..9][1..3] == b"34" && tail(b, 7u64) == b"789");
}

test "indexed writes have value semantics" {
    let mut b: bytes = b"abc";
    let copy = b;
    b[1] = 0x5au8;
    assert(b == b"aZc" && copy == b"abc");
}

test "a slice past the end traps" {
    let b: bytes = b"abc";
    let hi = 4u64;
    assert(len(b[1..hi]) == 3u64);
}

test "a reversed slice traps" {
    let b: bytes = b"abc";
    let lo = 2u64;
    assert(len(b[lo..1u64]) == 0u64);
}

test "an indexed write past the end traps" {
    let mut b: bytes = b"abc";
    let i = 3u64;
    b[i] = 0u8;
    assert(true);
}
"#;

fn differential(source: &str) -> Vec<Out> {
    outcomes(&compile(source).unwrap_or_else(|d| panic!("compile failed: {d:?}")))
}

fn outcomes(program: &Program) -> Vec<Out> {
    let report = run_tests_differential(
        program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    for run in &report.tests {
        assert!(run.agreed(), "{}: {:?}", run.name, run.verdict);
    }
    report.tests.into_iter().map(|run| run.compiled).collect()
}

#[test]
fn structs_agree_with_the_interpreter() {
    let out = differential(STRUCTS);
    assert_eq!(out.len(), 6);
    assert!(out[..4].iter().all(Out::is_return), "{out:?}");
    assert!(
        matches!(out[4], Out::Reject { .. }) && matches!(out[5], Out::Trap { .. }),
        "{out:?}"
    );
}

#[test]
fn nested_aggregates_agree_with_the_interpreter() {
    let out = differential(NESTED);
    assert_eq!(out.len(), 5);
    assert!(out[..3].iter().all(Out::is_return), "{out:?}");
    assert!(
        matches!(out[3], Out::Reject { .. }) && matches!(out[4], Out::Trap { .. }),
        "{out:?}"
    );
}

#[test]
fn nested_literals_agree_with_the_interpreter() {
    let out = differential(LITERALS);
    assert_eq!(out.len(), 7);
    assert!(out[..4].iter().all(Out::is_return), "{out:?}");
    assert!(
        out[4..6].iter().all(|o| matches!(o, Out::Reject { .. }))
            && matches!(out[6], Out::Trap { .. }),
        "{out:?}"
    );
}

#[test]
fn bytes_agree_with_the_interpreter() {
    let out = differential(BYTES);
    assert_eq!(out.len(), 7);
    assert!(out[..4].iter().all(Out::is_return), "{out:?}");
    assert!(
        out[4..].iter().all(|o| matches!(o, Out::Trap { .. })),
        "{out:?}"
    );
}

#[test]
fn byte_literals_without_a_type_are_buffers_only_in_the_legacy_frontend() {
    let source = r#"
test "equality" {
    assert(b"" == b"" && b"abc" == b"abc");
    assert(b"abc" != b"abd" && b"abc" != b"ab" && b"ab" != b"abc");
}
"#;
    let legacy = milkybar_lang::compile(source).unwrap_or_else(|d| panic!("{d:?}"));
    let out = outcomes(&legacy);
    assert!(out.len() == 1 && out[0].is_return(), "{out:?}");
    let unified = preview::check("m.mb", |_| Some(source.to_string())).checked;
    let errors = unified.unwrap_err();
    assert!(
        errors.iter().any(|d| d.code == codes::CANNOT_INFER),
        "{errors:?}"
    );
}

#[test]
fn concatenation_grows_past_the_entry_capacity() {
    let source = "fn f(x: bytes) -> u64 { let y = x + x; return len(y); }";
    let program = compile(source).unwrap_or_else(|d| panic!("compile failed: {d:?}"));
    let shape = EntryShape::new().with_bytes_arg("x", 1);
    let lowered = lower_program_with_shape(&program, "f", &Profile::default_profile(), &shape)
        .unwrap_or_else(|e| panic!("lowering failed: {e:?}"));
    let args = lowered
        .manifest
        .encode_args(&[Value::Bytes(vec![7; 32])])
        .expect("encode");
    let outcome = lowered
        .artifact
        .execute(lowered.entry, &args, &Profile::default_profile())
        .expect("host accepts");
    let Outcome::Success { output, .. } = outcome else {
        panic!("expected a success, got {outcome:?}");
    };
    assert_eq!(output[31], 64);
}
