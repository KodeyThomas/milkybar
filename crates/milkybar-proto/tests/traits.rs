mod common;

use common::session::{load, on_both, program, text};
use milkybar_lang::{InterpOptions, Span, TrapKind};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::plan::Program;
use milkybar_vm::Profile;

/// How each test ends on both engines, which agree: with the kind of a trap, or without one.
fn ends(source: &str) -> Vec<Option<TrapKind>> {
    let report = run_tests_differential(
        &program(source).checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
            match &test.interpreter {
                Some(InterpTestOutcome::Ok { .. }) => None,
                Some(InterpTestOutcome::Trap { kind, .. }) => Some(*kind),
                other => panic!("{}: {other:?}", test.name),
            }
        })
        .collect()
}

fn stops<'s>(source: &'s str, whole: &Program) -> Vec<Option<(&'s str, String)>> {
    let report = run_tests_differential(
        &whole.checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
            let site = |span: Span| {
                let at = whole
                    .sources()
                    .to_file_span(span)
                    .expect("a site in a file");
                let (_, _, file) = whole.sources().file(span.start);
                file[at.start..at.end].to_string()
            };
            match test.interpreter.as_ref()? {
                InterpTestOutcome::Ok { .. } => None,
                InterpTestOutcome::Reject { span, operator, .. }
                | InterpTestOutcome::Trap { span, operator, .. } => Some((
                    operator.map_or("", |operator| text(source, operator)),
                    site(*span),
                )),
                other => panic!("{}: {other:?}", test.name),
            }
        })
        .collect()
}

const SUM: &str = "import \"std/algebra.mb\" as algebra;
field F = 17u256;
fn sum<T: algebra::Additive, const N: usize>(xs: [T; N]) -> T {
    let mut acc = T::zero();
    for i in 0..N { acc = T::add(acc, xs[i]); }
    return acc;
}
";

#[test]
fn c13_c32_one_sum_serves_every_implementation() {
    let source = format!(
        "{SUM}field G = 23u256;
opaque struct Once {{ v: u8 }}
impl algebra::Additive for Once {{
    fn zero() -> Self {{ return Once {{ v: 9 }}; }}
    fn add(a: Self, b: Self) -> Self {{ assert(false); return a; }}
}}
test \"c13: an empty sum adds nothing\" {{
    let none: [Once; 0] = [];
    assert(sum(none).v == 9);
}}
test \"c32: the sum over F\" {{
    let xs: [F; 3] = [16, 2, 4];
    let ys: [G; 4] = [16, 2, 4, 5];
    let one: [F; 1] = [16];
    assert(sum(xs) == 5 && sum(ys) == 4 && sum(one) == 16);
}}
test \"checked integers\" {{
    assert(sum([1u8, 2, 3]) == 6 && sum([-1i16, 2, -3]) == -2);
    let wide: [UInt<512>; 2] = [7, 8];
    assert(sum(wide) == 15);
}}
test \"an addition overflows\" {{ assert(sum([200u8, 100]) == 44); }}"
    );
    assert_eq!(
        ends(&source),
        [None, None, None, Some(TrapKind::ArithmeticOverflow)]
    );
}

#[test]
fn c68_the_schnorr_program_checks_with_operators() {
    let source = "import \"std/algebra.mb\" as algebra;
field P = 23u256;
field Zq = 11u256;
trait Group: algebra::Module + algebra::Equal { fn generator() -> Self; }
opaque struct Element { value: P }
impl algebra::Equal for Element {
    fn equal(a: Self, b: Self) -> bool { return a.value == b.value; }
}
impl algebra::Additive for Element {
    fn zero() -> Self { return Element { value: 1 }; }
    fn add(a: Self, b: Self) -> Self { return Element { value: a.value * b.value }; }
}
impl algebra::AdditiveGroup for Element {
    fn neg(a: Self) -> Self { return Element { value: pow(a.value, 10u256) }; }
}
impl algebra::Module for Element {
    type Scalar = Zq;
    fn scale(k: Self::Scalar, x: Self) -> Self {
        return Element { value: pow(x.value, Zq::value(k)) };
    }
}
impl Group for Element { fn generator() -> Self { return Element { value: 2 }; } }
fn accepts<T: Group>(key: T, nonce: T, c: T::Scalar, s: T::Scalar) -> bool {
    return s * T::generator() == nonce + c * key;
}
protocol Schnorr {
    role Prover { let x: Zq = 7; }
    role Verifier { let x = 7 * Element::generator(); }
    step commit {
        Prover { let k: Zq = 3; let r = (k * Element::generator()).value; }
        Prover -> Verifier: r;
    }
    step challenge { Verifier { let c: Zq = 5; } Verifier -> Prover: c; }
    step respond {
        Prover { let s = k + c * x; }
        Prover -> Verifier: s;
        Verifier { let held = [x, Element { value: r }]; }
    }
    verify Verifier {
        assert accepts(x, Element { value: r }, c, s);
        assert held == [7 * Element::generator(), Element::generator() * 3] && !(x != held[0]);
    }
}
test \"fixed transcript\" {
    let g = Element::generator();
    let x: Zq = 7;
    let k: Zq = 3;
    let c: Zq = 5;
    let key = x * g;
    let nonce = k * g;
    assert(key.value == 13 && nonce.value == 8);
    assert(k + c * x == 5 && ((k + c * x) * g).value == 9 && (nonce + c * key).value == 9);
    assert(accepts(key, nonce, c, k + c * x));
    assert(!accepts(key, nonce, c, k));
    assert(2 * g == g + g && g * 2 == g - -g && key - key == Element::zero());
}";
    assert_eq!(ends(source), [None]);
    let run = on_both(&program(source), &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!([run.sent(0), run.sent(1), run.sent(2)], [[8], [5], [5]]);
}

const ODD: &str = "import \"std/algebra.mb\" as algebra;
opaque struct Odd { v: i16 }
impl algebra::Additive for Odd {
    fn zero() -> Self { return Odd { v: 0 }; }
    fn add(a: Self, b: Self) -> Self { assert(a.v < 100); return Odd { v: a.v + b.v }; }
}
impl algebra::AdditiveGroup for Odd {
    fn neg(a: Self) -> Self { assert(a.v < 50); return Odd { v: -a.v }; }
}
impl algebra::Semiring for Odd {
    fn one() -> Self { return Odd { v: 1 }; }
    fn mul(a: Self, b: Self) -> Self { return Odd { v: a.v * b.v }; }
}
impl algebra::Ring for Odd {}
impl algebra::Field for Odd {
    fn inverse(a: Self) -> Option<Self> {
        if a.v % 2 == 0 { return Option::None; }
        return Option::Some(Odd { v: 10 * a.v });
    }
}
impl algebra::Module for Odd {
    type Scalar = Self;
    fn scale(k: Self, x: Self) -> Self { return Odd { v: 100 * k.v + x.v }; }
}
fn odd(v: i16) -> Odd { return Odd { v: v }; }
fn first() -> Odd { assert(1 == 2); return odd(1); }
fn second() -> Odd { assert(3 == 4); return odd(1); }
";

#[test]
fn an_instance_keeps_the_operation_of_its_definition() {
    let source = format!(
        "{ODD}fn left<T: algebra::Module>(k: T::Scalar, x: T) -> T {{ return k * x; }}
fn right<T: algebra::Module>(x: T, k: T::Scalar) -> T {{ return x * k; }}
fn times<T: algebra::Semiring>(a: T, b: T) -> T {{ return a * b; }}
fn less<T: algebra::AdditiveGroup>(a: T, b: T) -> T {{ return a - b; }}
fn over<T: algebra::Field>(a: T, b: T) -> T {{ return a / b; }}
fn minus<T: algebra::AdditiveGroup>(a: T) -> T {{ return -a; }}
field F = 17u256;
opaque struct Tag {{ v: F }}
test \"a scalar of its own type\" {{
    assert(left(odd(2), odd(3)).v == 203 && right(odd(2), odd(3)).v == 302);
    assert(times(odd(2), odd(3)).v == 6 && (odd(2) * odd(3)).v == 6);
}}
test \"built-in types\" {{
    let six: F = 6;
    assert(times(3u8, 5) == 15 && less(3i8, 5) == -2 && minus(3i8) == -3);
    assert(over(six, 3) == 2 && less(six, 7) == 16 && over(odd(7), odd(3)).v == 210);
}}
test \"the built-in difference fits\" {{ assert(-1i8 - -128i8 == 127); }}
test \"the negation overflows\" {{ assert(less(-1i8, -128i8) == 127); }}"
    );
    assert_eq!(
        ends(&source),
        [None, None, None, Some(TrapKind::ArithmeticOverflow)]
    );
}

#[test]
fn operands_run_from_left_to_right_and_the_operator_answers_for_its_implementation() {
    let source = format!(
        "{ODD}fn scaled<T: algebra::Module>(x: T, k: T::Scalar) -> T {{ return x * k; }}
fn whole(a: Odd) -> Odd {{ return a + odd(1); }}
impl algebra::Equal for Odd {{
    fn equal(a: Self, b: Self) -> bool {{ return (a + b).v == 2 * a.v; }}
}}
struct Pair {{ n: u8, o: [Odd; 2] }}
test \"1\" {{ let x = first() + second(); assert(1 == 1); }}
test \"2\" {{ let x = first() - second(); assert(1 == 1); }}
test \"3\" {{ let x = first() / second(); assert(1 == 1); }}
test \"4\" {{ let x = scaled(first(), second()); assert(1 == 1); }}
test \"5\" {{ let x = odd(1) + second(); assert(1 == 1); }}
test \"6\" {{ let x = odd(100) + odd(1); assert(1 == 1); }}
test \"7\" {{ let x = odd(100) - odd(50); assert(1 == 1); }}
test \"8\" {{ let x = whole(odd(100)); assert(1 == 1); }}
test \"9\" {{ let x = odd(100) == odd(1); assert(1 == 1); }}
test \"10\" {{ let p = Pair {{ n: 1, o: [odd(1), odd(100)] }}; assert(p != p); }}
test \"11\" {{ let x = odd(32767) * odd(2); assert(1 == 1); }}
test \"12\" {{ let x = odd(1) / odd(2); assert(1 == 1); }}
test \"13\" {{ let x = Odd::add(odd(100), odd(1)); assert(1 == 1); }}"
    );
    let whole = program(&source);
    let at = |operator: &'static str, site: &str| Some((operator, site.to_string()));
    let less = "assert(a.v < 100)";
    assert_eq!(
        stops(&source, &whole),
        [
            at("", "assert(1 == 2)"),
            at("", "assert(1 == 2)"),
            at("", "assert(1 == 2)"),
            at("", "assert(1 == 2)"),
            at("", "assert(3 == 4)"),
            at("odd(100) + odd(1)", less),
            at("odd(100) - odd(50)", "assert(a.v < 50)"),
            at("a + odd(1)", less),
            at("odd(100) == odd(1)", less),
            at("(p != p)", less),
            at("odd(32767) * odd(2)", "a.v * b.v"),
            at("odd(1) / odd(2)", "1 / found"),
            at("", less),
        ]
    );
}

#[test]
fn a_value_scaled_from_the_right_runs_first() {
    let source = format!(
        "{ODD}opaque struct Point {{ v: i16 }}
impl algebra::Additive for Point {{
    fn zero() -> Self {{ return Point {{ v: 0 }}; }}
    fn add(a: Self, b: Self) -> Self {{ return Point {{ v: a.v + b.v }}; }}
}}
impl algebra::AdditiveGroup for Point {{ fn neg(a: Self) -> Self {{ return Point {{ v: -a.v }}; }} }}
impl algebra::Module for Point {{
    type Scalar = Odd;
    fn scale(k: Odd, x: Self) -> Self {{ return Point {{ v: 10 * k.v + x.v }}; }}
}}
fn point() -> Point {{ assert(5 == 6); return Point {{ v: 1 }}; }}
test \"value\" {{
    let p = Point {{ v: 1 }};
    assert((p * odd(2)).v == 21 && (odd(2) * p).v == 21);
}}
test \"point first\" {{ let x = point() * first(); assert(1 == 1); }}
test \"scalar first\" {{ let x = first() * point(); assert(1 == 1); }}"
    );
    let whole = program(&source);
    let at = |site: &str| Some(("", site.to_string()));
    assert_eq!(
        stops(&source, &whole),
        [None, at("assert(5 == 6)"), at("assert(1 == 2)")]
    );
}

#[test]
fn m17_equality_compares_the_parts_that_a_value_has() {
    let source = "import \"std/algebra.mb\" as algebra;
opaque struct Turn { v: u8 }
impl algebra::Equal for Turn {
    fn equal(a: Self, b: Self) -> bool { return 8 / a.v == 8 / b.v; }
}
struct Held<T> { t: T, n: u8 }
struct Named { t: Turn, b: Bytes<2> }
enum Move { Stay, Go(Turn), Both(Turn, bool) }
type Wrapped = distinct Turn;
fn t(v: u8) -> Turn { return Turn { v: v }; }
fn same<T: algebra::Equal>(a: T, b: T) -> bool { return a == b && !(a != b) && T::equal(a, b); }
fn held<T: algebra::Equal>(a: T, b: T) -> bool { return Held { t: a, n: 1 } == Held { t: b, n: 1 }; }
fn more(v: Vec<Turn, 4>, x: Turn) -> Vec<Turn, 4> {
    return match push(v, x) { Result::Ok(w) => w, Result::Err(e) => v };
}
test \"array\" {
    assert([t(5), t(1)] == [t(8), t(1)] && [t(5), t(1)] != [t(8), t(2)]);
    let none: [Turn; 0] = [];
    assert(none == none && same([[t(5)]], [[t(6)]]) && !same([t(5)], [t(1)]));
}
test \"structure\" {
    let a = Held { t: t(5), n: 1 };
    assert(a == Held { t: t(6), n: 1 } && a != Held { t: t(5), n: 2 } && a != Held { t: t(1), n: 1 });
    assert(held(t(5), t(6)) && !held(t(5), t(1)) && held(3u8, 3) && !held(3u8, 4));
    assert(Wrapped(t(5)) == Wrapped(t(6)) && Wrapped(t(5)) != Wrapped(t(1)));
}
test \"bytes\" {
    let x: Bytes<2> = b\"ab\";
    assert(Named { t: t(5), b: b\"ab\" } == Named { t: t(6), b: b\"a\" ++ b\"b\" });
    assert(Named { t: t(5), b: b\"ab\" } != Named { t: t(6), b: b\"ac\" });
    assert(same(x, b\"ab\") && !same(x, b\"ac\"));
}
test \"enum\" {
    assert(Move::Stay == Move::Stay && Move::Stay != Move::Go(t(5)) && Move::Go(t(5)) == Move::Go(t(6)));
    assert(Move::Both(t(5), true) == Move::Both(t(6), true));
    assert(Move::Both(t(5), true) != Move::Both(t(6), false) && Move::Go(t(1)) != Move::Go(t(2)));
    assert(Option::Some(t(5)) == Option::Some(t(6)) && Option::Some(t(5)) != Option::None);
}
test \"vector\" {
    let mut a: Vec<Turn, 4> = Vec::empty();
    let b = a;
    assert(a == b);
    a = more(a, t(5));
    assert(a != b && a == more(b, t(6)) && a != more(b, t(1)));
}";
    assert_eq!(ends(source), [None; 5]);
}

#[test]
fn c65_the_group_of_the_schnorr_program_works_by_named_calls() {
    let source = "import \"std/algebra.mb\" as algebra;
field P = 23u256;
field Zq = 11u256;
opaque struct Element { value: P }
impl algebra::Equal for Element {
    fn equal(a: Self, b: Self) -> bool { return a.value == b.value; }
}
impl algebra::Additive for Element {
    fn zero() -> Self { return Element { value: 1 }; }
    fn add(a: Self, b: Self) -> Self { return Element { value: a.value * b.value }; }
}
impl algebra::AdditiveGroup for Element {
    fn neg(a: Self) -> Self { return Element { value: pow(a.value, 10u256) }; }
}
impl algebra::Module for Element {
    type Scalar = Zq;
    fn scale(k: Self::Scalar, x: Self) -> Self {
        return Element { value: pow(x.value, Zq::value(k)) };
    }
}
impl Element { fn generator() -> Self { return Element { value: 2 }; } }
fn accepts<T: algebra::Module + algebra::Equal>(
    g: T, key: T, nonce: T, c: T::Scalar, s: T::Scalar
) -> bool {
    return T::equal(T::scale(s, g), T::add(nonce, T::scale(c, key)));
}
protocol Knows {
    role Prover { let g = Element::generator(); let key = Element::scale(7, g); }
    role Verifier { let g = Element::generator(); let key = Element::scale(7, g); }
    step commit { Prover { let nonce = Element::scale(3, g); let r = nonce.value; } Prover -> Verifier: r; }
    step challenge { Verifier { let c: Zq = 5; } Verifier -> Prover: c; }
    step respond { Prover { let s = 3 + c * 7; } Prover -> Verifier: s; }
    verify Verifier { assert accepts(g, key, Element { value: r }, c, s); }
}
test \"fixed transcript\" {
    let g = Element::generator();
    let key = Element::scale(7, g);
    let nonce = Element::scale(3, g);
    assert(key.value == 13 && nonce.value == 8);
    assert(accepts(g, key, nonce, 5, 5) && !accepts(g, key, nonce, 5, 3));
    assert(Element::equal(Element::add(key, Element::neg(key)), Element::zero()));
}";
    assert_eq!(ends(source), [None]);
    let run = on_both(&program(source), &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!([run.sent(0), run.sent(1), run.sent(2)], [[8], [5], [5]]);
}

#[test]
fn c67_traits_nest_and_an_opaque_type_compares_through_equal() {
    let source = "import \"std/algebra.mb\" as algebra;
trait Depth { fn depth() -> u64; }
struct Leaf {}
struct Nest<T> { inner: T }
impl Depth for Leaf { fn depth() -> u64 { return 0; } }
impl<T: Depth> Depth for Nest<T> { fn depth() -> u64 { return 1 + T::depth(); } }
type Two = Nest<Nest<Leaf>>;
opaque struct Turn { v: u8 }
impl algebra::Equal for Turn {
    fn equal(a: Self, b: Self) -> bool { return a.v % 4 == b.v % 4; }
}
fn same<T: algebra::Equal>(a: T, b: T) -> bool { return T::equal(a, b); }
struct Pair { a: u8, b: [bool; 2] }
test \"depth\" { assert(Two::depth() == 2); }
test \"equal\" {
    assert(same(Turn { v: 1 }, Turn { v: 5 }) && !same(Turn { v: 1 }, Turn { v: 2 }));
    let p = Pair { a: 1, b: [true, false] };
    assert(same(p, p) && !same(p, Pair { a: 1, b: [true, true] }));
}";
    assert_eq!(ends(source), [None, None]);
}

#[test]
fn a_field_has_an_inverse_and_a_canonical_value() {
    let wide = "176294205570907903168525235085961847471320173404275294799733057832924615327969 \
                by { 2^5: 7, 3^59: 2, 1219480277: 2 }";
    for (modulus, bits) in [("17u256", 256), (wide, 512)] {
        let source = format!(
            "import \"std/algebra.mb\" as algebra;
field F = {modulus};
fn over<T: algebra::Field>(a: T, b: T) -> Option<T> {{
    return match T::inverse(b) {{
        Option::Some(i) => Option::Some(T::mul(a, i)),
        Option::None => Option::None,
    }};
}}
fn canonical<T: algebra::PrimeField>(x: T) -> UInt<word_bits(T::MODULUS)> {{ return T::value(x); }}
fn below<T: algebra::PrimeField>(x: T) -> bool {{ return T::value(x) < T::MODULUS; }}
test \"field\" {{
    let zero: F = 0;
    let half = over(1, F::add(F::one(), F::one()));
    assert(over(half_of(half), half_of(half)) == Option::Some(1) && over(1, zero) == Option::None);
    let last: UInt<{bits}> = canonical(F::neg(1));
    assert(last == F::MODULUS - 1 && below(F::neg(1)));
}}
fn half_of(x: Option<F>) -> F {{ return match x {{ Option::Some(y) => y, Option::None => 0 }}; }}"
        );
        assert_eq!(ends(&source), [None], "{bits}");
    }
}

#[test]
fn associated_items_follow_generic_implementations() {
    let source = "import \"std/algebra.mb\" as algebra;
struct V<T, const N: usize> { c: [T; N] }
impl<T: algebra::Additive, const N: usize> algebra::Additive for V<T, N> {
    fn zero() -> Self { return V { c: [T::zero(); N] }; }
    fn add(a: Self, b: Self) -> Self {
        let mut c = a.c;
        for i in 0..N { c[i] = T::add(a.c[i], b.c[i]); }
        return V { c: c };
    }
}
impl<T: algebra::AdditiveGroup, const N: usize> algebra::AdditiveGroup for V<T, N> {
    fn neg(a: Self) -> Self {
        let mut c = a.c;
        for i in 0..N { c[i] = T::neg(a.c[i]); }
        return V { c: c };
    }
}
impl<T: algebra::Ring, const N: usize> algebra::Module for V<T, N> {
    type Scalar = T;
    fn scale(k: Self::Scalar, x: Self) -> Self {
        let mut c = x.c;
        for i in 0..N { c[i] = T::mul(T::mul(Self::Scalar::one(), k), x.c[i]); }
        return V { c: c };
    }
}
impl<T, const N: usize> V<T, N> {
    fn of(c: [T; N]) -> Self { return V { c: c }; }
    fn join<const M: usize>(a: Self, b: V<T, M>) -> u64 { return N * 10 + M; }
}
trait Wire { const SIZE: usize; fn bytes(x: Self) -> [u8; Self::SIZE]; }
const TWO: usize = 2;
struct Id { a: u8, b: u8 }
impl Wire for Id {
    const SIZE: usize = TWO;
    fn bytes(x: Self) -> [u8; Self::SIZE] { return [x.a, x.b]; }
}
impl<const N: usize> Wire for V<Id, N> {
    const SIZE: usize = N * TWO;
    fn bytes(x: Self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        for i in 0..N {
            let id = Id::bytes(x.c[i]);
            out[2 * i] = id[0];
            out[2 * i + 1] = id[1];
        }
        return out;
    }
}
struct Frame<T: Wire> { raw: [u8; T::SIZE] }
fn frame<T: Wire>(x: T) -> Frame<T> { return Frame { raw: T::bytes(x) }; }
type V3 = V<i16, 3>;
type Ids = V<Id, 2>;
const BYTES: u64 = Ids::SIZE + 1;
test \"module\" {
    let a: V3 = V::of([1, 2, 3]);
    let nested = V::of([a, V3::zero()]);
    assert(V::add(nested, nested).c[0].c[2] == 6);
    let doubled: V3 = V::scale(2i16, a);
    assert(doubled == V::add(a, a) && V3::scale(-2, a) == V3::neg(doubled));
    assert(V::join(a, V::of([1i16, 2])) == 32 && V::join::<2>(a, V::of([1, 2])) == 32);
}
test \"wire\" {
    let f = frame(V::of([Id { a: 1, b: 2 }, Id { a: 3, b: 4 }]));
    assert(f.raw == [1, 2, 3, 4] && BYTES == 5);
}";
    assert_eq!(ends(source), [None, None]);
}

#[test]
fn a_header_ties_the_types_of_three_modules_together() {
    let source = "import \"std/algebra.mb\" as algebra;
trait Pairing {
    type Scalar: algebra::PrimeField;
    type G1: algebra::Module<Scalar = Self::Scalar>;
    type G2: algebra::Module<Scalar = Self::Scalar> + algebra::Equal;
    fn pair(p: Self::G1, q: Self::G2) -> Self::G2;
}
fn bilinear<E: Pairing>(a: E::Scalar, p: E::G1, q: E::G2) -> bool {
    let k = E::Scalar::mul(a, E::Scalar::one());
    return E::G2::equal(E::pair(E::G1::scale(a, p), q), E::G2::scale(k, E::pair(p, q)));
}
field F = 17u256;
opaque struct Line { x: F }
impl algebra::Equal for Line { fn equal(a: Self, b: Self) -> bool { return a.x == b.x; } }
impl algebra::Additive for Line {
    fn zero() -> Self { return Line { x: 0 }; }
    fn add(a: Self, b: Self) -> Self { return Line { x: a.x + b.x }; }
}
impl algebra::AdditiveGroup for Line { fn neg(a: Self) -> Self { return Line { x: -a.x }; } }
impl algebra::Module for Line {
    type Scalar = F;
    fn scale(k: F, a: Self) -> Self { return Line { x: k * a.x }; }
}
struct Toy {}
impl Pairing for Toy {
    type Scalar = F;
    type G1 = Line;
    type G2 = Line;
    fn pair(p: Line, q: Self::G2) -> Line { return Line { x: p.x * q.x }; }
}
test \"bilinear\" { assert(bilinear::<Toy>(3, Line { x: 5 }, Line { x: 7 })); }";
    assert_eq!(ends(source), [None]);
}

#[test]
fn a_secret_that_passes_through_a_trait_still_needs_a_release() {
    let source = |value: &str, reveal: &str| {
        format!(
            "import \"std/algebra.mb\" as algebra;
trait Same {{ fn same(x: Self) -> Self; }}
struct Held {{ v: u64 }}
impl Same for Held {{ fn same(x: Self) -> Self {{ return x; }} }}
impl Same for u64 {{ fn same(x: Self) -> Self {{ return x; }} }}
fn plain(x: u64) -> u64 {{ return x; }}
fn through<T: Same>(x: T) -> T {{ return T::same(x); }}
fn doubled<T: algebra::Additive>(x: T) -> T {{ return T::add(x, x); }}
fn summed<T: algebra::Additive>(x: T) -> T {{ return x + x; }}
impl algebra::Additive for Held {{
    fn zero() -> Self {{ return Held {{ v: 0 }}; }}
    fn add(a: Self, b: Self) -> Self {{ return Held {{ v: a.v ^ b.v }}; }}
}}
impl algebra::AdditiveGroup for Held {{ fn neg(a: Self) -> Self {{ return a; }} }}
protocol P {{
    role A {{ secret x = 5u64; let open = 5u64; }}
    role B {{}}
    step s {{ A {{ let v = {value}; }} {reveal}A -> B: v; }}
}}"
        )
    };
    for call in [
        "plain(x)",
        "Same::same(x)",
        "u64::same(x)",
        "through(x)",
        "through(Held { v: x }).v",
        "doubled(x & 1)",
        "summed(x & 1)",
        "(Held { v: x } + Held { v: 1 }).v",
        "(-Held { v: x }).v",
    ] {
        let hidden = source(call, "");
        let rejected = load(&hidden).expect_err(&hidden);
        let found: Vec<_> = (rejected.diagnostics.iter())
            .map(|d| (d.code, text(&hidden, d.span)))
            .collect();
        assert_eq!(found, [("M0501", "v")], "{call}");
        program(&source(call, "reveal "));
        program(&source(&call.replace('x', "open"), ""));
    }
}

#[test]
fn a_sum_through_a_trait_masks_a_secret_once() {
    let source = |value: &str, again: &str| {
        format!(
            "import \"std/algebra.mb\" as algebra;
protocol P {{
    group G = Ristretto255;
    role A {{ secret x = random(Scalar); nonce k = random(Scalar); }}
    role B {{}}
    step s {{ A {{ let v = {value}; let t = v; }} A -> B: v; {again} }}
}}"
        )
    };
    let codes = |source: &str| match load(source) {
        Ok(_) => Vec::new(),
        Err(rejected) => rejected.diagnostics.iter().map(|d| d.code).collect(),
    };
    for value in ["k + x", "Scalar::add(k, x)", "algebra::Additive::add(k, x)"] {
        assert_eq!(codes(&source(value, "")), [""; 0], "{value}");
        let twice = source(value, "A -> B: t;");
        assert_eq!(codes(&twice), ["M0502"], "{value}");
    }
    assert_eq!(codes(&source("Scalar::add(x, x)", "")), ["M0501"]);
}
