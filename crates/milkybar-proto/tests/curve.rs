mod common;

use common::session::{Run, blocked_or_rejected, load, on_both, program, replayed, text};
use milkybar_core::ast::OPAQUE;
use milkybar_core::codes::{NONCE_REUSE, SECRET_SENT, UNSAFE_REVEAL};
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, Severity, codes, preview, secrecy};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::plan::Program;
use milkybar_proto::{AssertKind, DRAW_LEN};
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/curve.mb\" as curve;
import \"std/groups/ristretto255.mb\" as r;
import \"std/groups/secp256k1.mb\" as k;
";

const SCHNORR: &str = "import \"std/algebra.mb\" as algebra;
field P = 23u256;
field Zq = 11u256;
opaque struct Element { value: P }
fn member(value: P) -> Option<Element> {
    if pow(value, 11u256) == 1 {
        return Option::Some(Element { value: value });
    }
    return Option::None;
}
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
impl algebra::Group for Element {
    fn generator() -> Self { return Element { value: 2 }; }
}
impl algebra::Codec for Element {
    const SIZE: usize = P::SIZE;
    fn encode(value: Self) -> Option<[u8; Self::SIZE]> { return P::encode(value.value); }
    fn decode(wire: [u8; Self::SIZE]) -> Option<Self> {
        return match P::decode(wire) {
            Option::Some(value) => member(value),
            Option::None => Option::None,
        };
    }
}
fn accepts<T: algebra::Group>(key: T, nonce: T, c: T::Scalar, s: T::Scalar) -> bool {
    return s * T::generator() == nonce + c * key;
}
protocol Schnorr {
    role Prover {
        secret x = random(Zq);
        public X = x * Element::generator();
    }
    role Verifier { knows Prover.X; }
    step commit {
        Prover {
            nonce k = random(Zq);
            let R = k * Element::generator();
        }
        Prover -> Verifier: R;
    }
    step challenge {
        Verifier { let c = random(Zq); }
        Verifier -> Prover: c;
    }
    step respond {
        Prover { let s = k + c * x; }
        Prover -> Verifier: s;
    }
    verify Verifier { assert accepts(X, R, c, s); }
}
test \"fixed transcript\" {
    let g = Element::generator();
    let x: Zq = 7;
    let k: Zq = 3;
    let c: Zq = 5;
    let key = x * g;
    let nonce = k * g;
    assert(key.value == 13 && nonce.value == 8 && k + c * x == 5);
    assert((k + c * x) * g == Element { value: 9 } && nonce + c * key == Element { value: 9 });
    assert(accepts(key, nonce, c, k + c * x));
    assert(!accepts(key, nonce, c, k));
    assert(Element::encode(nonce) == Option::Some([8u8]));
    assert(Element::decode([5u8]) == Option::None);
}";

const TOY: &str = "field Fp = 43u256;
field Zr = 11u256;
struct Toy {}
type Point = curve::Point<Toy>;
impl curve::Curve for Toy {
    type Base = Fp;
    type Scalar = Zr;
    const COFACTOR: nat = 4;
    fn a() -> Self::Base { return 1; }
    fn b() -> Self::Base { return 0; }
    fn generator() -> curve::Coordinates<Self::Base> {
        return curve::Coordinates { x: 4, y: 5 };
    }
}
";

fn unlimited() -> InterpOptions {
    InterpOptions {
        fuel: u64::MAX / 2,
        mem_bytes: 1 << 32,
        ..InterpOptions::default()
    }
}

fn passes(source: &str, tests: usize) {
    let program = program(source);
    let typed = &program.checked().program;
    let report = run_tests_differential(typed, &Profile::default_profile(), &unlimited());
    assert_eq!(report.tests.len(), tests);
    for test in report.tests {
        assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
        let passed = matches!(test.interpreter, Some(InterpTestOutcome::Ok { .. }));
        assert!(passed, "{test:?}");
    }
}

fn refused(source: &str) -> (&'static str, String, String) {
    let errors = load(source).expect_err(source).diagnostics;
    let errors: Vec<_> = (errors.iter())
        .filter(|error| error.severity == Severity::Error)
        .collect();
    let [error] = errors[..] else {
        panic!("{source}: {errors:?}");
    };
    let site = text(source, error.span).to_string();
    (error.code, site, error.message.clone())
}

/// A draw that reduces to `value` in every field above it, in either byte order.
fn drawn(value: u8, size: usize, is_little: bool) -> [u8; DRAW_LEN] {
    let mut slot = [0; DRAW_LEN];
    slot[if is_little { 0 } else { size - 1 }] = value;
    slot
}

fn transcript(program: &Program, script: &[(usize, &[u8])]) -> Run {
    let record = [7, 3, 5].map(|value| drawn(value, 17, false)).concat();
    replayed(program, script, &record)
}

fn rejects_decode(program: &Program, message: usize, payload: &[u8]) {
    let run = transcript(program, &[(message, payload)]);
    let site = blocked_or_rejected(&run, 1);
    assert_eq!(site.kind, AssertKind::Decode(message), "{payload:?}");
}

#[test]
fn every_library_test_of_a_group_agrees_on_the_interpreter_and_the_vm() {
    for (module, tests) in [
        ("std/algebra.mb", 3),
        ("std/binary.mb", 2),
        ("std/curve.mb", 4),
        ("std/groups/ristretto255.mb", 11),
        ("std/groups/secp256k1.mb", 13),
        ("std/residue.mb", 2),
    ] {
        let checked = preview::check(module, std_file).checked.expect(module);
        assert_eq!(secrecy::check(&checked.program), [], "{module}");
        let profile = Profile::default_profile();
        let report = run_tests_differential(&checked.program, &profile, &unlimited());
        assert_eq!(report.tests.len(), tests, "{module}");
        for test in report.tests {
            assert_eq!(
                test.verdict,
                DifferentialVerdict::Agree,
                "{module}: {test:?}"
            );
            let passed = matches!(test.interpreter, Some(InterpTestOutcome::Ok { .. }));
            assert!(passed, "{module}: {test:?}");
        }
    }
}

#[test]
fn c65_a_module_of_the_schnorr_program_needs_its_additive_group() {
    let start = SCHNORR.find("impl algebra::AdditiveGroup").unwrap();
    let end = SCHNORR.find("impl algebra::Module").unwrap();
    let source = format!("{}{}", &SCHNORR[..start], &SCHNORR[end..]);
    let (code, site, message) = refused(&source);
    assert_eq!(
        (code, site.as_str()),
        (codes::MISSING_IMPL, "algebra::Module")
    );
    assert!(message.contains("AdditiveGroup"), "{message}");
}

#[test]
fn c68_the_schnorr_program_over_a_declared_group_runs() {
    passes(SCHNORR, 1);
    let program = program(SCHNORR);
    let run = transcript(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!([run.sent(0), run.sent(1)], [[13], [8]]);
    assert_eq!([run.sent(2), run.sent(3)], [[5], [5]]);
    let run = transcript(&program, &[(3, &[3])]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Protocol);

    let source = SCHNORR.replace("nonce + c * key;", "nonce + nonce * key;");
    let (code, site, _) = refused(&source);
    assert_eq!((code, site.as_str()), (codes::TYPE_MISMATCH, "nonce * key"));
}

#[test]
fn e3_a_declared_group_has_the_labels_of_a_catalog_group() {
    let respond = "Prover -> Verifier: s;";
    for (from, to, expected) in [
        (
            respond,
            "Prover -> Verifier: s; Prover -> Verifier: x;",
            SECRET_SENT,
        ),
        ("let s = k + c * x;", "let s = 2 * k + c * x;", SECRET_SENT),
        (
            respond,
            "Prover -> Verifier: s; Prover { let t = k + 2 * x; } Prover -> Verifier: t;",
            NONCE_REUSE,
        ),
        (
            respond,
            "Prover -> Verifier: s; reveal Prover -> Verifier: k;",
            UNSAFE_REVEAL,
        ),
        (
            "let R = k * Element::generator();",
            "let R = k * X;",
            SECRET_SENT,
        ),
    ] {
        let source = SCHNORR.replace(from, to);
        assert_ne!(source, SCHNORR);
        assert_eq!(refused(&source).0, expected, "{to}");
    }
    let source = SCHNORR.replace("k * Element::generator()", "Element::generator() * k");
    assert_eq!(transcript(&program(&source), &[]).sent(1), [8]);
}

#[test]
fn m19_the_engine_input_has_no_theory_of_a_declared_group() {
    let declared = program(SCHNORR);
    let input = &declared.plan().unwrap().engine_input;
    assert!(input.groups.is_empty() && input.group_spec.is_none());
    let input = format!("{input:?}");
    for name in ["Scalar", "Point", "generator"] {
        assert!(!input.contains(name), "{name}: {input}");
    }
    let imported = program(&format!("{HEAD}{}", imported_schnorr("r")));
    let input = format!("{:?}", imported.plan().unwrap().engine_input);
    assert!(!input.contains("Point"), "{input}");
    for program in [declared, imported] {
        let unrepresented = &program.plan().unwrap().unrepresented;
        for construct in ["a draw of type ", "`+` on "] {
            let is_named = unrepresented
                .iter()
                .any(|u| u.construct.starts_with(construct));
            assert!(is_named, "{construct}: {unrepresented:?}");
        }
    }
}

#[test]
fn m21_a_role_passes_the_values_of_its_group_to_a_generic_function() {
    let secp = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
    for line in ["group G = Ristretto255;", secp] {
        let source = format!(
            "{HEAD}fn accepts<T: algebra::Group>(key: T, nonce: T, c: T::Scalar, s: T::Scalar) -> bool {{
    return s * T::generator() == nonce + c * key;
}}
fn shifted<T: algebra::Group>(p: T) -> T {{ return p + T::generator(); }}
protocol P {{
    {line}
    role A {{ secret x = random(Scalar); public X = x * G; }}
    role B {{ knows A.X; }}
    step commit {{ A {{ nonce k = random(Scalar); let R = k * G; }} A -> B: R; }}
    step challenge {{ B {{ let c = random(Scalar); }} B -> A: c; }}
    step respond {{ A {{ let s = k + c * x; let Y = shifted(X); }} A -> B: s; A -> B: Y; }}
    verify B {{ assert accepts(X, R, c, s); assert Y - G == X; assert !accepts(Y, R, c, s); }}
}}"
        );
        let program = program(&source);
        let record: Vec<u8> = (1..=3 * DRAW_LEN).map(|byte| byte as u8).collect();
        let run = replayed(&program, &[], &record);
        assert_eq!(run.session().accepted, [false, true], "{line}");
        let input = &program.plan().unwrap().engine_input;
        let respond = format!("{:?}", input.steps[2]);
        assert!(!respond.contains(OPAQUE), "{respond}");
    }
}

fn imported_schnorr(module: &str) -> String {
    format!(
        "protocol Schnorr {{
    role Prover {{ secret x = random({module}::Scalar); public X = x * {module}::Point::generator(); }}
    role Verifier {{ knows Prover.X; }}
    step commit {{
        Prover {{ nonce k = random({module}::Scalar); let R = k * {module}::Point::generator(); }}
        Prover -> Verifier: R;
    }}
    step challenge {{ Verifier {{ let c = random({module}::Scalar); }} Verifier -> Prover: c; }}
    step respond {{ Prover {{ let s = k + c * x; }} Prover -> Verifier: s; }}
    verify Verifier {{ assert s * {module}::Point::generator() == R + c * X; }}
}}"
    )
}

#[test]
fn c73_an_imported_group_sends_the_bytes_of_its_group_line() {
    let secp = "group G = Secp256k1 encoding sec1_compressed hash sha256;";
    for (line, module, is_little) in [("group G = Ristretto255;", "r", true), (secp, "k", false)] {
        let source = imported_schnorr(module);
        let declared = source
            .replace(&format!("{module}::Point::generator()"), "G")
            .replace(&format!("{module}::"), "")
            .replace("protocol Schnorr {", &format!("protocol Schnorr {{ {line}"));
        let imported = format!("{HEAD}{source}");
        let runs = [&declared, &imported].map(|source| {
            let record = [7, 3, 5].map(|value| drawn(value, 48, is_little)).concat();
            let program = program(source);
            let run = replayed(&program, &[], &record);
            assert_eq!(run.session().accepted, [false, true], "{source}");
            let changed = replayed(
                &program,
                &[(1, &[0xff; 33][..if is_little { 32 } else { 33 }])],
                &record,
            );
            let site = blocked_or_rejected(&changed, 1);
            assert_eq!(site.kind, AssertKind::Decode(1));
            run.session().sent.clone()
        });
        assert_eq!(runs[0], runs[1]);
        let scalar = |value: u8| {
            let mut bytes = vec![0; 32];
            bytes[if is_little { 0 } else { 31 }] = value;
            Some(bytes)
        };
        assert_eq!(runs[0][2..], [scalar(5), scalar(38)]);
    }
}

#[test]
fn c78_an_opaque_value_is_read_by_its_module_and_written_back() {
    let strict = program(SCHNORR);
    for payload in [&[0x05][..], &[0x17], &[0x1f], &[], &[8, 8]] {
        rejects_decode(&strict, 1, payload);
    }
    let direct = strict.direct().unwrap().unwrap();
    let malformed = direct.malformed(1, &[5]).unwrap();
    let message = "these bytes are the encoding of no `Element`";
    assert_eq!(malformed.defect.to_string(), message);
    assert_eq!(
        (malformed.component.as_str(), malformed.ty.as_str()),
        ("R", "Element")
    );

    let start = SCHNORR
        .find("        return match P::decode(wire)")
        .unwrap();
    let end = start + SCHNORR[start..].find("};\n").unwrap() + 3;
    let source = format!(
        "{}        return member(P::reduce(wire[0]));\n{}",
        &SCHNORR[..start],
        &SCHNORR[end..]
    );
    let permissive = program(&source);
    assert_eq!(transcript(&permissive, &[]).sent(1), [8]);
    for payload in [[0x05], [0x1f]] {
        rejects_decode(&permissive, 1, &payload);
    }

    let source = format!(
        "{HEAD}{TOY}protocol P {{
    role A {{}}
    role B {{}}
    step s {{ A {{ let p = Point::generator(); let z = 10 * p + p; }} A -> B: p; }}
    step t {{ A -> B: z; }}
}}"
    );
    let run = on_both(&program(&source), &[]);
    assert_eq!(run.sent(0), [4, 4, 5]);
    assert_eq!(
        blocked_or_rejected(&run, 0).kind,
        AssertKind::Encode(Some(1))
    );
    assert_eq!(run.session().sent[1], None);
}

#[test]
fn m25_an_opaque_value_is_encoded_inside_any_other() {
    let source = format!(
        "{HEAD}{TOY}struct Held {{ all: [Point; 2], on: bool }}
type Named = distinct Point;
protocol P {{
    role A {{ let g = Point::generator(); }}
    role B {{}}
    step s {{
        A {{
            let h = Held {{ all: [g, 3 * g], on: true }};
            let n = Named(2 * g);
            let mut v: Vec<Point, 3> = Vec::empty();
            v = match push(v, g) {{ Result::Ok(w) => w, Result::Err(_) => v }};
            let o = Option::Some(g);
            let e: Option<Point> = Option::None;
            secret z = v;
        }}
        A -> B: h; A -> B: n; A -> B: v; A -> B: o; A -> B: e; reveal A -> B: z;
        B {{ let sum = h.all[0] + h.all[1]; }}
        B -> A: sum;
    }}
    verify A {{ assert sum == 4 * g; }}
    verify B {{ assert h.on && n == Named(h.all[0] + h.all[0]); assert o == Option::Some(h.all[0]) && e == Option::None && z == v; }}
}}"
    );
    let program = program(&source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true], "{run:?}");
    assert_eq!(run.sent(0), [4, 4, 5, 4, 14, 36, 1]);
    assert_eq!(run.sent(2), [0, 0, 0, 1, 4, 4, 5]);
    assert_eq!(run.sent(3), [0, 0, 0, 1, 4, 4, 5]);
    assert_eq!(run.sent(4), [0, 0, 0, 0]);
    assert_eq!(run.sent(5), run.sent(2));
    let payload = [4, 4, 5, 4, 14, 37, 1];
    let run = on_both(&program, &[(0, &payload)]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(0));
    let direct = program.direct().unwrap().unwrap();
    assert_eq!(direct.malformed(0, &payload).unwrap().component, "h.all[1]");
    let run = on_both(&program, &[(2, &[0, 0, 0, 1, 4, 0, 0])]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(2));
}

#[test]
fn m25_the_supplied_codec_has_the_bytes_and_the_checks_of_a_delivery() {
    passes(
        &format!(
            "{HEAD}{TOY}field L = 3329u256 encoding little_endian;
type Id = distinct i16;
struct Reply {{ s: L, ok: bool, ids: [Id; 2], tag: Bytes<2>, at: Point }}
const WIRE: [u8; 12] = [2, 1, 1, 255, 254, 0, 5, 97, 98, 4, 14, 36];
fn reply() -> Reply {{
    let at = 3 * Point::generator();
    return Reply {{ s: 258, ok: true, ids: [Id(-2), Id(5)], tag: b\"ab\", at: at }};
}}
fn changed(at: u64, byte: u8) -> bool {{
    let mut wire = WIRE;
    wire[at] = byte;
    return Reply::decode(wire) == Option::None;
}}
test \"bytes\" {{
    assert(Reply::SIZE == 12 && Id::SIZE == 2);
    assert(Reply::encode(reply()) == Option::Some(WIRE));
    assert(Reply::decode(WIRE) == Option::Some(reply()));
    assert(algebra::Codec::encode([true, false]) == Option::Some([1u8, 0]));
}}
test \"rejected\" {{
    assert(changed(1, 13) && changed(2, 2) && changed(9, 2) && changed(11, 37));
    let mut none = reply();
    none.at = Point::zero();
    assert(Reply::encode(none) == Option::None);
}}"
        ),
        2,
    );
    let codec =
        "const SIZE: usize = 1; fn encode(value: Self) -> Option<[u8; 1]> { return Option::None; }
fn decode(wire: [u8; 1]) -> Option<Self> { return Option::None; }";
    for (item, ty) in [
        ("struct S { v: u8 }", "S"),
        ("enum S { A, B }", "S"),
        ("", "u8"),
    ] {
        let source = format!("{HEAD}{item}\nimpl algebra::Codec for {ty} {{ {codec} }}");
        let (code, _, message) = refused(&source);
        let expected = [codes::IMPL_OVERLAP, codes::IMPL_OWNER];
        assert!(expected.contains(&code), "{ty}: {code} {message}");
    }
    let source = format!("{HEAD}enum S {{ A, B }}\nfn f(s: S) {{ let b = S::encode(s); }}");
    assert_eq!(refused(&source).0, codes::MISSING_IMPL);
}

#[test]
fn c71_a_point_is_on_its_curve_and_in_its_subgroup() {
    passes(
        &format!(
            "{HEAD}{TOY}fn generator<T: algebra::Group>() -> T {{ return T::generator(); }}
test \"new\" {{
    assert(Point::new(4, 5) == Option::Some(generator::<Point>()));
    assert(Point::new(4, 6) == Option::None);
    assert(Point::new(0, 0) == Option::None);
}}"
        ),
        1,
    );
    let source =
        format!("{HEAD}{TOY}fn f() -> Point {{ return Point {{ coordinates: Option::None }}; }}");
    assert_eq!(refused(&source).0, codes::PRIVATE_ITEM);
}

#[test]
fn m19_a_curve_agrees_with_every_multiple_of_its_generator() {
    let p = 43i64;
    let inverse = |x: i64| (1..p).find(|y| x.rem_euclid(p) * y % p == 1).unwrap();
    let add = |a: Option<(i64, i64)>, b: Option<(i64, i64)>| {
        let (Some((x, y)), Some((u, v))) = (a, b) else {
            return a.or(b);
        };
        if x == u && (y + v) % p == 0 {
            return None;
        }
        let slope = if x == u {
            (3 * x * x + 1) * inverse(2 * y)
        } else {
            (v - y) * inverse(u - x)
        };
        let w = (slope % p * (slope % p) - x - u).rem_euclid(p);
        Some((w, (slope % p * (x - w) - y).rem_euclid(p)))
    };
    let mut asserts = String::new();
    let mut multiple = None;
    for k in 0..11 {
        let (x, y) = multiple.unwrap_or((0, 0));
        asserts += &match multiple {
            Some(_) => format!("assert({k} * g == at({x}, {y}));\n"),
            None => format!("assert({k} * g == Point::zero());\n"),
        };
        multiple = add(multiple, Some((4, 5)));
    }
    assert_eq!(multiple, None);
    passes(
        &format!(
            "{HEAD}{TOY}fn at(x: Fp, y: Fp) -> Point {{
    return match Point::new(x, y) {{ Option::Some(p) => p, Option::None => Point::zero() }};
}}
test \"multiples\" {{ let g = Point::generator(); {asserts} }}"
        ),
        1,
    );
}
