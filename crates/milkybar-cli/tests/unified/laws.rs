use std::fs;

use super::{Workspace, ZERO_SEED, repo_root, text};

const HEAD: &str = "import \"std/algebra.mb\" as algebra;
import \"std/testing/laws.mb\" as laws;
field F = 5u256;

fn invert(v: F) -> Option<F> { return algebra::Field::inverse(v); }
";

const TYPE: &str = "
opaque struct $T { v: F }
struct $TPairing {}
fn new_$T(v: F) -> $T { return $T { v: v }; }
impl algebra::Equal for $T {
    fn equal(a: Self, b: Self) -> bool { return <equal>; }
}
impl algebra::Additive for $T {
    fn zero() -> Self { return $T { v: <zero> }; }
    fn add(a: Self, b: Self) -> Self { return $T { v: <add> }; }
}
impl algebra::AdditiveGroup for $T {
    fn neg(a: Self) -> Self { return $T { v: <neg> }; }
}
impl algebra::Semiring for $T {
    fn one() -> Self { return $T { v: <one> }; }
    fn mul(a: Self, b: Self) -> Self { return $T { v: <mul> }; }
}
impl algebra::Ring for $T {}
impl algebra::Field for $T {
    fn inverse(a: Self) -> Option<Self> {
        return match <inverse> { Option::Some(v) => Option::Some($T { v: v }), Option::None => Option::None };
    }
}
impl algebra::Module for $T {
    type Scalar = F;
    fn scale(k: Self::Scalar, x: Self) -> Self { return $T { v: <scale> }; }
}
impl algebra::Group for $T {
    fn generator() -> Self { return $T { v: <generator> }; }
}
impl algebra::Pairing for $TPairing {
    type Scalar = F;
    type G1 = $T;
    type G2 = $T;
    type GT = $T;
    fn pair(p: Self::G1, q: Self::G2) -> Self::GT { return $T { v: <pair> }; }
}
impl algebra::Codec for $T {
    const SIZE: usize = 1;
    fn encode(value: Self) -> Option<[u8; Self::SIZE]> { return <encode>; }
    fn decode(wire: [u8; Self::SIZE]) -> Option<Self> {
        let read: Option<F> = <decode>;
        return match read { Option::Some(v) => Option::Some($T { v: v }), Option::None => Option::None };
    }
}
";

const RIGHT: [(&str, &str); 12] = [
    ("equal", "a.v == b.v"),
    ("zero", "0"),
    ("add", "a.v + b.v"),
    ("neg", "-a.v"),
    ("one", "1"),
    ("mul", "a.v * b.v"),
    ("inverse", "invert(a.v)"),
    ("scale", "k * x.v"),
    ("generator", "1"),
    ("pair", "p.v * q.v"),
    ("encode", "algebra::Codec::encode(value.v)"),
    ("decode", "algebra::Codec::decode(wire)"),
];

const PLANTED: [[&str; 5]; 39] = [
    [
        "equal_is_reflexive",
        "a",
        "equal",
        "a.v == b.v && a.v != 3",
        "for a = 3, ",
    ],
    [
        "equal_is_symmetric",
        "a b",
        "equal",
        "F::value(a.v) <= F::value(b.v)",
        "for a = 0, b = 1, ",
    ],
    [
        "equal_is_transitive",
        "a b c",
        "equal",
        "a.v == b.v || a.v + 1 == b.v || b.v + 1 == a.v",
        "for a = 0, b = 1, c = 2, ",
    ],
    [
        "add_is_commutative",
        "a b",
        "add",
        "a.v + 2 * b.v",
        "for a = 0, b = 1, ",
    ],
    [
        "add_is_associative",
        "a b c",
        "add",
        "2 * (a.v + b.v)",
        "for a = 0, b = 0, c = 1, ",
    ],
    ["zero_is_neutral", "a", "add", "a.v", "for a = 1, "],
    ["zero_is_neutral", "a", "add", "b.v", "for a = 1, "],
    ["neg_is_inverse", "a", "neg", "a.v", "for a = 1, "],
    [
        "neg_is_inverse",
        "a",
        "add",
        "a.v + b.v + a.v * (a.v - 1)",
        "for a = 1, ",
    ],
    [
        "neg_is_inverse",
        "a",
        "add",
        "a.v + b.v + b.v * (b.v - 1)",
        "for a = 1, ",
    ],
    [
        "mul_is_commutative",
        "a b",
        "mul",
        "a.v * a.v * b.v",
        "for a = 1, b = 2, ",
    ],
    [
        "mul_is_associative",
        "a b c",
        "mul",
        "a.v * b.v + 1",
        "for a = 0, b = 0, c = 1, ",
    ],
    ["one_is_neutral", "a", "one", "2", "for a = 1, "],
    ["one_is_neutral", "a", "mul", "a.v", "for a = 0, "],
    ["one_is_neutral", "a", "mul", "b.v", "for a = 0, "],
    [
        "mul_distributes",
        "a b c",
        "mul",
        "a.v * b.v * b.v",
        "for a = 1, b = 1, c = 1, ",
    ],
    [
        "mul_distributes",
        "a b c",
        "mul",
        "a.v * a.v * b.v",
        "for a = 1, b = 1, c = 1, ",
    ],
    ["zero_absorbs", "a", "mul", "a.v + b.v", "for a = 1, "],
    ["zero_absorbs", "a", "mul", "a.v", "for a = 1, "],
    ["zero_absorbs", "a", "mul", "b.v", "for a = 1, "],
    ["one_is_not_zero", "", "one", "0", ""],
    [
        "inverse_is_exact",
        "a",
        "inverse",
        "match invert(a.v) { Option::Some(v) => Option::Some(a.v), Option::None => Option::None }",
        "for a = 2, ",
    ],
    [
        "inverse_is_exact",
        "a",
        "mul",
        "a.v * b.v + (a.v - 1) * (a.v - 2)",
        "for a = 2, ",
    ],
    [
        "inverse_is_exact",
        "a",
        "mul",
        "a.v * b.v + (a.v - 1) * (a.v - 3)",
        "for a = 2, ",
    ],
    [
        "only_zero_has_no_inverse",
        "a",
        "inverse",
        "invert(a.v * (a.v - 3))",
        "for a = 3, ",
    ],
    [
        "only_zero_has_no_inverse",
        "a",
        "inverse",
        "Option::Some(a.v)",
        "for a = 0, ",
    ],
    [
        "scale_distributes",
        "k x y",
        "scale",
        "k * x.v * x.v",
        "for k = 1, x = 1, y = 1, ",
    ],
    [
        "scale_adds",
        "j k x",
        "scale",
        "k * k * x.v",
        "for j = 1, k = 1, x = 1, ",
    ],
    [
        "scale_is_associative",
        "j k x",
        "scale",
        "2 * k * x.v",
        "for j = 1, k = 1, x = 1, ",
    ],
    [
        "scale_by_one_is_neutral",
        "x",
        "scale",
        "2 * k * x.v",
        "for x = 1, ",
    ],
    ["order_cancels", "x", "add", "b.v", "for x = 1, "],
    ["generator_is_not_zero", "", "generator", "0", ""],
    [
        "pair_is_bilinear",
        "j k p q",
        "pair",
        "p.v + q.v",
        "for j = 0, k = 1, p = 0, q = 1, ",
    ],
    ["pair_of_generators_is_not_zero", "", "pair", "0", ""],
    [
        "encoding_returns",
        "a",
        "decode",
        "Option::Some(F::reduce(2 * (wire[0] as u256)))",
        "for a = 1, ",
    ],
    [
        "encoding_returns",
        "a",
        "encode",
        "Option::None",
        "for a = 0, ",
    ],
    [
        "decoding_is_canonical",
        "wire",
        "decode",
        "Option::Some(F::reduce(wire[0] as u256))",
        "for wire = [5], ",
    ],
    [
        "equal_matches_encoding",
        "a b",
        "equal",
        "a.v * a.v == b.v * b.v",
        "for a = 1, b = 4, ",
    ],
    [
        "equal_matches_encoding",
        "a b",
        "equal",
        "a.v == b.v && a.v != 3",
        "for a = 3, b = 3, ",
    ],
];

fn declare(name: &str, function: &str, wrong: &str) -> String {
    let mut source = TYPE.replace("$T", name);
    for (known, right) in RIGHT {
        let body = if known == function { wrong } else { right };
        source = source.replace(&format!("<{known}>"), body);
    }
    source
}

fn property(name: &str, law: &str, inputs: &str, ty: &str) -> String {
    let parameter = |input: &str| match input {
        "wire" => "wire: [u8; 1]".to_string(),
        _ => format!("{input}: F"),
    };
    let argument = |input: &str| match input {
        "j" | "k" | "wire" => input.to_string(),
        _ => format!("new_{ty}({input})"),
    };
    let parameters: Vec<_> = inputs.split_whitespace().map(parameter).collect();
    let arguments: Vec<_> = inputs.split_whitespace().map(argument).collect();
    let marker = if law.starts_with("pair") {
        "Pairing"
    } else {
        ""
    };
    format!(
        "property {name}({}) {{ assert laws::{law}::<{ty}{marker}>({}); }}\n",
        parameters.join(", "),
        arguments.join(", ")
    )
}

fn cases(inputs: &str) -> u32 {
    if inputs == "wire" {
        return 256;
    }
    inputs.split_whitespace().map(|_| 5).product()
}

fn write_fixtures(ws: &Workspace) {
    let fixtures = repo_root().join("crates/milkybar-cli/tests/fixtures/laws");
    for name in [
        "suites.mb",
        "library.mb",
        "wide.mb",
        "groups.mb",
        "wires.mb",
    ] {
        ws.write(name, &fs::read_to_string(fixtures.join(name)).unwrap());
    }
}

#[test]
fn each_law_finds_a_planted_wrong_implementation() {
    let ws = Workspace::new("planted");
    let mut source = HEAD.to_string() + &declare("Right", "", "");
    for (at, [law, inputs, function, wrong, _]) in PLANTED.into_iter().enumerate() {
        let ty = format!("Wrong{at}");
        source += &declare(&ty, function, wrong);
        source += &property(&format!("right_{at}"), law, inputs, "Right");
        source += &property(&format!("wrong_{at}"), law, inputs, &ty);
    }
    ws.write("planted.mb", &source);
    for engine in ["", " --interpreter"] {
        let out = ws.run(&format!("test planted.mb{engine}"));
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        let printed = String::from_utf8(out.stdout).unwrap();
        for (at, [law, inputs, _, _, found]) in PLANTED.into_iter().enumerate() {
            let line = |name: &str| {
                let mut lines = printed.lines().filter(|line| line.contains(name));
                lines.next().unwrap_or_else(|| panic!("{law}: {printed}"))
            };
            let passed = format!("ok: right_{at} (all {} case(s)", cases(inputs));
            assert!(
                line(&format!("right_{at} ")).starts_with(&passed),
                "{law}: {printed}"
            );
            let failed = format!("FAIL wrong_{at} ({found}the assertion is false;");
            assert!(
                line(&format!("wrong_{at} ")).starts_with(&failed),
                "{law}: {printed}"
            );
        }
        assert!(
            printed.ends_with("39 of 78 property(s) exhaustive\n"),
            "{printed}"
        );
        assert!(!printed.contains("proof"), "{printed}");
    }
}

#[test]
fn the_library_keeps_the_laws_on_every_value_of_small_domains() {
    let ws = Workspace::new("small_domains");
    write_fixtures(&ws);
    for engine in ["", " --interpreter"] {
        let printed = ws.passes(&format!("test library.mb{engine}"));
        assert!(
            printed.ends_with("; 20 of 20 property(s) exhaustive\n"),
            "{printed}"
        );
    }
}

#[test]
fn the_library_keeps_the_laws_on_samples_of_large_domains() {
    let ws = Workspace::new("large_domains");
    write_fixtures(&ws);
    for engine in ["", " --interpreter"] {
        let printed = ws.passes(&format!(
            "test wide.mb --samples 50 --seed {ZERO_SEED}{engine}"
        ));
        assert_eq!(
            printed.matches("(50 sample(s) passed)").count(),
            8,
            "{printed}"
        );
        assert!(
            printed.contains("; 8 of 8 property(s) sampled by"),
            "{printed}"
        );
    }
}

#[test]
fn the_catalog_groups_keep_the_laws_on_samples() {
    let ws = Workspace::new("catalog_groups");
    write_fixtures(&ws);
    let command = format!("test groups.mb --samples 20 --seed {ZERO_SEED}");
    let sampled = |printed: String| {
        assert!(
            printed.contains("; 5 of 5 property(s) sampled by"),
            "{printed}"
        );
    };
    sampled(ws.passes(&command));
    ws.change("groups.mb", "ristretto255", "secp256k1");
    ws.change(
        "groups.mb",
        "let mut wire = tail;\n    wire[0] = wire[0] & 254;\n    wire[31] = wire[31] & 127;",
        "let mut wire = [2u8; 33]; for i in 0..32 { wire[1 + i] = tail[i]; }",
    );
    sampled(ws.passes(&command));
}

#[test]
fn a_ristretto255_point_has_one_encoding() {
    let ws = Workspace::new("wires");
    write_fixtures(&ws);
    let printed = String::from_utf8(ws.run("test wires.mb").stdout).unwrap();
    for found in [
        "ok: itself (all 256 case(s)",
        "ok: plus_p (all 256 case(s)",
        "ok: negated (all 256 case(s)",
        "FAIL reducing_plus_p (for a = 0, the assertion is false;",
        "FAIL unsigned_negated (for a = 1, the assertion is false;",
    ] {
        assert!(printed.contains(found), "{printed}");
    }
}

#[test]
fn a_ring_that_is_no_field_has_a_nonzero_element_without_an_inverse() {
    let ws = Workspace::new("no_field");
    write_fixtures(&ws);
    let library = fs::read_to_string(ws.0.join("library.mb")).unwrap();
    let (types, _) = library.split_once("\nproperty ").unwrap();
    let properties = "
property split(a: Pairs) { assert laws::only_zero_has_no_inverse(a); }
property doubled(a: [bool; 2]) { assert laws::only_zero_has_no_inverse::<Doubled>(bits(a)); }
property hours(a: F7) { assert laws::only_zero_has_no_inverse(mod_runtime(a)); }
";
    ws.write("no_field.mb", &format!("{types}{properties}"));
    let printed = String::from_utf8(ws.run("test no_field.mb").stdout).unwrap();
    for found in [
        "FAIL split (for a = std/quotient.mb::Quotient<Split> { coeffs: [1, 1] }, ",
        "FAIL doubled (for a = [true, true], ",
        "FAIL hours (for a = 2, ",
    ] {
        assert!(printed.contains(found), "{printed}");
    }
}
