//! A structure that holds the one before it twice has a part for each of 2^n ways through n of them.
//! A source of n lines writes that down, so nothing may visit each part.

#[path = "common/frontends.rs"]
mod frontends;

use std::fmt::Write;

use frontends::compile;
use milkybar_lang::property::{Domain, Sampler};
use milkybar_lang::{Diagnostic, codes, secrecy};

const POSSIBLE: &str =
    "possible flow, as the parts of the arguments from the 127th on share a label: ";

/// `S0` with the fields `first`, and `levels` structures that each hold the one before twice, as `a`
/// and `b`, with `len` after its name.
fn doubling(levels: usize, first: &str, (open, len): (&str, &str)) -> String {
    let mut source = format!("struct S0 {{ {first} }}\n");
    for level in 1..=levels {
        let held = format!("{open}S{}{len}", level - 1);
        writeln!(source, "struct S{level} {{ a: {held}, b: {held} }}").unwrap();
    }
    source
}

const ONE: (&str, &str) = ("", "");

fn findings(source: &str) -> Vec<Diagnostic> {
    match compile(source) {
        Ok(program) => secrecy::check(&program),
        Err(errors) => panic!("{:?}", errors[0]),
    }
}

/// The ways that the findings in `source` give, all of which are of secrets that reach a callee.
fn ways(source: &str) -> Vec<String> {
    let findings = findings(source).into_iter().map(|d| {
        assert_eq!(d.code, codes::SECRET_IN_CALLEE);
        d.notes[0].0.clone()
    });
    findings.collect()
}

/// `W` with `fields` fields, and `reads`, which branches on the field `read`.
fn wide(fields: usize, read: usize) -> String {
    let fields: Vec<_> = (1..=fields).map(|at| format!("f{at}: u8")).collect();
    format!(
        "struct W {{ {} }}
fn reads(w: W) -> u8 {{ if w.f{read} == 0u8 {{ return 1u8; }} return 2u8; }}\n",
        fields.join(", ")
    )
}

/// A value of `W` that holds 0, but for the fields in `held`.
fn value(fields: usize, held: &[(usize, &str)]) -> String {
    let fields = (1..=fields).map(|at| {
        let held = held.iter().find(|(field, _)| *field == at);
        format!("f{at}: {}", held.map_or("0u8", |(_, value)| *value))
    });
    format!("W {{ {} }}", fields.collect::<Vec<_>>().join(", "))
}

#[test]
fn a_structure_with_more_parts_than_can_be_counted_checks() {
    for levels in [62, 63, 64, 65, 66, 3_000] {
        let (top, part, inner) = (levels, levels - 1, levels - 2);
        let source = doubling(levels, "x: u8", ONE)
            + &format!(
                "enum Held {{ Full(S{top}), Empty }}
fn same(s: S{top}) -> S{top} {{ let mut t = s; t.b = s.a; return t; }}
fn part(s: S{top}) -> S{part} {{ return same(s).b; }}
fn both(s: S{part}) -> S{top} {{ return S{top} {{ a: s, b: s }}; }}
fn either(c: bool, s: S{top}, t: S{top}) -> S{top} {{ if c {{ return s; }} return t; }}
fn many(s: [S{top}; 3]) -> S{inner} {{ return s[1].b.a; }}
fn is_full(h: Held) -> bool {{ return match h {{ Held::Full(s) => true, Held::Empty => false }}; }}"
            );
        assert!(findings(&source).is_empty(), "{levels}");
    }
}

/// The language supplies one function for each structure, however many places it is in.
#[test]
fn a_wide_type_with_opaque_parts_is_compared() {
    let source = String::from(
        "import \"std/algebra.mb\" as algebra;
opaque struct O { v: u8 }
impl algebra::Equal for O { fn equal(a: Self, b: Self) -> bool { return a.v == b.v; } }\n",
    ) + &doubling(500, "x: O", ONE)
        + "fn g(a: S500, b: S500) -> bool { return a == b; }";
    let program = compile(&source).unwrap();
    assert!(secrecy::check(&program).is_empty());
    let supplied = program.funcs.iter().filter(|f| f.name.starts_with("<S"));
    assert_eq!(supplied.count(), 501);
}

#[test]
fn a_finding_names_a_part_that_holds_the_secret() {
    let sink = " -> the `if` condition in `reads`";
    let shared = |held: &str| vec![format!("{POSSIBLE}reads(w.{held}){sink}")];
    let exact = |held: &str| vec![format!("reads(w.{held}){sink}")];
    let cases: &[(usize, usize, &[usize], Vec<String>)] = &[
        (126, 126, &[126], exact("f126")),
        (127, 126, &[127], vec![]),
        // The 127th part is the only one with its label.
        (127, 127, &[127], exact("f127")),
        (127, 127, &[126], vec![]),
        (128, 127, &[127], shared("f127")),
        (128, 128, &[127], shared("f127")),
        (128, 127, &[128], shared("f128")),
        (128, 128, &[128], shared("f128")),
        (128, 126, &[127, 128], vec![]),
        (129, 128, &[126], vec![]),
        (129, 129, &[127, 129], shared("f127 and 1 other part")),
        (130, 128, &[128], shared("f128")),
        (130, 130, &[128], shared("f128")),
        (130, 130, &[126, 130], shared("f130")),
        (130, 126, &[126, 130], exact("f126")),
        (130, 130, &[128, 129, 130], shared("f128 and 2 other parts")),
    ];
    for (fields, read, secret, expected) in cases {
        let held: Vec<_> = secret.iter().map(|&at| (at, "k")).collect();
        let source = wide(*fields, *read)
            + &format!(
                "fn caller(k: secret u8) -> u8 {{ return reads({}); }}",
                value(*fields, &held)
            );
        assert_eq!(&ways(&source), expected, "{fields}, {read}, {secret:?}");
    }
}

/// The parts that share a bit hold different arguments here, and each way starts at its own. Both
/// callers reach the same sink, which gets one finding, so each of them is also checked alone.
#[test]
fn a_way_through_two_calls_starts_at_the_argument_that_holds_the_secret() {
    const FIRST: &str = "fn first(k: secret u8) -> u8 { return mid(k, 0u8); }\n";
    const SECOND: &str = "fn second(k: secret u8) -> u8 { return mid(0u8, k); }\n";
    let way = |arg: &str, parts: &str| {
        [format!(
            "{POSSIBLE}mid({arg}) -> reads(w.{parts}) -> the `if` condition in `reads`"
        )]
    };
    // `reads` branches on the 130th field.
    let check = |held: &[(usize, &str)], of_a: &str, of_b: &str| {
        let found = |callers: &[&str]| {
            let mid = format!(
                "fn mid(a: u8, b: u8) -> u8 {{ return reads({}); }}\n",
                value(130, held)
            );
            ways(&(wide(130, 130) + &mid + &callers.concat()))
        };
        assert_eq!(found(&[FIRST]), way("a", of_a), "{held:?}");
        assert_eq!(found(&[SECOND]), way("b", of_b), "{held:?}");
        assert_eq!(found(&[FIRST, SECOND]), way("a", of_a), "{held:?}");
        assert!(found(&[]).is_empty(), "{held:?}");
    };
    let three = [(127, "a"), (128, "b"), (129, "a")];
    check(&three, "f127 and 1 other part", "f128");
    check(&[(127, "a"), (130, "b")], "f127", "f130");
}

/// The source shows no call of the supplied `equal` of `Mid`, so all of its findings are kept. None
/// of them names a public part.
#[test]
fn a_call_that_the_source_does_not_show_gives_one_way_for_each_argument() {
    let public: Vec<_> = (1..=126).map(|at| format!("f{at}: u8, ")).collect();
    let source = format!(
        "import \"std/algebra.mb\" as algebra;
opaque struct O {{ v: u8 }}
impl algebra::Equal for O {{
  fn equal(a: Self, b: Self) -> bool {{ if a.v == b.v {{ return true; }} return false; }}
}}
struct Mid {{ {}p1: O, k2: secret O, p3: O, k4: secret O }}
struct Out {{ m: Mid }}
fn g(a: Out, b: Out) -> bool {{ return a == b; }}",
        public.concat()
    );
    let equal = |of: &str| format!("<{of} as std/algebra.mb::Equal>::equal");
    let end = format!("the `if` condition in `{}`", equal("O"));
    let mut found = ways(&source);
    found.sort();
    found.dedup();
    let mut expected = vec![
        format!("{}(a.v) -> {end}", equal("O")),
        format!("{}(b.v) -> {end}", equal("O")),
    ];
    let through = |side: &str| {
        format!(
            "{}({side}.k2.v and 1 other part) -> {}(a.v) -> {end}",
            equal("Mid"),
            equal("O")
        )
    };
    expected.extend(["a", "b"].map(|side| format!("{POSSIBLE}{}", through(side))));
    // The call in `g`.
    expected.push(format!(
        "{POSSIBLE}{}(a.m.k2.v and 1 other part) -> {}",
        equal("Out"),
        through("a")
    ));
    expected.sort();
    assert_eq!(found, expected);
}

#[test]
fn a_secret_part_does_not_taint_the_public_one_beside_it_in_any_place() {
    let source = doubling(64, "p: u8, k: secret u8", ONE)
        + "struct D { plain: S64, hidden: secret S64 }
fn read(s: S0) -> u8 { return s.p; }\n";
    let branch = |place: &str| {
        let source = format!(
            "{source}fn f(s: S64, d: D) -> u8 {{ if {place} == 0u8 {{ return 1u8; }} return 2u8; }}"
        );
        let found = findings(&source).into_iter().map(|d| d.code);
        found.collect::<Vec<_>>()
    };
    let last = ".b".repeat(64);
    for public in [format!("s{last}.p"), format!("d.plain{last}.p")] {
        assert!(branch(&public).is_empty(), "{public}");
    }
    let secret = [
        format!("s{last}.k"),
        format!("d.plain{last}.k"),
        format!("d.hidden{last}.p"),
        format!("read(d.hidden{last})"),
    ];
    for secret in secret {
        assert_eq!(branch(&secret), [codes::SECRET_BRANCH], "{secret}");
    }
}

#[test]
fn a_way_counts_the_other_parts_if_their_number_fits() {
    let found = |levels: usize| {
        let last = ".b".repeat(levels);
        let source = doubling(levels, "p: u8, k: secret u8", ONE)
            + &format!(
                "fn reads(s: S{levels}) -> u8 {{ if s{last}.p == 0u8 {{ return 1u8; }} return 2u8; }}
fn caller(s: S{levels}) -> u8 {{ return reads(s); }}"
            );
        ways(&source)
    };
    // 63 of the first 126 parts are secret. The next one is in the 64th `S0`.
    let way = |levels: usize, others: &str| {
        let first = ".a".repeat(levels - 6) + &".b".repeat(6);
        let sink = "the `if` condition in `reads`";
        [format!(
            "{POSSIBLE}reads(s{first}.k and {others}) -> {sink}"
        )]
    };
    for levels in [20, 63, 64] {
        let others = format!("{} other parts", (1u128 << levels) - 64);
        assert_eq!(found(levels), way(levels, &others));
    }
    assert_eq!(found(65), way(65, "other parts"));
}

#[test]
fn a_parameter_after_more_parts_than_can_be_counted_has_a_label() {
    let found = |args: &str| {
        let source = doubling(64, "x: u8", ONE)
            + &format!(
                "struct H {{ many: secret S64, one: secret u8 }}
fn reads(s: S64, t: S64, k: u8) -> u8 {{ if k == 0u8 {{ return 1u8; }} return 2u8; }}
fn caller(s: S64, h: H, k: u8) -> u8 {{ return reads({args}); }}"
            );
        ways(&source)
    };
    let way = |held: &str| format!("{POSSIBLE}reads({held}) -> the `if` condition in `reads`");
    let first = format!("t{}.x and other parts", ".a".repeat(64));
    assert_eq!(found("s, s, h.one"), [way("k")]);
    assert_eq!(found("s, h.many, k"), [way(&first)]);
    assert!(found("s, s, k").is_empty());
}

#[test]
fn a_property_takes_empty_arrays_of_a_wide_type_and_refuses_the_type() {
    let source = doubling(64, "x: u8", ("[", "; 0]")) + "fn f(s: S64) -> S64 { return s; }";
    let program = compile(&source).unwrap();
    let params = &program.function("f").unwrap().params;
    assert!(Sampler::new(&program, params).is_ok());
    assert_eq!(Domain::new(&program, params).unwrap().size(), Some(1));

    let source = doubling(64, "x: u8", ONE) + "fn f(s: S64) -> S64 { return s; }";
    let program = compile(&source).unwrap();
    let params = &program.function("f").unwrap().params;
    assert!(Sampler::new(&program, params).is_err());
    assert!(Domain::new(&program, params).is_err());
}
