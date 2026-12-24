//! Structures and `type` aliases nest types more levels than a source can write in one place, and
//! more than the stack of a thread holds calls.

#[path = "common/frontends.rs"]
mod frontends;

use std::fmt::Write;
use std::ops::RangeInclusive;

use frontends::compile;
use milkybar_lang::property::{Case, Domain, End, Sampler, describe};
use milkybar_lang::value::{Items, Value};
use milkybar_lang::{
    Bits, Diagnostic, InterpOptions, Type, U256, call_function, codes, pretty_type, secrecy,
};

const STRUCTURES: usize = 20_000;
const ALIASES: usize = 100_000;

/// `S0` with the fields `first`, and `levels` structures that each hold the one before as `x`, and
/// `beside`.
fn structures(levels: usize, first: &str, beside: &str) -> String {
    let mut source = format!("struct S0 {{ {first} }}\n");
    for level in 1..=levels {
        writeln!(source, "struct S{level} {{ x: S{}{beside} }}", level - 1).unwrap();
    }
    source
}

/// `A0`, and `levels` aliases for an array of one value of the type before.
fn aliases(levels: usize) -> String {
    let mut source = String::from("type A0 = u8;\n");
    for level in 1..=levels {
        writeln!(source, "type A{level} = [A{}; 1];", level - 1).unwrap();
    }
    source
}

fn only_error(source: &str) -> Diagnostic {
    let mut errors = compile(source).expect_err("an error");
    assert_eq!(errors.len(), 1, "{:?}", errors[1].message);
    errors.remove(0)
}

fn arrays(levels: usize, base: Type) -> Type {
    (0..levels).fold(base, |ty, _| Type::array(ty, 1))
}

#[test]
fn a_long_chain_of_structures_checks() {
    let source = structures(STRUCTURES, "x: u8", ", y: u8")
        + &format!(
            "enum Held {{ Full(S{STRUCTURES}), Empty }}
fn same(a: S{STRUCTURES}) -> S{STRUCTURES} {{ let b = a; return b; }}
fn part(a: S{STRUCTURES}) -> S{} {{ return a.x; }}
fn equal(a: S{STRUCTURES}, b: S{STRUCTURES}) -> bool {{ return same(a) == b; }}
fn many(a: [S{STRUCTURES}; 3]) -> u8 {{ return a[1].y; }}
fn is_full(h: Held) -> bool {{ return match h {{ Held::Full(s) => true, Held::Empty => false }}; }}",
            STRUCTURES - 1
        );
    let program = compile(&source).unwrap();
    assert!(secrecy::check(&program).is_empty());
    let part = program.function("part").unwrap();
    assert_eq!(
        pretty_type(&program, &part.ret),
        format!("S{}", STRUCTURES - 1)
    );
}

#[test]
fn a_long_chain_of_array_aliases_checks() {
    let source = aliases(ALIASES)
        + &format!(
            "fn same(a: A{ALIASES}) -> A{ALIASES} {{ let b = a; return b; }}
fn part(a: A{ALIASES}) -> A{} {{ return a[0]; }}
fn equal(a: A{ALIASES}, b: A{ALIASES}) -> bool {{ return same(a) == b; }}",
            ALIASES - 1
        );
    let program = compile(&source).unwrap();
    assert!(secrecy::check(&program).is_empty());
    let part = &program.function("part").unwrap().ret;
    let levels = ALIASES - 1;
    assert_eq!(
        pretty_type(&program, part),
        "[".repeat(levels) + "u8" + &"; 1]".repeat(levels)
    );
}

#[test]
fn a_cycle_through_a_long_chain_is_recursive() {
    for first in ["x: S20000", "x: [S20000; 2]"] {
        let error = only_error(&structures(20_000, first, ""));
        assert_eq!(error.code, codes::RECURSION, "{first}");
        let names = "contain itself by value): S0, S1, S2, ";
        assert!(error.message.contains(names), "{first}");
    }
}

#[test]
fn a_long_chain_of_calls_is_no_recursion_until_it_closes() {
    let source = |first: &str| {
        let mut source = format!("fn f0() -> u8 {{ return {first}; }}\n");
        for level in 1..=STRUCTURES {
            writeln!(source, "fn f{level}() -> u8 {{ return f{}(); }}", level - 1).unwrap();
        }
        source
    };
    let program = compile(&source("1u8")).unwrap();
    assert!(secrecy::check(&program).is_empty());
    let error = only_error(&source("f20000()"));
    assert_eq!(error.code, codes::RECURSION);
    assert!(error.message.contains("(function `f0` is part of"));
}

#[test]
fn a_mismatch_names_a_deep_array() {
    let levels = 1_000;
    let source = aliases(levels) + &format!("fn f(a: A{levels}) -> u8 {{ return a; }}");
    let array = "[".repeat(levels) + "u8" + &"; 1]".repeat(levels);
    let message = format!("type mismatch: expected `u8`, found `{array}`");
    assert_eq!(only_error(&source).message, message);
}

#[test]
fn the_limit_of_generic_types_counts_the_arrays_of_an_alias() {
    let call = |levels: usize| {
        aliases(levels)
            + &format!(
                "fn id<T>(x: T) -> T {{ return x; }}
fn f(a: A{levels}) -> A{levels} {{ return id(a); }}"
            )
    };
    assert!(compile(&call(65)).is_ok());
    for (levels, message) in [
        (66, "nested more than 64 levels deep"),
        (ALIASES, "are longer than 16384 characters"),
    ] {
        let error = only_error(&call(levels));
        assert_eq!(error.code, codes::LIMIT, "{levels}");
        assert!(error.message.ends_with(message), "{levels}");
    }
}

/// The value of `S{levels}` that holds `first`, a value of `S0`. Each statement writes 100 levels.
fn built(levels: usize, first: &str) -> String {
    let mut body = format!("let v0 = {first}; ");
    for (at, from) in (0..levels).step_by(100).enumerate() {
        let steps: RangeInclusive<usize> = from + 1..=levels.min(from + 100);
        write!(body, "let v{} = ", at + 1).unwrap();
        for level in steps.clone().rev() {
            write!(body, "S{level} {{ x: ").unwrap();
        }
        write!(body, "v{at}{}; ", " }".repeat(steps.count())).unwrap();
    }
    write!(body, "let v = v{};", levels.div_ceil(100)).unwrap();
    body
}

/// Reads `field` of the `S0` in `s`, a value of `S{levels}`. Each statement reads 100 levels.
fn read(levels: usize, field: &str) -> String {
    let mut body = String::from("let r0 = s; ");
    for at in 0..levels / 100 {
        write!(body, "let r{} = r{at}{}; ", at + 1, ".x".repeat(100)).unwrap();
    }
    body + &format!(
        "if r{}.{field} == 0u8 {{ return 1u8; }} return 2u8;",
        levels / 100
    )
}

#[test]
fn a_secret_deep_in_a_structure_does_not_taint_the_field_beside_it() {
    let levels = 1_000;
    let source = |first: &str, called: &str| {
        structures(levels, first, "")
            + &format!(
                "fn on_key(s: S{levels}) -> u8 {{ {} }}
fn on_id(s: S{levels}) -> u8 {{ {} }}
fn caller(k: secret u8) -> u8 {{ {} return {called}(v); }}",
                read(levels, "key"),
                read(levels, "id"),
                built(levels, "S0 { key: k, id: 1u8 }")
            )
    };
    let unlabelled = "key: u8, id: u8";
    let program = compile(&source(unlabelled, "on_id")).unwrap();
    assert!(secrecy::check(&program).is_empty());

    let found = secrecy::check(&compile(&source(unlabelled, "on_key")).unwrap());
    let [error] = &found[..] else {
        panic!("{} findings", found.len());
    };
    assert_eq!(error.code, codes::SECRET_IN_CALLEE);
    let sink = "the `if` condition in `on_key`";
    assert_eq!(error.message, format!("a secret argument reaches {sink}"));
    let path = format!("on_key(s{}.key) -> {sink}", ".x".repeat(levels));
    assert_eq!(error.notes[0].0, path);

    let found = secrecy::check(&compile(&source("key: secret u8, id: u8", "on_id")).unwrap());
    let messages: Vec<_> = found.iter().map(|d| (d.code, d.message.as_str())).collect();
    let own = (
        codes::SECRET_BRANCH,
        "the `if` condition depends on a secret",
    );
    assert_eq!(messages, [own]);
}

const OPAQUE: &str = "import \"std/algebra.mb\" as algebra;
opaque struct O { v: u8 }
impl algebra::Equal for O { fn equal(a: Self, b: Self) -> bool { return a.v == b.v; } }
";

#[test]
fn a_deep_type_is_encoded_and_decoded() {
    let source = |levels: usize| {
        let bytes = levels + 1;
        String::from("import \"std/algebra.mb\" as algebra;\n")
            + &structures(levels, "x: u8", ", y: u8")
            + &format!(
                "fn write(a: S{levels}) -> [u8; {bytes}] {{
  return match algebra::Codec::encode(a) {{ Option::Some(w) => w, Option::None => [0u8; {bytes}] }};
}}
fn again(w: [u8; {bytes}]) -> bool {{
  let read: Option<S{levels}> = algebra::Codec::decode(w);
  return match read {{ Option::Some(a) => write(a) == w, Option::None => false }};
}}"
            )
    };
    // Each level copies all of its bytes, which the interpreter counts against its 64 MiB.
    let program = compile(&source(30)).unwrap();
    let bytes = (1..=31).map(|byte| Value::Int(U256::from_u64(byte)));
    let input = vec![Value::Array(bytes.collect())];
    let result = call_function(&program, "again", input, &InterpOptions::default());
    assert!(result.unwrap() == Value::Bool(true));

    let program = compile(&source(200)).unwrap();
    assert!(secrecy::check(&program).is_empty());
}

#[test]
fn a_deep_type_with_opaque_parts_is_compared() {
    let levels = 4_000;
    let source = |levels: usize| {
        String::from(OPAQUE)
            + &structures(levels, "x: O", ", y: O")
            + &format!("fn g(a: S{levels}, b: S{levels}) -> bool {{ return a == b; }}")
    };
    let program = compile(&source(levels)).unwrap();
    assert!(secrecy::check(&program).is_empty());
    let equal = "::Equal>::equal";
    let supplied = program.funcs.iter().map(|f| f.name.as_str());
    let supplied: Vec<_> = supplied.filter(|name| name.starts_with("<S")).collect();
    assert_eq!(supplied.len(), levels + 1);
    // Each comes after the function for its parts.
    for (level, name) in supplied.iter().enumerate() {
        assert!(name.starts_with(&format!("<S{level} as ")) && name.ends_with(equal));
    }
}

/// Every field of a structure has a label of its own, up to the 126th. The later ones share one.
#[test]
fn the_fields_from_the_127th_on_share_a_label() {
    let found = |fields: usize, secret: usize, read: usize| {
        let list = |entry: &dyn Fn(usize) -> String| {
            (1..=fields).map(entry).collect::<Vec<_>>().join(", ")
        };
        let source = format!(
            "struct W {{ {} }}
fn reads(w: W) -> u8 {{ if w.f{read} == 0u8 {{ return 1u8; }} return 2u8; }}
fn caller(k: secret u8) -> u8 {{ let w = W {{ {} }}; return reads(w); }}",
            list(&|at| format!("f{at}: u8")),
            list(&|at| {
                let value = if at == secret { "k" } else { "0u8" };
                format!("f{at}: {value}")
            }),
        );
        let found = secrecy::check(&compile(&source).unwrap());
        let paths = found.iter().map(|d| {
            assert_eq!(d.code, codes::SECRET_IN_CALLEE);
            let (path, _) = d.notes[0].0.split_once(" -> ").unwrap();
            path.to_string()
        });
        paths.collect::<Vec<_>>()
    };
    let none: [&str; 0] = [];
    for fields in [126, 127, 128, 200] {
        assert_eq!(found(fields, 126, 126), ["reads(w.f126)"], "{fields}");
        assert_eq!(found(fields, 1, 1), ["reads(w.f1)"], "{fields}");
        assert_eq!(found(fields, 1, 126), none, "{fields}");
        assert_eq!(found(fields, fields, 1), none, "{fields}");
    }
    assert_eq!(found(127, 127, 126), none);
    assert_eq!(found(127, 127, 127), ["reads(w.f127)"]);
    for (secret, read) in [(127, 128), (128, 127), (128, 128), (200, 150)] {
        assert_eq!(found(200, secret, read).len(), 1, "{secret}, {read}");
        assert_eq!(found(200, secret, 126), none, "{secret}");
    }
}

#[test]
fn a_secret_beyond_the_126th_field_is_reported_at_the_call_and_the_sink() {
    let fields = |entry: &dyn Fn(usize) -> String| {
        let fields: Vec<_> = (1..=130).map(entry).collect();
        fields.join(", ")
    };
    let source = format!(
        "struct W {{ {} }}
fn reads(w: W) -> u8 {{ if w.f128 == 0u8 {{ return 1u8; }} return 2u8; }}
fn caller(k: secret u8) -> u8 {{ let w = W {{ {} }}; return reads(w); }}",
        fields(&|at| format!("f{at}: u8")),
        fields(&|at| format!("f{at}: {}", if at == 128 { "k" } else { "0u8" })),
    );
    let found = secrecy::check(&compile(&source).unwrap());
    let [error] = &found[..] else {
        panic!("{} findings", found.len());
    };
    let sink = "the `if` condition in `reads`";
    let message = format!("a secret argument reaches {sink}");
    assert_eq!(
        (error.code, &error.message),
        (codes::SECRET_IN_CALLEE, &message)
    );
    assert_eq!(&source[error.span.start..error.span.end], "reads(w)");
    let (path, at) = &error.notes[0];
    assert!(path.ends_with(sink), "{path}");
    let at = at.expect("the place of the sink");
    assert_eq!(&source[at.start..at.end], "w.f128 == 0u8");
}

#[test]
fn a_deep_value_is_drawn_copied_compared_and_shown() {
    let source = structures(STRUCTURES, "x: u8", ", y: u8")
        + &format!("fn same(a: S{STRUCTURES}) -> S{STRUCTURES} {{ let b = a; return b; }}");
    let program = compile(&source).unwrap();
    let params = &program.function("same").unwrap().params;
    let sampler = Sampler::new(&program, params).unwrap();
    let options = InterpOptions::default();
    let mut byte = 0;
    let fill = |bytes: &mut [u8]| {
        byte = 1 - byte;
        bytes.fill(byte);
    };
    let coverage = sampler.sample(1, fill, |input| {
        let result = call_function(&program, "same", input.to_vec(), &options).unwrap();
        assert!(result == input[0]);
        Err::<Case, _>(())
    });
    let End::Stopped { input, .. } = coverage.end else {
        panic!("the first sample stops");
    };
    // The bytes alternate from the first one, which is that of `S0`.
    let shown = describe(params, &[], &program.structs, &input);
    let (start, end) = shown.split_at(shown.find("x: 1").unwrap());
    assert!(start.starts_with("a = S20000 { x: S19999 { x: S19998 { x: "));
    assert!(start.ends_with("S1 { x: S0 { "));
    assert!(end.starts_with("x: 1 }, y: 0 }, y: 1 }, y: 0 }"));
    assert!(end.ends_with(", y: 0 }, y: 1 }"));
    assert_eq!(end.matches(", y: ").count(), STRUCTURES);
}

#[test]
fn a_deep_value_is_counted_and_enumerated() {
    let source = structures(STRUCTURES, "x: bool, y: bool", "")
        + &format!(
            "enum Held {{ Empty, Full([S{STRUCTURES}; 1]) }}
fn same(a: Held) -> Held {{ let b = a; return b; }}"
        );
    let program = compile(&source).unwrap();
    let params = &program.function("same").unwrap().params;
    let domain = Domain::new(&program, params).unwrap();
    assert_eq!(domain.size(), Some(5));
    let mut seen = Vec::new();
    let coverage = domain.enumerate(5, |input| {
        seen.push(describe(params, &[], &program.structs, input));
        Ok::<_, ()>(Case::Completed)
    });
    assert_eq!(coverage.end, End::Exhaustive);
    let full = "a = Held::Full([S20000 { x: S19999 { x: S19998 { x: ";
    assert_eq!(seen[0], "a = Held::Empty");
    for (shown, last) in seen[1..].iter().zip([
        "x: false, y: false",
        "x: false, y: true",
        "x: true, y: false",
        "x: true, y: true",
    ]) {
        assert!(shown.starts_with(full) && shown.contains(last));
    }
    assert!(
        domain
            .bounds()
            .all(|[_, last]| seen[4] == format!("a = {last}"))
    );
}

#[test]
fn items_nest_without_a_call_for_each_level() {
    const LEVELS: usize = 1_000_000;
    let deep = |last: u64| {
        let last = Value::Int(U256::from_u64(last));
        (0..LEVELS).fold(last, |inner, level| {
            let items: Items = vec![Value::Unit, inner].into();
            if level % 2 == 0 {
                Value::Array(items)
            } else {
                Value::Struct(items)
            }
        })
    };
    let one = deep(1);
    assert_eq!(one.words(), 2 * LEVELS as u64 + 1);
    assert!(one.clone() == one);
    assert!(deep(2) != one);
    assert!(Value::Array(Items::default()) != Value::Struct(Items::default()));
}

#[test]
fn array_types_compare_and_print_as_they_nest() {
    let (byte, word) = (Type::U(Bits::B8), Type::U(Bits::B16));
    let array = |ty: &Type, len| Type::array(ty.clone(), len);
    // The element decides first, then the length.
    let ascending = [
        byte.clone(),
        array(&byte, 1),
        array(&byte, 2),
        array(&word, 1),
        array(&array(&byte, 1), 9),
        array(&array(&byte, 2), 1),
        array(&array(&byte, 2), 3),
        array(&array(&word, 1), 1),
        array(&array(&array(&byte, 1), 1), 1),
    ];
    for (i, a) in ascending.iter().enumerate() {
        for (j, b) in ascending.iter().enumerate() {
            assert_eq!(a.cmp(b), i.cmp(&j), "{a} and {b}");
            assert_eq!(a == b, i == j, "{a} and {b}");
        }
    }
    let nested = array(&array(&byte, 2), 3);
    assert_eq!(nested.to_string(), "[[u8; 2]; 3]");
    assert_eq!(format!("{nested:?}"), "Array(Array(U(B8), 2), 3)");
}

#[test]
fn array_types_nest_without_a_call_for_each_level() {
    const LEVELS: usize = 1_000_000;
    let deep = arrays(LEVELS, Type::U(Bits::B8));
    let same = arrays(LEVELS, Type::U(Bits::B8));
    assert!(deep == same && deep.cmp(&same).is_eq());
    let other = arrays(LEVELS, Type::Bool);
    assert!(deep != other && deep < other);
    assert_eq!(deep.to_string().len(), 5 * LEVELS + 2);
    assert_eq!(
        format!("{deep:?}").len(),
        "Array(, 1)".len() * LEVELS + "U(B8)".len()
    );
    assert!(!deep.has_bytes(&[]) && deep.is_equatable(&[]));

    // The owner of a level can go before or after the ones around it.
    let Type::Array(elem, _) = &deep else {
        panic!("an array");
    };
    let inner: Type = (**elem).clone();
    drop(deep);
    assert!(*inner.innermost() == Type::U(Bits::B8));
    drop(inner);
}
