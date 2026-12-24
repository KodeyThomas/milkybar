#[path = "common/frontends.rs"]
mod frontends;

use frontends::compile;
use milkybar_lang::property::{
    Case, Coverage, Domain, End, SHRINK_RUNS, Sampler, describe, takes_secret,
};
use milkybar_lang::value::Value;
use milkybar_lang::{Bits, Label, Type, U256};

fn params(types: &[Type]) -> Vec<(String, Type)> {
    let names = ["a", "b", "c"];
    (names.iter().zip(types))
        .map(|(name, ty)| (name.to_string(), ty.clone()))
        .collect()
}

fn order(types: &[Type], max_cases: u64) -> (Vec<String>, End<()>) {
    let program = compile(FIELDS).unwrap();
    let params = params(types);
    let domain = Domain::new(&program, &params).unwrap();
    let mut seen = Vec::new();
    let run = domain.enumerate(max_cases, |input| {
        seen.push(describe(&params, &[], &[], input));
        Ok(Case::Completed)
    });
    assert_eq!(
        (run.attempted, run.completed),
        (seen.len() as u64, run.attempted)
    );
    (seen, run.end)
}

#[test]
fn the_last_input_varies_fastest() {
    let (seen, end) = order(&[Type::Bool, Type::Bool], 4);
    assert_eq!(end, End::Exhaustive);
    assert_eq!(
        seen,
        [
            "a = false, b = false",
            "a = false, b = true",
            "a = true, b = false",
            "a = true, b = true",
        ]
    );
    let (seen, end) = order(&[Type::U(Bits::B8), Type::U(Bits::B8)], 65_536);
    assert_eq!(end, End::Exhaustive);
    assert_eq!(seen.len(), 65_536);
    assert_eq!(seen[255..257], ["a = 0, b = 255", "a = 1, b = 0"]);
    assert_eq!(seen[65_535], "a = 255, b = 255");
    let (seen, end) = order(&[Type::U(Bits::B256), Type::Bool], 3);
    assert_eq!(end, End::CaseLimit);
    assert_eq!(seen[2], "a = 1, b = false");
}

#[test]
fn only_the_last_completed_input_makes_a_run_exhaustive() {
    let byte = [Type::U(Bits::B8)];
    assert_eq!(order(&byte, 255).1, End::CaseLimit);
    assert_eq!(order(&byte, 256).1, End::Exhaustive);
    assert_eq!(order(&byte, 257).0.len(), 256);
    assert_eq!(order(&[], 1), (vec![String::new()], End::Exhaustive));

    let program = compile("").unwrap();
    let params = params(&byte);
    let domain = Domain::new(&program, &params).unwrap();
    let last = Value::Int(U256::from_u64(255));
    let run = domain.enumerate(256, |input| {
        if input[0] == last {
            Err("late")
        } else {
            Ok(Case::Completed)
        }
    });
    let expected = Coverage {
        attempted: 256,
        excluded: 0,
        completed: 255,
        end: End::Stopped {
            input: vec![last.clone()],
            error: "late",
        },
    };
    assert_eq!(run, expected);
}

#[test]
fn excluded_inputs_use_the_case_limit_and_never_make_a_run_exhaustive() {
    let program = compile("").unwrap();
    let params = params(&[Type::U(Bits::B8)]);
    let domain = Domain::new(&program, &params).unwrap();
    let run = |max_cases, admits: fn(u64) -> bool| {
        let run = domain.enumerate(max_cases, |input| {
            let Value::Int(x) = &input[0] else {
                unreachable!()
            };
            Ok::<_, ()>(if admits(x.as_u64()) {
                Case::Completed
            } else {
                Case::Excluded
            })
        });
        (run.attempted, run.excluded, run.completed, run.end)
    };
    for (max_cases, admits, expected) in [
        (
            16,
            (|x| x < 16) as fn(u64) -> bool,
            (16, 0, 16, End::CaseLimit),
        ),
        (256, |x| x < 16, (256, 240, 16, End::Exhaustive)),
        (255, |x| x == 255, (255, 255, 0, End::CaseLimit)),
        (256, |x| x == 255, (256, 255, 1, End::Exhaustive)),
        (255, |_| false, (255, 255, 0, End::CaseLimit)),
        (256, |_| false, (256, 256, 0, End::Empty)),
    ] {
        assert_eq!(run(max_cases, admits), expected);
    }
}

#[test]
fn a_domain_knows_its_size_below_two_to_the_128() {
    let program = compile(FIELDS).unwrap();
    let size = |types: &[Type]| Domain::new(&program, &params(types)).unwrap().size();
    let (byte, word) = (Type::U(Bits::B8), Type::U(Bits::B64));
    assert_eq!(size(&[]), Some(1));
    assert_eq!(size(&[Type::Bool, byte]), Some(512));
    assert_eq!(size(&[word.clone(), Type::U(Bits::B32)]), Some(1 << 96));
    assert_eq!(size(&[word.clone(), word]), None);
    assert_eq!(size(&[Type::U(Bits::B128)]), None);
    assert_eq!(size(&[Type::Bool, Type::U(Bits::B256)]), None);
    assert_eq!(size(&[SMALL, Type::Bool, SMALL]), Some(17 * 2 * 17));
    let long = 209_162_349_037_657_851_246_956_028_887_041;
    assert_eq!(size(&[LONG]), Some(long));
    assert_eq!(size(&[LONG, SMALL]), Some(17 * long));
    assert_eq!(size(&[LONG, LONG]), None);
    assert_eq!(size(&[LONGER]), None);
    assert_eq!(size(&[WIDE]), None);
}

const FIELDS: &str = "field Small = 17u256;
field Long = 209162349037657851246956028887041 by { 2^100: 13 };
field Longer = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;
field Wide = 116861031711507117942968879996637373555345612423250313509121155759695164604417
    by { 2^240: 5, 3^2: 5, 7349: 2 };
";
const SMALL: Type = Type::Field(0);
const LONG: Type = Type::Field(1);
const LONGER: Type = Type::Field(2);
const WIDE: Type = Type::Field(3);

#[test]
fn a_field_runs_from_zero_to_its_modulus_less_one() {
    let (seen, end) = order(&[SMALL], 17);
    assert_eq!(end, End::Exhaustive);
    let canonical: Vec<_> = (0..17).map(|x| format!("a = {x}")).collect();
    assert_eq!(seen, canonical);
    assert_eq!(order(&[SMALL], 16).1, End::CaseLimit);

    let (seen, end) = order(&[SMALL, Type::Bool, SMALL], 578);
    assert_eq!((seen.len(), end), (578, End::Exhaustive));
    assert_eq!(seen[16], "a = 0, b = false, c = 16");
    assert_eq!(seen[17], "a = 0, b = true, c = 0");
    assert_eq!(seen[34], "a = 1, b = false, c = 0");
    assert_eq!(seen[577], "a = 16, b = true, c = 16");

    let (seen, end) = order(&[WIDE, SMALL], 18);
    assert_eq!(end, End::CaseLimit);
    assert_eq!(seen[16..], ["a = 0, b = 16", "a = 1, b = 0"]);

    let program = compile(FIELDS).unwrap();
    let names = params(&[SMALL, WIDE]);
    let bounds: Vec<_> = Domain::new(&program, &names).unwrap().bounds().collect();
    let last = "116861031711507117942968879996637373555345612423250313509121155759695164604416";
    assert_eq!(bounds, [["0", "16"], ["0", last]]);
}

#[test]
fn the_bounds_are_the_first_and_the_last_input_of_an_enumeration() {
    let program = compile("").unwrap();
    let types = [Type::U(Bits::B8), Type::Bool, Type::I(Bits::B8)];
    let names = params(&types);
    let bounds: Vec<_> = Domain::new(&program, &names).unwrap().bounds().collect();
    assert_eq!(bounds, [["0", "255"], ["false", "true"], ["-128", "127"]]);
    for (ty, [first, last]) in types.into_iter().zip(bounds) {
        let (seen, end) = order(&[ty], 256);
        assert_eq!(end, End::Exhaustive);
        assert_eq!(seen[0], format!("a = {first}"));
        assert_eq!(seen[seen.len() - 1], format!("a = {last}"));
    }
    assert_eq!(Domain::new(&program, &[]).unwrap().bounds().count(), 0);
}

#[test]
fn a_description_replaces_every_secret_value() {
    let program = compile(
        "struct Key { k: secret u8, id: u8 }
struct Ring { keys: [Key; 2], pins: [secret u8; 2], n: public u8 }
fn f(ring: Ring) -> bool { return true; }",
    )
    .unwrap();
    let int = |x| Value::Int(U256::from_u64(x));
    let key = |k, id| Value::Struct(vec![int(k), int(id)].into());
    let ring = vec![
        Value::Array(vec![key(91, 1), key(92, 2)].into()),
        Value::Array(vec![int(93), int(94)].into()),
        int(3),
    ];
    let ring = Value::Struct(ring.into());
    let shown = |label: Option<Label>| {
        let params = &program.funcs[0].params;
        describe(
            params,
            &[label],
            &program.structs,
            std::slice::from_ref(&ring),
        )
    };
    let fields = "ring = Ring { keys: [Key { k: <secret>, id: 1 }, Key { k: <secret>, id: 2 }], \
                  pins: <secret>, n: 3 }";
    assert_eq!(shown(None), fields);
    assert_eq!(shown(Some(Label::Public)), fields);
    assert_eq!(shown(Some(Label::Secret)), "ring = <secret>");
}

fn domain(source: &str) -> (Vec<String>, Vec<[String; 2]>, Option<u128>, End<()>) {
    let program = compile(source).unwrap();
    let params = &program.function("p").unwrap().params;
    let domain = Domain::new(&program, params).unwrap();
    let mut seen = Vec::new();
    let run = domain.enumerate(1_000, |input| {
        seen.push(describe(params, &[], &program.structs, input));
        Ok(Case::Completed)
    });
    (seen, domain.bounds().collect(), domain.size(), run.end)
}

fn assert_domain(source: &str, expected: &[&str], ends: [&str; 2]) {
    let (seen, bounds, size, end) = domain(source);
    assert_eq!(seen, expected, "{source}");
    assert_eq!(bounds, [ends], "{source}");
    assert_eq!(size, Some(seen.len() as u128), "{source}");
    assert_eq!(end, End::Exhaustive, "{source}");
}

#[test]
fn f3_an_array_and_a_structure_run_with_the_last_component_fastest() {
    let bits: Vec<_> = (0..16u32)
        .map(|x| {
            [8, 4, 2, 1]
                .map(|bit| (x & bit != 0).to_string())
                .join(", ")
        })
        .map(|bits| format!("xs = [{bits}]"))
        .collect();
    assert_domain(
        "fn p(xs: [bool; 4]) {}",
        &bits.iter().map(String::as_str).collect::<Vec<_>>(),
        ["[false, false, false, false]", "[true, true, true, true]"],
    );
    assert_domain(
        "field F = 3u256; enum Side { L, R }
struct Leaf { side: Side, x: F }
struct Tree { on: bool, leaf: Leaf }
fn p(t: Tree) {}",
        &[
            "t = Tree { on: false, leaf: Leaf { side: Side::L, x: 0 } }",
            "t = Tree { on: false, leaf: Leaf { side: Side::L, x: 1 } }",
            "t = Tree { on: false, leaf: Leaf { side: Side::L, x: 2 } }",
            "t = Tree { on: false, leaf: Leaf { side: Side::R, x: 0 } }",
            "t = Tree { on: false, leaf: Leaf { side: Side::R, x: 1 } }",
            "t = Tree { on: false, leaf: Leaf { side: Side::R, x: 2 } }",
            "t = Tree { on: true, leaf: Leaf { side: Side::L, x: 0 } }",
            "t = Tree { on: true, leaf: Leaf { side: Side::L, x: 1 } }",
            "t = Tree { on: true, leaf: Leaf { side: Side::L, x: 2 } }",
            "t = Tree { on: true, leaf: Leaf { side: Side::R, x: 0 } }",
            "t = Tree { on: true, leaf: Leaf { side: Side::R, x: 1 } }",
            "t = Tree { on: true, leaf: Leaf { side: Side::R, x: 2 } }",
        ],
        [
            "Tree { on: false, leaf: Leaf { side: Side::L, x: 0 } }",
            "Tree { on: true, leaf: Leaf { side: Side::R, x: 2 } }",
        ],
    );
    assert_domain(
        "struct Two { a: bool, b: bool } fn p(xs: [Two; 1]) {}",
        &[
            "xs = [Two { a: false, b: false }]",
            "xs = [Two { a: false, b: true }]",
            "xs = [Two { a: true, b: false }]",
            "xs = [Two { a: true, b: true }]",
        ],
        ["[Two { a: false, b: false }]", "[Two { a: true, b: true }]"],
    );
}

#[test]
fn f3_an_enum_runs_in_the_order_of_its_alternatives_and_then_of_the_payload() {
    let source = "enum Shape { Dot, Line(bool, bool), Tall(i8) } fn p(s: Shape) {}";
    let lines = [
        "s = Shape::Dot",
        "s = Shape::Line(false, false)",
        "s = Shape::Line(false, true)",
        "s = Shape::Line(true, false)",
        "s = Shape::Line(true, true)",
    ];
    let tall = (-128..128).map(|x| format!("s = Shape::Tall({x})"));
    let expected: Vec<_> = lines.map(String::from).into_iter().chain(tall).collect();
    assert_domain(
        source,
        &expected.iter().map(String::as_str).collect::<Vec<_>>(),
        ["Shape::Dot", "Shape::Tall(127)"],
    );

    let program = compile(source).unwrap();
    let domain = Domain::new(&program, &program.funcs[0].params).unwrap();
    let mut seen = Vec::new();
    let run = domain.enumerate(6, |input| {
        seen.push(input[0].clone());
        Ok::<_, ()>(Case::Completed)
    });
    assert_eq!(run.end, End::CaseLimit);
    let int = |x| Value::Int(U256::from_u64(x));
    let shape =
        |index, a, b, x| Value::Struct(vec![int(index), Value::Bool(a), Value::Bool(b), x].into());
    let least = Value::Int(U256::from_u64(128).wrapping_neg());
    assert_eq!(seen[0], shape(0, false, false, int(0)));
    assert_eq!(seen[4], shape(1, true, true, int(0)));
    assert_eq!(seen[5], shape(2, false, false, least));
}

#[test]
fn f3_a_payload_can_hold_what_an_input_can() {
    assert_domain(
        "enum Held { No, One([bool; 1]) } enum Outer { In(Held), Out }
struct Pair { left: Outer, right: bool }
fn p(p: Pair) {}",
        &[
            "p = Pair { left: Outer::In(Held::No), right: false }",
            "p = Pair { left: Outer::In(Held::No), right: true }",
            "p = Pair { left: Outer::In(Held::One([false])), right: false }",
            "p = Pair { left: Outer::In(Held::One([false])), right: true }",
            "p = Pair { left: Outer::In(Held::One([true])), right: false }",
            "p = Pair { left: Outer::In(Held::One([true])), right: true }",
            "p = Pair { left: Outer::Out, right: false }",
            "p = Pair { left: Outer::Out, right: true }",
        ],
        [
            "Pair { left: Outer::In(Held::No), right: false }",
            "Pair { left: Outer::Out, right: true }",
        ],
    );
}

#[test]
fn f3_an_empty_array_has_one_value() {
    assert_domain("fn p(xs: [u256; 0]) {}", &["xs = []"], ["[]", "[]"]);
    assert_domain(
        "fn p(xs: [[bool; 0]; 2]) {}",
        &["xs = [[], []]"],
        ["[[], []]"; 2],
    );
    let (seen, bounds, size, end) = domain("fn p(a: bool, xs: [u8; 0], b: bool) {}");
    assert_eq!(
        seen[1..3],
        [
            "a = false, xs = [], b = true",
            "a = true, xs = [], b = false"
        ]
    );
    assert_eq!((bounds.len(), size, end), (3, Some(4), End::Exhaustive));
}

#[test]
fn f3_protocol_bytes_run_as_an_array_of_bytes() {
    let (seen, bounds, size, end) = domain("fn p(b: Bytes<1>, last: bool) {}");
    assert_eq!(seen[0], r#"b = b"\x00", last = false"#);
    assert_eq!(seen[1], r#"b = b"\x00", last = true"#);
    assert_eq!(seen[2], r#"b = b"\x01", last = false"#);
    assert_eq!(seen[511], r#"b = b"\xff", last = true"#);
    assert_eq!(bounds[0], [r#"b"\x00""#, r#"b"\xff""#]);
    assert_eq!((size, end), (Some(512), End::Exhaustive));
    let program = compile("fn p(b: Bytes<2>) {}").unwrap();
    let two = Domain::new(&program, &program.funcs[0].params).unwrap();
    assert_eq!(two.size(), Some(1 << 16));
}

#[test]
fn f3_the_size_of_a_domain_is_counted_before_it_runs() {
    for (ty, size) in [
        ("[u16; 2]", Some(1 << 32)),
        ("[u8; 15]", Some(1 << 120)),
        ("[u8; 16]", None),
        ("[[bool; 127]; 1]", Some(1 << 127)),
        ("[[bool; 64]; 2]", None),
        ("[u256; 0]", Some(1)),
        ("[[u256; 0]; 60000]", Some(1)),
        ("[bool; 65535]", None),
        ("Half", Some(1 << 127)),
        ("Full", None),
        ("Row", Some((1 << 64) * 17)),
    ] {
        let source = format!(
            "field F = 17u256;
enum Half {{ A([bool; 126]), B([bool; 126]) }}
enum Full {{ A([bool; 127]), B([bool; 127]) }}
struct Row {{ x: u64, f: F, none: [Half; 0] }}
fn p(x: {ty}) {{}}"
        );
        let program = compile(&source).unwrap();
        let domain = Domain::new(&program, &program.funcs[0].params).unwrap();
        assert_eq!(domain.size(), size, "{ty}");
        let run = domain.enumerate(2, |_| Ok::<_, ()>(Case::Completed));
        let end = if size == Some(1) {
            End::Exhaustive
        } else {
            End::CaseLimit
        };
        assert_eq!(run.end, end, "{ty}");
    }
}

#[test]
fn the_bounds_of_a_secret_part_are_shown_and_its_value_is_not() {
    let source = "struct Key { k: secret bool, id: bool } fn p(k: Key) {}";
    let (seen, bounds, size, _) = domain(source);
    let ends = ["Key { k: false, id: false }", "Key { k: true, id: true }"];
    assert_eq!((bounds, size), (vec![ends.map(String::from)], Some(4)));
    assert_eq!(seen[3], "k = Key { k: <secret>, id: true }");
}

#[test]
fn e10_an_enum_with_a_secret_payload_hides_its_variant() {
    let types = "struct Key { k: secret bool, id: bool }
enum Slot { Empty, Full([Key; 1]) } enum Side { L, R(bool) }
struct Pair { slot: Slot, side: Side, id: bool }";
    let (seen, bounds, size, _) = domain(&format!("{types} fn p(p: Pair) {{}}"));
    assert_eq!(size, Some(5 * 3 * 2));
    let shown = |side, id| format!("p = Pair {{ slot: <secret>, side: {side}, id: {id} }}");
    for slot in seen.chunks(6) {
        assert_eq!(slot[0], shown("Side::L", false));
        assert_eq!(slot[5], shown("Side::R(true)", true));
    }
    let ends = [
        "Pair { slot: Slot::Empty, side: Side::L, id: false }",
        "Pair { slot: Slot::Full([Key { k: true, id: true }]), side: Side::R(true), id: true }",
    ];
    assert_eq!(bounds, [ends]);
    let (seen, ..) = domain(&format!("{types} fn p(s: [Option<Slot>; 1]) {{}}"));
    assert!(seen.iter().all(|shown| shown == "s = [<secret>]"));
}

#[test]
fn a_type_without_an_enumeration_is_refused() {
    let program = compile(FIELDS).unwrap();
    for ty in [Type::Bytes, Type::Unit, Type::array(Type::Bytes, 2)] {
        let params = params(&[SMALL, ty]);
        assert_eq!(Domain::new(&program, &params).unwrap_err(), &params[1]);
    }
    for ty in [
        "Id",
        "[Id; 1]",
        "Order",
        "Maybe",
        "Key",
        "[Key; 1]",
        "Option<Key>",
        "Vec<bool, 1>",
        "Option<Vec<bool, 1>>",
        "Checked<u8>",
        "[bool; 65537]",
        "[[bool; 0]; 65537]",
        "[u256; 0], y: Id",
    ] {
        let source = format!(
            "type Id = distinct bool; opaque struct Key {{ v: bool }}
struct Order {{ id: Id }} enum Maybe {{ No, Yes(Id) }}
fn p(x: {ty}) {{}}"
        );
        let program = compile(&source).unwrap();
        let params = &program.funcs[0].params;
        let refused = Domain::new(&program, params).unwrap_err();
        assert_eq!(refused, params.last().unwrap(), "{ty}");
    }
}

const STREAM: [u8; 8] = [0x2c, 0x34, 0xce, 0x1d, 0xf2, 0x3b, 0x83, 0x8c];

const ITEMS: &str = "field F = 17u256;
field Wide = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;
struct Row { a: u8, f: F }
fn p(row: Row, wide: Wide, big: u256, none: [u16; 0], many: [u8; 65537], most: [u8; 65536]) -> bool { return true; }
";

fn sampled(param: usize, requested: u64, bytes: &[u8]) -> (Vec<String>, usize) {
    let program = compile(ITEMS).unwrap();
    let params = &program.funcs[0].params[param..=param];
    let mut read = 0;
    let mut seen = Vec::new();
    let run = Sampler::new(&program, params).unwrap().sample(
        requested,
        |out| {
            out.copy_from_slice(&bytes[read..read + out.len()]);
            read += out.len();
        },
        |input| {
            seen.push(describe(params, &[], &program.structs, input));
            Ok::<_, ()>(Case::Completed)
        },
    );
    assert_eq!((run.attempted, run.end), (requested, End::Sampled));
    (seen, read)
}

#[test]
fn a_sample_discards_bytes_beyond_its_domain_and_keeps_its_slot() {
    let rows = ["row = Row { a: 44, f: 14 }", "row = Row { a: 29, f: 3 }"];
    let (seen, read) = sampled(0, 2, &STREAM);
    assert_eq!((seen.as_slice(), read), (&rows.map(String::from)[..], 7));
    assert_eq!(sampled(3, 3, &[]), (vec!["none = []".to_string(); 3], 0));

    let mut wide = [0xff; 64];
    wide[32..].fill(0);
    wide[63] = 7;
    assert_eq!(sampled(1, 1, &wide), (vec!["wide = 7".to_string()], 64));
    let all = U256::MAX.to_string();
    assert_eq!(sampled(2, 1, &wide), (vec![format!("big = {all}")], 32));
}

#[test]
fn a_type_without_a_uniform_choice_is_refused() {
    let program = compile(ITEMS).unwrap();
    let declared = &program.funcs[0].params;
    assert_eq!(Sampler::new(&program, declared).unwrap_err(), &declared[4]);
    assert!(Sampler::new(&program, &declared[5..]).is_ok());
    let huge = Type::array(Type::bytes(u64::MAX), u64::MAX);
    for ty in [Type::Bytes, Type::Unit, huge] {
        let params = params(&[Type::Bool, ty]);
        assert_eq!(Sampler::new(&program, &params).unwrap_err(), &params[1]);
    }
}

fn shrunk(
    source: &str,
    input: &[Value],
    fails: impl Fn(&[Value]) -> bool,
) -> (Vec<String>, Option<String>) {
    let program = compile(source).unwrap();
    let params = &program.function("p").unwrap().params;
    let shown = |input: &[Value]| describe(params, &[], &program.structs, input);
    let mut tried = Vec::new();
    let sampler = Sampler::new(&program, params).unwrap();
    let smaller = sampler.shrink(input, |input| {
        tried.push(shown(input));
        fails(input)
    });
    (tried, smaller.map(|input| shown(&input)))
}

fn int(x: i64) -> Value {
    let magnitude = U256::from_u64(x.unsigned_abs());
    Value::Int(if x < 0 {
        magnitude.wrapping_neg()
    } else {
        magnitude
    })
}

fn array<const N: usize>(items: [Value; N]) -> Value {
    Value::Array(Vec::from(items).into())
}

fn structure<const N: usize>(fields: [Value; N]) -> Value {
    Value::Struct(Vec::from(fields).into())
}

fn word(value: &Value) -> u64 {
    match value {
        Value::Int(x) => x.as_u64(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_failing_scalar_tries_zero_and_then_each_power_of_two_less() {
    let (tried, smaller) = shrunk("fn p(x: u8) {}", &[int(200)], |x| word(&x[0]) > 100);
    let first = [0, 72, 136, 104, 88, 96, 100, 102, 101];
    let again = [0, 37, 69, 85, 93, 97, 99, 100];
    let numbers = first.iter().chain(&again);
    assert_eq!(
        tried,
        numbers.map(|x| format!("x = {x}")).collect::<Vec<_>>()
    );
    assert_eq!(smaller.as_deref(), Some("x = 101"));

    let (tried, smaller) = shrunk("fn p(x: i8) {}", &[int(-128)], |x| {
        (word(&x[0]) as i64) < -50
    });
    let first = [0, -64, -32, -48, -56, -52, -50, -51];
    let again = [0, -19, -35, -43, -47, -49, -50];
    let numbers = first.iter().chain(&again);
    assert_eq!(
        tried,
        numbers.map(|x| format!("x = {x}")).collect::<Vec<_>>()
    );
    assert_eq!(smaller.as_deref(), Some("x = -51"));
}

#[test]
fn scalars_shrink_in_declaration_order_until_a_round_changes_none() {
    let source = "enum E { A, B, C } struct S { e: E, on: [bool; 2] } fn p(s: S, x: u8) {}";
    let index = |at| structure([int(at)]);
    let on = array([Value::Bool(true), Value::Bool(true)]);
    let input = [structure([index(2), on]), int(3)];
    let (tried, smaller) = shrunk(source, &input, |_| true);
    let steps = [
        "s = S { e: E::A, on: [true, true] }, x = 3",
        "s = S { e: E::A, on: [false, true] }, x = 3",
        "s = S { e: E::A, on: [false, false] }, x = 3",
        "s = S { e: E::A, on: [false, false] }, x = 0",
    ];
    assert_eq!(tried, steps);
    assert_eq!(smaller.as_deref(), Some(steps[3]));

    let two = "fn p(x: u8, y: u8) {}";
    let (_, smaller) = shrunk(two, &[int(9), int(9)], |x| {
        word(&x[0]) >= word(&x[1]) && word(&x[1]) >= 2 && (word(&x[0]) >= 9 || word(&x[1]) < 5)
    });
    assert_eq!(smaller.as_deref(), Some("x = 2, y = 2"));
}

#[test]
fn a_smallest_input_and_a_passing_one_have_no_smaller_failure() {
    let source = "fn p(x: [u8; 2], b: bool) {}";
    let zero = [array([int(0), int(0)]), Value::Bool(false)];
    assert_eq!(shrunk(source, &zero, |_| true), (Vec::new(), None));
    let one = [array([int(0), int(1)]), Value::Bool(false)];
    let (tried, smaller) = shrunk(source, &one, |_| false);
    assert_eq!(tried, ["x = [0, 0], b = false"]);
    assert_eq!(smaller, None);
    assert_eq!(shrunk("fn p() {}", &[], |_| true), (Vec::new(), None));
}

#[test]
fn a_secret_is_found_in_any_part_of_an_input() {
    let types = "struct K { k: secret u8, id: u8 } struct Row { ks: [[K; 2]; 1] }
struct P { x: public u8 } enum Slot { Full(Row), Empty }";
    for (params, secret) in [
        ("", false),
        ("x: u8, p: [P; 2], e: public u8", false),
        ("x: u8, k: secret u8", true),
        ("x: [secret u8; 2]", true),
        ("x: u8, k: K", true),
        ("row: [Row; 1]", true),
        ("slot: Slot", true),
        ("slot: Option<[Slot; 1]>", true),
    ] {
        let program = compile(&format!("{types} fn p({params}) {{}}")).unwrap();
        let p = program.function("p").unwrap();
        let found = takes_secret(&p.params, &p.labels.params, &program.structs);
        assert_eq!(found, secret, "{params}");
    }
}

#[test]
fn the_runs_that_look_for_a_smaller_input_are_bounded() {
    let source = "fn p(small: u8, xs: [u256; 3]) {}";
    let drawn = array([(); 3].map(|()| Value::Int(U256::MAX)));
    let input = [int(200), drawn.clone()];
    let (tried, smaller) = shrunk(source, &input, |x| x[1] == drawn);
    assert_eq!(tried.len(), SHRINK_RUNS as usize);
    let max = U256::MAX;
    let shown = format!("small = 0, xs = [{max}, {max}, {max}]");
    assert_eq!(smaller, Some(shown));
}
