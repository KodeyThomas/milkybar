#[path = "common/frontends.rs"]
mod frontends;

use frontends::compile;
use milkybar_lang::property::{Case, Coverage, Domain, End, Sampler, describe};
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

#[test]
fn a_type_without_an_enumeration_is_refused() {
    let program = compile(FIELDS).unwrap();
    for ty in [Type::Bytes, Type::array(SMALL, 2)] {
        let params = params(&[SMALL, ty]);
        assert_eq!(Domain::new(&program, &params).unwrap_err(), &params[1]);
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
