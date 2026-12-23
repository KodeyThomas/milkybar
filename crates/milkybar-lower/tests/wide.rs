#[path = "common/agree.rs"]
mod agree;
mod common;
#[path = "common/trace.rs"]
mod trace;

use std::collections::BTreeSet;

use agree::agree;
use common::compile_ok;
use milkybar_lang::integer::Integer;
use milkybar_lang::value::Value;
use milkybar_lang::wide::{Wide, WideInt};
use milkybar_lang::{IntType, InterpOptions, TrapKind, Type, secrecy};
use milkybar_lower::{DifferentialVerdict, EncodeError, lower_program, run_tests_differential};
use milkybar_vm::Profile;
use trace::trace;

const WIDE: [&str; 4] = ["UInt<512>", "Int<512>", "UInt<768>", "Int<768>"];

fn power(exponent: u64) -> Integer {
    Integer::power_of_two(exponent)
}

fn integer_type(name: &str) -> Type {
    WideInt::from_name(name).map_or_else(|| IntType::from_name(name).unwrap().into(), Type::Wide)
}

fn range(ty: &Type) -> (Integer, Integer) {
    match ty {
        &Type::Wide(int) => (int.min(), int.max()),
        _ => {
            let int = ty.int().unwrap();
            (int.value(int.min()), int.value(int.max()))
        }
    }
}

fn value(ty: &Type, value: &Integer) -> Option<Value> {
    match ty {
        Type::Wide(int) => int.contains(value).then(|| {
            Value::Wide(Wide {
                value: value.clone(),
                words: int.words(),
            })
        }),
        _ => ty.int().unwrap().word(value).map(Value::Int),
    }
}

fn boundaries(ty: &Type) -> Vec<Integer> {
    let (min, max) = range(ty);
    let mut found = vec![min.clone(), max.clone()];
    for exponent in [0, 7, 8, 128, 255, 256, 257, 383, 511, 512, 767] {
        for offset in [Integer::ZERO, 1.into(), -Integer::from(1)] {
            let near = &power(exponent) + &offset;
            found.extend([-near.clone(), near]);
        }
    }
    found.extend([&min + &1.into(), &max - &1.into()]);
    found.retain(|value| *value >= min && *value <= max);
    found.sort();
    found.dedup();
    found
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn digits(&mut self, len: u64) -> Integer {
        let limbs: Vec<_> = (0..len)
            .map(|_| match self.next() % 6 {
                0 | 1 => 0,
                2 => u64::MAX,
                3 => 1 << 63,
                4 => 1,
                _ => self.next(),
            })
            .collect();
        Integer::from_limbs(&limbs, false)
    }
}

#[test]
fn every_operator_agrees_with_the_interpreter_at_every_boundary() {
    let profile = Profile::default_profile();
    let operators = [
        ("add", "+"),
        ("sub", "-"),
        ("mul", "*"),
        ("div", "/"),
        ("rem", "%"),
        ("wrap_add", "+%"),
        ("wrap_sub", "-%"),
        ("wrap_mul", "*%"),
        ("lt", "<"),
        ("le", "<="),
        ("gt", ">"),
        ("ge", ">="),
        ("eq", "=="),
        ("ne", "!="),
        ("and", "&"),
        ("or", "|"),
        ("xor", "^"),
    ];
    for name in WIDE {
        let ty = integer_type(name);
        let values: Vec<_> = (boundaries(&ty).iter())
            .map(|x| value(&ty, x).unwrap())
            .collect();
        let bits = operators.len() - 3 * usize::from(ty.is_signed());
        let operators = &operators[..bits];
        let source: String = (operators.iter())
            .map(|(function, op)| {
                let ret = if function.len() == 2 && *function != "or" {
                    "bool"
                } else {
                    name
                };
                format!("fn {function}(a: {name}, b: {name}) -> {ret} {{ return a {op} b; }}\n")
            })
            .collect();
        let program = compile_ok(&source);
        let mut trapped = BTreeSet::new();
        for (function, _) in operators {
            let lowered = lower_program(&program, function, &profile).unwrap();
            for a in &values {
                for b in &values {
                    let args = [a.clone(), b.clone()];
                    if let Err((kind, _)) = agree(&program, &lowered, &args, &profile) {
                        trapped.insert((*function, kind.name()));
                    }
                }
            }
        }
        let mut expected = BTreeSet::from([
            ("add", "ArithmeticOverflow"),
            ("div", "DivisionByZero"),
            ("mul", "ArithmeticOverflow"),
            ("rem", "DivisionByZero"),
            ("sub", "ArithmeticOverflow"),
        ]);
        if ty.is_signed() {
            expected.insert(("div", "ArithmeticOverflow"));
        }
        assert_eq!(trapped, expected, "{name}");

        let (op, result) = if ty.is_signed() {
            ("-", "neg")
        } else {
            ("~", "not")
        };
        let source = format!("fn {result}(a: {name}) -> {name} {{ return {op}a; }}");
        let program = compile_ok(&source);
        let lowered = lower_program(&program, result, &profile).unwrap();
        for a in &values {
            let end = agree(&program, &lowered, std::slice::from_ref(a), &profile);
            let is_min = ty.is_signed() && *a == values[0];
            assert_eq!(end.is_err(), is_min, "{op}{a:?}");
        }
    }
}

#[test]
fn a_quotient_is_right_for_digits_that_mislead_an_estimate() {
    let profile = Profile::default_profile();
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    for (name, limbs, rounds) in [
        ("UInt<512>", 8, 1_500),
        ("Int<512>", 8, 1_500),
        ("UInt<768>", 12, 1_000),
        ("UInt<1024>", 16, 1_000),
        ("UInt<4096>", 64, 100),
    ] {
        let source = format!(
            "fn div(a: {name}, b: {name}) -> {name} {{ return a / b; }}
             fn rem(a: {name}, b: {name}) -> {name} {{ return a % b; }}"
        );
        let program = compile_ok(&source);
        let [div, rem] = ["div", "rem"].map(|f| lower_program(&program, f, &profile).unwrap());
        let Type::Wide(int) = integer_type(name) else {
            panic!("{name}");
        };
        for round in 0..rounds {
            let len = 1 + round % limbs;
            let (mut a, b) = (random.digits(limbs), random.digits(len));
            if b.is_zero() {
                continue;
            }
            if round % 2 == 0 {
                a = &(&random.digits(limbs - len) * &b) - &random.next().into();
            }
            let args = [a, b].map(|x| {
                let (value, words) = (int.wrap(x), int.words());
                Value::Wide(Wide { value, words })
            });
            for lowered in [&div, &rem] {
                let _ = agree(&program, lowered, &args, &profile);
            }
        }
    }
}

#[test]
fn a_shift_by_any_amount_agrees() {
    let profile = Profile::default_profile();
    let source = "fn shl(a: UInt<768>, n: u256) -> UInt<768> { return a << n; }
        fn shr(a: UInt<768>, n: u256) -> UInt<768> { return a >> n; }
        fn by_wide(a: u64, n: UInt<768>) -> u64 { return (a << n) | (a >> n); }
        fn fixed(a: UInt<768>) -> UInt<768> { return ((a << 300) >> 513) ^ (a >> 1); }";
    let program = compile_ok(source);
    let ty = integer_type("UInt<768>");
    let [shl, shr, by_wide, fixed] =
        ["shl", "shr", "by_wide", "fixed"].map(|f| lower_program(&program, f, &profile).unwrap());
    let mut random = Random(7);
    let mut values = vec![Integer::ZERO, 1.into(), range(&ty).1];
    values.extend((0..5).map(|_| random.digits(12)));
    let u256 = integer_type("u256");
    let amounts: Vec<Integer> = [
        0,
        1,
        63,
        128,
        255,
        256,
        257,
        511,
        512,
        767,
        768,
        769,
        1 << 40,
    ]
    .map(Integer::from)
    .to_vec();
    for a in &values {
        let a = value(&ty, a).unwrap();
        for n in amounts.iter().chain([&range(&u256).1]) {
            let args = [a.clone(), value(&u256, n).unwrap()];
            for lowered in [&shl, &shr] {
                agree(&program, lowered, &args, &profile).unwrap();
            }
        }
        agree(&program, &fixed, &[a], &profile).unwrap();
    }
    let word = value(&integer_type("u64"), &0x8000_0000_0000_0001.into()).unwrap();
    for n in amounts.iter().chain([&power(256), &power(700)]) {
        let args = [word.clone(), value(&ty, n).unwrap()];
        agree(&program, &by_wide, &args, &profile).unwrap();
    }
}

#[test]
fn a_cast_between_any_two_types_keeps_the_value_or_traps() {
    let profile = Profile::default_profile();
    let types = ["i8", "u8", "u64", "i256", "u256"].into_iter().chain(WIDE);
    for from in types.clone() {
        for to in types.clone() {
            let source = format!("fn cast(x: {from}) -> {to} {{ return x as {to}; }}");
            let program = compile_ok(&source);
            let lowered = lower_program(&program, "cast", &profile).unwrap();
            let (from, to_ty) = (integer_type(from), integer_type(to));
            for x in boundaries(&from) {
                let arg = value(&from, &x).unwrap();
                match agree(&program, &lowered, &[arg], &profile) {
                    Ok(cast) => assert_eq!(Some(cast), value(&to_ty, &x), "{x} as {to}"),
                    Err((kind, span)) => {
                        assert_eq!(value(&to_ty, &x), None, "{x} as {to}");
                        assert_eq!(kind, TrapKind::ArithmeticOverflow);
                        assert_eq!(&source[span.start..span.end], format!("x as {to}"));
                    }
                }
            }
        }
    }
}

fn assert_tests_agree(source: &str) -> Vec<bool> {
    let program = compile_ok(source);
    let options = InterpOptions {
        fuel: 100_000_000,
        ..InterpOptions::default()
    };
    let report = run_tests_differential(&program, &Profile::default_profile(), &options);
    (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{}", test.name);
            test.interpreter.as_ref().is_some_and(|run| run.is_ok())
        })
        .collect()
}

#[test]
fn values_in_loops_arrays_structs_and_constants_agree() {
    let source = "
const TOP: UInt<512> = 1 << 511;
const LOW: Int<512> = -115792089237316195423570985008687907853269984665640564039457584007913129639936;
table STEPS: [Int<512>; 3] = [-300, 0, 300];
struct Pair { x: UInt<512>, on: bool, y: Int<768> }
fn swapped(p: Pair) -> Pair { return Pair { x: ~p.x, on: !p.on, y: -p.y }; }
fn total<const B: usize, const N: usize>(xs: [Int<B>; N]) -> Int<B> {
    let mut sum: Int<B> = 0;
    for i in 0..N { sum = sum + xs[i]; }
    return sum;
}
fn at(xs: [u8; 4], i: UInt<512>) -> u8 { return xs[i]; }
fn part(xs: bytes, i: UInt<512>) -> u64 { return len(xs[i..len(xs)]); }
test \"loops\" {
    let mut n = 0u8;
    for i in TOP..TOP + 3 { n = n + 1; assert(i >> 511 == 1); }
    for i in LOW..LOW + 2 { n = n + 1; assert(i < 0); }
    for i in TOP..TOP { assert(false); }
    assert(n == 5);
}
test \"aggregates\" {
    let p = swapped(Pair { x: 5, on: false, y: -7 });
    assert(~p.x == 5 && p.on && p.y == 7);
    assert(total(STEPS) == 0 && total([1i8, 2]) == 3);
    let mut steps = STEPS;
    steps[TOP >> 511] = -1;
    assert(total(steps) == -1 && steps != STEPS);
    let q = Pair { x: p.x, on: p.on, y: p.y };
    assert(p == q && p != swapped(p));
}
test \"indexes\" {
    assert(at([1, 2, 3, 4], 3) == 4 && part(b\"abc\", 1) == 2);
}
test \"functions\" {
    let max = ~(0 as UInt<512>);
    let a = checked_add(max, TOP); let b = checked_sub(TOP, max); let c = checked_mul(TOP, 1);
    assert(!a.ok && !b.ok && c.ok && c.v == TOP);
    assert(saturating_add(max, 1) == max && saturating_mul(TOP, 2) == max);
    assert(saturating_sub(TOP, max) == 0 && saturating_sub(max, TOP) == TOP - 1);
    assert(select(a.ok, max, TOP) == TOP);
}
test \"rejects\" { assert(LOW > 0); }
test \"traps\" { let x = TOP; let y = x + x; assert(true); }
test \"index\" { let x = at([1, 2, 3, 4], TOP); assert(true); }
test \"slice\" { let x = part(b\"abc\", TOP); assert(true); }
test \"far\" { let x = at([1, 2, 3, 4], 4); assert(true); }
";
    let passed = assert_tests_agree(source);
    let expected = [true, true, true, true, false, false, false, false, false];
    assert_eq!(passed, expected);
}

#[test]
fn an_entry_takes_words_and_returns_bytes_from_the_most_significant_end() {
    let profile = Profile::default_profile();
    let program = compile_ok("fn f(x: Int<1024>, y: UInt<512>) -> Int<1024> { return x; }");
    let lowered = lower_program(&program, "f", &profile).unwrap();
    let (x, y) = (integer_type("Int<1024>"), integer_type("UInt<512>"));
    let args = [
        value(&x, &-power(256)).unwrap(),
        value(&y, &(&power(300) + &5.into())).unwrap(),
    ];
    let words = lowered.manifest.encode_args(&args).unwrap();
    let shown: Vec<_> = words.iter().map(|word| word.0).collect();
    let ones = [u64::MAX; 4];
    assert_eq!(shown[..4], [ones, ones, ones, [0; 4]]);
    assert_eq!(shown[4..], [[1 << 44, 0, 0, 0], [5, 0, 0, 0]]);

    let minus_one = value(&x, &-Integer::from(1)).unwrap();
    let decoded = lowered.manifest.decode_result(&[0xff; 128]);
    assert_eq!(decoded, Ok(minus_one.clone()));
    assert!(lowered.manifest.decode_result(&[0xff; 127]).is_err());
    let args = [minus_one, args[1].clone()];
    assert!(agree(&program, &lowered, &args, &profile).is_ok());

    let beyond = Value::Wide(Wide {
        value: power(512),
        words: 2,
    });
    assert!(matches!(
        lowered.manifest.encode_args(&[args[0].clone(), beyond]),
        Err(EncodeError::OutOfRange { index: 1, .. })
    ));
}

const PAIR: &str = "struct Pair<A, B> { a: A, b: B }
    fn id<T>(x: T) -> T { return x; }
    fn swap<A, B>(p: Pair<A, B>) -> Pair<B, A> { return Pair { a: p.b, b: p.a }; }
    fn squared<T, const N: usize>(t: T, x: UInt<N>) -> Pair<T, UInt<N>> {
        let y = (x as UInt<4 * N>) * (x as UInt<4 * N>);
        return Pair { a: t, b: id(y % 1000003) as UInt<N> };
    }";

#[test]
fn a_width_inside_an_instance_agrees() {
    let ends = assert_tests_agree(&format!(
        "{PAIR}
         test \"only inside\" {{ assert(squared(true, ~0u256).b == 522290); }}
         test \"swapped\" {{
             let p = squared([1i8, -1], 7 as UInt<512>);
             assert(swap(p).a == 49 && swap(swap(p)) == p);
         }}
         test \"overflow\" {{ assert(squared(1u8, 200u8).b == 0); }}"
    ));
    assert_eq!(ends, [true, true, false]);
}

#[test]
fn equality_of_an_instance_runs_the_same_trace_for_every_secret() {
    let program = compile_ok(&format!(
        "{PAIR} fn f(k: secret UInt<512>, x: secret UInt<512>) -> UInt<512> {{
             let p = swap(Pair {{ a: k, b: 1u8 }});
             return select(p == swap(Pair {{ a: x, b: 1u8 }}), id(p.b), x);
         }}"
    ));
    let found = secrecy::check(&program);
    assert!(found.is_empty(), "{found:?}");
    let profile = Profile::default_profile();
    let lowered = lower_program(&program, "f", &profile).unwrap();
    let ty = integer_type("UInt<512>");
    let values = boundaries(&ty);
    let mut traces = BTreeSet::new();
    for (k, x) in values
        .iter()
        .flat_map(|k| values.iter().map(move |x| (k, x)))
    {
        let args = [k, x].map(|v| value(&ty, v).unwrap());
        agree(&program, &lowered, &args, &profile).unwrap();
        traces.insert(trace(&lowered, &args, &profile));
    }
    assert_eq!(traces.len(), 1);
}

#[test]
fn operations_on_secrets_run_the_same_trace_for_every_value() {
    let profile = Profile::default_profile();
    for (name, ret, body) in [
        (
            "UInt<512>",
            "UInt<512>",
            "let c = ((a *% b) -% (a +% b)) ^ ((a << 300) | (~b >> 5));
             return select(c == a, c & b, c);",
        ),
        (
            "UInt<512>",
            "UInt<768>",
            "let sum = (a >> 300) + (b >> 257);
             let low = (sum & (a >> 256)) as u256;
             let product = (low as UInt<512>) * (b >> 256);
             return ((product as UInt<768>) << n) | ((a != b) as UInt<768>) ^ (a as UInt<768> >> n);",
        ),
        (
            "UInt<512>",
            "UInt<512>",
            "let sum = checked_add(a, b);
             let difference = checked_sub(a, b);
             let product = checked_mul(a, saturating_sub(b, a));
             let v = select(sum.ok, sum.v, saturating_add(a, difference.v));
             return select(product.ok == difference.ok, v, saturating_mul(a, v));",
        ),
        (
            "UInt<512>",
            "UInt<512>",
            "let x = Small::reduce(a);
             let y = Fe::reduce(b);
             let z = to_u256(pow(y, a)) ^ to_u256(pow(x, b));
             return z as UInt<512>;",
        ),
        (
            "Int<512>",
            "Int<768>",
            "let c = (a *% b) -% (a +% b);
             return ((a as Int<768>) -% (c as Int<768>)) *% ((a == b) as Int<768>);",
        ),
    ] {
        let source = format!(
            "field Small = 17;
             field Fe = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedu256;
             fn f(a: secret {name}, b: secret {name}, n: u64) -> {ret} {{ {body} }}"
        );
        let program = compile_ok(&source);
        let found = secrecy::check(&program);
        assert!(found.is_empty(), "{body}: {found:?}");
        let lowered = lower_program(&program, "f", &profile).unwrap();
        let ty = integer_type(name);
        let mut traces = BTreeSet::new();
        for a in &boundaries(&ty) {
            for b in &boundaries(&ty) {
                let [a, b] = [a, b].map(|x| value(&ty, x).unwrap());
                let args = [a, b, Value::Int(milkybar_lang::U256::from_u64(260))];
                agree(&program, &lowered, &args, &profile).unwrap();
                traces.insert(trace(&lowered, &args, &profile));
            }
        }
        assert_eq!(traces.len(), 1, "{body}");
    }
}
