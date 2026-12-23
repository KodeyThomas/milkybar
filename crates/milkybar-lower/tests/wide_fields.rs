#[path = "common/agree.rs"]
mod agree;
mod common;
#[path = "common/trace.rs"]
mod trace;

use std::collections::BTreeSet;

use agree::agree;
use common::compile_ok;
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::Program;
use milkybar_lang::preview;
use milkybar_lang::value::Value;
use milkybar_lang::wide::Wide;
use milkybar_lang::{TrapKind, Type, U256, codes, secrecy};
use milkybar_lower::{Lowered, flat_entry, lower_program};
use milkybar_vm::Profile;
use trace::trace;

struct Field {
    name: &'static str,
    declared: &'static str,
    bytes: u64,
    words: u64,
}

const FIELDS: [Field; 4] = [
    Field {
        name: "257 bits, a top word of one bit",
        declared: "176294205570907903168525235085961847471320173404275294799733057832924615327969 by { 2^5: 7, 3^59: 2, 1219480277: 2 }",
        bytes: 33,
        words: 2,
    },
    Field {
        name: "384 bits",
        declared: "19701170938771641135422761257197133105078663893908567237058111856321074566568481366767087401376662156823744947346407 by { 2: 3, 3^228: 5, 7: 2, 231589: 2 }",
        bytes: 48,
        words: 2,
    },
    Field {
        name: "512 bits, a top word of ones",
        declared: "13407807929942597099574024998205846127479365820592393377723561443721764030073514081116777222619151487949792334292430776088041181474146475355444539325622811 by { 2: 2, 3^142: 3, 1243300613: 2 }",
        bytes: 64,
        words: 2,
    },
    Field {
        name: "521 bits, three words",
        declared: "6716841517011856743073377785380019594197148541074614371857385240431261140237212623642102354966987090990208587728429971280281663993180501537087298170934788097 by { 2^32: 5, 3^126: 2, 1665337319: 2 }",
        bytes: 66,
        words: 3,
    },
];

impl Field {
    fn compile(&self, items: &str) -> Program {
        let Self {
            declared,
            bytes,
            words,
            ..
        } = self;
        let items = (items.replace("BYTES", &bytes.to_string()))
            .replace("VALUE", &format!("UInt<{}>", 256 * words));
        compile_ok(&format!("field F = {declared}; {items}"))
    }

    fn value(&self, value: &Integer) -> Value {
        wide(value.clone(), self.words)
    }
}

fn unified(source: &str) -> Program {
    let checked = preview::check("main.mb", |_| Some(source.to_string())).checked;
    checked
        .unwrap_or_else(|errors| panic!("{source}: {errors:?}"))
        .program
}

fn argument(ty: &Type, value: &Integer) -> Option<Value> {
    match ty {
        Type::Wide(int) if int.contains(value) => Some(wide(value.clone(), int.words())),
        ty => Some(Value::Int(ty.int()?.word(value)?)),
    }
}

fn wide(value: Integer, words: u64) -> Value {
    Value::Wide(Wide { value, words })
}

fn lowered(program: &mut Program, function: &str) -> Lowered {
    let at = (program.funcs.iter())
        .position(|f| f.name == function)
        .unwrap();
    if let Some(flat) = flat_entry(&program.funcs[at], program, |_| true) {
        program.funcs[at] = flat;
    }
    lower_program(program, function, &Profile::default_profile())
        .unwrap_or_else(|errors| panic!("{function}: {errors:?}"))
}

fn samples(program: &Program) -> Vec<Integer> {
    let m = program.fields[0].modulus();
    let less = |n: u64| &m - &n.into();
    let middle = m.div_rem(&3.into()).unwrap().0;
    let half = less(1).div_rem(&2.into()).unwrap().0;
    let word = Integer::power_of_two(256);
    let (one, two) = (1.into(), 2.into());
    vec![
        Integer::ZERO,
        one,
        less(1),
        half,
        two,
        less(2),
        middle,
        word,
    ]
}

const OPERATIONS: &str = "
    struct Pair { x: F, tag: u8 }
    const THIRD: F = 1 / 3;
    table POWERS: [Pair; 2] = [Pair { x: 2, tag: 1 }, Pair { x: 4, tag: 2 }];
    fn v(x: F) -> VALUE { return F::value(x); }
    fn add(a: F, b: F) -> VALUE { return v(a + b); }
    fn sub(a: F, b: F) -> VALUE { return v(a - b); }
    fn mul(a: F, b: F) -> VALUE { return v(a * b); }
    fn div(a: F, b: F) -> VALUE { return v(a / b); }
    fn eq(a: F, b: F) -> bool { return a == b; }
    fn choose(a: F, b: F) -> VALUE { return v(select(a == b, a, b)); }
    fn neg(a: F) -> VALUE { return v(-a * THIRD); }
    fn inverse(a: F) -> VALUE { return v(inv(a)); }
    fn tried(a: F) -> VALUE {
        let r = try_inv(a);
        let p = Pair { x: r.v, tag: r.ok as u8 };
        return v(p.x) ^ (p.tag as VALUE);
    }
    fn root(a: F) -> VALUE { let r = sqrt(a * a); assert(r.ok); return v(r.v); }
    fn no_root(a: F) -> VALUE { let r = sqrt(a); return v(r.v) ^ (r.ok as VALUE); }
    fn big(a: F) -> [u8; BYTES] { return to_be_bytes(a); }
    fn little(a: F) -> [u8; BYTES] { return to_le_bytes(a); }
    fn there(a: F) -> bool {
        return F::from_be_bytes(to_be_bytes(a)).v == a && F::from_le_bytes(to_le_bytes(a)).v == a;
    }
    fn total<const N: usize>(ps: [Pair; N]) -> F {
        let mut sum: F = 0;
        for i in 0..N { sum = sum * ps[i].x + ps[i].x; }
        return sum;
    }
    fn held(a: F, b: F) -> VALUE {
        let mut ps = [Pair { x: a, tag: 0 }, Pair { x: b, tag: 1 }, POWERS[1]];
        ps[ps[0].tag as UInt<512>].x = ps[1].x - ps[0].x;
        for i in 0..2 { let a = ps[i].x; ps[i + 1].x = a * a - ps[i + 1].x; }
        return v(total(ps) - total(POWERS));
    }";

#[test]
fn every_operation_of_a_wide_field_agrees_with_the_interpreter() {
    let profile = Profile::default_profile();
    for field in &FIELDS {
        let name = field.name;
        let mut program = field.compile(OPERATIONS);
        let samples = samples(&program);
        for function in ["add", "sub", "mul", "div", "eq", "choose", "held"] {
            let lowered = lowered(&mut program, function);
            let samples = if function == "div" {
                &samples[..3]
            } else {
                &samples
            };
            for a in samples {
                for b in samples {
                    let args = [a, b].map(|x| field.value(x));
                    let end = agree(&program, &lowered, &args, &profile);
                    let traps = function == "div" && b.is_zero();
                    assert_eq!(end.is_err(), traps, "{name}: {function} {a} {b}");
                }
            }
        }
        for function in [
            "neg", "inverse", "tried", "root", "no_root", "big", "little", "there",
        ] {
            let lowered = lowered(&mut program, function);
            let is_slow = ["inverse", "tried", "root", "no_root"].contains(&function);
            for a in samples.iter().step_by(if is_slow { 2 } else { 1 }) {
                match agree(&program, &lowered, &[field.value(a)], &profile) {
                    Err((kind, _)) => {
                        assert_eq!(kind, TrapKind::DivisionByZero);
                        assert!(function == "inverse" && a.is_zero(), "{name}: {function}");
                    }
                    Ok(value) => assert!(
                        function != "there" || value == Value::Bool(true),
                        "{name}: {a}"
                    ),
                }
            }
        }
    }
}

#[test]
fn a_root_exists_in_a_field_with_many_roots_of_unity() {
    let field = Field {
        name: "257 bits, 2^240 divides m - 1",
        declared: "116861031711507117942968879996637373555345612423250313509121155759695164604417 by { 2^240: 5, 3^2: 5, 7349: 2 }",
        bytes: 33,
        words: 2,
    };
    let mut program = field.compile(OPERATIONS);
    let lowered = lowered(&mut program, "root");
    let args = [field.value(&7.into())];
    agree(&program, &lowered, &args, &Profile::default_profile()).unwrap();
}

#[test]
fn the_widest_default_modulus_multiplies_and_subtracts() {
    let field = Field {
        name: "4096 bits",
        declared: "632991484436141294308263134544637971879352946945708139096696040812577458001280264518533727402081559194587950877719895208557788647489791721676028453451160013336189068257530503244987940423600064646820208343812033643054014705915492825691510096054947547396685596952328770411971092748401762127793512918450353037404622052214069720488441578101945525945190883933355936106419562356831107391227929217494711582535569924503294113629675897696711547589212837536468297922836438266290084572610850345920195389233379013293599315559104091232800934877875202145737801676983344259857802076124805967453790871043528075387249343603731478333384635160732191711735035303204872058972276254454498099492835146179007343495132989408645662983285553443673143328559142677805727376049343324121565170532661073665471075977570173568694131398595583023355190799011979145120597469917618027340070554109580012719990924335623501858960341157274582632446630942543184621440445068453478356418647866880666428717209370190404718053894727394740990004316432513355503663398549622269766349133763118729876733487618082278694825748226770264082508131653858530837806066237268941215184802847195504277487784533991695508797469039063298191528966703853170015250086612927569589823258521992336634791657 by { 2^3: 5, 3^1272: 2, 1668482197: 2 }",
        bytes: 512,
        words: 16,
    };
    let mut program = field.compile("fn f(a: F, b: F) -> VALUE { return F::value(a * b - b); }");
    let less = |n: u64| &program.fields[0].modulus() - &n.into();
    let args = [less(1), less(5)].map(|x| field.value(&x));
    let lowered = lowered(&mut program, "f");
    let end = agree(&program, &lowered, &args, &Profile::default_profile());
    assert_eq!(end, Ok(field.value(&10.into())));
}

#[test]
fn a_reduction_or_an_exponent_may_have_any_unsigned_width() {
    let profile = Profile::default_profile();
    for (field, back) in [
        (FIELDS[1].declared, "F::value(r)"),
        ("17", "F::value(r) as UInt<512>"),
        ("p256", "to_u256(r) as UInt<512>"),
    ] {
        let source = |ty: &str| {
            format!(
                "field F = {field};
                 fn reduced(x: {ty}) -> UInt<512> {{ let r = F::reduce(x); return {back}; }}
                 fn raised(x: {ty}) -> UInt<512> {{ let r = pow(F::reduce(3), x); return {back}; }}"
            )
            .replace(
                "p256",
                "0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffu256",
            )
        };
        for ty in ["u8", "u256", "UInt<512>", "UInt<1024>"] {
            let mut program = compile_ok(&source(ty));
            let param = program.funcs[0].params[0].1.clone();
            for function in ["reduced", "raised"] {
                let lowered = lowered(&mut program, function);
                for exponent in [0, 1, 7, 255, 256, 257, 400, 511, 513, 1023] {
                    for x in [
                        Integer::power_of_two(exponent),
                        &Integer::power_of_two(exponent) - &1.into(),
                    ] {
                        let Some(arg) = argument(&param, &x) else {
                            continue;
                        };
                        agree(&program, &lowered, &[arg], &profile).unwrap();
                    }
                }
            }
        }
    }
}

const NARROW: [&str; 3] = [
    "17u256",
    "0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffu256",
    "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fu256",
];

const UNSIGNED_BITS: [u64; 10] = [8, 16, 32, 64, 128, 256, 512, 768, 1024, 4096];

fn unsigned_type(bits: u64) -> String {
    if bits <= 256 {
        format!("u{bits}")
    } else {
        format!("UInt<{bits}>")
    }
}

#[test]
fn c166_a_new_value_is_canonical_at_any_unsigned_width() {
    let profile = Profile::default_profile();
    for field in NARROW.into_iter().chain(FIELDS.map(|f| f.declared)) {
        for type_bits in UNSIGNED_BITS {
            let ty = unsigned_type(type_bits);
            let mut program = unified(&format!(
                "field F = {field};
                 fn f(x: {ty}) -> UInt<1024> {{
                     return match F::new(x) {{
                         Option::Some(v) => F::value(v) as UInt<1024>,
                         Option::None => (1 << 1023) + ((F::new(x) != Option::None) as UInt<1024>),
                     }};
                 }}"
            ));
            let m = program.fields[0].modulus();
            let param = program.funcs[0].params[0].1.clone();
            let lowered = lowered(&mut program, "f");
            let one = Integer::from(1);
            let power = Integer::power_of_two;
            let mut values = vec![Integer::ZERO, one.clone(), &m - &one, m.clone(), &m + &one];
            for bits in UNSIGNED_BITS {
                values.extend([&power(bits) - &one, power(bits), &power(bits) + &one]);
                values.push(&power(bits) + &(&m - &one));
            }
            for x in values.into_iter().filter(|x| x.bit_len() <= type_bits) {
                let arg = argument(&param, &x).unwrap();
                let expected = if x < m { x.clone() } else { power(1023) };
                let end = agree(&program, &lowered, &[arg], &profile);
                assert_eq!(end, Ok(wide(expected, 4)), "{field} {ty} {x}");
            }
        }
    }
}

#[test]
fn e10_a_new_value_of_a_secret_runs_one_trace() {
    let profile = Profile::default_profile();
    for field in [NARROW[0], NARROW[2], FIELDS[0].declared, FIELDS[3].declared] {
        for bits in UNSIGNED_BITS {
            let ty = unsigned_type(bits);
            let source = |result: &str| {
                format!(
                    "field F = {field};
                     fn f(x: secret {ty}, y: secret {ty}) -> bool {{ return {result}; }}"
                )
            };
            let mut program = unified(&source(
                "((F::new(x) == F::new(y)) != (F::new(x) == Option::None)) != (F::new(y) == Option::Some(1))",
            ));
            let found = secrecy::check(&program);
            assert!(found.is_empty(), "{found:?}");
            let param = program.funcs[0].params[0].1.clone();
            let m = program.fields[0].modulus();
            let lowered = lowered(&mut program, "f");
            let top = &Integer::power_of_two(bits) - &1.into();
            let values: Vec<_> = [0.into(), 1.into(), &m - &1.into(), m, top]
                .iter()
                .filter_map(|x| argument(&param, x))
                .collect();
            let mut traces = BTreeSet::new();
            for x in &values {
                for y in &values {
                    let args = [x.clone(), y.clone()];
                    agree(&program, &lowered, &args, &profile).unwrap();
                    traces.insert(trace(&lowered, &args, &profile));
                }
            }
            assert_eq!(traces.len(), 1, "{field} {ty}");

            let leak = "match F::new(x) { Option::Some(v) => true, Option::None => false }";
            let found = secrecy::check(&unified(&source(leak)));
            assert_eq!(found[0].code, codes::SECRET_BRANCH, "{found:?}");
        }
    }
}

#[test]
fn bytes_that_are_not_canonical_are_refused_or_reduced() {
    let profile = Profile::default_profile();
    for field in &FIELDS {
        let (len, double) = (field.bytes, 2 * field.bytes);
        let mut program = field.compile(&format!(
            "fn be(x: [u8; BYTES]) -> VALUE {{
                 let r = F::from_be_bytes(x);
                 return F::value(r.v) ^ (r.ok as VALUE);
             }}
             fn le(x: [u8; BYTES]) -> bool {{ return F::from_le_bytes(x).ok; }}
             fn wide_be(x: [u8; {double}]) -> VALUE {{ return F::value(F::reduce_be_bytes(x)); }}
             fn wide_le(x: [u8; {double}]) -> VALUE {{ return F::value(F::reduce_le_bytes(x)); }}"
        ));
        let m = program.fields[0].modulus();
        let bytes = |x: &Integer, len: u64, little: bool| {
            let mut bytes = x.to_be_bytes(len as usize);
            if little {
                bytes.reverse();
            }
            let items = bytes.into_iter().map(|b| U256::from_u64(b.into()));
            Value::Array(items.map(Value::Int).collect())
        };
        let (be, le) = (lowered(&mut program, "be"), lowered(&mut program, "le"));
        for (x, ok) in [
            (Integer::ZERO, true),
            (&m - &1.into(), true),
            (m.clone(), false),
            (&m + &1.into(), false),
            (&Integer::power_of_two(8 * len) - &1.into(), false),
        ] {
            agree(&program, &be, &[bytes(&x, len, false)], &profile).unwrap();
            let end = agree(&program, &le, &[bytes(&x, len, true)], &profile);
            assert_eq!(end, Ok(Value::Bool(ok)), "{}: {x}", field.name);
        }
        for (function, little) in [("wide_be", false), ("wide_le", true)] {
            let lowered = lowered(&mut program, function);
            for exponent in [0, 8, 255, 256, 257, 8 * len, 16 * len] {
                let x = &Integer::power_of_two(exponent) - &1.into();
                agree(&program, &lowered, &[bytes(&x, double, little)], &profile).unwrap();
            }
        }
    }
}

#[test]
fn field_operations_on_secrets_run_the_same_trace_for_every_value() {
    let profile = Profile::default_profile();
    let bodies = [
        "let a = F::reduce(x);
         let b = F::reduce(y);
         let r = sqrt(a * b - a);
         let i = try_inv(b + r.v);
         let bytes: [u8; BYTES] = to_be_bytes(select(r.ok, i.v, -a));
         return F::value(pow(F::from_be_bytes(bytes).v, y));",
        "let a = F::reduce(y);
         let mut bytes: secret [u8; 2 * BYTES] = [0; 2 * BYTES];
         let half: [u8; BYTES] = to_le_bytes(a);
         for i in 0..BYTES { bytes[i] = half[i]; bytes[i + BYTES] = half[i] ^ 1; }
         let b = F::reduce_le_bytes(bytes) + F::reduce_be_bytes(bytes);
         let c = F::from_le_bytes(half);
         return F::value(select((a == b) == c.ok, a, b));",
        "let a = F::reduce(y);
         let low = (y & 255) as u8;
         return F::value(pow(a, low) + pow(a, ((x >> 200) & 18446744073709551615) as u64) + F::reduce(low));",
    ];
    for (body, fields) in bodies
        .into_iter()
        .zip([&FIELDS[..1], &FIELDS[..3], &FIELDS[..3]])
    {
        for field in fields {
            let mut program = field.compile(&format!(
                "fn f(x: secret UInt<512>, y: secret UInt<512>) -> UInt<512> {{ {body} }}"
            ));
            let found = secrecy::check(&program);
            assert!(found.is_empty(), "{}: {found:?}", field.name);
            let samples = samples(&program);
            let lowered = lowered(&mut program, "f");
            let mut traces = BTreeSet::new();
            for (x, y) in [(0, 0), (1, 2), (5, 6)] {
                let args = [&samples[x], &samples[y]].map(|x| wide(x.clone(), 2));
                agree(&program, &lowered, &args, &profile).unwrap();
                traces.insert(trace(&lowered, &args, &profile));
            }
            assert_eq!(traces.len(), 1, "{}: {body}", field.name);
        }
    }
}
