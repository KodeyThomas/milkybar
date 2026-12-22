#[path = "common/agree.rs"]
mod agree;
mod common;

use std::collections::BTreeSet;

use agree::{agree, trace};
use common::compile_ok;
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::Program;
use milkybar_lang::value::Value;
use milkybar_lang::wide::Wide;
use milkybar_lang::{TrapKind, Type, U256, secrecy};
use milkybar_lower::{Lowered, flat_entry, lower_program};
use milkybar_vm::Profile;

const FIELDS: [(&str, u64, &str); 3] = [
    (
        "116861031711507117942968879996637373555345612423250313509121155759695164604417 by { 2^240: 5, 3^2: 5, 7349: 2 }",
        33,
        "257 bits",
    ),
    (
        "19701170938771641135422761257197133105078663893908567237058111856321074566568481366767087401376662156823744947346407 by { 2: 3, 3^228: 5, 7: 2, 231589: 2 }",
        48,
        "384 bits",
    ),
    (
        "6705153863142868268020581988528176570837843757014949460671046314561004659875049101438983397722220687014396785239233138696178312448267661134040898188869633 by { 2^490: 5, 3: 3, 7^2: 2, 19: 2, 751: 2 }",
        64,
        "512 bits",
    ),
];

fn wide(value: Integer, words: u64) -> Value {
    Value::Wide(Wide { value, words })
}

/// Lowers `function` with its field parameters replaced by their canonical values.
fn lowered(program: &mut Program, function: &str) -> Lowered {
    let at = (program.funcs.iter())
        .position(|f| f.name == function)
        .unwrap();
    if let Some(flat) = flat_entry(&program.funcs[at], program) {
        program.funcs[at] = flat;
    }
    lower_program(program, function, &Profile::default_profile())
        .unwrap_or_else(|errors| panic!("{function}: {errors:?}"))
}

fn samples(program: &Program) -> Vec<Integer> {
    let m = program.fields[0].modulus();
    let less = |n: u64| &m - &n.into();
    let middle = m.div_rem(&3.into()).unwrap().0;
    let mut samples = vec![Integer::ZERO, 1.into(), 2.into(), less(1), less(2), middle];
    samples.push(Integer::power_of_two(256));
    samples.push(less(1).div_rem(&2.into()).unwrap().0);
    samples
}

#[test]
fn every_operation_of_a_wide_field_agrees_with_the_interpreter() {
    let profile = Profile::default_profile();
    for (modulus, len, name) in FIELDS {
        let mut program = compile_ok(&format!(
            "field F = {modulus};
             struct Pair {{ x: F, tag: u8 }}
             const THIRD: F = 1 / 3;
             fn v(x: F) -> UInt<512> {{ return F::value(x); }}
             fn add(a: F, b: F) -> UInt<512> {{ return v(a + b); }}
             fn sub(a: F, b: F) -> UInt<512> {{ return v(a - b); }}
             fn mul(a: F, b: F) -> UInt<512> {{ return v(a * b); }}
             fn div(a: F, b: F) -> UInt<512> {{ return v(a / b); }}
             fn eq(a: F, b: F) -> bool {{ return a == b; }}
             fn neg(a: F) -> UInt<512> {{ return v(-a * THIRD); }}
             fn inverse(a: F) -> UInt<512> {{ return v(inv(a)); }}
             fn tried(a: F) -> UInt<512> {{
                 let r = try_inv(a);
                 let p = Pair {{ x: r.v, tag: r.ok as u8 }};
                 return v(p.x) ^ (p.tag as UInt<512>);
             }}
             fn root(a: F) -> UInt<512> {{ let r = sqrt(a * a); assert(r.ok); return v(r.v); }}
             fn no_root(a: F) -> UInt<512> {{ let r = sqrt(a); return v(r.v) ^ (r.ok as UInt<512>); }}
             fn big(a: F) -> [u8; {len}] {{ return to_be_bytes(a); }}
             fn little(a: F) -> [u8; {len}] {{ return to_le_bytes(a); }}
             fn there(a: F) -> bool {{
                 return F::from_be_bytes(to_be_bytes(a)).v == a && F::from_le_bytes(to_le_bytes(a)).v == a;
             }}
             fn choose(a: F, b: F) -> UInt<512> {{ return v(select(a == b, a, b)); }}"
        ));
        let samples = samples(&program);
        for function in ["add", "sub", "mul", "div", "eq", "choose"] {
            let lowered = lowered(&mut program, function);
            for a in &samples {
                for b in &samples {
                    let args = [a, b].map(|x| wide(x.clone(), 2));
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
            for a in &samples {
                let args = [wide(a.clone(), 2)];
                let end = agree(&program, &lowered, &args, &profile);
                match end {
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
fn a_reduction_or_an_exponent_may_have_any_unsigned_width() {
    let profile = Profile::default_profile();
    for (field, back) in [
        (FIELDS[1].0, "F::value(r)"),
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
                "0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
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
                        let arg = match &param {
                            Type::Wide(int) if int.contains(&x) => wide(x, int.words()),
                            ty => match ty.int().and_then(|int| int.word(&x)) {
                                Some(word) => Value::Int(word),
                                None => continue,
                            },
                        };
                        agree(&program, &lowered, &[arg], &profile).unwrap();
                    }
                }
            }
        }
    }
}

#[test]
fn bytes_that_are_not_canonical_are_refused_or_reduced() {
    let profile = Profile::default_profile();
    for (modulus, len, name) in FIELDS {
        let double = 2 * len;
        let mut program = compile_ok(&format!(
            "field F = {modulus};
             fn be(x: [u8; {len}]) -> UInt<512> {{
                 let r = F::from_be_bytes(x);
                 return F::value(r.v) ^ (r.ok as UInt<512>);
             }}
             fn le(x: [u8; {len}]) -> bool {{ return F::from_le_bytes(x).ok; }}
             fn wide_be(x: [u8; {double}]) -> UInt<512> {{ return F::value(F::reduce_be_bytes(x)); }}
             fn wide_le(x: [u8; {double}]) -> UInt<512> {{ return F::value(F::reduce_le_bytes(x)); }}"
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
            assert_eq!(end, Ok(Value::Bool(ok)), "{name}: {x}");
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
    for (modulus, len, name) in [FIELDS[1]] {
        let source = format!(
            "field F = {modulus};
             fn f(x: secret UInt<512>, y: secret UInt<512>) -> UInt<512> {{
                 let a = F::reduce(x);
                 let b = F::reduce(y);
                 let r = sqrt(a * b - a);
                 let i = try_inv(b + r.v);
                 let bytes: [u8; {len}] = to_be_bytes(select(r.ok, i.v, -a));
                 return F::value(pow(F::from_be_bytes(bytes).v, y));
             }}"
        );
        let mut program = compile_ok(&source);
        assert!(secrecy::check(&program).is_empty(), "{name}");
        let samples = samples(&program);
        let lowered = lowered(&mut program, "f");
        let mut traces = BTreeSet::new();
        for x in &samples {
            for y in &samples[..4] {
                let args = [x, y].map(|x| wide(x.clone(), 2));
                agree(&program, &lowered, &args, &profile).unwrap();
                traces.insert(trace(&lowered, &args, &profile));
            }
        }
        assert_eq!(traces.len(), 1, "{name}");
    }
}
