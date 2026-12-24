mod common;

use std::borrow::Cow;

use common::compile_ok;
use milkybar_lang::u256::U256;
use milkybar_lang::value::{Items, Value};
use milkybar_lang::{InterpOptions, call_function};
use milkybar_lower::{flat_args, flat_entry, lower_program};
use milkybar_vm::{Outcome, Profile};

fn int(x: u64) -> Value {
    Value::Int(U256::from_u64(x))
}

#[test]
fn a_flat_entry_returns_what_the_function_returns() {
    let mut program = compile_ok(
        "field F = 17u256;
struct Leaf { tag: [u8; 3], x: F }
struct Tree { on: bool, leaves: [Leaf; 2], delta: i16 }
fn f(t: Tree, k: u64, empty: [F; 0]) -> u256 {
    if !t.on { return 0; }
    assert(t.delta < 0);
    let product = t.leaves[0].x * t.leaves[1].x;
    return to_u256(product) * 1000 + (t.leaves[1].tag[2] as u256) + (k as u256);
}",
    );
    let func = program.function("f").unwrap().clone();
    let leaf = |tag: [u64; 3], x| {
        Value::Struct(vec![Value::Array(tag.map(int).into_iter().collect()), int(x)].into())
    };
    let tree = |on, delta| {
        let leaves = Value::Array(vec![leaf([1, 2, 3], 16), leaf([4, 5, 6], 5)].into());
        let tree = Value::Struct(vec![Value::Bool(on), leaves, delta].into());
        [tree, int(7), Value::Array(Items::default())]
    };
    let minus_two = Value::Int(U256::from_u64(2).wrapping_neg());
    let inputs = [tree(true, minus_two.clone()), tree(false, int(1))];
    let options = InterpOptions::default();
    let expected = inputs
        .clone()
        .map(|args| call_function(&program, "f", args.to_vec(), &options).unwrap());
    assert_eq!(expected, [int(12_013), int(0)]);

    let flat = flat_entry(&func, &program, |_| true).unwrap();
    assert_eq!(flat.params.len(), 7);
    program.funcs[0] = flat;
    let profile = Profile::researcher(1_000_000);
    let lowered = lower_program(&program, "f", &profile).unwrap();
    let run = |args: &[Value]| {
        let args = flat_args(&func.params, &program.structs, args);
        let words = lowered.manifest.encode_args(&args).unwrap();
        (lowered.artifact.execute(lowered.entry, &words, &profile)).unwrap()
    };
    for (args, expected) in inputs.iter().zip(expected) {
        let Outcome::Success { output, .. } = run(args) else {
            panic!("{args:?}")
        };
        assert_eq!(lowered.manifest.decode_result(&output), Ok(expected));
    }
    let Outcome::Revert { output, origin, .. } = run(&tree(true, int(1))) else {
        panic!("the assertion holds")
    };
    let tag = lowered.manifest.rejection_tag_from_output(origin, &output);
    assert_eq!(tag.unwrap().function, "f");
}

#[test]
fn an_entry_that_is_already_flat_is_unchanged() {
    let program = compile_ok("fn f(a: u8, on: bool, key: [u8; 32]) -> u8 { return a; }");
    let func = &program.funcs[0];
    assert!(flat_entry(func, &program, |_| true).is_none());
    let args = [
        int(1),
        Value::Bool(true),
        Value::Array(vec![int(0); 32].into()),
    ];
    let flat = flat_args(&func.params, &program.structs, &args);
    assert!(matches!(flat, Cow::Borrowed(_)));
}
