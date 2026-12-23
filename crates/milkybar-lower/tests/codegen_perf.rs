mod common;

use common::compile_ok;
use milkybar_lang::u256::U256;
use milkybar_lang::value::Value;
use milkybar_lower::{Lowered, TRAP_ARITHMETIC_OVERFLOW, TRAP_DIVISION_BY_ZERO, lower_program};
use milkybar_vm::u256::U256 as VmU256;
use milkybar_vm::{Outcome, Profile, TrapKind, opcode};

fn profile() -> Profile {
    Profile::researcher(10_000_000)
}

fn func_ops<'a>(lowered: &'a Lowered, func_name: &str) -> Vec<(u8, &'a [u8])> {
    let func = lowered
        .function(func_name)
        .unwrap_or_else(|| panic!("missing function `{func_name}`"));
    let start = lowered.artifact.funcs()[func.vm_index].entry_pc as usize;
    let end = lowered.artifact.region_end(func.vm_index) as usize;
    let code = lowered.artifact.code();
    let isa = lowered.artifact.isa();
    let mut out = Vec::new();
    let mut pc = start;
    while pc < end {
        let op = code[pc];
        let len = isa.info(op).map_or(3, |i| i.len);
        let imm = if (opcode::PUSH1..=opcode::PUSH32).contains(&op) {
            &code[pc + 1..pc + len]
        } else {
            &[]
        };
        out.push((op, imm));
        pc += len;
    }
    out
}

fn run(lowered: &Lowered, args: &[Value]) -> Outcome {
    let words = lowered.manifest.encode_args(args).expect("args encode");
    lowered
        .artifact
        .execute(lowered.entry, &words, &profile())
        .expect("vm runs")
}

#[test]
fn select_emits_cselect_in_source_order() {
    let src = r"
fn pick(c: bool, a: u64, b: u64) -> u64 {
    return select(c, a, b);
}

fn pick_order(c: bool, x: u64, y: u64) -> u64 {
    return select(c, 100u64 / x, 100u64 / y);
}
";
    let program = compile_ok(src);
    let lowered = lower_program(&program, "pick", &profile()).expect("lowers");
    let ops = func_ops(&lowered, "pick");
    let cselect_count = ops.iter().filter(|&&(op, _)| op == opcode::CSELECT).count();
    assert_eq!(cselect_count, 1, "expected exactly one CSELECT");
    let has_swap2_cselect = ops
        .windows(2)
        .any(|w| w[0].0 == opcode::SWAP1 + 1 && w[1].0 == opcode::CSELECT);
    assert!(has_swap2_cselect, "expected SWAP2 followed by CSELECT");

    for (c, a, b, want) in [(true, 11u64, 22u64, 11u64), (false, 11u64, 22u64, 22u64)] {
        let out = run(
            &lowered,
            &[
                Value::Bool(c),
                Value::Int(U256::from_u64(a)),
                Value::Int(U256::from_u64(b)),
            ],
        );
        match out {
            Outcome::Success { output, .. } => {
                assert_eq!(
                    lowered.manifest.decode_result(&output).expect("decodes"),
                    Value::Int(U256::from_u64(want))
                );
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    let order = lower_program(&program, "pick_order", &profile()).expect("lowers");
    let out = run(
        &order,
        &[
            Value::Bool(true),
            Value::Int(U256::from_u64(2)),
            Value::Int(U256::ZERO),
        ],
    );
    assert!(matches!(
        out,
        Outcome::Trap {
            kind: TrapKind::User(TRAP_DIVISION_BY_ZERO),
            ..
        }
    ));
}

#[test]
fn nested_literals_are_built_in_place() {
    let src = r"
struct Point { x: u64, y: u64 }
struct Pair { p: Point, b: [u8; 4], n: u64 }
fn point(x: u64) -> Point { return Point { x: x, y: x }; }
fn nested(x: u64) -> u64 {
    let a = Pair { p: Point { x: x, y: 1u64 }, b: [1u8, 2u8, 3u8, 4u8], n: x };
    return a.p.y;
}
fn repeated(x: u64) -> u64 {
    let a = [point(x); 3];
    return a[2].y;
}
";
    let program = compile_ok(src);
    let count = |symbol: &str, wanted: u8| {
        let lowered = lower_program(&program, symbol, &profile()).expect("lowers");
        let ops = func_ops(&lowered, symbol);
        ops.iter().filter(|&&(op, _)| op == wanted).count()
    };
    assert_eq!(count("nested", opcode::MCOPY), 1, "only the `let` copies");
    assert_eq!(count("repeated", opcode::CALL), 1, "the element runs once");
}

#[test]
fn field_modulus_is_initialized_once_in_prologue() {
    let mod_bytes: [u8; 32] = VmU256(
        U256::parse(
            "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED",
            16,
        )
        .expect("modulus")
        .limbs,
    )
    .to_be_bytes();
    let src = r"
field F = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;

fn entry(branch: bool, a: u256, b: u256) -> u256 {
    let x = F::reduce(a);
    let y = F::reduce(b);
    let mut acc = x + y;
    if branch {
        acc = acc * x - y;
    } else {
        acc = acc + x * y;
    }
    for i in 0u64..2u64 {
        acc = acc + F::reduce(i as u256);
    }
    return to_u256(acc);
}
";
    let program = compile_ok(src);
    let lowered = lower_program(&program, "entry", &profile()).expect("lowers");
    let ops = func_ops(&lowered, "entry");
    let mod_pushes = ops.iter().filter(|(_, imm)| *imm == mod_bytes).count();
    assert_eq!(
        mod_pushes, 1,
        "expected field modulus pushed once per function, got {mod_pushes}"
    );

    for branch in [true, false] {
        let out = run(
            &lowered,
            &[
                Value::Bool(branch),
                Value::Int(U256::from_u64(7)),
                Value::Int(U256::from_u64(5)),
            ],
        );
        let want = if branch { 80u64 } else { 48u64 };
        match out {
            Outcome::Success { output, .. } => {
                assert_eq!(
                    lowered.manifest.decode_result(&output).expect("decodes"),
                    Value::Int(U256::from_u64(want))
                );
            }
            other => panic!("branch={branch}: unexpected outcome {other:?}"),
        }
    }
}

#[test]
fn constant_aggregate_is_initialized_once_and_never_mutated() {
    let k0: [u8; 8] = 0x1122_3344_5566_7788u64.to_be_bytes();
    let k1: [u8; 8] = 0x2233_4455_6677_8899u64.to_be_bytes();
    let k_unused: [u8; 8] = 0xDEAD_BEEF_CAFE_BABEu64.to_be_bytes();
    let src = r"
const USED: [u64; 2] = [0x1122334455667788u64, 0x2233445566778899u64];
const UNUSED: [u64; 2] = [0xDEADBEEFCAFEBABEu64, 0x0102030405060708u64];

fn entry(flag: bool) -> u64 {
    let mut sum = 0u64;
    if flag {
        let mut copy = USED;
        copy[0] = 99u64;
        sum = sum ^ copy[0];
    }
    sum = sum ^ USED[0];
    sum = sum ^ USED[1];
    return sum;
}
";
    let program = compile_ok(src);
    let lowered = lower_program(&program, "entry", &profile()).expect("lowers");
    let ops = func_ops(&lowered, "entry");
    assert_eq!(
        ops.iter().filter(|(_, imm)| *imm == k0).count(),
        1,
        "expected USED[0] initialized once"
    );
    assert_eq!(
        ops.iter().filter(|(_, imm)| *imm == k1).count(),
        1,
        "expected USED[1] initialized once"
    );
    assert_eq!(
        ops.iter().filter(|(_, imm)| *imm == k_unused).count(),
        0,
        "expected unused constant to emit nothing"
    );

    let want = 99u64 ^ 0x1122_3344_5566_7788u64 ^ 0x2233_4455_6677_8899u64;
    let out = run(&lowered, &[Value::Bool(true)]);
    match out {
        Outcome::Success { output, .. } => {
            assert_eq!(
                lowered.manifest.decode_result(&output).expect("decodes"),
                Value::Int(U256::from_u64(want))
            );
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[test]
fn widening_and_same_width_casts_skip_masks_narrowing_traps() {
    let src = r"
fn widen(x: u8) -> u256 {
    let a: u64 = x as u64;
    let b: u64 = a as u64;
    return b as u256;
}

fn narrow(x: u64) -> u8 {
    return x as u8;
}
";
    let program = compile_ok(src);
    let widened = lower_program(&program, "widen", &profile()).expect("lowers");
    let ops = func_ops(&widened, "widen");
    assert_eq!(
        ops.iter().filter(|&&(op, _)| op == opcode::AND).count(),
        0,
        "expected no AND mask for widening or same-width casts"
    );

    let narrowed = lower_program(&program, "narrow", &profile()).expect("lowers");
    let out = run(&narrowed, &[Value::Int(U256::from_u64(256))]);
    assert!(matches!(
        out,
        Outcome::Trap {
            kind: TrapKind::User(TRAP_ARITHMETIC_OVERFLOW),
            ..
        }
    ));
}
