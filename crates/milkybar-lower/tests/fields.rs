//! Field types on `vm-isa-2` (WS16 M7): every operator and built-in agrees with the
//! interpreter's native arithmetic on random operands and on the edge values 0, 1, `m - 1` and
//! the inverse of 0, for the fields of `lib/lang`, the WS20 moduli and two tiny primes. The
//! branch-free forms run in constant time, and the gas of each operation is set against the
//! hand-written `prim_*` code it replaces.

mod common;

use common::compile_ok;
use milkybar_lang::ir::Program;
use milkybar_lang::u256::U256;
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, InterpOptions, Outcome as LangOutcome, TrapKind as LangTrapKind, call_function,
};
use milkybar_lang::{secrecy, stdlib};
use milkybar_lower::{LowerErrorKind, Lowered, TRAP_DIVISION_BY_ZERO, lower_program};
use milkybar_vm::{Outcome, Profile, TraceDigest, TrapKind};

fn isa(isa: u32) -> Profile {
    Profile {
        gas_schedule_id: isa,
        ..Profile::researcher(1_000_000_000)
    }
}

/// `(declaration, modulus)`: the `lib/lang` fields, ML-KEM's and ML-DSA's `q`, the BLS12-381
/// scalar order (with its certificate) and two tiny primes, whose chunked reduction is longest.
const FIELDS: [(&str, &str); 9] = [
    ("3", "3"),
    ("7", "7"),
    ("3329", "D01"),
    ("8380417", "7FE001"),
    (
        "0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256",
        "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED",
    ),
    (
        "0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EDu256",
        "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED",
    ),
    (
        "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fu256",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F",
    ),
    (
        "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141u256",
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
    ),
    (
        "0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001u256 by {
            2^32: 5, 3: 2, 11: 2, 19: 2, 10177: 2, 125527: 2, 859267: 2, 906349^2: 2,
        }",
        "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001",
    ),
];

/// One entry per operator and built-in. `K` is the field's encoding length.
const ENTRIES: &str = "
const C: F = -1;
const D: F = C / 2 + 1;
fn r(a: u256) -> F { return F::reduce(a); }
fn mix(x: F, y: F) -> F { return x * y + x; }
fn add(a: u256, b: u256) -> u256 { let x = r(a); let y = r(b); return to_u256(x + y); }
fn sub(a: u256, b: u256) -> u256 { return to_u256(r(a) - r(b)); }
fn mul(a: u256, b: u256) -> u256 { let x = r(a); return to_u256(x * r(b)); }
fn sqr(a: u256) -> u256 { let x = r(a); return to_u256(x * x); }
fn neg(a: u256) -> u256 { return to_u256(-r(a)); }
fn div(a: u256, b: u256) -> u256 { let x = r(a); let y = r(b); return to_u256(x / y); }
fn inverse(a: u256) -> u256 { return to_u256(inv(r(a))); }
fn try_v(a: u256) -> u256 { let t = try_inv(r(a)); return to_u256(t.v); }
fn try_ok(a: u256) -> bool { return try_inv(r(a)).ok; }
fn sqrt_v(a: u256) -> u256 { return to_u256(sqrt(r(a)).v); }
fn sqrt_ok(a: u256) -> bool { let s = sqrt(r(a)); return s.ok; }
fn power(a: u256, e: u256) -> u256 { return to_u256(pow(r(a), e)); }
fn eq(a: u256, b: u256) -> bool { return r(a) == r(b); }
fn ne(a: u256, b: u256) -> bool { let x = r(a); return x != r(b); }
fn from_v(a: u256) -> u256 { return to_u256(F::from_u256(a).v); }
fn from_ok(a: u256) -> bool { return F::from_u256(a).ok; }
fn reduce(a: u256) -> u256 { return to_u256(F::reduce(a)); }
fn wide(a: u256, b: u256) -> u256 { return to_u256(F::reduce_wide(a, b)); }
fn constant(a: u256) -> u256 { return to_u256(C * r(a) - D); }
fn internal(a: u256, b: u256) -> u256 { return to_u256(mix(r(a), r(b))); }
fn array(a: u256, b: u256) -> u256 { let xs: [F; 2] = [r(a), r(b)]; return to_u256(xs[0] - xs[1]); }
fn pick(a: u256, b: u256) -> u256 { return to_u256(select(a < b, r(a), r(b))); }
fn pick_int(a: u256, b: u256) -> u256 { return select(a > b, a, b); }
fn pick_u8(a: u256, b: u256) -> u8 { return select(a == b, 7u8, 200u8); }
fn le(a: u256) -> [u8; K] { return to_le_bytes(r(a)); }
fn be(a: u256) -> [u8; K] { return to_be_bytes(r(a)); }
fn from_le_v(b: [u8; K]) -> u256 { return to_u256(F::from_le_bytes(b).v); }
fn from_le_ok(b: [u8; K]) -> bool { return F::from_le_bytes(b).ok; }
fn from_be_v(b: [u8; K]) -> u256 { let c = F::from_be_bytes(b); return to_u256(c.v); }
fn from_be_ok(b: [u8; K]) -> bool { return F::from_be_bytes(b).ok; }
fn reduce_le(b: [u8; K2]) -> u256 { return to_u256(F::reduce_le_bytes(b)); }
fn reduce_be(b: [u8; K2]) -> u256 { return to_u256(F::reduce_be_bytes(b)); }
";

const BINARY: [&str; 13] = [
    "add", "sub", "mul", "div", "power", "eq", "ne", "wide", "internal", "array", "pick",
    "pick_int", "pick_u8",
];
const UNARY: [&str; 13] = [
    "sqr", "neg", "inverse", "try_v", "try_ok", "sqrt_v", "sqrt_ok", "from_v", "from_ok", "reduce",
    "constant", "le", "be",
];
const BYTES: [&str; 4] = ["from_le_v", "from_le_ok", "from_be_v", "from_be_ok"];
const WIDE_BYTES: [&str; 2] = ["reduce_le", "reduce_be"];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn word(&mut self) -> U256 {
        U256 {
            limbs: [self.next(), self.next(), self.next(), self.next()],
        }
    }

    fn bytes(&mut self, n: u64) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn int(x: U256) -> Value {
    Value::Int(x)
}

fn byte_array(bytes: &[u8]) -> Value {
    Value::Array(
        bytes
            .iter()
            .map(|b| Value::Int(U256::from_u64((*b).into())))
            .collect(),
    )
}

/// The big-endian bytes of `x`'s low `n` bytes.
fn be_bytes(x: U256, n: u64) -> Vec<u8> {
    (0..n)
        .rev()
        .map(|i| x.wrapping_shr(8 * i as u32).as_u64() as u8)
        .collect()
}

fn source(decl: &str, k: u64) -> String {
    let entries = ENTRIES
        .replace("K2]", &format!("{}]", 2 * k))
        .replace("K]", &format!("{k}]"));
    format!("field F = {decl};\n{entries}")
}

/// Runs `entry` on the interpreter and on the VM and requires the same value, or the same
/// division-by-zero trap at the same span.
fn agree(program: &Program, lowered: &Lowered, entry: &str, args: &[Value], profile: &Profile) {
    let want = call_function(program, entry, args.to_vec(), &InterpOptions::default());
    let words = lowered.manifest.encode_args(args).expect("args encode");
    let got = lowered
        .artifact
        .execute(lowered.entry, &words, profile)
        .unwrap_or_else(|e| panic!("{entry}{args:?}: host error {e}"));
    match (want, got) {
        (Ok(value), Outcome::Success { output, .. }) => assert_eq!(
            lowered
                .manifest
                .decode_result(&output)
                .expect("result decodes"),
            value,
            "{entry}{args:?}"
        ),
        (
            Err(CallFailure::Exit(LangOutcome::Trap {
                kind: LangTrapKind::DivisionByZero,
                span,
                ..
            })),
            Outcome::Trap {
                kind: TrapKind::User(TRAP_DIVISION_BY_ZERO),
                pc,
                ..
            },
        ) => assert_eq!(
            lowered.span_at(pc),
            Some(span),
            "{entry}{args:?}: trap site"
        ),
        (want, got) => panic!("{entry}{args:?}: interpreter {want:?}, VM {got:?}"),
    }
}

#[test]
fn every_field_operation_agrees_with_the_interpreter() {
    let profile = isa(2);
    let mut rng = Rng(0x5EED_F1E1D);
    for (decl, hex) in FIELDS {
        let m = U256::parse(hex, 16).expect("modulus");
        let k = u64::from(m.bit_len().div_ceil(8));
        let src = source(decl, k);
        let program = compile_ok(&src);
        let one = U256::from_u64(1);
        let m1 = m.wrapping_sub(one);
        // 0, 1, m - 1 and their neighbours, then values at and above `m` for the conversions.
        let mut edges = vec![
            U256::ZERO,
            one,
            U256::from_u64(2),
            m1,
            m.wrapping_sub(U256::from_u64(2)),
            m1.wrapping_shr(1),
        ];
        edges.extend([m, m.wrapping_add(one), U256::mask(256), U256::mask(255)]);
        let mut words = edges.clone();
        words.extend((0..12).map(|_| rng.word()));
        // Random canonical values, so that the field ops see more than the edges.
        words.extend((0..8).map(|_| rng.word().div_rem(m).1));
        let lower = |entry: &str| {
            lower_program(&program, entry, &profile)
                .unwrap_or_else(|e| panic!("{hex}: {entry}: {e:?}\n{src}"))
        };
        for entry in UNARY {
            let lowered = lower(entry);
            for &a in &words {
                agree(&program, &lowered, entry, &[int(a)], &profile);
            }
        }
        for entry in BINARY {
            let lowered = lower(entry);
            for &a in &edges {
                for &b in &edges {
                    agree(&program, &lowered, entry, &[int(a), int(b)], &profile);
                }
            }
            for _ in 0..24 {
                let (a, b) = (words[rng.next() as usize % words.len()], rng.word());
                agree(&program, &lowered, entry, &[int(a), int(b)], &profile);
                agree(&program, &lowered, entry, &[int(b), int(a)], &profile);
            }
        }
        for (entries, n) in [(&BYTES[..], k), (&WIDE_BYTES[..], 2 * k)] {
            let mut inputs: Vec<Vec<u8>> = edges.iter().map(|&x| be_bytes(x, n)).collect();
            inputs.extend(edges.iter().map(|&x| {
                let mut b = be_bytes(x, n);
                b.reverse();
                b
            }));
            inputs.extend((0..16).map(|_| rng.bytes(n)));
            for entry in entries {
                let lowered = lower(entry);
                for b in &inputs {
                    agree(&program, &lowered, entry, &[byte_array(b)], &profile);
                }
            }
        }
    }
}

/// Field types lower on `vm-isa-2` only; `vm-isa-1` waits for M8 and rejects them, while
/// `select` on integers lowers on both.
#[test]
fn isa_1_rejects_fields_and_lowers_select() {
    let program = compile_ok(&source("3329", 2));
    for entry in [
        "add",
        "neg",
        "inverse",
        "from_v",
        "reduce",
        "le",
        "from_le_v",
        "pick",
    ] {
        let errors = lower_program(&program, entry, &isa(1)).expect_err(entry);
        assert!(
            errors
                .iter()
                .all(|e| !matches!(e.kind, LowerErrorKind::Internal(_))),
            "{entry}: {errors:?}"
        );
    }
    for entry in ["pick_int", "pick_u8"] {
        let lowered = lower_program(&program, entry, &isa(1)).expect("select lowers");
        for (a, b) in [(1, 2), (2, 1), (5, 5)] {
            let args = [int(U256::from_u64(a)), int(U256::from_u64(b))];
            agree(&program, &lowered, entry, &args, &isa(1));
        }
    }
}

/// A field value crosses the entry ABI only as an integer: a field parameter would need a
/// canonical check at the boundary, so field-typed parameters and results are rejected.
#[test]
fn field_entry_parameters_and_results_are_rejected() {
    let program = compile_ok(
        "field Zq = 3329;\nfn p(x: Zq) -> u256 { return to_u256(x); }\nfn q(a: u256) -> Zq { return Zq::reduce(a); }",
    );
    for entry in ["p", "q"] {
        let errors = lower_program(&program, entry, &isa(2)).expect_err(entry);
        assert!(
            errors
                .iter()
                .any(|e| matches!(e.kind, LowerErrorKind::UnsupportedType { .. })),
            "{entry}: {errors:?}"
        );
    }
}

/// The branch-free forms on a secret operand: whatever its value, 0 included, the trace (every
/// pc, opcode, gas, branch and memory access) is the same. `/` and `inv` are the exception the
/// checker's L0427 covers, and their trap on zero is visible here as a different outcome.
#[test]
fn branch_free_field_operations_run_in_constant_time() {
    let src = "
field Fe = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;
field Zq = 3329;
fn secret_ops(k: secret u256) -> secret u256 {
    let x = Fe::reduce(k);
    let c = Fe::from_u256(k);
    let t = try_inv(x);
    let s = sqrt(x + 2);
    let y = select(t.ok, x * x - t.v, -x);
    let w = Fe::reduce_wide(k, k) + pow(y, 65537u256) + s.v;
    let b = to_le_bytes(w);
    let q = Zq::reduce_le_bytes([b[0], b[1], b[2], b[3]]) + Zq::from_be_bytes([b[4], b[5]]).v;
    return to_u256(w) ^ to_u256(c.v) ^ to_u256(q) ^ select(s.ok, 1u256, 2u256);
}
";
    let program = compile_ok(src);
    assert!(secrecy::check(&program).is_empty());
    let profile = isa(2);
    let lowered = lower_program(&program, "secret_ops", &profile).expect("entry lowers");
    let p = U256::parse(FIELDS[4].1, 16).expect("p");
    let runs: Vec<_> = [
        U256::ZERO,
        U256::from_u64(1),
        p.wrapping_sub(U256::from_u64(1)),
        p,
        U256::mask(256),
        U256::parse(
            "07B2D1E6A0C35F4A95D8E7C3B1A2F6E9D0C4B8A7F6E5D4C3B2A1F0E9D8C7B6A5",
            16,
        )
        .unwrap(),
    ]
    .into_iter()
    .map(|k| {
        agree(&program, &lowered, "secret_ops", &[int(k)], &profile);
        let args = lowered.manifest.encode_args(&[int(k)]).expect("args");
        let mut digest = TraceDigest::new();
        let outcome = lowered
            .artifact
            .execute_observed(lowered.entry, &args, &profile, &mut digest)
            .expect("entry runs");
        let Outcome::Success { gas_used, .. } = outcome else {
            panic!("k = {k:?}: {outcome:?}");
        };
        (digest.finish(), gas_used)
    })
    .collect();
    assert!(runs.iter().all(|r| *r == runs[0]), "{runs:?}");

    // `inv` and `/` branch on their operand being zero, which is why L0427 flags a secret one.
    let leak = |q: &str| {
        format!(
            "field Zq = 3329;\nfn f(k: {q}u256) -> {q}u256 {{ return to_u256(inv(Zq::reduce(k))); }}"
        )
    };
    let codes =
        |program: &Program| -> Vec<_> { secrecy::check(program).iter().map(|d| d.code).collect() };
    assert_eq!(codes(&compile_ok(&leak("secret "))), [Some("L0427")]);
    let program = compile_ok(&leak(""));
    let lowered = lower_program(&program, "f", &profile).expect("entry lowers");
    for k in [0, 1] {
        agree(&program, &lowered, "f", &[int(U256::from_u64(k))], &profile);
    }
}

/// Gas of one operation, as the difference of two entries that differ only in it.
fn op_gas(program: &Program, op: &str, base: &str, args: &[Value]) -> u64 {
    let profile = isa(2);
    let gas = |entry: &str| {
        let lowered = lower_program(program, entry, &profile).expect("lowers");
        let words = lowered.manifest.encode_args(args).expect("args");
        match lowered.artifact.execute(lowered.entry, &words, &profile) {
            Ok(Outcome::Success { gas_used, .. }) => gas_used,
            other => panic!("{entry}: {other:?}"),
        }
    };
    gas(op) - gas(base)
}

/// Each field operation costs no more than the `lib/lang/prims.mb` call it replaces, written by
/// hand as `prim_f*(P, ..).v` (`XOP` at isa 2 too), and the conversions no more than the
/// branch-free library code (`ct_reduce`, `borrow_mask`). `--nocapture` prints the table.
#[test]
fn field_operations_cost_no_more_than_the_hand_written_prims() {
    let lib = "
const P: u256 = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEDu256;
const L: u256 = 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3EDu256;
const Z: u256 = 2u256;
field Fe = P;
field Sc = L;
fn borrow_mask(a: u256, b: u256) -> u256 {
    return 0u256 -% (((~a & b) | (~(a ^ b) & (a -% b))) >> 255u64);
}
fn ct_reduce(a: u256, m: u256, k: u64) -> u256 {
    let mut r = a;
    for i in 0..k + 1u64 {
        let s = m << (k - i);
        r = r -% (s & ~borrow_mask(r, s));
    }
    return r;
}
fn base(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(x); }
fn f_add(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(x + y); }
fn f_sub(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(x - y); }
fn f_mul(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(x * y); }
fn f_sqr(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(x * x); }
fn f_neg(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(-x); }
fn f_inv(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(inv(x)); }
fn f_div(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(x / y); }
fn f_pow(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(pow(x, b)); }
fn f_sqrt(a: u256, b: u256) -> u256 { let x = Fe::from_u256(a).v; let y = Fe::from_u256(b).v; return to_u256(sqrt(x).v); }
fn i_base(a: u256, b: u256) -> u256 { let x = a; let y = b; return x; }
fn i_add(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_fadd(P, x, y).v; }
fn i_sub(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_fsub(P, x, y).v; }
fn i_mul(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_fmul(P, x, y).v; }
fn i_sqr(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_fsqr(P, x).v; }
fn i_neg(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_fneg(P, x).v; }
fn i_inv(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_finv(P, x).v; }
fn i_div(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_fmul(P, x, prim_finv(P, y).v).v; }
fn i_pow(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_fpow(P, x, b).v; }
fn i_sqrt(a: u256, b: u256) -> u256 { let x = a; let y = b; return prim_fsqrt(P, x, Z).v; }
fn c_base(a: u256, b: u256) -> u256 { return a; }
fn f_reduce(a: u256, b: u256) -> u256 { return to_u256(Fe::reduce(a)); }
fn i_reduce(a: u256, b: u256) -> u256 { return ct_reduce(a, P, 1u64); }
fn f_reduce_l(a: u256, b: u256) -> u256 { return to_u256(Sc::reduce(a)); }
fn i_reduce_l(a: u256, b: u256) -> u256 { return ct_reduce(a, L, 3u64); }
fn f_wide(a: u256, b: u256) -> u256 { return to_u256(Sc::reduce_wide(a, b)); }
fn i_wide(a: u256, b: u256) -> u256 {
    let r256 = 0x0FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEC6EF5BF4737DCF70D6EC31748D98951Du256;
    return prim_fadd(L, ct_reduce(a, L, 3u64), prim_fmul(L, ct_reduce(b, L, 3u64), r256).v).v;
}
fn f_from(a: u256, b: u256) -> u256 { return to_u256(Fe::from_u256(a).v); }
fn i_from(a: u256, b: u256) -> u256 { return a & borrow_mask(a, P); }
";
    let program = compile_ok(&[stdlib::file("prims.mb").expect("prims.mb"), lib].concat());
    let args = [
        int(U256::parse(
            "1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF",
            16,
        )
        .unwrap()),
        int(U256::parse(
            "0FEDCBA987654321FEDCBA987654321FEDCBA987654321FEDCBA987654321",
            16,
        )
        .unwrap()),
    ];
    println!("| operation | field type | prim_* / library | saved |");
    println!("|---|---:|---:|---:|");
    let ops = [
        "add", "sub", "mul", "sqr", "neg", "inv", "div", "pow", "sqrt",
    ];
    let conversions = [
        ("reduce", "Fe::reduce vs ct_reduce(a, P, 1)"),
        ("reduce_l", "Sc::reduce vs ct_reduce(a, L, 3)"),
        ("wide", "Sc::reduce_wide vs mb_scalar_wide"),
        ("from", "Fe::from_u256(a).v vs a & borrow_mask(a, P)"),
    ];
    let rows = ops.iter().map(|op| (*op, *op, "base", "i_base")).chain(
        conversions
            .iter()
            .map(|(op, what)| (*op, *what, "c_base", "c_base")),
    );
    for (op, what, f_base, i_base) in rows {
        let field = op_gas(&program, &format!("f_{op}"), f_base, &args);
        let prim = op_gas(&program, &format!("i_{op}"), i_base, &args);
        println!(
            "| {what} | {field} | {prim} | {} |",
            prim as i64 - field as i64
        );
        assert!(field <= prim, "{what}: {field} > {prim}");
    }
}
