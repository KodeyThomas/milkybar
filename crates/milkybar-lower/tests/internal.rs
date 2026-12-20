//! Differential checks for internal aggregate calls, bytes locals, aggregate
//! constants, and the unchanged `lib/lang/keccak.mb` entry.

mod common;

use common::compile_ok;
use std::collections::HashMap;

use milkybar_lang::ir::Program;
use milkybar_lang::u256::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_lang::{InterpOptions, call_function};
use milkybar_lower::{EntryShape, Lowered, lower_program_with_shape};
use milkybar_vm::Profile;

fn profile() -> Profile {
    Profile::researcher(1_000_000_000)
}

fn lower_ok(program: &Program, entry: &str, shape: &EntryShape) -> Lowered {
    match lower_program_with_shape(program, entry, &profile(), shape) {
        Ok(lowered) => lowered,
        Err(errors) => panic!("lowering failed: {errors:?}"),
    }
}

fn digest_of_value(value: Value) -> [u8; 32] {
    let Value::Array(items) = value else {
        panic!("expected an array digest, got {value:?}");
    };
    assert_eq!(items.len(), 32, "digest element count");
    let mut digest = [0u8; 32];
    for (i, item) in items.iter().enumerate() {
        let Value::Int(value) = item else {
            panic!("digest element {i} is not an integer: {item:?}");
        };
        let word = value.to_u64().expect("digest element fits u64");
        digest[i] = u8::try_from(word).expect("digest element fits u8");
    }
    digest
}

fn check(lowered: &Lowered, program: &Program, entry: &str, args: &[Value]) -> Value {
    let manifest = &lowered.manifest;
    let words = manifest
        .encode_args(args)
        .unwrap_or_else(|error| panic!("encoding failed for {entry}: {error}"));
    let executed = lowered
        .artifact
        .execute(lowered.entry, &words, &profile())
        .unwrap_or_else(|error| panic!("host error for {entry}: {error}"));
    let output = match executed {
        milkybar_vm::Outcome::Success { output, .. } => output,
        other => panic!("compiled outcome for {entry}: {other:?}"),
    };
    let decoded = manifest
        .decode_result(&output)
        .unwrap_or_else(|error| panic!("decode failed for {entry}: {error}"));
    let interpreted = call_function(program, entry, args.to_vec(), &InterpOptions::default())
        .unwrap_or_else(|failure| panic!("interpreter failed for {entry}: {failure:?}"));
    assert_eq!(
        decoded, interpreted,
        "value mismatch for {entry} with {args:?}"
    );
    decoded
}

#[test]
fn internal_array_arguments_and_returns_differential() {
    let source = r#"
fn inc_all(a: [u64; 4]) -> [u64; 4] {
    let mut out: [u64; 4] = [0u64; 4];
    for i in 0u64..4u64 {
        out[i] = a[i] +% 1u64;
    }
    return out;
}
fn chain(a: [u64; 4]) -> [u64; 4] {
    let b = inc_all(a);
    let c = inc_all(b);
    return c;
}
fn entry(x: u64) -> u64 {
    let mut a: [u64; 4] = [0u64; 4];
    a[0] = x;
    a[1] = x *% 2u64;
    a[2] = x ^ 0xABCDu64;
    a[3] = x +% 100u64;
    let b = chain(a);
    return b[0] +% b[1] *% 3u64 +% b[2] *% 5u64 +% b[3] *% 7u64;
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "entry", &EntryShape::new());
    let inc = lowered.function("inc_all").expect("inc_all lowered");
    assert_eq!((inc.nargs, inc.nrets), (4, 4));
    let chain_fn = lowered.function("chain").expect("chain lowered");
    assert_eq!((chain_fn.nargs, chain_fn.nrets), (4, 4));
    for x in [0u64, 1, 7, 0xFFFF_FFFF, u64::MAX] {
        let args = [Value::Int(LangU256::from_u64(x))];
        check(&lowered, &program, "entry", &args);
    }
}

#[test]
fn bytes_locals_and_internal_bytes_calls_differential() {
    let source = r#"
fn inner(b: bytes, k: u64) -> u8 {
    if k < len(b) {
        return b[k];
    }
    return 0u8;
}
fn echo_internal(b: bytes) -> bytes {
    let copy = b;
    let mut out = copy;
    out = b;
    return out;
}
fn keep(a: bytes, b: bytes, flag: bool) -> bytes {
    let copy = a;
    let mut out = copy;
    if flag {
        out = b;
    }
    return out;
}
fn via(msg: bytes, i: u64) -> u64 {
    let copy = msg;
    return (inner(copy, i) as u64) + len(copy);
}
fn passthrough(msg: bytes) -> bytes {
    return echo_internal(msg);
}
"#;
    let program = compile_ok(source);
    for msg_len in [0usize, 1, 32, 33, 100] {
        let words = msg_len.div_ceil(32) as u64;
        let shape = EntryShape::new().with_bytes_arg("msg", words);
        let lowered = lower_ok(&program, "via", &shape);
        let inner = lowered.function("inner").expect("inner lowered");
        assert_eq!((inner.nargs as u64, inner.nrets), (words + 2, 1));
        assert_eq!(lowered.bytes_capacity, words);
        let message: Vec<u8> = (0..msg_len).map(|i| (i * 7 + 11) as u8).collect();
        for i in [0u64, 1, 31, 32, 33, 99, 100, 200] {
            let args = [
                Value::Bytes(message.clone()),
                Value::Int(LangU256::from_u64(i)),
            ];
            check(&lowered, &program, "via", &args);
        }
    }

    let shape = EntryShape::new()
        .with_bytes_arg("a", 1)
        .with_bytes_arg("b", 2)
        .with_bytes_result(2);
    let lowered = lower_ok(&program, "keep", &shape);
    let short = Value::Bytes(b"short".to_vec());
    let long = Value::Bytes((0..48u8).collect::<Vec<_>>());
    check(
        &lowered,
        &program,
        "keep",
        &[short.clone(), long.clone(), Value::Bool(true)],
    );
    check(
        &lowered,
        &program,
        "keep",
        &[short, long, Value::Bool(false)],
    );

    for msg_len in [0usize, 5, 40] {
        let words = msg_len.div_ceil(32) as u64;
        let shape = EntryShape::new()
            .with_bytes_arg("msg", words)
            .with_bytes_result(words);
        let lowered = lower_ok(&program, "passthrough", &shape);
        let message: Vec<u8> = (0..msg_len).map(|i| (i + 3) as u8).collect();
        check(&lowered, &program, "passthrough", &[Value::Bytes(message)]);
    }
}

#[test]
fn aggregate_constants_differential() {
    let source = r#"
table T: [u64; 5] = [10u64, 20u64, 30u64, 40u64, 50u64];
const B: [u32; 3] = [1u32, 2u32, 128u32];
fn mix(i: u64) -> u64 {
    let mut t = T;
    let b = B;
    let slot = i % 5u64;
    let before = t[slot];
    t[slot] = before + 1000u64;
    return before + t[slot] + (b[i % 3u64] as u64) + T[0u64];
}
"#;
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "mix", &EntryShape::new());
    for i in 0u64..=20 {
        let args = [Value::Int(LangU256::from_u64(i))];
        check(&lowered, &program, "mix", &args);
    }
}

#[test]
fn keccak_library_keccak_256_lowers_and_matches_interpreter() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang/keccak.mb");
    let source = std::fs::read_to_string(path).expect("keccak library readable");
    let program = compile_ok(&source);
    let mut artifacts: HashMap<u64, Lowered> = HashMap::new();
    for len in [0usize, 1, 55, 135, 136, 255, 272] {
        let words = len.div_ceil(32) as u64;
        let lowered = artifacts.entry(words).or_insert_with(|| {
            lower_ok(
                &program,
                "keccak_256",
                &EntryShape::new().with_bytes_arg("msg", words),
            )
        });
        if words == 8 {
            assert_eq!(lowered.manifest.nargs, 9);
            assert_eq!(lowered.manifest.nargs as usize, len.div_ceil(32) + 1);
            let absorb = lowered.function("absorb").expect("absorb lowered");
            assert_eq!((absorb.nargs, absorb.nrets), (10, 25));
            let keccak_f = lowered
                .function("prim_keccak_f1600")
                .expect("keccak_f lowered");
            assert_eq!((keccak_f.nargs, keccak_f.nrets), (25, 25));
            let squeeze = lowered.function("squeeze32").expect("squeeze32 lowered");
            assert_eq!((squeeze.nargs, squeeze.nrets), (25, 32));
        }
        let message: Vec<u8> = (0..len).map(|i| (i * 29 + 5) as u8).collect();
        let expected = digest_of_value(
            call_function(
                &program,
                "keccak_256",
                vec![Value::Bytes(message.clone())],
                &InterpOptions::default(),
            )
            .expect("interpreter call"),
        );
        let got = check(lowered, &program, "keccak_256", &[Value::Bytes(message)]);
        assert_eq!(digest_of_value(got), expected, "len {len}");
    }
}

#[test]
fn internal_signature_over_word_limit_is_rejected() {
    let source = "fn bad(a: [u8; 65536]) -> u8 { return a[0]; }
fn entry() -> u8 { return bad([0u8; 65536]); }";
    let program = compile_ok(source);
    let errors = match lower_program_with_shape(&program, "entry", &profile(), &EntryShape::new()) {
        Ok(lowered) => panic!("expected rejection, got {lowered:?}"),
        Err(errors) => errors,
    };
    assert!(errors.iter().any(|error| matches!(
        error.kind,
        milkybar_lower::LowerErrorKind::FunctionWordsTooLarge {
            what: "parameter list",
            words: 65536
        }
    )));
}

/// `vm-isa-2` (rework M4b, `milkybar-vm` README R5): `bytes` move through call buffers and a
/// per-frame heap, so no body depends on a capacity `K`.
mod isa2 {
    use super::*;
    use milkybar_vm::FuncMeta;

    fn profile2() -> Profile {
        Profile {
            gas_schedule_id: 2,
            ..profile()
        }
    }

    fn lower2(program: &Program, entry: &str, shape: &EntryShape) -> Lowered {
        lower_program_with_shape(program, entry, &profile2(), shape)
            .unwrap_or_else(|errors| panic!("lowering failed: {errors:?}"))
    }

    fn run2(lowered: &Lowered, program: &Program, entry: &str, args: &[Value]) -> Value {
        let manifest = &lowered.manifest;
        let words = manifest.encode_args(args).expect("arguments encode");
        let output = match lowered
            .artifact
            .execute(lowered.entry, &words, &profile2())
            .expect("executes")
        {
            milkybar_vm::Outcome::Success { output, .. } => output,
            other => panic!("compiled outcome for {entry}: {other:?}"),
        };
        let decoded = manifest.decode_result(&output).expect("result decodes");
        let interpreted = call_function(program, entry, args.to_vec(), &InterpOptions::default())
            .unwrap_or_else(|failure| panic!("interpreter failed for {entry}: {failure:?}"));
        assert_eq!(decoded, interpreted, "{entry}({args:?})");
        decoded
    }

    /// The hash of every function other than the entry and its wrapper, by name.
    fn hashes(lowered: &Lowered, skip: &str) -> Vec<(String, [u8; 32])> {
        lowered
            .functions
            .iter()
            .filter(|f| !f.is_wrapper && f.name != skip)
            .map(|f| {
                let hash = lowered.artifact.function_hash(f.vm_index).expect("hash");
                (f.name.clone(), hash)
            })
            .collect()
    }

    #[test]
    fn keccak_256_matches_the_interpreter_at_lengths_0_to_272() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang/keccak.mb");
        let source = std::fs::read_to_string(path).expect("keccak library readable");
        let program = compile_ok(&source);
        let mut artifacts: HashMap<u64, Lowered> = HashMap::new();
        let mut bodies = None;
        for len in 0usize..=272 {
            let words = len.div_ceil(32) as u64;
            let lowered = artifacts.entry(words).or_insert_with(|| {
                lower2(
                    &program,
                    "keccak_256",
                    &EntryShape::new().with_bytes_arg("msg", words),
                )
            });
            assert_eq!(lowered.bytes_capacity, 0);
            let absorb = lowered.function("absorb").expect("absorb lowered");
            assert_eq!((absorb.nargs, absorb.nrets), (1, 25));
            let meta = lowered.artifact.funcs()[absorb.vm_index];
            assert_eq!(meta.fflags, FuncMeta::MARGS);
            // Every library body is the same in every artifact.
            let these = hashes(lowered, "keccak_256");
            assert_eq!(bodies.get_or_insert_with(|| these.clone()), &these);
            let message: Vec<u8> = (0..len).map(|i| (i * 29 + 5) as u8).collect();
            let expected = digest_of_value(
                call_function(
                    &program,
                    "keccak_256",
                    vec![Value::Bytes(message.clone())],
                    &InterpOptions::default(),
                )
                .expect("interpreter call"),
            );
            let got = run2(lowered, &program, "keccak_256", &[Value::Bytes(message)]);
            assert_eq!(digest_of_value(got), expected, "len {len}");
        }
    }

    #[test]
    fn bytes_buffers_heap_and_reuse_differential() {
        let source = r#"
fn pick(a: bytes, b: bytes, c: bytes, i: u64) -> bytes {
    if i % 3u64 == 0u64 {
        return a;
    }
    if i % 3u64 == 1u64 {
        return b + c;
    }
    return c[0u64..len(c)];
}
fn grow(seed: bytes, n: u64) -> bytes {
    let mut m = b"";
    for i in 0..n {
        m = m + seed;
        m = m + b"x";
        if i % 4u64 == 3u64 {
            m = m[1u64..len(m)];
        }
    }
    return m;
}
fn rename(b: bytes, c: bytes) -> bytes {
    let mut m = b;
    m = m + m;
    m[0u64] = 7u8;
    m = m + c[0u64..1u64];
    let mut k = c;
    k = k + b;
    return m + k;
}
fn loops(msg: bytes, n: u64) -> u64 {
    let mut acc = 0u64;
    for i in 0..n {
        let t = msg + pick(msg, b"yz", msg, i);
        let u = t;
        acc = acc + len(u) + (u[0u64] as u64);
    }
    return acc;
}
fn entry(msg: bytes, n: u64) -> bytes {
    let g = grow(msg, n);
    let r = rename(g + b"q", msg);
    let mut out = pick(r, msg, g, n);
    out = out + grow(b"ab", loops(msg, n) % 7u64);
    assert(len(out) == len(out[0u64..len(out)]));
    return out;
}
"#;
        let program = compile_ok(source);
        for msg_len in [1usize, 2, 31, 33, 70] {
            let shape = EntryShape::new()
                .with_bytes_arg("msg", msg_len.div_ceil(32) as u64)
                .with_bytes_result(64);
            let lowered = lower2(&program, "entry", &shape);
            let flags = |name| {
                let f = lowered.function(name).expect("lowered");
                lowered.artifact.funcs()[f.vm_index].fflags
            };
            assert_eq!(flags("pick"), FuncMeta::MARGS | FuncMeta::MRETS);
            assert_eq!(flags("loops"), FuncMeta::MARGS);
            assert_eq!(flags("entry"), 0);
            let message: Vec<u8> = (0..msg_len).map(|i| (i * 13 + 1) as u8).collect();
            for n in [0u64, 1, 2, 5, 9] {
                let args = [
                    Value::Bytes(message.clone()),
                    Value::Int(LangU256::from_u64(n)),
                ];
                run2(&lowered, &program, "entry", &args);
            }
        }
    }

    #[test]
    fn appending_in_a_loop_uses_linear_memory() {
        let source = r#"
fn build(n: u64) -> u64 {
    let mut m = b"";
    for i in 0..n {
        m = m + b"a";
    }
    return len(m);
}
"#;
        let program = compile_ok(source);
        let lowered = lower2(&program, "build", &EntryShape::new());
        let peak = |n: u64| {
            let mut trace = milkybar_vm::TraceRecorder::new(usize::MAX);
            let args = lowered
                .manifest
                .encode_args(&[Value::Int(LangU256::from_u64(n))])
                .expect("encodes");
            lowered
                .artifact
                .execute_observed(lowered.entry, &args, &profile2(), &mut trace)
                .expect("executes");
            trace
                .events
                .iter()
                .filter_map(|e| match *e {
                    milkybar_vm::Event::MemWrite { offset, len, .. } => Some(offset + len),
                    _ => None,
                })
                .max()
                .unwrap_or(0)
        };
        run2(
            &lowered,
            &program,
            "build",
            &[Value::Int(LangU256::from_u64(4000))],
        );
        // Capacity at least doubles on each move, so the heap stays within a small multiple of
        // the value, not the quadratic sum of its lengths.
        assert!(peak(4000) < 4 * 4000 + peak(0) + 64, "peak {}", peak(4000));
    }
}
