mod common;

use common::compile_ok;
use milkybar_lang::ir::Program;
use milkybar_lang::u256::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, InterpOptions, Outcome as LangOutcome, TrapKind as LangTrapKind, Type,
    call_function,
};
use milkybar_lower::{
    ArgLayout, DecodeError, EncodeError, EntryShape, LowerErrorKind, Lowered, ResultLayout,
    TRAP_ARITHMETIC_OVERFLOW, TRAP_ENTRY_BYTES_OVERFLOW, TRAP_INDEX_OUT_OF_BOUNDS, lower_program,
    lower_program_with_shape,
};
use milkybar_vm::u256::U256 as VmU256;
use milkybar_vm::{Outcome as VmOutcome, OutcomeClass, Profile, TrapKind as VmTrapKind};

fn profile() -> Profile {
    Profile::researcher(10_000_000)
}

fn lower_ok(program: &Program, entry: &str, shape: &EntryShape) -> Lowered {
    match lower_program_with_shape(program, entry, &profile(), shape) {
        Ok(lowered) => lowered,
        Err(errors) => panic!("lowering failed: {errors:?}"),
    }
}

fn byte_array(bytes: &[u8]) -> Value {
    Value::Array(
        bytes
            .iter()
            .map(|byte| Value::Int(LangU256::from_u64(u64::from(*byte))))
            .collect(),
    )
}

fn check(lowered: &Lowered, program: &Program, entry: &str, args: &[Value]) {
    let manifest = &lowered.manifest;
    assert_eq!(manifest.symbol, entry);
    assert_eq!(manifest.function_index, lowered.entry);
    assert_eq!(manifest.source_function, lowered.source_entry);
    assert_eq!(manifest.nrets, 0);
    assert_eq!(
        manifest.nargs,
        lowered.artifact.funcs()[lowered.entry].nargs
    );
    assert_eq!(
        manifest.nargs,
        lowered.artifact.funcs()[lowered.source_entry].nargs
    );

    let words = manifest
        .encode_args(args)
        .unwrap_or_else(|error| panic!("encoding failed for {entry}: {error}"));
    assert_eq!(words.len(), manifest.nargs as usize);
    let executed = match lowered.artifact.execute(lowered.entry, &words, &profile()) {
        Ok(outcome) => outcome,
        Err(error) => panic!("host error for {entry}: {error}"),
    };
    let interpreted = call_function(program, entry, args.to_vec(), &InterpOptions::default());

    match (interpreted, executed) {
        (Ok(expected), VmOutcome::Success { output, .. }) => {
            let decoded = manifest
                .decode_result(&output)
                .unwrap_or_else(|error| panic!("result decode failed for {entry}: {error}"));
            assert_eq!(
                decoded, expected,
                "result mismatch for {entry} with {args:?}"
            );
        }
        (
            Err(CallFailure::Exit(LangOutcome::Reject { span, .. })),
            VmOutcome::Revert { output, origin, .. },
        ) => {
            let tag = manifest
                .rejection_tag_from_output(origin, &output)
                .unwrap_or_else(|| {
                    panic!("compiled rejection tag missing for {entry}: {output:?}")
                });
            assert_eq!(tag.span, span, "rejection site mismatch for {entry}");
            assert!(
                manifest
                    .rejection_tags
                    .iter()
                    .any(|candidate| candidate.tag == tag.tag)
            );
        }
        (
            Err(CallFailure::Exit(LangOutcome::Trap { kind, span, .. })),
            VmOutcome::Trap {
                kind: VmTrapKind::User(reason),
                pc,
                ..
            },
        ) => {
            assert!(
                matches!(
                    (kind, reason),
                    (LangTrapKind::IndexOutOfBounds, TRAP_INDEX_OUT_OF_BOUNDS)
                        | (LangTrapKind::ArithmeticOverflow, TRAP_ARITHMETIC_OVERFLOW)
                ),
                "trap kind mismatch for {entry}: {kind:?} vs {reason}"
            );
            assert_eq!(
                lowered.span_at(pc),
                Some(span),
                "trap site mismatch for {entry} with {args:?}"
            );
        }
        (other_interp, other_vm) => {
            panic!("outcome mismatch for {entry}: {other_interp:?} vs {other_vm:?}");
        }
    }
}

#[test]
fn bytes_parameter_and_fixed_byte_result_differential() {
    let source = r"
fn digest32(msg: bytes) -> [u8; 32] {
    let mut out: [u8; 32] = [0u8; 32];
    let n = len(msg);
    for i in 0u64..32u64 {
        if i < n {
            out[i] = msg[i] ^ (i as u8);
        } else {
            out[i] = i as u8;
        }
    }
    return out;
}
";
    let program = compile_ok(source);
    for len in [0usize, 1, 31, 32, 33, 64, 100, 255] {
        let message: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        let words = len.div_ceil(32) as u64;
        let shape = EntryShape::new().with_bytes_arg("msg", words);
        let lowered = lower_ok(&program, "digest32", &shape);
        let expected_nargs = len.div_ceil(32) + 1;
        assert_eq!(
            lowered.manifest.nargs as usize, expected_nargs,
            "nargs must equal ceil(len/32)+1"
        );
        let manifest = &lowered.manifest;
        assert_eq!(
            manifest.args[0].layout,
            ArgLayout::Bytes {
                message_words: words
            }
        );
        assert_eq!(manifest.args[0].first_word, 0);
        assert_eq!(manifest.args[0].words as usize, expected_nargs);
        assert_eq!(
            manifest.result.layout,
            ResultLayout::FixedBytes {
                len: 32,
                packed_words: 1
            }
        );
        assert_eq!(manifest.result.stack_words, 1);

        let arg = Value::Bytes(message);
        let encoded = manifest
            .encode_args(std::slice::from_ref(&arg))
            .expect("encoding");
        assert_eq!(encoded.len(), expected_nargs);
        check(&lowered, &program, "digest32", &[arg]);
        let executed = lowered
            .artifact
            .execute(lowered.entry, &encoded, &profile())
            .expect("host execute");
        match executed {
            VmOutcome::Success { output, .. } => {
                assert_eq!(output.len(), 32, "RETURN(offset, 32) digest bytes");
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}

#[test]
fn bytes_and_fixed_array_arguments_mix_in_parameter_order() {
    let source = r"
fn probe(i: u64, msg: bytes, tail: [u8; 5]) -> u16 {
    let mut acc: u16 = 0u16;
    if i < len(msg) {
        acc = acc + (msg[i] as u16);
    }
    for k in 0u64..5u64 {
        acc = acc * 3u16 + (tail[k] as u16);
    }
    return acc;
}
fn flipped(i: u64, msg: bytes) -> u64 {
    if i < len(msg) {
        return (msg[i] as u64) * 100u64 + len(msg);
    }
    return len(msg);
}
";
    let program = compile_ok(source);
    let tail = [1u8, 0x80, 0xfe, 3, 0x7f];
    for msg in [&b""[..], &b"a"[..], &b"0123456789abcdef"[..]] {
        let shape = EntryShape::new().with_bytes_arg("msg", msg.len().div_ceil(32) as u64);
        let lowered = lower_ok(&program, "probe", &shape);
        let manifest = &lowered.manifest;
        assert_eq!(
            manifest.args[0].layout,
            ArgLayout::Scalar {
                ty: milkybar_lang::Type::U(milkybar_lang::Bits::B64)
            }
        );
        assert_eq!(manifest.args[0].first_word, 0);
        assert_eq!(manifest.args[0].words, 1);
        assert_eq!(
            manifest.args[1].layout,
            ArgLayout::Bytes {
                message_words: msg.len().div_ceil(32) as u64
            }
        );
        assert_eq!(manifest.args[1].first_word, 1);
        assert_eq!(manifest.args[1].words as usize, msg.len().div_ceil(32) + 1);
        assert_eq!(
            manifest.args[2].layout,
            ArgLayout::FixedBytes {
                len: 5,
                packed_words: 1
            }
        );
        assert_eq!(
            manifest.args[2].first_word as usize,
            1 + msg.len().div_ceil(32) + 1
        );
        assert_eq!(manifest.args[2].words, 1);
        assert_eq!(manifest.nargs as usize, 1 + msg.len().div_ceil(32) + 1 + 1);
        for i in [0u64, 1, 2, 15, 16, 100] {
            let args = [
                Value::Int(LangU256::from_u64(i)),
                Value::Bytes(msg.to_vec()),
                byte_array(&tail),
            ];
            check(&lowered, &program, "probe", &args);
        }
    }

    for msg in [&b""[..], &b"xyz"[..], &[0x00u8, 0xff, 0x10][..]] {
        let shape = EntryShape::new().with_bytes_arg("msg", msg.len().div_ceil(32) as u64);
        let lowered = lower_ok(&program, "flipped", &shape);
        for i in [0u64, 1, 2, 3, 9] {
            let args = [
                Value::Int(LangU256::from_u64(i)),
                Value::Bytes(msg.to_vec()),
            ];
            check(&lowered, &program, "flipped", &args);
        }
    }
}

#[test]
fn fixed_byte_arrays_as_parameters_and_results_differential() {
    let source = r"
fn mix(a: [u8; 8], b: [u8; 33]) -> u32 {
    let mut acc: u32 = 0u32;
    for i in 0u64..8u64 {
        acc = acc + (a[i] as u32);
    }
    for i in 0u64..33u64 {
        acc = acc * 3u32 + (b[i] as u32);
    }
    return acc;
}
fn rotate32(a: [u8; 32]) -> [u8; 32] {
    let mut out: [u8; 32] = [0u8; 32];
    for i in 0u64..32u64 {
        out[i] = a[(i + 31u64) % 32u64];
    }
    return out;
}
fn reverse5(a: [u8; 5]) -> [u8; 5] {
    let mut out: [u8; 5] = [0u8; 5];
    for i in 0u64..5u64 {
        out[i] = a[4u64 - i];
    }
    return out;
}
fn empty_result(a: [u8; 0]) -> [u8; 0] {
    let out: [u8; 0] = [0u8; 0];
    return out;
}
";
    let program = compile_ok(source);
    let shape = EntryShape::new();
    let lowered = lower_ok(&program, "mix", &shape);
    let manifest = &lowered.manifest;
    assert_eq!(
        manifest.args[0].layout,
        ArgLayout::FixedBytes {
            len: 8,
            packed_words: 1
        }
    );
    assert_eq!(manifest.args[0].first_word, 0);
    assert_eq!(manifest.args[0].words, 1);
    assert_eq!(
        manifest.args[1].layout,
        ArgLayout::FixedBytes {
            len: 33,
            packed_words: 2
        }
    );
    assert_eq!(manifest.args[1].first_word, 1);
    assert_eq!(manifest.args[1].words, 2);
    assert_eq!(manifest.nargs, 3);
    for seed in [0u8, 1, 0x80, 0xff] {
        let a: Vec<u8> = (0..8usize)
            .map(|i| seed.wrapping_add((i * 13) as u8))
            .collect();
        let b: Vec<u8> = (0..33usize)
            .map(|i| seed.wrapping_mul(3).wrapping_add((i * 5) as u8))
            .collect();
        check(&lowered, &program, "mix", &[byte_array(&a), byte_array(&b)]);
    }

    let lowered = lower_ok(&program, "rotate32", &shape);
    assert_eq!(
        lowered.manifest.result.layout,
        ResultLayout::FixedBytes {
            len: 32,
            packed_words: 1
        }
    );
    for seed in [0u8, 7, 0xfe] {
        let a: Vec<u8> = (0..32usize)
            .map(|i| seed.wrapping_add((i * 11) as u8))
            .collect();
        check(&lowered, &program, "rotate32", &[byte_array(&a)]);
    }

    let lowered = lower_ok(&program, "reverse5", &shape);
    assert_eq!(
        lowered.manifest.result.layout,
        ResultLayout::FixedBytes {
            len: 5,
            packed_words: 1
        }
    );
    check(
        &lowered,
        &program,
        "reverse5",
        &[byte_array(&[10, 20, 30, 40, 50])],
    );

    let lowered = lower_ok(&program, "empty_result", &shape);
    assert_eq!(lowered.manifest.nargs, 0);
    assert_eq!(
        lowered.manifest.result.layout,
        ResultLayout::FixedBytes {
            len: 0,
            packed_words: 0
        }
    );
    check(&lowered, &program, "empty_result", &[byte_array(&[])]);
}

#[test]
fn struct_of_byte_arrays_result_is_flattened_differential() {
    let source = r"
struct RoleOut {
    state: secret [u8; 40],
    outbox: [u8; 3],
}
struct Mixed { ok: bool, b: [u8; 2] }
fn step(state: secret [u8; 40], x: u8) -> RoleOut {
    let mut out = RoleOut { state: state, outbox: [0u8; 3] };
    out.state[0] = state[39];
    out.outbox[2] = x;
    return out;
}
fn flat(state: [u8; 40], x: u8) -> [u8; 43] {
    let mut out = [0u8; 43];
    for i in 0u64..40u64 {
        out[i] = state[i];
    }
    out[0] = state[39];
    out[42] = x;
    return out;
}
fn mixed() -> Mixed {
    return Mixed { ok: true, b: [1u8, 2u8] };
}
";
    let program = compile_ok(source);
    let step = lower_ok(&program, "step", &EntryShape::new());
    let flat = lower_ok(&program, "flat", &EntryShape::new());
    let result = &step.manifest.result;
    assert_eq!(
        result.layout,
        ResultLayout::ByteStruct {
            name: "RoleOut".to_string(),
            fields: vec![("state".to_string(), 40), ("outbox".to_string(), 3)],
            len: 43,
            packed_words: 2,
        }
    );
    assert_eq!(result.stack_words, 2);
    assert_eq!(result.wire_type(), flat.manifest.result.ty);
    assert_eq!(step.manifest.args, flat.manifest.args);

    for seed in [0u8, 1, 0x80, 0xff] {
        let state: Vec<u8> = (0..40usize)
            .map(|i| seed.wrapping_add((i * 7) as u8))
            .collect();
        let args = [byte_array(&state), Value::Int(LangU256::from_u64(9))];
        check(&step, &program, "step", &args);
        let words = step.manifest.encode_args(&args).expect("encode");
        let output =
            |lowered: &Lowered| match lowered.artifact.execute(lowered.entry, &words, &profile()) {
                Ok(VmOutcome::Success { output, .. }) => output,
                other => panic!("expected success, got {other:?}"),
            };
        assert_eq!(output(&step), output(&flat));
    }
    assert_eq!(
        step.manifest.decode_result(&[0; 42]),
        Err(DecodeError::OutputLength {
            expected: 43,
            found: 42
        })
    );

    let errors = lower_program(&program, "mixed", &profile()).expect_err("mixed result");
    assert!(errors.iter().any(|error| matches!(
        &error.kind,
        LowerErrorKind::UnsupportedType {
            what: "return type",
            ty: Type::Struct(_)
        }
    )));
}

#[test]
fn bytes_results_and_literals_differential() {
    let source = r#"
fn echo(a: bytes) -> bytes { return a; }
fn choose(a: bytes, b: bytes, flag: bool) -> bytes {
    if flag {
        return a;
    }
    return b;
}
fn literal() -> bytes { return b"\x00\x01\xffabc"; }
fn empty_literal() -> bytes { return b""; }
"#;
    let program = compile_ok(source);

    for len in [0usize, 1, 32, 33, 100] {
        let words = len.div_ceil(32) as u64;
        let shape = EntryShape::new()
            .with_bytes_arg("a", words)
            .with_bytes_result(words);
        let lowered = lower_ok(&program, "echo", &shape);
        assert_eq!(
            lowered.manifest.result.layout,
            ResultLayout::Bytes {
                capacity_words: words
            }
        );
        assert_eq!(lowered.manifest.result.stack_words as u64, words + 1);
        let msg: Vec<u8> = (0..len).map(|i| (i * 5 + 1) as u8).collect();
        check(&lowered, &program, "echo", &[Value::Bytes(msg)]);
    }

    let shape = EntryShape::new()
        .with_bytes_arg("a", 1)
        .with_bytes_arg("b", 3)
        .with_bytes_result(3);
    let lowered = lower_ok(&program, "choose", &shape);
    let a = Value::Bytes(b"short".to_vec());
    let b = Value::Bytes((0..70u8).collect::<Vec<_>>());
    check(
        &lowered,
        &program,
        "choose",
        &[a.clone(), b.clone(), Value::Bool(true)],
    );
    check(&lowered, &program, "choose", &[a, b, Value::Bool(false)]);

    let lowered = lower_ok(&program, "literal", &EntryShape::new().with_bytes_result(1));
    assert_eq!(
        lowered.manifest.result.layout,
        ResultLayout::Bytes { capacity_words: 1 }
    );
    check(&lowered, &program, "literal", &[]);

    let lowered = lower_ok(
        &program,
        "empty_literal",
        &EntryShape::new().with_bytes_result(0),
    );
    check(&lowered, &program, "empty_literal", &[]);
}

#[test]
fn bytes_result_over_capacity_traps_and_does_not_truncate() {
    let source = "fn echo(a: bytes) -> bytes { return a; }";
    let program = compile_ok(source);
    let shape = EntryShape::new()
        .with_bytes_arg("a", 1)
        .with_bytes_result(0);
    let lowered = lower_ok(&program, "echo", &shape);
    let args = [Value::Bytes(b"nonempty".to_vec())];
    let words = lowered.manifest.encode_args(&args).expect("encoding");
    let executed = lowered
        .artifact
        .execute(lowered.entry, &words, &profile())
        .expect("host execute");
    assert_eq!(executed.class(), OutcomeClass::Unknown);
    match executed {
        VmOutcome::Trap {
            kind: VmTrapKind::User(reason),
            ..
        } => assert_eq!(reason, TRAP_ENTRY_BYTES_OVERFLOW),
        other => panic!("expected a sticky capacity trap, got {other:?}"),
    }
}

#[test]
fn bytes_index_bounds_traps_map_to_source_site() {
    let source = r"
fn at(msg: bytes, i: u64) -> u8 { return msg[i]; }
fn at_prefixed(i: u64, msg: bytes) -> u8 { return msg[i]; }
";
    let program = compile_ok(source);
    let shape = EntryShape::new().with_bytes_arg("msg", 1);
    let msg = Value::Bytes(b"hello".to_vec());
    for entry in ["at", "at_prefixed"] {
        let lowered = lower_ok(&program, entry, &shape);
        for i in [0u64, 1, 4] {
            let args = if entry == "at" {
                vec![msg.clone(), Value::Int(LangU256::from_u64(i))]
            } else {
                vec![Value::Int(LangU256::from_u64(i)), msg.clone()]
            };
            check(&lowered, &program, entry, &args);
        }
        for i in [5u64, 6, 64, u64::MAX] {
            let args = if entry == "at" {
                vec![msg.clone(), Value::Int(LangU256::from_u64(i))]
            } else {
                vec![Value::Int(LangU256::from_u64(i)), msg.clone()]
            };
            check(&lowered, &program, entry, &args);
        }
    }
}

#[test]
fn bytes_literals_support_len_and_index_differential() {
    let source = r#"
fn lit_len() -> u64 { return len(b"hello"); }
fn lit_at(i: u64) -> u8 { return b"hello"[i]; }
fn lit_mix(i: u64) -> u64 {
    if i < len(b"abcd") {
        return (b"abcd"[i] as u64) * 3u64;
    }
    return len(b"abcd");
}
"#;
    let typed = r#"
fn lit_len() -> u64 { let s: bytes = b"hello"; return len(s); }
fn lit_at(i: u64) -> u8 { let s: bytes = b"hello"; return s[i]; }
fn lit_mix(i: u64) -> u64 {
    let s: bytes = b"abcd";
    if i < len(s) {
        return (s[i] as u64) * 3u64;
    }
    return len(s);
}
"#;
    let legacy = milkybar_lang::compile(source).unwrap_or_else(|d| panic!("{d:?}"));
    for program in [legacy, compile_ok(typed)] {
        let shape = EntryShape::new();
        let lowered = lower_ok(&program, "lit_len", &shape);
        check(&lowered, &program, "lit_len", &[]);

        let lowered = lower_ok(&program, "lit_mix", &shape);
        for i in [0u64, 1, 3, 4, 9] {
            check(
                &lowered,
                &program,
                "lit_mix",
                &[Value::Int(LangU256::from_u64(i))],
            );
        }

        let lowered = lower_ok(&program, "lit_at", &shape);
        for i in [0u64, 4, 5, 6, u64::MAX] {
            check(
                &lowered,
                &program,
                "lit_at",
                &[Value::Int(LangU256::from_u64(i))],
            );
        }
    }
}

#[test]
fn manifest_reports_entry_layout_and_rejection_tags() {
    let source = r"
fn check(msg: bytes, i: u64) -> u8 {
    assert(len(msg) != 3u64);
    assert(i != 7u64);
    return msg[i];
}
";
    let program = compile_ok(source);
    let shape = EntryShape::new().with_bytes_arg("msg", 1);
    let lowered = lower_ok(&program, "check", &shape);
    let manifest = &lowered.manifest;
    assert_eq!(manifest.symbol, "check");
    assert_eq!(manifest.function_index, lowered.entry);
    assert_eq!(manifest.source_function, lowered.source_entry);
    assert_eq!(manifest.nargs, 3);
    assert_eq!(manifest.nrets, 0);
    assert_eq!(manifest.artifact_hash, lowered.artifact.artifact_hash());
    assert_eq!(manifest.rejection_tags, lowered.rejection_tags);
    assert_eq!(manifest.rejection_tags.len(), 2);
    assert_eq!(manifest.args.len(), 2);
    assert_eq!(
        manifest.args[0].layout,
        ArgLayout::Bytes { message_words: 1 }
    );
    assert_eq!(
        manifest.result.layout,
        ResultLayout::Scalar {
            ty: milkybar_lang::Type::U(milkybar_lang::Bits::B8)
        }
    );

    let again = lower_ok(&program, "check", &shape);
    assert_eq!(lowered.manifest, again.manifest);
    assert_eq!(lowered.bytes, again.bytes);

    check(
        &lowered,
        &program,
        "check",
        &[
            Value::Bytes(b"abc".to_vec()),
            Value::Int(LangU256::from_u64(0)),
        ],
    );
    check(
        &lowered,
        &program,
        "check",
        &[
            Value::Bytes(b"abcde".to_vec()),
            Value::Int(LangU256::from_u64(7)),
        ],
    );
    check(
        &lowered,
        &program,
        "check",
        &[
            Value::Bytes(b"abcde".to_vec()),
            Value::Int(LangU256::from_u64(2)),
        ],
    );

    let args = [
        Value::Bytes(b"abc".to_vec()),
        Value::Int(LangU256::from_u64(0)),
    ];
    let words = manifest.encode_args(&args).expect("encoding");
    match lowered
        .artifact
        .execute(lowered.entry, &words, &profile())
        .expect("host execute")
    {
        VmOutcome::Revert { output, origin, .. } => {
            let tag = manifest
                .rejection_tag_from_output(origin, &output)
                .expect("manifest resolves the rejection tag");
            let source_span = program
                .function("check")
                .expect("source function")
                .body
                .stmts
                .iter()
                .find_map(|stmt| match stmt {
                    milkybar_lang::ir::Stmt::Assert { span, .. } => Some(*span),
                    _ => None,
                })
                .expect("first assert span");
            assert_eq!(tag.span, source_span);
            assert_eq!(tag.function, "check");
        }
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[test]
fn manifest_encode_and_decode_reject_untyped_or_misshapen_values() {
    let source = r"
fn gate(a: u8, b: bytes, c: [u8; 4]) -> [u8; 3] {
    let mut out: [u8; 3] = [0u8; 3];
    out[0] = a;
    out[1] = b[0];
    out[2] = c[0];
    return out;
}
";
    let program = compile_ok(source);
    let shape = EntryShape::new().with_bytes_arg("b", 1);
    let lowered = lower_ok(&program, "gate", &shape);
    let manifest = &lowered.manifest;
    assert_eq!(manifest.nargs, 4);
    assert_eq!(manifest.args[0].first_word, 0);
    assert_eq!(manifest.args[1].first_word, 1);
    assert_eq!(manifest.args[1].words, 2);
    assert_eq!(manifest.args[2].first_word, 3);
    assert_eq!(manifest.args[2].words, 1);
    assert_eq!(manifest.source_function, lowered.source_entry);
    assert_eq!(lowered.artifact.funcs()[lowered.source_entry].nargs, 4);
    assert_eq!(lowered.artifact.funcs()[lowered.source_entry].nrets, 1);
    assert_eq!(lowered.artifact.funcs()[lowered.entry].nargs, 4);
    assert_eq!(lowered.artifact.funcs()[lowered.entry].nrets, 0);

    let good = [
        Value::Int(LangU256::from_u64(200)),
        Value::Bytes(b"z".to_vec()),
        byte_array(&[1, 2, 3, 4]),
    ];
    let words = manifest.encode_args(&good).expect("encoding");
    assert_eq!(words.len(), 4);
    assert_eq!(words[0], VmU256::from_u64(200));
    assert_eq!(
        words[1],
        VmU256::from_be_slice(&{
            let mut buf = [0u8; 32];
            buf[0] = b'z';
            buf
        })
    );
    assert_eq!(words[2], VmU256::from_u64(1));
    assert_eq!(
        words[3],
        VmU256::from_be_slice(&{
            let mut buf = [0u8; 32];
            buf[..4].copy_from_slice(&[1, 2, 3, 4]);
            buf
        })
    );
    check(&lowered, &program, "gate", &good);

    assert_eq!(
        manifest.encode_args(&[]),
        Err(EncodeError::Arity {
            expected: 3,
            found: 0
        })
    );
    assert_eq!(
        manifest.encode_args(&[
            Value::Int(LangU256::from_u64(300)),
            Value::Bytes(b"z".to_vec()),
            byte_array(&[1, 2, 3, 4]),
        ]),
        Err(EncodeError::OutOfRange {
            index: 0,
            name: "a".to_string(),
            ty: milkybar_lang::Type::U(milkybar_lang::Bits::B8),
        })
    );
    assert_eq!(
        manifest.encode_args(&[
            Value::Bool(true),
            Value::Bytes(b"z".to_vec()),
            byte_array(&[1, 2, 3, 4]),
        ]),
        Err(EncodeError::ArgumentType {
            index: 0,
            name: "a".to_string(),
            expected: milkybar_lang::Type::U(milkybar_lang::Bits::B8),
            found: "bool",
        })
    );
    match manifest.encode_args(&[
        Value::Int(LangU256::from_u64(1)),
        Value::Bytes(vec![0u8; 33]),
        byte_array(&[1, 2, 3, 4]),
    ]) {
        Err(EncodeError::BytesWordCount {
            index: 1,
            expected_words: 1,
            got_words: 2,
            ..
        }) => {}
        other => panic!("expected BytesWordCount, got {other:?}"),
    }
    match manifest.encode_args(&[
        Value::Int(LangU256::from_u64(1)),
        Value::Bytes(b"z".to_vec()),
        byte_array(&[1, 2, 3]),
    ]) {
        Err(EncodeError::ArrayLength {
            index: 2,
            expected: 4,
            found: 3,
            ..
        }) => {}
        other => panic!("expected ArrayLength, got {other:?}"),
    }

    assert_eq!(
        manifest.decode_result(&[1, 2]),
        Err(DecodeError::OutputLength {
            expected: 3,
            found: 2
        })
    );
}

#[test]
fn lowering_rejects_missing_shape_and_internal_aggregates_with_spans() {
    let source = r"
struct B { n: u64, data: bytes }
fn callee(a: B) -> B {
    return a;
}
fn entry(msg: bytes) -> u64 {
    let a = B { n: 1u64, data: msg };
    let b = callee(a);
    return len(msg) + 0u64;
}
";
    let program = compile_ok(source);
    let errors = match lower_program(&program, "entry", &profile()) {
        Ok(lowered) => panic!("expected a rejection, got {lowered:?}"),
        Err(errors) => errors,
    };
    assert!(errors.iter().any(|error| matches!(
        &error.kind,
        LowerErrorKind::MissingEntryCapacity(what) if what.contains("msg")
    )));
    assert!(errors.iter().any(|error| matches!(
        &error.kind,
        LowerErrorKind::UnsupportedType {
            what: "parameter type",
            ty: Type::Struct(_)
        }
    )));
    assert!(errors.iter().any(|error| matches!(
        &error.kind,
        LowerErrorKind::UnsupportedType {
            what: "return type",
            ty: Type::Struct(_)
        }
    )));
    for error in &errors {
        assert!(
            error.span.end > error.span.start,
            "errors carry a span: {error:?}"
        );
        assert!(
            error.span.end <= source.len(),
            "span must be within the source: {error:?}"
        );
    }

    let errors = match lower_program(&program, "entry", &profile()) {
        Ok(_) => panic!("expected a rejection"),
        Err(errors) => errors,
    };
    assert!(
        errors
            .iter()
            .any(|error| matches!(error.kind, LowerErrorKind::MissingEntryCapacity(_)))
    );

    let bad_shape = EntryShape::new()
        .with_bytes_arg("msg", 1)
        .with_bytes_arg("typo", 2)
        .with_bytes_result(1);
    let errors = match lower_program_with_shape(&program, "entry", &profile(), &bad_shape) {
        Ok(_) => panic!("expected a rejection"),
        Err(errors) => errors,
    };
    assert!(errors.iter().any(|error| matches!(
        &error.kind,
        LowerErrorKind::InvalidEntryShape(message) if message.contains("typo")
    )));
    assert!(errors.iter().any(|error| matches!(
        &error.kind,
        LowerErrorKind::InvalidEntryShape(message) if message.contains("bytes_result_words")
    )));

    let shape = EntryShape::new().with_bytes_arg("msg", 1);
    let errors = match lower_program_with_shape(&program, "entry", &profile(), &shape) {
        Ok(_) => panic!("expected internal aggregate rejections"),
        Err(errors) => errors,
    };
    let callee = program.function("callee").expect("callee");
    assert!(errors.iter().any(|error| {
        error.span == callee.span
            && matches!(
                &error.kind,
                LowerErrorKind::UnsupportedType {
                    what: "parameter type",
                    ..
                }
            )
    }));
    assert!(errors.iter().any(|error| {
        error.span == callee.span
            && matches!(
                &error.kind,
                LowerErrorKind::UnsupportedType {
                    what: "return type",
                    ..
                }
            )
    }));
}

#[test]
fn entry_fixed_byte_arrays_over_65535_elements_use_packed_words() {
    let source = "fn f(a: [u8; 70000]) -> u8 { return a[0]; }";
    let program = compile_ok(source);
    let lowered = lower_ok(&program, "f", &EntryShape::new());
    assert_eq!(lowered.manifest.nargs, 2188);
    assert_eq!(
        lowered.manifest.args[0].layout,
        ArgLayout::FixedBytes {
            len: 70000,
            packed_words: 2188,
        }
    );
    let source_fn = lowered.function("f").expect("source entry");
    assert_eq!((source_fn.nargs, source_fn.nrets), (2188, 1));
    assert_eq!(
        lowered.manifest.result.layout,
        ResultLayout::Scalar {
            ty: Type::U(milkybar_lang::Bits::B8)
        }
    );
}

#[test]
fn entry_fixed_byte_array_over_packed_word_limit_is_rejected() {
    let max_len = u64::from(u16::MAX) * 32;
    let source = format!("fn f(a: [u8; {}]) -> u8 {{ return a[0]; }}", max_len + 1);
    let program = compile_ok(&source);
    let errors = match lower_program(&program, "f", &profile()) {
        Ok(lowered) => panic!("expected rejection, got {lowered:?}"),
        Err(errors) => errors,
    };
    assert!(errors.iter().any(|error| matches!(
        error.kind,
        LowerErrorKind::EntryWordsTooLarge { what: "parameter", words }
            if words == u64::from(u16::MAX) + 1
    )));
}

#[test]
fn a_named_length_has_the_entry_abi_of_its_literal() {
    let source = r"
struct Out { head: [u8; N], tail: [u8; N * 2] }
const N: u64 = 33;
fn split(a: [u8; N], b: [u8; N * 2]) -> Out {
    return Out { head: a, tail: b };
}
";
    let literal = source.replace("; N]", "; 33]").replace("; N * 2]", "; 66]");
    let shape = EntryShape::new();
    let program = compile_ok(source);
    let named = lower_ok(&program, "split", &shape);
    let twin = lower_ok(&compile_ok(&literal), "split", &shape);
    assert_eq!(named.bytes, twin.bytes);
    assert_eq!(named.manifest.args, twin.manifest.args);
    assert_eq!(named.manifest.result, twin.manifest.result);
    let bytes: Vec<u8> = (0..99).collect();
    check(
        &named,
        &program,
        "split",
        &[byte_array(&bytes[..33]), byte_array(&bytes[33..])],
    );
}
