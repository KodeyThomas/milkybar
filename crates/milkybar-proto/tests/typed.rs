mod common;

use common::session::{
    End, Script, blocked_or_rejected, drive, engines, load, on_both, program, replayed, text,
};
use milkybar_lang::integer::Integer;
use milkybar_lang::wide::WideInt;
use milkybar_lang::{Bits, IntType, InterpOptions, Span, TrapKind, U256, codes};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::Abort;
use milkybar_proto::encoding::{Defect, Encoding};
use milkybar_proto::manifest::direct_to_json;
use milkybar_proto::plan::{Plan, Repr, compile};
use milkybar_vm::Profile;

const WIDTHS: [Bits; 6] = [
    Bits::B8,
    Bits::B16,
    Bits::B32,
    Bits::B64,
    Bits::B128,
    Bits::B256,
];

fn test_ends(source: &str) -> Vec<(Option<TrapKind>, &str)> {
    let report = run_tests_differential(
        &program(source).checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    (report.tests.iter())
        .map(|test| {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
            match &test.interpreter {
                Some(InterpTestOutcome::Ok { .. }) => (None, ""),
                Some(InterpTestOutcome::Reject { span, .. }) => (None, text(source, *span)),
                Some(InterpTestOutcome::Trap { kind, span, .. }) => {
                    (Some(*kind), text(source, *span))
                }
                other => panic!("{}: {other:?}", test.name),
            }
        })
        .collect()
}

fn big_endian(value: U256, bits: Bits) -> Vec<u8> {
    let bytes = value.limbs.iter().rev().flat_map(|l| l.to_be_bytes());
    bytes.skip(32 - bits.width() as usize / 8).collect()
}

fn counting(bits: Bits) -> U256 {
    (1..=u64::from(bits.width() / 8)).fold(U256::ZERO, |v, byte| {
        v.wrapping_shl(8).or_bits(U256::from_u64(byte))
    })
}

#[test]
fn every_integer_width_is_big_endian_in_messages_and_kept_in_state() {
    for bits in WIDTHS {
        let x = counting(bits);
        let doubled = x.wrapping_add(x).truncate(bits.width());
        let source = format!(
            "fn double(x: {bits}) -> {bits} {{ return x *% 2; }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let on = true; let x = {x}{bits}; let max = ~0{bits}; }}
                 A -> B: x; A -> B: on; A -> B: max; B {{ let y = double(x); }} B -> A: y; }}
               step t {{ A {{ let z = y; }} }}
               verify A {{ assert z == x *% 2 && x / z == 0; }}
               verify B {{ assert x == {x}{bits}; assert max == ~0; assert on && y > 0; }} }}",
            x = x.to_hex()
        );
        let run = on_both(&program(&source), &[]);
        assert_eq!(run.session().accepted, [true, true], "{source}");
        assert_eq!(run.sent(0), big_endian(x, bits), "{source}");
        assert_eq!(run.sent(1), [1]);
        assert_eq!(run.sent(2), vec![0xff; bits.width() as usize / 8]);
        assert_eq!(run.sent(3), big_endian(doubled, bits));
    }
}

#[test]
fn an_integer_message_of_another_length_is_malformed() {
    for bits in WIDTHS {
        let source = format!(
            "protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = 1{bits}; let y = 2{bits}; }} A -> B: x; A -> B: y; }}
               verify B {{ assert x < y; }} }}"
        );
        let program = program(&source);
        let len = bits.width() as usize / 8;
        for wrong in [0, len - 1, len + 1, 2 * len] {
            let run = on_both(&program, &[(1, &vec![0; wrong])]);
            let session = run.session();
            let Some(Abort::Rejected(site)) = &session.aborted[1] else {
                panic!("{bits} with {wrong} bytes: {session:?}");
            };
            assert_eq!(site.kind, AssertKind::Decode(1));
            assert_eq!(site.span.start, source.find("y; }\n").unwrap());
            assert_eq!(session.states[1], None);
            assert_eq!(session.accepted, [false, false]);
            assert_eq!(session.states[0].as_ref().map(Vec::len), Some(2 * len));
        }
        let max = vec![0xff; len];
        let run = on_both(&program, &[(0, &max)]);
        assert_eq!(run.session().accepted, [false, false]);
        assert_eq!(run.session().states[1].as_ref().unwrap()[..len], max);
    }
}

#[test]
fn a_failed_operation_traps_at_its_own_site() {
    for bits in WIDTHS {
        let len = bits.width() as usize / 8;
        let max: &[u8] = &vec![0xff; len];
        let zero: &[u8] = &vec![0; len];
        let mut cases = vec![
            ("x + 1", max, TrapKind::ArithmeticOverflow),
            ("x * 2", max, TrapKind::ArithmeticOverflow),
            ("x - 1", zero, TrapKind::ArithmeticOverflow),
            ("7 / x", zero, TrapKind::DivisionByZero),
            ("7 % x", zero, TrapKind::DivisionByZero),
        ];
        if bits != Bits::B8 {
            cases.push(("x as u8", max, TrapKind::ArithmeticOverflow));
        }
        for (operation, delivered, kind) in cases {
            let source = format!(
                "fn fails(x: {bits}) -> bool {{ return ({operation}) == 0; }}
                 protocol P {{ role A {{}} role B {{}}
                   step s {{ A {{ let x = 1{bits}; }} A -> B: x; B {{ let first = x; }} }}
                   step t {{ BODY }} verify B {{ assert first == x; }} }}"
            );
            for body in [
                "B { let ok = fails(x); }".to_string(),
                format!("B {{ let y = {operation}; }}"),
            ] {
                let source = source.replace("BODY", &body);
                let program = program(&source);
                let run = on_both(&program, &[(0, delivered)]);
                let End::Trapped {
                    symbol,
                    kind: k,
                    span,
                } = &run.end
                else {
                    panic!("{source}: {run:?}");
                };
                assert_eq!((symbol.as_str(), *k), ("B_step_t_0", kind), "{source}");
                assert!(
                    text(&source, *span).contains(operation),
                    "{source}: {span:?}"
                );
                let in_function = span.start < source.find("protocol").unwrap();
                assert_eq!(in_function, body.contains("fails"), "{source}");
                let results: Vec<_> = (run.entries.iter())
                    .map(|e| &e.2.as_ref().unwrap()[..2 * len])
                    .collect();
                let mut sent = vec![0; len];
                sent[len - 1] = 1;
                assert_eq!(results, [sent.repeat(2), delivered.repeat(2)], "{source}");
            }
        }
        let source = format!(
            "protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = 1{bits}; }} A -> B: x; B {{ let y = x +% 1; }} }}
               verify B {{ assert y == 0; }} }}"
        );
        let run = on_both(&program(&source), &[(0, max)]);
        assert_eq!(run.session().accepted, [false, true], "{source}");
    }
}

const TAGGED: &str = "fn tagged(tag: bytes, x: [u8; 2]) -> bytes {
    let mut out = tag + b\"\\x00\\x00\";
    for i in 0u64..2 { out[len(tag) + i] = x[i]; }
    return out;
}
";

#[test]
fn a_role_computes_with_buffers_inside_an_entry() {
    let source = format!(
        "{TAGGED}const NAME: bytes = b\"name\";
        protocol P {{ role A {{ public x: [u8; 2] = b\"\\x07\\x09\"; }} role B {{}}
            step s {{
                A {{
                    let size = len(tagged(b\"tag\", x));
                    let last = tagged(b\"\", x)[1];
                    let same = tagged(b\"t\", x)[0..2] == b\"t\\x07\";
                    let mut sum = NAME[0] ^ NAME[0..1][0];
                    {{
                        let mut b: bytes = b\"ab\" + tagged(b\"c\", x);
                        b[1] = last;
                        b[len(b) - 1] = 1;
                        for i in 0..len(b) {{ sum = sum ^ b[i]; }}
                        b = b[1..2];
                        assert b == b\"\\x09\";
                    }}
                }}
                A -> B: size; A -> B: last; A -> B: same; A -> B: sum;
            }}
            verify A {{ assert same; }}
            verify B {{ assert size == 5 && last == 9 && same && sum == (97 ^ 9 ^ 99 ^ 7 ^ 1); }}
        }}"
    );
    let run = on_both(&program(&source), &[]);
    assert_eq!(run.session().accepted, [true, true]);
}

#[test]
fn a_buffer_access_out_of_bounds_traps_at_its_own_site() {
    for (body, kind, site) in [
        (
            "let y = tagged(b\"t\", x)[3];",
            TrapKind::IndexOutOfBounds,
            "tagged(b\"t\", x)[3]",
        ),
        (
            "let y = len(tagged(b\"t\", x)[2..4]);",
            TrapKind::SliceOutOfBounds,
            "tagged(b\"t\", x)[2..4]",
        ),
        (
            "{ let mut b: bytes = b\"\"; b[0] = 1; }",
            TrapKind::IndexOutOfBounds,
            "0",
        ),
    ] {
        let source = format!(
            "{TAGGED}protocol P {{ role A {{ public x: [u8; 2] = [1, 2]; }} role B {{}}
                step s {{ A {{ let on = true; {body} }} A -> B: on; }} }}"
        );
        let run = on_both(&program(&source), &[]);
        let End::Trapped { kind: k, span, .. } = &run.end else {
            panic!("{body}: {run:?}");
        };
        assert_eq!(*k, kind, "{body}");
        assert!(text(&source, *span).starts_with(site), "{body}: {span:?}");
    }
}

#[test]
fn c98_buffers_agree_on_the_interpreter_and_the_vm() {
    let cases = [
        ("assert framed == b\"\\x07AB\" && framed[1..3] == body;", ""),
        (
            "assert len(framed) == 3 && fixed(b\"wxyz\") == b\"wxyz\";",
            "",
        ),
        (
            "assert framed[3..3] == b\"\" && len(framed[1..1]) == 0;",
            "",
        ),
        (
            "let mut copy = framed; let part = copy[1..3]; copy[1] = 0;
             assert framed == b\"\\x07AB\" && part == b\"AB\" && copy == b\"\\x07\\x00B\";",
            "",
        ),
        ("assert framed[0u8] == 7 && framed[2u256] == 66;", ""),
        (
            "assert NAME + framed[1..2] == b\"nameA\" && NAME != body;",
            "",
        ),
        (
            "assert fixed(b\"xyz\") == b\"wxyz\";",
            "assert len(b) == 4u64",
        ),
        ("assert framed[1..4] == body;", "framed[1..4]"),
        ("assert framed[2..1] == body;", "framed[2..1]"),
        (
            "assert framed[(1u256 << 64)..(1u256 << 64)] == body;",
            "framed[(1u256 << 64)..(1u256 << 64)]",
        ),
        ("assert framed[3] == 0;", "framed[3]"),
        ("assert framed[1u256 << 64] == 7;", "framed[1u256 << 64]"),
        (
            "let mut m = framed; m[1u256 << 64] = 1; assert true;",
            "1u256 << 64",
        ),
        (
            "let z = 0u8; let mut m = framed; m[3] = 1u8 / z; assert true;",
            "1u8 / z",
        ),
        (
            "let z = 0u64; let mut m = framed; m[1u64 / z] = m[3]; assert true;",
            "m[3]",
        ),
        (
            "let z = 0u64; assert framed[9..1u64 / z] == body;",
            "1u64 / z",
        ),
    ];
    let mut source = "const NAME: bytes = b\"name\";
        fn frame(tag: u8, body: bytes) -> bytes {
            let head: bytes = b\"\\x00\"; let mut out = head + body; out[0] = tag; return out;
        }
        fn fixed(b: bytes) -> [u8; 4] {
            assert len(b) == 4u64;
            let mut out = [0u8; 4];
            for i in 0u64..4u64 { out[i] = b[i]; }
            return out;
        }"
    .to_string();
    for (body, _) in cases {
        source += &format!(
            "test \"t\" {{ let body: bytes = b\"AB\"; let framed = frame(7u8, body); {body} }}\n"
        );
    }
    let ends = test_ends(&source);
    assert_eq!(ends.len(), cases.len());
    for ((_, end), (body, expected)) in ends.into_iter().zip(cases) {
        assert_eq!(end, expected, "{body}");
    }
}

#[test]
fn integer_tests_agree_on_the_interpreter_and_the_vm() {
    let source = "fn quotient_or_zero(n: u64, d: u64) -> u64 { return n / d; }
        test \"precedence\" { assert 2u8 + 3u8 * 4u8 == 14; }
        test \"skips\" { let d = 0u64; assert d == 0 || quotient_or_zero(8, d) == 0; }
        test \"rejects\" { let x = 0xffu8; assert x > 1; assert x as u16 + 1 == 255; }
        test \"traps\" { assert quotient_or_zero(8, 0) == 0; }";
    let expected = [
        (None, ""),
        (None, ""),
        (None, "assert x as u16 + 1 == 255"),
        (Some(TrapKind::DivisionByZero), "n / d"),
    ];
    assert_eq!(test_ends(source), expected);
}

#[test]
fn c12_a_constant_overflow_is_an_error_and_a_wrapping_one_is_zero() {
    let checked = "const SUM: u8 = 255u8 + 1u8;";
    let errors = load(checked).unwrap_err().diagnostics;
    let [error] = errors.as_slice() else {
        panic!("{errors:?}");
    };
    assert_eq!(error.code, codes::CONST_OVERFLOW);
    assert_eq!(text(checked, error.span), "255u8 + 1u8");
    let wrapping = "const SUM: u8 = 255u8 +% 1u8; test \"t\" { assert SUM == 0; }";
    assert_eq!(test_ends(wrapping), [(None, "")]);
}

#[test]
fn c27_a_field_wraps_on_the_interpreter_and_the_vm() {
    let source = "field F = 17u256;
        fn advance(x: F) -> F { return x + 3; }
        test \"field wrap\" { let before: F = 16; assert(advance(before) == 2); }";
    assert_eq!(test_ends(source), [(None, "")]);
}

#[test]
fn c95_c96_built_in_results_agree_on_the_interpreter_and_the_vm() {
    let source = "test \"built-in results\" {
            let sum = checked_add(255u8, 1);
            assert(!sum.ok && sum.v == 0);
            assert(checked_sub(0u16, 1).v == 65535);
            assert(saturating_add(250u8, 10) == 255);
            assert(saturating_sub(3u8, 10) == 0);
            assert(select(false, 7u8, 9) == 9);
            assert(len([1u8, 2, 3]) == 3);
        }
        test \"a local\" { let select = 1u64; assert select(true, 1u64, select) == 1; }
        test \"both arguments\" { let z = 0u64; assert select(true, 1u64, 1u64 / z) == 1; }";
    let trap = (Some(TrapKind::DivisionByZero), "1u64 / z");
    assert_eq!(test_ends(source), [(None, ""), (None, ""), trap]);
}

#[test]
fn c97_field_functions_agree_on_the_interpreter_and_the_vm() {
    let source = "field F = 17u256;
        field Q = 3329u256;
        test \"roots\" {
            let square: F = 2; let other: F = 3;
            let root = sqrt(square); let none = sqrt(other);
            assert root.ok && root.v == 6 && !none.ok && none.v == 0;
        }
        test \"zero\" {
            let zero: F = 0; let none = try_inv(zero); let large = F::from_u256(17u256);
            assert !none.ok && none.v == 0 && !large.ok && large.v == 0;
        }
        test \"bytes\" {
            let x: Q = 258;
            assert to_be_bytes(x) == [1, 2] && to_le_bytes(x) == [2, 1];
        }
        test \"no inverse\" { let zero: F = 0; assert inv(zero) == 0; }";
    let trap = (Some(TrapKind::DivisionByZero), "inv(zero)");
    assert_eq!(
        test_ends(source),
        [(None, ""), (None, ""), (None, ""), trap]
    );
}

#[test]
fn malformed_integer_plans_fail_validation() {
    use milkybar_lang::Type;
    use milkybar_lang::ir::{Expr, Stmt};
    use milkybar_proto::plan::Repr;

    let program = program(
        "protocol P { role A {} role B {} step s { A { let x = 1u8; let y = x + 2; } A -> B: y; } }",
    );
    let plan = program.plan().unwrap();
    let check = |plan: &Plan| plan.validate("typed.mb", program.checked());
    assert!(check(plan).is_ok());
    fn value(plan: &mut Plan, id: usize) -> &mut Expr {
        match &mut plan.sequence.computations[id] {
            Stmt::Let { value, .. } => value,
            other => panic!("{other:?}"),
        }
    }
    type Break = fn(&mut Plan);
    let cases: [(&str, Break); 5] = [
        ("changes type in transit", |p| {
            p.reprs[2] = Repr::Uint(Bits::B16)
        }),
        ("changes type", |p| {
            p.types[0] = milkybar_proto::Ty::Bytes(2)
        }),
        ("not well typed", |p| {
            if let Expr::Int { value, .. } = value(p, 0) {
                *value = U256::from_u64(256);
            }
        }),
        ("not well typed", |p| {
            if let Expr::Binary { rhs, .. } = value(p, 1)
                && let Expr::Int { ty, .. } = &mut **rhs
            {
                *ty = Type::U(Bits::B16);
            }
        }),
        ("not well typed", |p| {
            if let Expr::Binary { ty, .. } = value(p, 1) {
                *ty = Type::Bool;
            }
        }),
    ];
    for (reason, corrupt) in cases {
        let mut broken = plan.clone();
        corrupt(&mut broken);
        let error = check(&broken).expect_err(reason);
        assert_eq!(error.code, codes::UNSUPPORTED);
        assert!(error.message.contains(reason), "{reason}: {error:?}");
    }
}

const RECEIPT: &str = "struct Receipt { number: u16, paid: bool }
    protocol P { role Shop {} role Customer {}
      step s { Shop { let receipt = Receipt { number: 258, paid: true }; }
        Shop -> Customer: receipt;
        Customer { let number = receipt.number; } }
      step t { Customer { let same = receipt == Receipt { paid: true, number: number }; } }
      verify Customer { assert receipt.paid && same; assert number == 258; } }";

#[test]
fn c25_a_structure_is_its_fields_in_declaration_order() {
    let program = program(RECEIPT);
    let run = on_both(&program, &[]);
    assert_eq!(run.sent(0), [1, 2, 1]);
    assert_eq!(run.session().accepted, [false, true]);
    let malformed: [&[u8]; 6] = [&[1, 2, 1, 0], &[1, 2, 2], &[1, 2, 255], &[1, 2], &[1], &[]];
    for bytes in malformed {
        let run = on_both(&program, &[(0, bytes)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(0), "{bytes:?}");
        assert_eq!(text(RECEIPT, site.span), "receipt");
        assert_eq!(run.session().states[1], None);
        assert_eq!(run.session().accepted, [false, false]);
    }
    let run = on_both(&program, &[(0, &[255, 255, 1])]);
    assert_eq!(
        text(RECEIPT, blocked_or_rejected(&run, 1).span),
        "assert number == 258"
    );
    assert_eq!(
        run.session().states[1],
        Some(vec![255, 255, 1, 255, 255, 1])
    );
}

const NESTED: &str = "struct Cell { on: bool, at: [u8; 2] }
    struct Grid { cells: [[Cell; 2]; 2], total: u32, marks: [bool; 3] }
    fn corner(g: Grid) -> Cell { return g.cells[1][0]; }
    fn moved(g: Grid, by: u8) -> Grid {
        let c = Cell { on: !g.cells[0][1].on, at: [g.cells[0][1].at[1], g.cells[0][1].at[0] + by] };
        return Grid { cells: [g.cells[1], [c; 2]], total: g.total + len(g.marks) as u32, marks: g.marks };
    }
    protocol P { role A {} role B {}
      step s { A { let first = true; let g = Grid {
            cells: [[Cell { on: true, at: [1, 2] }, Cell { on: false, at: [3, 4] }],
                    [Cell { on: true, at: [5, 6] }, Cell { on: false, at: [7, 8] }]],
            total: 0x01020304u32, marks: [true, false, true] }; }
        A -> B: first; A -> B: g; B { let c = corner(g); let h = moved(g, 9); }
        B -> A: c; B -> A: h; }
      step t { A { let back = moved(g, 9) == h; let at = c.at; } }
      verify A { assert back && at == [5, 6]; }
      verify B { assert first && g.marks != h.cells_on; } }";

#[test]
fn nested_aggregates_keep_their_layout_and_value_across_entries() {
    let source = NESTED.replace("g.marks != h.cells_on", "g.marks == h.marks");
    let program = program(&source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    let sent = [1, 1, 2, 0, 3, 4, 1, 5, 6, 0, 7, 8, 1, 2, 3, 4, 1, 0, 1];
    assert_eq!(run.sent(1), sent);
    assert_eq!(run.sent(2), [1, 5, 6]);
    let moved = [1, 5, 6, 0, 7, 8, 1, 4, 12, 1, 4, 12, 1, 2, 3, 7, 1, 0, 1];
    assert_eq!(run.sent(3), moved);

    for (at, byte) in [(0, 2), (3, 9), (9, 2), (16, 2), (18, 128)] {
        let mut bytes = sent;
        bytes[at] = byte;
        let run = on_both(&program, &[(1, &bytes)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(
            (site.kind, text(&source, site.span)),
            (AssertKind::Decode(1), "g")
        );
        assert_eq!(run.session().states[1], None);
        assert_eq!(run.session().sent[2..], [None, None]);
    }
    for len in [0, 18, 20] {
        let run = on_both(&program, &[(1, &vec![0; len])]);
        assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(1));
    }
    let mut full = sent;
    full[5] = 250;
    full[4] = 250;
    let run = on_both(&program, &[(1, &full)]);
    let End::Trapped { kind, span, .. } = run.end else {
        panic!("{run:?}");
    };
    assert_eq!(kind, TrapKind::ArithmeticOverflow);
    assert_eq!(text(&source, span), "g.cells[0][1].at[0] + by");
}

#[test]
fn an_index_outside_an_array_traps_at_the_index() {
    let source = "fn at(xs: [u16; 3], i: u8) -> u16 { return xs[i]; }
        protocol P { role A {} role B {}
          step s { A { let i = 2u8; } A -> B: i; B { let xs = [1u16, 2, 3]; let x = at(xs, i); } }
          verify B { assert x == 3; } }";
    let program = program(source);
    assert_eq!(on_both(&program, &[]).session().accepted, [false, true]);
    for index in [3, 255] {
        let run = on_both(&program, &[(0, &[index])]);
        let End::Trapped { kind, span, .. } = run.end else {
            panic!("{run:?}");
        };
        assert_eq!(
            (kind, text(source, span)),
            (TrapKind::IndexOutOfBounds, "xs[i]")
        );
    }
}

#[test]
fn values_without_bytes_are_sent_and_received() {
    let source = "struct E {}
        protocol P { role A {} role B {}
          step s { A { let e = E {}; let z: [u8; 0] = []; let m: [[u16; 0]; 9] = [[]; 9]; }
            A -> B: e; A -> B: z; A -> B: m; }
          step t { B { let ok = e == E {} && len(z) == 0 && len(m) == 9; } }
          verify B { assert ok; } }";
    let program = program(source);
    let run = on_both(&program, &[]);
    assert_eq!(
        run.session().sent,
        [Some(vec![]), Some(vec![]), Some(vec![])]
    );
    assert_eq!(run.session().accepted, [false, true]);
    let run = on_both(&program, &[(1, &[0])]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(1));
}

#[test]
fn malformed_aggregate_plans_fail_validation() {
    use milkybar_lang::Type;
    use milkybar_lang::ir::{Expr, Stmt};

    let program = program(
        "struct S { a: u8, b: u8 } struct T { a: u8, b: u8 }
         protocol P { role A {} step s { A {
           let s = S { a: 1, b: 2 }; let xs = [1u8, 2]; let ys = [0u8; 2];
           let a = s.a; let x = xs[a]; } } }",
    );
    let plan = program.plan().unwrap();
    type Break = fn(&mut Expr);
    let cases: [(usize, Break); 9] = [
        (0, |e| match e {
            Expr::StructLit { fields, .. } => fields[1].0 = 0,
            other => panic!("{other:?}"),
        }),
        (0, |e| match e {
            Expr::StructLit { fields, .. } => fields.truncate(1),
            other => panic!("{other:?}"),
        }),
        (0, |e| match e {
            Expr::StructLit { name, .. } => *name = "T".into(),
            other => panic!("{other:?}"),
        }),
        (1, |e| match e {
            Expr::ArrayLit { elements, .. } => elements.truncate(1),
            other => panic!("{other:?}"),
        }),
        (1, |e| match e {
            Expr::ArrayLit { elem_ty, .. } => *elem_ty = Type::Bool,
            other => panic!("{other:?}"),
        }),
        (2, |e| match e {
            Expr::ArrayRepeat { elem_ty, .. } => *elem_ty = Type::Bool,
            other => panic!("{other:?}"),
        }),
        (3, |e| match e {
            Expr::Field { field, .. } => *field = 1,
            other => panic!("{other:?}"),
        }),
        (3, |e| match e {
            Expr::Field { field, .. } => *field = 7,
            other => panic!("{other:?}"),
        }),
        (4, |e| match e {
            Expr::Index { ty, .. } => *ty = Type::Bool,
            other => panic!("{other:?}"),
        }),
    ];
    for (id, corrupt) in cases {
        let mut broken = plan.clone();
        let Stmt::Let { value, .. } = &mut broken.sequence.computations[id] else {
            panic!("computation {id} is a binding");
        };
        corrupt(value);
        let error = broken.validate("typed.mb", program.checked());
        let error = error.expect_err(&format!("{:?}", broken.sequence.computations[id]));
        assert!(error.message.contains("not well typed"), "{error:?}");
    }
}

#[test]
fn a_message_without_a_bounded_layout_is_refused() {
    let doubling: String = (1..14)
        .map(|i| format!("struct S{i} {{ a: S{0}, b: S{0} }}\n", i - 1))
        .collect();
    let values: String = (1..14)
        .map(|i| format!("let x{i} = S{i} {{ a: x{0}, b: x{0} }}; ", i - 1))
        .collect();
    let cases = [
        (
            "struct Node { next: [Node; 2] } fn f(n: Node) -> bool { return true; }".to_string(),
            codes::RECURSION,
            "Node",
        ),
        (
            "protocol P { role A {} step s { A { let x = [0u32; 1073741824]; } } }".to_string(),
            codes::UNSUPPORTED,
            "type `[u32; 1073741824]` takes more than 4294967295 bytes",
        ),
        (
            format!(
                "struct S0 {{ v: u8 }}\n{doubling}protocol P {{ role A {{}} step s {{ A {{ let x0 = S0 {{ v: 1 }}; {values} }} }} }}"
            ),
            codes::UNSUPPORTED,
            "has more than 4096 parts",
        ),
        (
            format!(
                "protocol P {{ role A {{}} step s {{ A {{ let x: {}u8{} = {}1{}; }} }} }}",
                "[".repeat(129),
                "; 1]".repeat(129),
                "[".repeat(129),
                "]".repeat(129)
            ),
            codes::UNSUPPORTED,
            "nests more than 128 levels",
        ),
    ];
    for (source, code, message) in cases {
        let errors = load(&source).expect_err(message).diagnostics;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, code);
        assert!(errors[0].message.contains(message), "{errors:?}");
    }
}

const M25: &str = "field F = 17u256;
    field Q = 3329u256;
    field L = 3329u256 encoding little_endian;
    struct Reply { s: Q, ok: bool }
    protocol P { role A {} role B {}
      step s { A {
          let f: F = 16; let q: Q = 3328; let l: L = 3328; let fs: [F; 2] = [16, 2];
          let r = Reply { s: 258, ok: true };
        }
        A -> B: f; A -> B: q; A -> B: l; A -> B: fs; A -> B: r;
        B { let sum = f + fs[1]; let wide = q + r.s; let small = l * 2; } }
      verify B {
        assert sum == 1 && wide == 257 && small == -2 && to_u256(l) == to_u256(q);
      } }";

#[test]
fn c77_a_field_value_has_one_encoding() {
    let program = program(M25);
    let run = on_both(&program, &[]);
    let encodings: [&[u8]; 5] = [&[16], &[13, 0], &[0, 13], &[16, 2], &[1, 2, 1]];
    for (message, bytes) in encodings.iter().enumerate() {
        assert_eq!(run.sent(message), *bytes);
    }
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!(
        run.session().states[0].as_deref(),
        Some(encodings.concat().as_slice())
    );
    let rejected: [(usize, &[&[u8]]); 5] = [
        (0, &[&[17], &[255], &[0, 16], &[]]),
        (1, &[&[13, 1], &[255, 255], &[0], &[0, 13, 0], &[]]),
        (2, &[&[1, 13], &[255, 255], &[13], &[0, 13, 0]]),
        (3, &[&[16, 17], &[17, 2], &[255, 0], &[16], &[16, 2, 0]]),
        (4, &[&[13, 1, 1], &[1, 2, 2], &[1, 2], &[1, 2, 1, 0]]),
    ];
    for (message, payloads) in rejected {
        for payload in payloads {
            let run = on_both(&program, &[(message, payload)]);
            let site = blocked_or_rejected(&run, 1);
            assert_eq!(site.kind, AssertKind::Decode(message), "{payload:?}");
            assert_eq!(run.session().states[1], None);
            assert_eq!(run.session().accepted, [false, false]);
        }
    }
}

#[test]
fn m25_a_malformed_delivery_is_described_by_its_first_malformed_component() {
    let length = |expected, found| Defect::Length { expected, found };
    let field = |modulus: u64| Defect::Field {
        modulus: modulus.into(),
    };
    let nested = NESTED.replace("g.marks != h.cells_on", "g.marks == h.marks");
    let grid = |at: usize, byte| {
        let mut bytes = [1, 1, 2, 0, 3, 4, 1, 5, 6, 0, 7, 8, 1, 2, 3, 4, 1, 0, 1];
        bytes[at] = byte;
        bytes.to_vec()
    };
    let fields = |changed: &[(usize, u8)]| {
        let mut bytes = vec![0; 36];
        for &(at, byte) in changed {
            bytes[at] = byte;
        }
        bytes
    };
    let cases: [(&str, usize, Vec<u8>, &str, Defect); 23] = [
        (RECEIPT, 0, vec![1, 2, 2], "receipt.paid", Defect::Bool(2)),
        (RECEIPT, 0, vec![1, 2, 1, 0], "receipt", length(3, 4)),
        (RECEIPT, 0, vec![1, 2], "receipt", length(3, 2)),
        (RECEIPT, 0, vec![], "receipt", length(3, 0)),
        (M25, 0, vec![17], "f", field(17)),
        (M25, 0, vec![0, 16], "f", length(1, 2)),
        (M25, 1, vec![13, 1], "q", field(3329)),
        (M25, 2, vec![1, 13], "l", field(3329)),
        (M25, 3, vec![16, 17], "fs[1]", field(17)),
        (M25, 3, vec![17, 255], "fs[0]", field(17)),
        (M25, 4, vec![13, 1, 2], "r.s", field(3329)),
        (M25, 4, vec![1, 2, 2], "r.ok", Defect::Bool(2)),
        (M25, 4, vec![1, 2, 2, 0], "r", length(3, 4)),
        (
            ORDERS,
            1,
            vec![1, 3, 2, 7, 8, 17, 0, 3],
            "order.paid.value",
            Defect::Bool(2),
        ),
        (
            ORDERS,
            1,
            vec![1, 3, 1, 7, 8, 17, 0, 3],
            "order.key.value",
            field(17),
        ),
        (&nested, 0, vec![255], "first", Defect::Bool(255)),
        (&nested, 1, grid(6, 9), "g.cells[1][0].on", Defect::Bool(9)),
        (&nested, 1, grid(18, 128), "g.marks[2]", Defect::Bool(128)),
        (&nested, 1, grid(0, 1)[1..].to_vec(), "g", length(19, 18)),
        (
            NESTED_FIELDS,
            0,
            fields(&[(11, 13), (12, 1), (35, 2)]),
            "g.cells[0][1].at[1]",
            field(3329),
        ),
        (
            NESTED_FIELDS,
            0,
            fields(&[(29, 1), (31, 1)]),
            "g.cells[1][1].l",
            field(65537),
        ),
        (
            NESTED_FIELDS,
            0,
            fields(&[(32, 1), (34, 1), (35, 2)]),
            "g.last",
            field(65537),
        ),
        (
            NESTED_FIELDS,
            0,
            fields(&[(35, 2)]),
            "g.on",
            Defect::Bool(2),
        ),
    ];
    for (source, message, bytes, component, defect) in cases {
        let program = program(source);
        let direct = program.direct().unwrap().unwrap();
        let malformed = direct.malformed(message, &bytes).expect(component);
        assert_eq!(
            (malformed.component.as_str(), &malformed.defect),
            (component, &defect),
            "{bytes:?}"
        );
        let run = on_both(&program, &[(message, &bytes)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(message), "{bytes:?}");
    }
    let program = program(RECEIPT);
    let direct = program.direct().unwrap().unwrap();
    assert_eq!(direct.malformed(0, &[255, 255, 1]), None);
    assert_eq!(
        direct.malformed(0, &[1, 2, 2]).unwrap().to_string(),
        "`Customer` rejects `receipt: Receipt` from `Shop`: `receipt.paid` is malformed: \
         a `bool` is the byte 00 or 01"
    );
}

#[test]
fn a_field_of_any_size_rejects_every_noncanonical_payload() {
    let moduli = [
        (U256::from_u64(3), 1),
        (U256::from_u64(251), 1),
        (U256::from_u64(257), 2),
        (U256::from_u64(65537), 3),
        (U256::from_u64(18446744073709551557), 8),
        (
            U256::ZERO
                .wrapping_sub(U256::from_u64(19))
                .and_bits(U256::mask(255)),
            32,
        ),
        (U256::ZERO.wrapping_sub(U256::from_u64(0x1000003d1)), 32),
    ];
    for (modulus, len) in moduli {
        for order in ["big", "little"] {
            let source = format!(
                "field F = {}u256 encoding {order}_endian;
                 protocol P {{ role A {{}} role B {{}}
                   step s {{ A {{ let x: F = -1; }} A -> B: x; B {{ let y = x + 2; }} B -> A: y; }}
                   step t {{ A {{ let z = x * y; }} }}
                   verify A {{ assert z == -1; }} verify B {{ assert y - x == 2; }} }}",
                modulus.to_hex()
            );
            let encoded = |value: U256| {
                let mut bytes = big_endian(value, Bits::B256).split_off(32 - len);
                if order == "little" {
                    bytes.reverse();
                }
                bytes
            };
            let program = program(&source);
            let max = encoded(modulus.wrapping_sub(U256::from_u64(1)));
            let run = on_both(&program, &[]);
            assert_eq!(run.sent(0), max, "{source}");
            assert_eq!(run.sent(1), encoded(U256::from_u64(1)), "{source}");
            assert_eq!(run.session().accepted, [true, true], "{source}");
            let zero = on_both(&program, &[(0, &vec![0; len])]);
            assert_eq!(zero.session().accepted, [false, true]);
            assert_eq!(zero.sent(1), encoded(U256::from_u64(2)));
            for payload in [
                encoded(modulus),
                vec![0xff; len],
                vec![0; len - 1],
                vec![0; len + 1],
                [max.clone(), vec![0]].concat(),
                vec![],
            ] {
                let run = on_both(&program, &[(0, &payload)]);
                let site = blocked_or_rejected(&run, 1);
                assert_eq!(site.kind, AssertKind::Decode(0), "{source}: {payload:?}");
                assert_eq!(text(&source, site.span), "x");
                assert_eq!(run.session().states[1], None);
                assert_eq!(run.session().sent[1], None);
            }
        }
    }
}

const NESTED_FIELDS: &str = "field Q = 3329u256;
    field L = 65537u256 encoding little_endian;
    struct Cell { tag: u8, at: [Q; 2], l: L }
    struct Grid { cells: [[Cell; 2]; 2], last: L, on: bool }
    fn cell(tag: u8, q: Q, l: L) -> Cell { return Cell { tag: tag, at: [q, q + 1], l: l }; }
    fn flip(g: Grid) -> Grid {
        return Grid { cells: [g.cells[1], g.cells[0]], last: g.cells[1][1].l * g.last, on: !g.on };
    }
    protocol P { role A {} role B {}
      step s { A { let g = Grid {
            cells: [[cell(1, 256, 1), cell(2, 512, 2)], [cell(3, 768, 3), cell(4, 3328, 65536)]],
            last: 256, on: true }; }
        A -> B: g; B { let h = flip(g); let xs = [g.cells[0][1].at, h.cells[0][1].at]; }
        B -> A: h; B -> A: xs; }
      step t { A { let back = flip(h); } }
      verify A { assert back.cells == g.cells && back.on; assert xs[0][1] == 513 && xs[1][1] == 0; }
      verify B { assert h.last == -256; } }";

#[test]
fn nested_fields_are_checked_at_every_position() {
    let program = program(NESTED_FIELDS);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    let sent = [
        1, 1, 0, 1, 1, 1, 0, 0, 2, 2, 0, 2, 1, 2, 0, 0, 3, 3, 0, 3, 1, 3, 0, 0, 4, 13, 0, 0, 0, 0,
        0, 1, 0, 1, 0, 1,
    ];
    assert_eq!(run.sent(0), sent);
    assert_eq!(run.sent(2), [2, 0, 2, 1, 13, 0, 0, 0]);
    let swapped = [&sent[16..32], &sent[..16], &[1, 255, 0], &[0]].concat();
    assert_eq!(run.sent(1), swapped);

    let cells = (0..4).flat_map(|cell| [(8 * cell + 1, 2), (8 * cell + 3, 2), (8 * cell + 5, 3)]);
    for (at, len) in cells.chain([(32, 3)]) {
        let modulus: &[u8] = if len == 2 { &[13, 1] } else { &[1, 0, 1] };
        for noncanonical in [modulus, &[0xff; 3][..len]] {
            let mut bytes = sent;
            bytes[at..at + len].copy_from_slice(noncanonical);
            let run = on_both(&program, &[(0, &bytes)]);
            let site = blocked_or_rejected(&run, 1);
            assert_eq!(site.kind, AssertKind::Decode(0), "{noncanonical:?} at {at}");
            assert_eq!(run.session().states[1], None);
            assert_eq!(run.session().sent[1..], [None, None]);
        }
        let mut short = sent.to_vec();
        short.remove(at);
        let mut long = sent.to_vec();
        long.insert(at, 0);
        for bytes in [short, long] {
            let run = on_both(&program, &[(0, &bytes)]);
            assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(0));
        }
    }
}

#[test]
fn a_field_division_by_zero_traps_at_the_division() {
    for (operation, body) in [
        ("1 / x", "B { let y = over(x); }"),
        ("x / x", "B { let y = x / x; }"),
        ("inv(x)", "B { let y = inv(x); }"),
    ] {
        let source = format!(
            "field F = 97u256; fn over(x: F) -> F {{ return 1 / x; }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x: F = 1; }} A -> B: x; {body} }}
               verify B {{ assert y == 1; }} }}"
        );
        let program = program(&source);
        assert_eq!(on_both(&program, &[]).session().accepted, [false, true]);
        let run = on_both(&program, &[(0, &[0])]);
        let End::Trapped { kind, span, .. } = run.end else {
            panic!("{run:?}");
        };
        assert_eq!(
            (kind, text(&source, span)),
            (TrapKind::DivisionByZero, operation)
        );
    }
}

#[test]
fn field_functions_run_in_a_role() {
    let source = "field F = 3329u256; field L = 3329u256 encoding little_endian;
        protocol P { role A {} role B {}
          step s { A { let raw = 3330u256; let x = F::reduce(raw); let y = pow(x + 1, 3); }
            A -> B: raw; A -> B: y;
            B { let ok = F::from_u256(raw).ok; let l = L::from_le_bytes(to_le_bytes(y)).v;
                let back = F::reduce_wide(0, 1); let root = try_inv(y).v * y; let n = -y; } }
          verify B {
            assert !ok && to_u256(l) == 8 && root == 1 && n + y == 0;
            assert to_u256(back) == to_u256(pow(l / 4, 256));
          } }";
    let run = on_both(&program(source), &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!(run.sent(1), [0, 8]);
}

#[test]
fn fields_of_two_modules_stay_distinct_in_messages() {
    let library = "pub field F = 17u256 encoding little_endian;
        pub struct Pair { a: F, b: F }
        pub fn pair(a: F) -> Pair { return Pair { a: a, b: a * a }; }";
    let root = "import \"lib.mb\" as lib; field F = 17u256;
        protocol P { role A {} role B {}
          step s { A { let mine: F = 5; let theirs = lib::pair(6); }
            A -> B: mine; A -> B: theirs; B { let c = theirs.b + 1; let d = mine + 1; } }
          verify B { assert to_u256(c) == 3 && d == 6; } }";
    let load = |root: &str| {
        compile("dir/typed.mb", |path| match path {
            "dir/typed.mb" => Some(root.to_string()),
            "dir/lib.mb" => Some(library.to_string()),
            _ => None,
        })
    };
    let program = load(root).unwrap_or_else(|r| panic!("{:?}", r.diagnostics));
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!((run.sent(0), run.sent(1)), (&[5][..], &[6, 2][..]));
    let direct = program.direct().unwrap().unwrap();
    assert_eq!(direct.program().fields.len(), 2);
    let mixed = load(&root.replace("mine + 1", "mine + theirs.a")).unwrap_err();
    assert_eq!(mixed.diagnostics[0].code, codes::FIELD_MISMATCH);
}

const ORDERS: &str = "field F = 17u256; type Count = u16;
    type OrderId = distinct u16; type CustomerId = distinct Count; type Paid = distinct bool;
    type Tag = distinct [u8; 2]; type Key = distinct F; type Outer = distinct OrderId;
    struct Order { id: OrderId, paid: Paid, tag: Tag, key: Key, lines: Count }
    fn next(id: OrderId) -> OrderId { return OrderId(id.value + 1); }
    const FIRST: OrderId = OrderId(258);
    protocol P { role Shop { let base = FIRST; } role Customer {}
      step s { Shop { let outer = Outer(base);
          let order = Order { id: next(base), paid: Paid(true), tag: Tag([7, 8]), key: Key(16), lines: 3 }; }
        Shop -> Customer: outer; Shop -> Customer: order;
        Customer { let id = next(outer.value); } Customer -> Shop: id; }
      step t { Customer { let same = order.id == id && order.key.value + 1 == 0; } }
      verify Shop { assert id == order.id; }
      verify Customer { assert same && order.paid.value && order.tag == Tag([7, 8]); } }
    test \"overflow\" { let last = OrderId(65535); assert next(last) == last; }
    test \"index\" { let mut tag = Tag([1, 2]); tag.value[1] = 3; let i = tag.value[1]; assert tag.value[i] == 0; }
    test \"equality\" { let id = next(FIRST); assert id == OrderId(259) && id != FIRST; assert id == FIRST; }";

#[test]
fn r6_a_distinct_type_is_sent_as_what_it_holds() {
    let program = program(ORDERS);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    assert_eq!(run.sent(0), [1, 2]);
    assert_eq!(run.sent(1), [1, 3, 1, 7, 8, 16, 0, 3]);
    assert_eq!(run.sent(2), [1, 3]);
    let malformed: [(usize, &[u8]); 6] = [
        (0, &[1]),
        (0, &[1, 2, 0]),
        (1, &[1, 3, 2, 7, 8, 16, 0, 3]),
        (1, &[1, 3, 1, 7, 8, 17, 0, 3]),
        (1, &[1, 3, 1, 7, 8, 16, 0]),
        (1, &[1, 3, 1, 7, 8, 16, 0, 3, 0]),
    ];
    for (message, bytes) in malformed {
        let run = on_both(&program, &[(message, bytes)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(message), "{bytes:?}");
        assert_eq!(run.session().states[1], None);
    }
    assert_eq!(
        test_ends(ORDERS),
        [
            (Some(TrapKind::ArithmeticOverflow), "id.value + 1"),
            (Some(TrapKind::IndexOutOfBounds), "tag.value[i]"),
            (None, "assert id == FIRST"),
        ]
    );
}

#[test]
fn c11_a_received_distinct_value_is_not_another_type() {
    for (from, to, site) in [
        (
            "next(outer.value)",
            "next(outer.value.value)",
            "outer.value.value",
        ),
        ("next(outer.value)", "next(CustomerId(1))", "CustomerId(1)"),
        (
            "let same = order.id == id",
            "let same = CustomerId(order.id.value) == id",
            "id",
        ),
        (
            "assert id == order.id",
            "assert id == order.lines",
            "order.lines",
        ),
    ] {
        assert!(ORDERS.contains(from), "{from}");
        let source = ORDERS.replacen(from, to, 1);
        let errors = load(&source).unwrap_err().diagnostics;
        assert_eq!(errors.len(), 1, "{to}: {errors:?}");
        assert_eq!(errors[0].code, codes::TYPE_MISMATCH, "{to}");
        assert_eq!(text(&source, errors[0].span), site, "{to}");
    }
}

#[test]
fn a_checked_value_cannot_be_bound_by_a_role() {
    let source = "field F = 17u256;
        protocol P { role A {} step s { A { let r = F::from_u256(3); let ok = r.ok; } } }";
    let errors = load(source).unwrap_err().diagnostics;
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, codes::UNSUPPORTED);
    let message = "no protocol plan: type `Checked<F>` has no message layout";
    assert_eq!(errors[0].message, message);
    assert_eq!(text(source, errors[0].span), "let r = F::from_u256(3);");
}

#[test]
fn malformed_field_plans_fail_validation() {
    use milkybar_lang::Type;
    use milkybar_lang::ir::{BinOp, Builtin, ByteOrder, Expr, FieldFn, Stmt};
    use milkybar_proto::plan::Repr;

    let program = program(
        "field F = 17u256; field G = 17u256;
         protocol P { role A {} role B {} step s { A {
           let x: F = 5; let y = x + 1; let n = to_u256(x); let ok = F::from_u256(n).ok;
           let m = -x; } A -> B: x; } }",
    );
    let plan = program.plan().unwrap();
    assert!(plan.validate("typed.mb", program.checked()).is_ok());
    type Break = fn(&mut Expr);
    let cases: [(usize, Break); 9] = [
        (0, |e| match e {
            Expr::Int { value, .. } => *value = U256::from_u64(17),
            other => panic!("{other:?}"),
        }),
        (0, |e| match e {
            Expr::Int { ty, .. } => *ty = Type::Field(9),
            other => panic!("{other:?}"),
        }),
        (1, |e| match e {
            Expr::Binary { op, .. } => *op = BinOp::WrapAdd,
            other => panic!("{other:?}"),
        }),
        (1, |e| match e {
            Expr::Binary { rhs, .. } => match &mut **rhs {
                Expr::Int { ty, .. } => *ty = Type::Field(1),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }),
        (2, |e| match e {
            Expr::Builtin { builtin, .. } => *builtin = Builtin::Field(1, FieldFn::ToU256),
            other => panic!("{other:?}"),
        }),
        (2, |e| match e {
            Expr::Builtin { args, .. } => args.clear(),
            other => panic!("{other:?}"),
        }),
        (2, |e| match e {
            Expr::Builtin { ty, .. } => *ty = Type::Field(0),
            other => panic!("{other:?}"),
        }),
        (3, |e| match e {
            Expr::Field { base, .. } => match &mut **base {
                Expr::Builtin { builtin, .. } => {
                    *builtin = Builtin::Field(0, FieldFn::Reduce);
                }
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }),
        (4, |e| match e {
            Expr::Unary { operand, .. } => match &mut **operand {
                Expr::Local { ty, .. } => *ty = Type::Field(1),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }),
    ];
    for (id, corrupt) in cases {
        let mut broken = plan.clone();
        let Stmt::Let { value, .. } = &mut broken.sequence.computations[id] else {
            panic!("computation {id} is a binding");
        };
        corrupt(value);
        let error = broken.validate("typed.mb", program.checked());
        let error = error.expect_err(&format!("{:?}", broken.sequence.computations[id]));
        assert!(error.message.contains("not well typed"), "{error:?}");
    }
    let mut broken = plan.clone();
    let received = broken.reprs.last_mut().unwrap();
    let Repr::Field { order, .. } = received else {
        panic!("{received:?}");
    };
    *order = ByteOrder::Little;
    let error = broken.validate("typed.mb", program.checked()).unwrap_err();
    assert!(
        error.message.contains("changes type in transit"),
        "{error:?}"
    );
}

const TALLY: &str = "struct Cell { on: bool, at: [u16; 2] }
    const STEP: u8 = 2;
    fn doubled(xs: [u8; 3]) -> [u8; 3] {
        let mut out = xs;
        for i in 0..3 { out[i] = xs[i] * STEP; }
        return out;
    }
    protocol P { role A {} role B {}
      step s { A {
            let mut n = 1u8;
            let mut xs = [1u8, 2, 3];
            let mut cell = Cell { on: true, at: [5, 6] };
            let kept = xs;
          } A -> B: n; B { let mut seen = n; let mut n_max = 9u8; } }
      step t { A { n = n + STEP; if n > 100 { xs = [0; 3]; } } A -> B: xs;
        A { xs[1] = 7; cell.at[0] = 300; }
        B { if n > 100 { seen = 0; } else { for i in 0..3 { let n = xs[i]; seen = seen + n; } } }
        B -> A: seen; }
      step u { A { xs = doubled(xs); cell.on = seen == 0; } B { { seen = seen * 10; } } }
      verify A {
        assert n == 3 && kept == [1, 2, 3];
        assert xs == [2, 14, 6];
        assert cell == Cell { on: false, at: [300, 6] };
        assert seen == 7;
      }
      verify B { assert seen == 70 && n == 1 && xs == [1, 2, 3] && n_max == 9; } }";

#[test]
fn x4_a_role_keeps_what_it_assigned_in_an_earlier_entry() {
    let run = on_both(&program(TALLY), &[]);
    assert_eq!(run.session().accepted, [true, true]);
    assert_eq!(run.sent(1), [1, 2, 3]);
    assert_eq!(run.sent(2), [7]);
    let run = on_both(&program(TALLY), &[(0, &[101])]);
    assert_eq!(run.sent(2), [0]);
    assert_eq!(
        text(TALLY, blocked_or_rejected(&run, 0).span),
        "assert cell == Cell { on: false, at: [300, 6] }"
    );
}

#[test]
fn n3_a_constant_named_like_an_entry_parameter_is_unsupported() {
    let source = "const NAME: u8 = 1; protocol P { role A {} role B {}
        step s { A { let x = 1u8; } A -> B: x; B { let y = x + NAME; } }
        step t { B { let z = y + NAME; } } verify B { assert z == 3; } }";
    let program = |name| program(&source.replace("NAME", name));
    let run = on_both(&program("st"), &[]);
    assert_eq!(run.session().accepted, [false, true]);
    for name in ["state", "msgs", "rand"] {
        let program = program(name);
        let errors = program.direct().expect_err(name);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, codes::UNSUPPORTED);
        assert!(errors[0].message.contains(&format!("`{name}`")));
    }
}

#[test]
fn n3_a_nested_binding_does_not_change_the_role_binding_it_shadows() {
    let source = "const x: u8 = 40;
        const st: u8 = 41;
        const i: u8 = 0;
        fn out() -> u8 { return x; }
        protocol P { role A {} role B {}
          step s { A { let mut y = x; let state = st; }
            A -> B: y;
            B { let msgs = y; let mut x = x + 1; if true { let mut x = 7u8; x = x + 1; assert x == 8; }
                { let i0 = [x, msgs]; let x = i0[0]; assert x == 41; } }
            B -> A: msgs; }
          step t { A { for y in 0..2 { let x = y; assert x < 2; } y = y + 1; }
            B { x = x + 1; for i in 0..1 { let out = st; x = x + out - 41; } } }
          verify A { assert y == 41 && state == 41 && msgs == 40 && x == 40; }
          verify B { assert x == 42 && y == 40 && out() == 40; } }";
    assert_eq!(
        on_both(&program(source), &[]).session().accepted,
        [true, true]
    );
}

#[test]
fn n3_a_name_used_by_the_generated_entry_keeps_its_own_meaning() {
    for name in [
        "raw", "read", "rand", "st", "i0", "i", "r0", "out", "state", "msgs",
    ] {
        let nested = "field F = 257u256; const OTHER: u8 = 50; protocol P { role A {} role B {}
            step s { A { let mut x: F = 256; let on = true; let NAME = 9u8; } A -> B: x; A -> B: on;
              B { let mut y = x; { let NAME = [y, x + 2]; y = NAME[0] + NAME[1]; }
                  for NAME in 1..3u8 { y = y + F::reduce(NAME as u256); } } B -> A: y; }
            step t { A { if on { let mut NAME = NAME; NAME = NAME + 1; assert NAME == 10; }
                x = x + y; } }
            verify A { assert NAME == 9 && to_u256(y) == 3 && x == 2; }
            verify B { assert y == 3 && on; } }"
            .replace("NAME", name);
        let run = on_both(&program(&nested), &[]);
        assert_eq!(run.session().accepted, [true, true], "{name}");
        assert_eq!(run.sent(2), [0, 3], "{name}");
    }
}

#[test]
fn e1_a_nested_assertion_rejects_its_entry_and_keeps_no_assignment() {
    for body in [
        "if x == 0 { assert x > 0; }",
        "if x > 0 {} else { assert x > 0; }",
        "for i in 0..3 { assert x > 0; }",
        "{ { assert x > 0; } }",
        "check(x);",
    ] {
        let source = format!(
            "fn check(x: u8) {{ if x > 7 {{ return; }} assert x > 0; }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = 1u8; }} A -> B: x; B {{ let mut n = 1u8; n = 2; }} }}
               step t {{ B {{ n = 3; {body} n = 4; }} B -> A: n; }}
               verify A {{ assert n == 4; }} verify B {{ assert n == 4; }} }}"
        );
        let program = program(&source);
        let run = on_both(&program, &[]);
        assert_eq!(run.session().accepted, [true, true], "{body}");
        let run = on_both(&program, &[(0, &[0])]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(
            (site.kind, text(&source, site.span)),
            (AssertKind::Protocol, "assert x > 0"),
            "{body}"
        );
        assert_eq!(run.session().states[1], Some(vec![0, 2]), "{body}");
        assert_eq!(run.session().sent[1], None, "{body}");
        assert_eq!(run.session().accepted, [false, false], "{body}");
    }
}

#[test]
fn x5_a_statement_traps_at_the_operation_that_failed() {
    let cases = [
        ("if 10 / x == 1 {}", "10 / x", TrapKind::DivisionByZero),
        (
            "if x == 0 { n = n - 2; }",
            "n - 2",
            TrapKind::ArithmeticOverflow,
        ),
        ("for i in 0..10 / x {}", "10 / x", TrapKind::DivisionByZero),
        (
            "for i in 0..4u8 { n = xs[x + i]; }",
            "xs[x + i]",
            TrapKind::IndexOutOfBounds,
        ),
        ("xs[x + 3] = 1;", "x + 3", TrapKind::IndexOutOfBounds),
        ("xs[x + 3] = x - 1;", "x - 1", TrapKind::ArithmeticOverflow),
        ("div(x);", "10 / d", TrapKind::DivisionByZero),
    ];
    for (body, operation, kind) in cases {
        let source = format!(
            "fn div(d: u8) {{ let q = 10 / d; }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = 1u8; }} A -> B: x;
                 B {{ let mut n = 1u8; let mut xs = [1u8, 2, 3]; }} }}
               step t {{ B {{ {body} }} }} }}"
        );
        let run = on_both(&program(&source), &[(0, &[0])]);
        let End::Trapped {
            symbol,
            kind: found,
            span,
        } = &run.end
        else {
            panic!("{body}: {run:?}");
        };
        assert_eq!((symbol.as_str(), *found), ("B_step_t_0", kind), "{body}");
        assert_eq!(text(&source, *span), operation, "{body}");
    }
}

#[test]
fn x6_a_loop_stops_at_the_gas_limit() {
    let source = "protocol P { role A {}
        step s { A { let mut n = 0u64; for i in 0..1000000 { n = n + i; } } } }";
    let program = program(source);
    let direct = program.direct().unwrap().unwrap();
    let artifacts = direct.lower(&Profile::default_profile()).unwrap();
    for gas_limit in [1000, 100_000] {
        let profile = Profile {
            gas_limit,
            ..Profile::default_profile()
        };
        let mut vm = Vm::new(&artifacts, profile);
        let stopped = direct.run(|s, a| vm.execute(s, a), &mut |_, sent| Some(sent.to_vec()));
        assert!(stopped.unwrap_err().contains("OutOfGas"));
    }
}

#[test]
fn a_role_cannot_assign_what_is_not_its_own_mutable_binding() {
    let source = |body: &str| {
        format!(
            "const N: u8 = 1; protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let mut x = 1u8; let y = 1u8; let mut z = 1u8; }} A -> B: x; }}
               step t {{ {body} }} }}"
        )
    };
    for (body, code) in [
        ("B { x = 2; }", codes::IMMUTABLE),
        ("A { y = 2; }", codes::IMMUTABLE),
        ("B { z = 2; }", codes::UNKNOWN_NAME),
        ("B { if true { z = 2; } }", codes::UNKNOWN_NAME),
        ("A { N = 2; }", codes::UNKNOWN_NAME),
        ("A { x = 2u16; }", codes::TYPE_MISMATCH),
        (
            "A { if true { let mut w = 1u8; } w = 2; }",
            codes::UNKNOWN_NAME,
        ),
        ("A { let mut x = 2u8; }", codes::DUPLICATE),
        ("A { if true { A -> B: z; } }", codes::EFFECT),
        ("A { return; }", codes::SYNTAX),
    ] {
        let error = load(&source(body))
            .err()
            .unwrap_or_else(|| panic!("{body}"));
        let found: Vec<_> = error.diagnostics.iter().map(|d| d.code).collect();
        assert_eq!(found, [code], "{body}: {:?}", error.diagnostics);
    }
}

#[test]
fn malformed_statement_plans_fail_validation() {
    use milkybar_lang::Type;
    use milkybar_lang::ir::{Block, Expr, Place, Stmt};

    let program = program(
        "const N: u8 = 1; protocol P { role A {} role B {} step s {
          A { let mut x = 1u8; let y = N; } A -> B: x; }
          step t { A { x = 2; if x == 2 { let z = y; x = z; } for i in 0..3u8 { x = i; } } } }",
    );
    let plan = program.plan().unwrap();
    let check = |plan: &Plan| plan.validate("typed.mb", program.checked());
    assert!(check(plan).is_ok());
    let local = |name: &str| Place::Local { name: name.into() };
    let assign = |place, value: &Expr| Stmt::Assign {
        place,
        value: value.clone(),
        span: Span::new(0, 0),
    };
    let int = Expr::Int {
        value: U256::ONE,
        ty: Type::U(Bits::B8),
        span: Span::new(0, 0),
    };
    let truth = Expr::Bool {
        value: true,
        span: Span::new(0, 0),
    };
    let y = Expr::Local {
        name: "y".into(),
        ty: Type::U(Bits::B8),
        span: Span::new(0, 0),
    };
    let element = Place::Index {
        base: Box::new(local("x")),
        index: int.clone(),
    };
    let nested = Stmt::Block(Block {
        stmts: vec![assign(local("y"), &int)],
        span: Span::new(0, 0),
    });
    for (reason, id, stmt) in [
        ("not mutable", 2, assign(local("y"), &int)),
        ("not mutable", 2, nested),
        ("not bound", 2, assign(local("z"), &int)),
        ("not well typed", 2, assign(local("x"), &truth)),
        ("not well typed", 2, assign(element, &int)),
        ("not well typed", 2, Stmt::Call(int.clone())),
        (
            "cannot return",
            2,
            Stmt::Return {
                value: None,
                span: Span::new(0, 0),
            },
        ),
        ("does not declare", 2, assign(local("x"), &y)),
        (
            "not well typed",
            3,
            Stmt::If {
                cond: int.clone(),
                then: Block {
                    stmts: Vec::new(),
                    span: Span::new(0, 0),
                },
                els: None,
                span: Span::new(0, 0),
            },
        ),
        (
            "not well typed",
            1,
            Stmt::Let {
                name: "y".into(),
                mutable: false,
                ty: Type::U(Bits::B8),
                label: None,
                value: Expr::Const {
                    name: "M".into(),
                    ty: Type::U(Bits::B8),
                    span: Span::new(0, 0),
                },
                span: Span::new(0, 0),
            },
        ),
    ] {
        let mut broken = plan.clone();
        broken.sequence.computations[id] = stmt;
        let error = check(&broken).expect_err(reason);
        assert_eq!(error.code, codes::UNSUPPORTED);
        assert!(error.message.contains(reason), "{reason}: {error:?}");
    }
}

fn signed(bits: Bits) -> IntType {
    IntType::signed(bits)
}

#[test]
fn c146_every_signed_width_has_the_same_edges_in_constants_and_at_run_time() {
    for bits in WIDTHS {
        let int = signed(bits);
        let (ty, unsigned) = (&int.to_string(), &bits.to_string());
        let min = int.value(int.min()).to_string();
        let max = int.value(int.max()).to_string();
        let below = format!("{}9", min.strip_suffix('8').unwrap());
        let above = min.strip_prefix('-').unwrap().to_string();
        for (ty, initializer, code) in [
            (ty, below, codes::OUT_OF_RANGE),
            (ty, above, codes::OUT_OF_RANGE),
            (ty, format!("{min} - 1"), codes::CONST_OVERFLOW),
            (ty, format!("{max} + 1"), codes::CONST_OVERFLOW),
            (ty, format!("-({min}{ty})"), codes::CONST_OVERFLOW),
            (ty, format!("{min} / -1"), codes::CONST_OVERFLOW),
            (
                unsigned,
                format!("-1{ty} as {unsigned}"),
                codes::CONST_CAST_OVERFLOW,
            ),
        ] {
            let source = format!("const C: {ty} = {initializer};");
            let errors = load(&source).unwrap_err().diagnostics;
            let [error] = errors.as_slice() else {
                panic!("{source}: {errors:?}");
            };
            assert_eq!(error.code, code, "{source}");
            assert_eq!(text(&source, error.span), initializer);
        }

        let mut source = format!(
            "const LOW: {int} = {min}; const HIGH: {int} = {max};
             const REST: {int} = {min} % -1; const NEXT: {int} = {min} -% 1;
             test \"edges\" {{
                 let low = {min}{int};
                 assert low == LOW && low % -1 == 0 && low -% 1 == HIGH;
                 assert REST == 0 && NEXT == HIGH;
             }}\n"
        );
        let traps = [
            "low - 1".to_string(),
            "high + 1".to_string(),
            "-low".to_string(),
            "low / -1".to_string(),
            format!("minus as {bits}"),
        ];
        for operation in &traps {
            source += &format!(
                "test \"t\" {{ let low = LOW; let high = HIGH; let minus = -1{int};
                     let x = {operation}; assert true; }}\n"
            );
        }
        let overflow = Some(TrapKind::ArithmeticOverflow);
        let trapped = traps.iter().map(|site| (overflow, site.as_str()));
        let expected: Vec<_> = [(None, "")].into_iter().chain(trapped).collect();
        assert_eq!(test_ends(&source), expected, "{int}");
    }
    for operation in ["x << 1u8", "~x"] {
        let source = format!("fn f(x: i8) {{ let y = {operation}; }}");
        let errors = load(&source).unwrap_err().diagnostics;
        let [error] = errors.as_slice() else {
            panic!("{source}: {errors:?}");
        };
        assert_eq!(error.code, codes::TYPE_MISMATCH, "{source}");
        assert_eq!(text(&source, error.span), operation);
    }
}

#[test]
fn c147_a_signed_integer_is_its_twos_complement_in_messages_and_state() {
    for bits in WIDTHS {
        let int = signed(bits);
        let (min, max) = (int.value(int.min()), int.value(int.max()));
        let source = format!(
            "struct Pair {{ low: {int}, on: bool, all: [{int}; 2] }}
             fn flip(x: {int}) -> {int} {{ return -1 - x; }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = -2{int}; let p = Pair {{ low: {min}, on: true, all: [{max}, -1] }}; }}
                 A -> B: x; A -> B: p; B {{ let y = flip(p.low); let z = x * 3; }} B -> A: y; }}
               step t {{ A {{ let w = y + x; }} }}
               verify A {{ assert w == {max} - 2 && x < 0; }}
               verify B {{ assert z == -6 && p.all[1u8] == -1 && p.all[0u8] == y; }} }}"
        );
        let run = on_both(&program(&source), &[]);
        assert_eq!(run.session().accepted, [true, true], "{source}");
        let minus_two = U256::MAX.wrapping_sub(U256::ONE);
        assert_eq!(run.sent(0), big_endian(minus_two, bits), "{int}");
        let pair = [
            big_endian(int.min(), bits),
            vec![1],
            big_endian(int.max(), bits),
            vec![0xff; bits.width() as usize / 8],
        ];
        assert_eq!(run.sent(1), pair.concat(), "{int}");
        assert_eq!(run.sent(2), big_endian(int.max(), bits), "{int}");
    }
}

#[test]
fn c147_every_payload_of_the_right_length_is_a_signed_value() {
    for bits in WIDTHS {
        let int = signed(bits);
        let len = bits.width() as usize / 8;
        let source = format!(
            "protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = 1{int}; }} A -> B: x; B {{ let below = x < 0; let next = x +% 1; }} }}
               verify B {{ assert below; }} }}"
        );
        let program = program(&source);
        for word in [int.min(), U256::MAX, U256::ZERO, int.max()] {
            let payload = big_endian(word, bits);
            let run = on_both(&program, &[(0, &payload)]);
            let session = run.session();
            assert_eq!(session.accepted[1], int.is_negative(word), "{int} {word:?}");
            let next = big_endian(word.wrapping_add(U256::ONE), bits);
            let state = session.states[1].as_ref().unwrap();
            let expected = [payload, vec![int.is_negative(word).into()], next].concat();
            assert_eq!(*state, expected, "{int} {word:?}");
        }
        for wrong in [0, len - 1, len + 1] {
            let run = on_both(&program, &[(0, &vec![0xff; wrong])]);
            let site = blocked_or_rejected(&run, 1);
            assert_eq!(site.kind, AssertKind::Decode(0), "{int} with {wrong} bytes");
        }
    }
}

fn signed_edges(bits: Bits) -> [(String, Vec<u8>); 3] {
    let int = signed(bits);
    let len = bits.width() as usize / 8;
    let mut minus_two = vec![0xff; len];
    minus_two[len - 1] = 0xfe;
    let mut min = vec![0; len];
    min[0] = 0x80;
    let mut max = vec![0xff; len];
    max[0] = 0x7f;
    [
        ("-2".to_string(), minus_two),
        (int.value(int.min()).to_string(), min),
        (int.value(int.max()).to_string(), max),
    ]
}

#[test]
fn c147_each_signed_edge_is_sent_alone_in_a_structure_and_in_an_array() {
    for bits in WIDTHS {
        let int = signed(bits);
        let len = bits.width() as usize / 8;
        let mut one = vec![0; len];
        one[len - 1] = 1;
        let minus_one = vec![0xff; len];
        for (value, bytes) in signed_edges(bits) {
            let source = format!(
                "struct Boxed {{ tag: u16, value: {int}, on: bool }}
                 protocol P {{ role A {{}} role B {{}}
                   step s {{ A {{ let x: {int} = {value};
                       let boxed = Boxed {{ tag: 258, value: {value}, on: true }};
                       let all: [{int}; 3] = [1, {value}, -1]; }}
                     A -> B: x; A -> B: boxed; A -> B: all;
                     B {{ let got = [x, boxed.value, all[1]]; let below = [x < 0, boxed.value < 0, all[1] < 0]; }} }}
                   verify B {{ assert got == [{value}; 3];
                     assert boxed.tag == 258 && boxed.on && all[0] == 1 && all[2] == -1; }} }}"
            );
            let run = on_both(&program(&source), &[]);
            assert_eq!(run.session().accepted, [false, true], "{source}");
            let boxed = [&[1, 2][..], &bytes, &[1]].concat();
            let all = [&one[..], &bytes, &minus_one].concat();
            for (message, expected) in [&bytes, &boxed, &all].into_iter().enumerate() {
                assert_eq!(run.sent(message), expected, "{int} {value}: {message}");
            }
            let below = [u8::from(value.starts_with('-')); 3];
            let state = [&bytes[..], &boxed, &all, &bytes.repeat(3), &below].concat();
            assert_eq!(run.session().states[1], Some(state), "{int} {value}");
        }
    }
}

#[test]
fn c147_a_signed_component_of_another_length_is_malformed() {
    for bits in WIDTHS {
        let int = signed(bits);
        let min = int.value(int.min());
        let source = format!(
            "struct Boxed {{ on: bool, value: {int} }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let boxed = Boxed {{ on: true, value: {min} }}; let all: [{int}; 2] = [{min}, -2]; }}
                 A -> B: boxed; A -> B: all; }}
               verify B {{ assert boxed.value == all[0]; }} }}"
        );
        let program = program(&source);
        let honest = on_both(&program, &[]);
        assert_eq!(honest.session().accepted, [false, true], "{source}");
        for (message, name) in ["boxed", "all"].into_iter().enumerate() {
            let sent = honest.sent(message);
            for payload in [&sent[..sent.len() - 1], &[sent, &[0]].concat()] {
                let run = on_both(&program, &[(message, payload)]);
                let site = blocked_or_rejected(&run, 1);
                assert_eq!(site.kind, AssertKind::Decode(message), "{int}: {payload:?}");
                assert_eq!(text(&source, site.span), name, "{int}: {payload:?}");
                assert_eq!(run.session().states[1], None, "{int}: {payload:?}");
                assert_eq!(run.session().accepted, [false, false]);
            }
        }
    }
}

#[test]
fn c147_a_signed_draw_reads_only_the_first_bytes_of_its_slot() {
    for bits in WIDTHS {
        let int = signed(bits);
        let edges = signed_edges(bits);
        let [minus_two, min, max] = edges.each_ref().map(|(value, _)| value);
        let source = format!(
            "protocol P {{
               role A {{ public a = random({int}); public b = random({int}); public c = random({int}); }}
               role B {{ knows A.a; knows A.b; knows A.c; }}
               step s {{ A {{ let d = random({int}); let e = random({int}); let f = random({int}); }}
                 A -> B: d; A -> B: e; A -> B: f;
                 B {{ let first = [a, b, c]; let second = [d, e, f]; }} }}
               verify B {{ assert first == [{minus_two}, {min}, {max}]; assert second == first; }} }}"
        );
        let slots = edges.each_ref().map(|(_, bytes)| {
            let mut slot = [0xa5; 64];
            slot[..bytes.len()].copy_from_slice(bytes);
            slot
        });
        let run = replayed(&program(&source), &[], &slots.concat().repeat(2));
        assert_eq!(run.drawn, 6 * 64, "{source}");
        assert_eq!(run.session().accepted, [false, true], "{source}");
        for (message, (value, bytes)) in edges.iter().chain(&edges).enumerate() {
            assert_eq!(run.sent(message), bytes, "{int} {value}: {message}");
        }
    }
}

#[test]
fn a_failed_signed_operation_traps_at_its_own_site() {
    for bits in WIDTHS {
        let int = signed(bits);
        let min: &[u8] = &big_endian(int.min(), bits);
        let max: &[u8] = &big_endian(int.max(), bits);
        let zero: &[u8] = &vec![0; min.len()];
        for (operation, delivered, kind) in [
            ("x + 1", max, TrapKind::ArithmeticOverflow),
            ("x - 1", min, TrapKind::ArithmeticOverflow),
            ("x * -1", min, TrapKind::ArithmeticOverflow),
            ("x / -1", min, TrapKind::ArithmeticOverflow),
            ("-x", min, TrapKind::ArithmeticOverflow),
            ("x as u256", min, TrapKind::ArithmeticOverflow),
            ("7 / x", zero, TrapKind::DivisionByZero),
            ("7 % x", zero, TrapKind::DivisionByZero),
        ] {
            let source = format!(
                "protocol P {{ role A {{}} role B {{}}
                   step s {{ A {{ let x = 1{int}; }} A -> B: x; B {{ let y = {operation}; }} }} }}"
            );
            let run = on_both(&program(&source), &[(0, delivered)]);
            let End::Trapped { kind: k, span, .. } = &run.end else {
                panic!("{source}: {run:?}");
            };
            assert_eq!((*k, text(&source, *span)), (kind, operation), "{source}");
        }
    }
}

#[test]
fn a_signed_and_an_unsigned_endpoint_stay_apart() {
    let refused = |body: &str| {
        let source = format!(
            "fn half(x: u8) -> u8 {{ return x / 2; }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let x = -1i8; }} A -> B: x; B {{ {body} }} }} }}"
        );
        let rejected = load(&source).unwrap_err();
        rejected
            .diagnostics
            .iter()
            .map(|d| d.code)
            .collect::<Vec<_>>()
    };
    for body in [
        "let y = half(x);",
        "let y = x == 255u8;",
        "let y: u8 = x;",
        "let y = x >> 1u8;",
        "let y = $reinterpret(x);",
    ] {
        assert_eq!(refused(body).len(), 1, "{body}");
    }
}

#[test]
fn malformed_signed_plans_fail_validation() {
    use milkybar_lang::Type;
    use milkybar_lang::ir::{BinOp, Expr, Stmt};
    use milkybar_proto::plan::Repr;

    let program = program(
        "protocol P { role A {} role B {} step s { A { let x = -1i8; let y = x - 2; } A -> B: y; } }",
    );
    let plan = program.plan().unwrap();
    let check = |plan: &Plan| plan.validate("typed.mb", program.checked());
    assert!(check(plan).is_ok());
    fn value(plan: &mut Plan, id: usize) -> &mut Expr {
        match &mut plan.sequence.computations[id] {
            Stmt::Let { value, .. } => value,
            other => panic!("{other:?}"),
        }
    }
    type Break = fn(&mut Plan);
    let cases: [(&str, Break); 4] = [
        ("changes type in transit", |p| {
            p.reprs[2] = Repr::Uint(Bits::B8)
        }),
        ("not well typed", |p| {
            if let Expr::Int { value, .. } = value(p, 0) {
                *value = U256::from_u64(0xff);
            }
        }),
        ("not well typed", |p| {
            if let Expr::Binary { op, .. } = value(p, 1) {
                *op = BinOp::BitAnd;
            }
        }),
        ("not well typed", |p| {
            if let Expr::Binary { rhs, .. } = value(p, 1)
                && let Expr::Int { ty, .. } = &mut **rhs
            {
                *ty = Type::U(Bits::B8);
            }
        }),
    ];
    for (message, break_it) in cases {
        let mut broken = plan.clone();
        break_it(&mut broken);
        let error = check(&broken).unwrap_err();
        assert!(error.message.contains(message), "{}", error.message);
    }
}

#[test]
fn an_instance_of_a_generic_structure_crosses_a_message_and_state() {
    let program = program(
        "struct Poly<const N: usize> where N >= 1 { coeffs: [u16; N] }
         fn grow<const N: usize>(p: Poly<N>) -> Poly<N + 1> {
           let mut coeffs = [0u16; N + 1];
           for i in 0..N { coeffs[i] = p.coeffs[i]; }
           return Poly { coeffs: coeffs };
         }
         fn last<const N: usize>(p: Poly<N>) -> u16 { return p.coeffs[N - 1]; }
         protocol P { role A { let base: Poly<2> = Poly { coeffs: [1, 2] }; } role B {}
           step s { A { let p = grow(base); } A -> B: p; }
           step t { B { let q = grow(p); let end = last(p) + last(q); } B -> A: q; }
           verify A { assert q.coeffs == [1, 2, 0, 0]; } verify B { assert end == 0; } }",
    );
    let run = on_both(&program, &[]);
    assert_eq!(run.sent(0), [0, 1, 0, 2, 0, 0]);
    assert_eq!(run.sent(1), [0, 1, 0, 2, 0, 0, 0, 0]);
    assert_eq!(run.session().accepted, [true, true]);
    let short: Script = &[(0, &[0, 1, 0, 2])];
    let refused = on_both(&program, short);
    blocked_or_rejected(&refused, 1);
}

const ZERO_SEED_SLOTS: &str = "2c34ce1df23b838c5abf2a7f6437cca3d3067ed509ff25f11df6b11b582b51eb08e00266fff0aacc64974f22a53622a7\
    dc458ac1b5fd446ae7c99a4a99a564e6975674ca076421782e993e85324e31cfcd295f0cabbff7a0ec07845f23c5e9d8\
    20b73cd81b2b70717ee51e3a5495875788627ef3e93cea4f85ef71d7d9c32ef4931bdc251f50d6b221cc5ebeab4bd5a1\
    82efc261862abe7c1ccb30f9775536d5fd4cd62fb63711aad1add14792c61c29646539c60dc8e07b33ae56eed66231fd\
    15d0f6d06e1e549a8cc4ba4d12d3ddc0b925f67ddcf8df1d5a5ad1ee8505dbb35069b1eb90236acbcbb75e6a7f704475\
    747b8f58997bfcb02aada5028f3c7826b7e0348c449b97f826179071e9615307f08c334a9d066a8fb4b0695d86521661\
    b4ab4596a1c0c2f93fa8999789720d043ebbe79665cc7eef9811300096316de1f491ff289f7a4829cdf61765bc2cf70c\
    8fab038101609c100b4a07d3a2e06194de01b1c7e220e1496d7e6b1ce423e18fc045a797f56ea40633a142e0a57dfc56";
const P257: &str = "116861031711507117942968879996637373555345612423250313509121155759695164604417 by { 2^240: 5, 3^2: 5, 7349: 2 }";
const P381: &str = "2462933046352998322920293528217155265968069918817997406649830992882628330100865676919485385499095632250511432876033 by { 2^360: 5, 3^4: 2, 11^2: 2, 107: 2 }";
const P521: &str = "6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151
    by { 145295143558111: 3, 108140989558681: 3, 65427463921: 3, 2400573761: 3, 308761441: 3, 34110701: 3, 7623851: 3, 5746001: 3, 858001: 3 }";

fn modulus(field: &str) -> Integer {
    let digits = field.split_whitespace().next().unwrap();
    Integer::parse(digits, 10).unwrap()
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2)
        .map(|at| u8::from_str_radix(&hex[2 * at..2 * at + 2], 16).unwrap())
        .collect()
}

#[test]
fn c44_a_wide_integer_is_its_twos_complement_in_messages_and_state() {
    let source = "protocol P { role A {} role B {}
        step s { A { let x: Int<1024> = -1; } A -> B: x; B { let y = x as UInt<1024>; } } }";
    let run = on_both(&program(source), &[]);
    assert_eq!(run.entries[0].2, Ok(vec![0xff; 256]));
    let End::Trapped { kind, span, .. } = &run.end else {
        panic!("{run:?}");
    };
    let overflow = TrapKind::ArithmeticOverflow;
    assert_eq!((*kind, text(source, *span)), (overflow, "x as UInt<1024>"));

    for int in [false, true].map(|signed| WideInt { signed, bits: 512 }) {
        let (min, max) = (int.min(), int.max());
        let source = format!(
            "struct Pair {{ low: {int}, on: bool, all: [{int}; 2] }}
             const LOW: {int} = {min}; const HIGH: {int} = {max};
             fn flip(p: Pair) -> Pair {{
                 return Pair {{ low: p.all[1], on: !p.on, all: [p.low + 1, p.all[0]] }};
             }}
             protocol P {{ role A {{ public top: {int} = {max}; }} role B {{ knows A.top; }}
               step s {{ A {{ let x: {int} = {max}; let zero: {int} = 0;
                   let p = Pair {{ low: {min}, on: true, all: [HIGH, 5] }}; }}
                 A -> B: x; A -> B: zero; A -> B: p;
                 B {{ let mut q = flip(p); q.all[0] = q.all[0] + (7u8 as {int}); }} B -> A: q; }}
               step t {{ A {{ let wrapped = q.all[1] +% 1; }} }}
               verify A {{ assert wrapped == LOW && q.all[0] == LOW + 8; }}
               verify B {{ assert x == top && x > zero && p.low == LOW && q.low == 5; }} }}"
        );
        let program = program(&source);
        let run = on_both(&program, &[]);
        assert_eq!(run.session().accepted, [true, true], "{source}");
        let [low, high, zero, five] =
            [min.clone(), max, 0.into(), 5.into()].map(|x: Integer| x.to_be_bytes(64));
        let eight = (&min + &8.into()).to_be_bytes(64);
        assert_eq!(high[0], if int.signed { 0x7f } else { 0xff });
        assert_eq!(low[0], if int.signed { 0x80 } else { 0 });
        let sent = [&low[..], &[1], &high, &five].concat();
        let back = [&five[..], &[0], &eight, &high].concat();
        for (message, bytes) in [&high, &high, &zero, &sent, &back].into_iter().enumerate() {
            assert_eq!(run.sent(message), bytes, "{int}: {message}");
        }
        let state = [&high[..], &high, &zero, &sent, &back].concat();
        assert_eq!(run.session().states[1], Some(state));

        for (message, len) in [(1, 64), (3, sent.len())] {
            for wrong in [0, len - 1, len + 1, 2 * len] {
                let run = on_both(&program, &[(message, &vec![0; wrong])]);
                let site = blocked_or_rejected(&run, 1);
                assert_eq!(site.kind, AssertKind::Decode(message), "{int}: {wrong}");
                assert_eq!(run.session().sent[4], None);
            }
        }
        let run = on_both(&program, &[(1, &low)]);
        assert_eq!(run.session().accepted, [true, false]);
        assert_eq!(run.session().states[1].as_ref().unwrap()[64..128], low);
    }
}

#[test]
fn c74_c77_a_wide_field_value_has_one_encoding() {
    for (field, len) in [(P257, 33), (P381, 48)] {
        for order in ["big", "little"] {
            let source = format!(
                "field F = {field} encoding {order}_endian;
                 struct Reply {{ s: F, ok: bool, all: [F; 2] }}
                 protocol P {{ role A {{ public one: F = 1; }} role B {{ knows A.one; }}
                   step s {{ A {{ let x: F = -1; let r = Reply {{ s: 258, ok: true, all: [x, 0] }}; }}
                     A -> B: x; A -> B: r;
                     B {{ let y = x * x + r.s; let sum = r.all[0] + one; }} B -> A: y; }}
                   verify A {{ assert y == 259; }} verify B {{ assert sum == 0 && x == r.all[0]; }} }}"
            );
            let encoded = |value: &Integer| {
                let mut bytes = value.to_be_bytes(len);
                if order == "little" {
                    bytes.reverse();
                }
                bytes
            };
            let modulus = modulus(field);
            let one = Integer::from(1);
            let max = encoded(&(&modulus - &one));
            let reply = |s: &[u8], x: &[u8]| [s, &[1], x, &vec![0; len]].concat();
            let s = encoded(&258.into());
            let program = program(&source);
            let run = on_both(&program, &[]);
            assert_eq!(run.session().accepted, [true, true], "{source}");
            assert_eq!(run.sent(0), encoded(&one));
            assert_eq!(run.sent(1), max);
            assert_eq!(run.sent(2), reply(&s, &max));
            assert_eq!(run.sent(3), encoded(&259.into()));

            let large = [
                encoded(&modulus),
                encoded(&(&modulus + &one)),
                vec![0xff; len],
            ];
            let long = [&max[..], &[0]].concat();
            let before = [encoded(&one), vec![0; 6 * len + 1]].concat();
            let mut rejected = vec![(1, max[1..].to_vec()), (1, long), (1, Vec::new())];
            for value in &large {
                rejected.push((1, value.clone()));
                rejected.push((2, reply(value, &max)));
                rejected.push((2, reply(&s, value)));
            }
            for (message, payload) in rejected {
                let run = on_both(&program, &[(message, &payload)]);
                let site = blocked_or_rejected(&run, 1);
                assert_eq!(site.kind, AssertKind::Decode(message), "{payload:x?}");
                assert_eq!(run.session().states[1], Some(before.clone()));
                assert_eq!(run.session().sent[3], None);
            }
        }
    }
}

#[test]
fn c148_a_field_draw_reduces_sixteen_more_bytes_than_its_encoding() {
    let record = unhex(ZERO_SEED_SLOTS);
    let small = "17";
    let q = "3329";
    let p128 = "170141183460469254458076002526051696641 by { 2^68: 3 }";
    let p136 = "43556142965880123630265771137793269956609 by { 2^72: 3 }";
    let p392 = "5043456793138493339171717132818382567050206626619577173826803854816545393237745187190964414142320815748720913996054529 by { 2^200: 11 }";
    for (field, order, slots, expected) in [
        (small, "big", 1, "0c"),
        (small, "little", 1, "0c"),
        (q, "big", 1, "04ee"),
        (q, "little", 1, "5d04"),
        (p128, "big", 1, "717215055933cd3b60f81c93894007e0"),
        (p128, "little", 1, "1497e993f39db98450e192abbc87e152"),
        (p136, "big", 1, "0b9171730a9737623226d41cc36753d580"),
        (p136, "little", 1, "7cf14386f95f9f5f77ab04b493761bb76d"),
        (
            P257,
            "big",
            1,
            "00f64cd509ff25f11df6b11b582b51eadd12b870d870812280588cf428da3b3602",
        ),
        (
            P257,
            "little",
            1,
            "c204c813c9041f5b60028ef633e45b01f9057ed509ff25f11df6b11b582bcfdd00",
        ),
        (
            P381,
            "big",
            1,
            "02c6dad509ff25f11df6b11b582b51eb08e00266fff0aacc64974f22a53622a5190f472edb87684a3622a0db7066bc5a",
        ),
        (
            P381,
            "little",
            1,
            "941b703c7654d33f1278bf6a8bbff73dc5067ed509ff25f11df6b11b582b51eb08e00266fff0aacc64974f22a56e8c00",
        ),
        (
            p392,
            "big",
            2,
            "53067ed509ff25aa5164952564daa321b2b5f2607e92ecf164974f22a53622a7dbed21257a18cd63cf141bf59adcf54d50",
        ),
        (
            p392,
            "little",
            2,
            "a11f4bb2f6b1aebdc689954c196eff73d2067ed509ff25f11da73e2440d6d2b868831bea7db979cf1da44e22a53622a75c",
        ),
        (
            P521,
            "big",
            2,
            "01067ed509ff25f11df6b11b582b51eb08e00266fff0aacc64974f22a53622a7dc458ac1b5fd446ae7c99a4a99a564e6976c8f31165d3f39f4c69e1a72004db61f12",
        ),
        (
            P521,
            "little",
            2,
            "576eb321a44cbf23a75e6d980bd0b38ae8067ed509ff25f11df6b11b582b51eb08e00266fff0aacc64974f22a53622a7dc458ac1b5fd446ae7c99a4a99a564e69700",
        ),
    ] {
        for label in ["public", "secret"] {
            let source = format!(
                "field F = {field} encoding {order}_endian;
                 protocol P {{ role A {{ {label} x = random(F); }} step s {{ A {{ let on = true; }} }} }}"
            );
            let program = program(&source);
            let run = replayed(&program, &[], &record);
            assert_eq!(run.drawn, 64 * slots, "{source}");
            let state = run.session().states[0].as_ref().unwrap();
            assert_eq!(state[..state.len() - 1], unhex(expected), "{source}");
        }
    }
}

const TWO_SLOTS: &str = "protocol P {
    role A { public a = random(u8); public x = random(F); nonce b = random(u16);
      public w = random(UInt<512>); }
    role B { knows A.a; knows A.x; knows A.w; }
    step s { A { let on = true; } A -> B: on; B { let y = x + 1; let c = random(u8); } }
    verify B { assert y - x == 1 && w == w; } }";

#[test]
fn a_draw_after_a_two_slot_draw_reads_the_next_slot() {
    let record = unhex(ZERO_SEED_SLOTS);
    let program = program(&format!("field F = {P521};\n{TWO_SLOTS}"));
    let direct = program.direct().unwrap().unwrap();
    let lens: Vec<_> = direct.draws.iter().map(|d| d.len).collect();
    assert_eq!(lens, [1, 82, 2, 64, 1]);
    let run = replayed(&program, &[], &record);
    assert_eq!(run.drawn, record.len());
    assert_eq!(run.session().accepted, [false, true]);
    let x = "01295f0cabbff7a0ec07845f23c5e9d820b73cd81b2b70717ee51e3a5495875788627ef3e93cea4f85ef71d7d9c32ef49367875f845488c2dde3ab5dede4fcba6ad5";
    let slot = |n: usize| &record[64 * n..64 * (n + 1)];
    let a = [&slot(0)[..1], &unhex(x), &slot(3)[..2], slot(4), &[1]].concat();
    assert_eq!(run.session().states[0], Some(a));
    let b = run.session().states[1].as_ref().unwrap();
    assert_eq!(b.last(), Some(&slot(5)[0]));

    assert_eq!(replayed(&program, &[], &record), run);
    for (slots, draw) in [(0, 0), (1, 1), (2, 1), (3, 2), (5, 4)] {
        let short = replayed(&program, &[], &record[..64 * slots]);
        let stopped = format!("draw {draw} has too few recorded slots");
        assert_eq!(short.end, End::Stopped(stopped), "{slots}");
    }
    let mut taken = 0;
    let unequal = direct.run_with(
        |_, _| panic!("no entry has its draws"),
        &mut |_| {
            taken += 1;
            Ok([0; 64])
        },
        &mut |_, sent| Some(sent.to_vec()),
    );
    assert_eq!(unequal, Err("draw 1 takes 128 bytes, not 64".into()));
    assert_eq!(taken, 2);
}

#[test]
fn a_secret_wide_value_costs_the_same_whatever_was_drawn() {
    for (field, order) in [("17", "big"), (P381, "little"), (P521, "big")] {
        let program = program(&format!(
            "field F = {field} encoding {order}_endian;
             protocol P {{ role A {{ secret x = random(F); secret w = random(UInt<512>);
                 secret n = random(Int<512>); }}
               step s {{ A {{ let y = x * x + x; let v = w ^ w; let m = n;
                 let held: Result<UInt<512>, F> = Result::Ok(w); let other = held;
                 let same = held == Result::Err(x); }} }} }}"
        ));
        let direct = program.direct().unwrap().unwrap();
        let profile = Profile::default_profile();
        let artifacts = direct.lower(&profile).unwrap();
        let spent = [vec![0; 256], vec![0xff; 256], unhex(ZERO_SEED_SLOTS)].map(|record| {
            let mut vm = Vm::new(&artifacts, profile.clone());
            let run = drive(
                &direct,
                &[],
                &record,
                |symbol, args| vm.execute(symbol, args),
                |symbol, _| panic!("{symbol} trapped"),
            );
            assert_eq!(run.entries.len(), 2);
            vm.gas
        });
        assert_eq!(spent[0], spent[1], "{field}");
        assert_eq!(spent[0], spent[2], "{field}");
    }
}

#[test]
fn c149_field_functions_take_and_return_wide_integers() {
    let word = "57896044618658097711785492504343953926634992332820282019728792003956564832313";
    let large = "10715086071862673209484250490600018105614048117055336074437503883703510511249361224931983788156958581275946729175531468251871452856923140435984577574698574803934567774824230985421074605062371141877954182153046474983581941267398767559165543946077062914571196477686542167660429831652624386837206655723697";
    let exponent = "2582249878086908589655919172003011874329705792829223512830659356540647622016841194629645353280137982551630623801394331653";
    for (field, len, value_type, value, expected) in [
        ("17", 1, "u256", "14", ["13", "12", "1", "12"]),
        (
            P257,
            33,
            "UInt<512>",
            "116861031711507117942968879996637373555345612423250313509121155759695164604414",
            [
                "200",
                word,
                "55043753493809387645260715980340823757549535110486718817034472051945286192868",
                "92042841982749281830130217951039624452577204619936654735938326648254157026703",
            ],
        ),
    ] {
        let source = format!(
            "field F = {field};
             protocol P {{ role A {{}} step s {{ A {{
               let large: UInt<1024> = {large}; let e: UInt<512> = {exponent};
               let x: F = -3; let v: {value_type} = F::value(x);
               let a = F::reduce(200u8); let b = F::reduce({word}u256); let c = F::reduce(large);
               let d = pow(x, e); }} }} }}"
        );
        let run = on_both(&program(&source), &[]);
        let integer = |digits: &str| Integer::parse(digits, 10).unwrap();
        let mut state = [
            integer(large).to_be_bytes(128),
            integer(exponent).to_be_bytes(64),
            integer(value).to_be_bytes(len),
            integer(value).to_be_bytes(if len == 1 { 32 } else { 64 }),
        ]
        .concat();
        state.extend(expected.map(|x| integer(x).to_be_bytes(len)).concat());
        assert_eq!(run.session().states[0], Some(state), "{source}");
    }
}

#[test]
fn a_draw_of_an_integer_above_512_bits_is_refused() {
    let source = "protocol P { role A { let x = random(UInt<768>); } step s { A { let y = x; } } }";
    let errors = load(source).unwrap_err().diagnostics;
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(text(source, errors[0].span), "UInt<768>");
}

#[test]
fn a_manifest_gives_the_length_of_every_draw() {
    let program = program(&format!("field F = {P521};\n{TWO_SLOTS}"));
    let direct = program.direct().unwrap().unwrap();
    let profile = Profile::default_profile();
    let artifacts = direct.lower(&profile).unwrap();
    let json = direct_to_json(&direct, &artifacts, &profile).unwrap();
    let encoding = format!("field-{}-be", modulus(P521).to_hex());
    for line in [
        "\"rand_len\": 320,",
        "\"rand_len\": 64,",
        "\"type\": \"UInt<512>\", \"encoding\": \"UInt<512>-be\", \"len\": 64,",
        "{ \"role\": \"A\", \"var\": \"w\", \"step\": null, \"type\": \"UInt<512>\" }",
        &format!("\"type\": \"F\", \"encoding\": \"{encoding}\", \"len\": 82 }}"),
    ] {
        assert!(json.contains(line), "{line}\n{json}");
    }

    let q = "field-0xd01-le";
    for (name, field, len) in [
        ("UInt<512>", None, Some(64)),
        ("Int<512>", None, Some(64)),
        ("UInt<768>", None, None),
        ("UInt<0512>", None, None),
        ("i16", None, Some(2)),
        ("[u8; 64]", None, Some(64)),
        ("[u8; 65]", None, None),
        ("F", None, None),
        ("F", Some((&*encoding, 82)), Some(82)),
        ("F", Some((&encoding, 66)), None),
        ("F", Some((&encoding, 128)), None),
        ("Bool", Some((q, 18)), Some(18)),
        ("Q", Some((q, 17)), None),
        ("Q", Some(("field-0xd01", 18)), None),
        ("Q", Some(("field-0xd01-me", 18)), None),
        ("Q", Some(("field-0x0d01-le", 18)), None),
        ("Q", Some(("field-d01-le", 18)), None),
        ("u16", Some(("u16-be", 2)), None),
    ] {
        assert_eq!(
            Repr::recorded_draw(name, field, None),
            len,
            "{name} {field:?}"
        );
    }
    for (name, len) in [("UInt<512>", 64), ("Int<1024>", 128)] {
        let stored = Encoding::parse(&format!("{name}-be"), None).unwrap();
        assert_eq!(stored.type_name().as_deref(), Some(name));
        assert_eq!(stored.wire_len(), len..=len);
    }
    for (name, encoding) in [
        ("UInt<513>", "UInt<513>-be"),
        ("UInt<512>", "UInt<512>-le"),
        ("Int<512>", "UInt<512>-be"),
        ("i16", "u16-be"),
        ("Bool", "u8"),
    ] {
        let stored = Encoding::parse(encoding, None).and_then(|encoding| encoding.type_name());
        assert_ne!(stored.as_deref(), Some(name), "{encoding}");
    }
}

#[test]
fn malformed_wide_plans_fail_validation() {
    use milkybar_lang::Type;
    use milkybar_lang::ir::{Expr, Stmt};

    let program = program(&format!(
        "field F = {P257}; protocol P {{ role A {{}} step s {{ A {{
           let x: F = 5; let y: UInt<512> = 5; let z = y as u8; }} }} }}"
    ));
    let plan = program.plan().unwrap();
    assert!(plan.validate("typed.mb", program.checked()).is_ok());
    type Break = fn(&mut Expr);
    let cases: [(usize, Break); 5] = [
        (0, |e| match e {
            Expr::Wide { value, .. } => *value = modulus(P257),
            other => panic!("{other:?}"),
        }),
        (1, |e| match e {
            Expr::Wide { value, .. } => *value = Integer::power_of_two(512),
            other => panic!("{other:?}"),
        }),
        (1, |e| match e {
            Expr::Wide { value, .. } => *value = &Integer::ZERO - &1.into(),
            other => panic!("{other:?}"),
        }),
        (1, |e| match e {
            Expr::Wide { ty, .. } => *ty = Type::U(Bits::B256),
            other => panic!("{other:?}"),
        }),
        (2, |e| match e {
            Expr::Cast { ty, .. } => *ty = Type::Bool,
            other => panic!("{other:?}"),
        }),
    ];
    for (id, corrupt) in cases {
        let mut broken = plan.clone();
        let Stmt::Let { value, .. } = &mut broken.sequence.computations[id] else {
            panic!("computation {id} is a binding");
        };
        corrupt(value);
        let error = broken.validate("typed.mb", program.checked());
        let error = error.expect_err(&format!("{:?}", broken.sequence.computations[id]));
        assert!(error.message.contains("not well typed"), "{error:?}");
    }
}

#[test]
fn h15_a_distinct_type_draws_sends_and_stores_the_value_inside_it() {
    let source = format!(
        "field F = {P521};
         type Key = distinct F; type Outer = distinct Key; type Tag = distinct UInt<512>;
         struct Held {{ key: Key, tags: [Tag; 2] }}
         protocol P {{
           role A {{ public a = random(Key); secret b = random(Outer); public c = random(Tag); }}
           role B {{ knows A.a; knows A.c; }}
           step s {{ A {{ let key = Key(-1); let held = Held {{ key: key, tags: [Tag(7), Tag(8)] }}; }}
             A -> B: key; A -> B: held;
             B {{ let sum = held.key.value + 2; let same = held.key == key; }} }}
           verify B {{ assert same && sum == 1 && held.tags[1].value == 8; }} }}"
    );
    let program = program(&source);
    let direct = program.direct().unwrap().unwrap();
    let lens: Vec<_> = direct.draws.iter().map(|d| d.len).collect();
    assert_eq!(lens, [82, 82, 64]);
    let record = unhex(ZERO_SEED_SLOTS);
    let run = replayed(&program, &[], &record);
    assert_eq!(run.drawn, 320);
    assert_eq!(run.session().accepted, [false, true]);

    let modulus = modulus(P521);
    let reduced = |bytes: &[u8]| {
        let (_, rest) = Integer::from_be_bytes(bytes).div_rem(&modulus).unwrap();
        rest.to_be_bytes(66)
    };
    let drawn = [reduced(&record[..82]), reduced(&record[128..210])];
    let last = (&modulus - &1.into()).to_be_bytes(66);
    let number = |n: u64| Integer::from(n).to_be_bytes(64);
    let held = [&last[..], &number(7), &number(8)].concat();
    let tag = &record[256..320];
    for (message, bytes) in [&drawn[0][..], tag, &last, &held].into_iter().enumerate() {
        assert_eq!(run.sent(message), bytes, "{message}");
    }
    let state = [&drawn[0][..], &drawn[1], tag, &last, &held].concat();
    assert_eq!(run.session().states[0], Some(state));
    for message in [2, 3] {
        let mut payload = run.sent(message).to_vec();
        payload[..66].copy_from_slice(&modulus.to_be_bytes(66));
        let run = replayed(&program, &[(message, &payload)], &record);
        assert_eq!(
            blocked_or_rejected(&run, 1).kind,
            AssertKind::Decode(message)
        );
    }

    let profile = Profile::default_profile();
    let artifacts = direct.lower(&profile).unwrap();
    let json = direct_to_json(&direct, &artifacts, &profile).unwrap();
    let field = format!(
        "\"F\", \"encoding\": \"field-{}-be\", \"len\": 82",
        modulus.to_hex()
    );
    for (name, ty) in [("a", &*field), ("b", &field), ("c", "\"UInt<512>\"")] {
        let draw = format!("\"var\": \"{name}\", \"step\": null, \"type\": {ty} }}");
        assert!(json.contains(&draw), "{draw}\n{json}");
    }
}

#[test]
fn r7_a_check_of_the_whole_protocol_reads_wide_state() {
    let source = |check: &str| {
        format!(
            "field F = {P257}; field L = {P381} encoding little_endian;
             protocol P {{
               role A {{ secret k = random(F); secret n: Int<512> = -9; public l: L = 258; }}
               role B {{ knows A.l; }}
               step s {{ A {{ let x: F = -1; let w: UInt<1024> = 5; }} A -> B: x; A -> B: w;
                 B {{ let y = x * x; let v = w + 1; }} }}
               verify {{ {check} }} }}"
        )
    };
    let record = unhex(ZERO_SEED_SLOTS);
    let holds = source(
        "assert A.x == B.x && B.y == 1; assert A.w + 1 == B.v && A.l == B.l;
         assert A.n == -9; assert A.k - A.k + 1 == B.y;",
    );
    let checked = program(&holds);
    let run = replayed(&checked, &[], &record);
    assert_eq!(run.session().global, Some(Ok(())));
    let two = [&[0; 32][..], &[2]].concat();
    let run = replayed(&checked, &[(1, &two)], &record);
    let Some(Err(site)) = &run.session().global else {
        panic!("{run:?}");
    };
    assert_eq!(text(&holds, site.span), "assert A.x == B.x && B.y == 1");
    let run = replayed(&checked, &[(1, &[0xff; 33])], &record);
    assert_eq!(run.session().global, None);
    for check in ["assert A.n == 9;", "assert A.k == 0;", "assert B.v == 5;"] {
        let run = replayed(&program(&source(check)), &[], &record);
        assert!(matches!(run.session().global, Some(Err(_))), "{check}");
    }
}

#[test]
fn a_role_keeps_the_contracts_of_wide_functions() {
    let source = format!(
        "field F = {P257};
         fn half(x: UInt<512>) -> UInt<512> requires x > 1 << 300 ensures result * 2 == x {{ return x / 2; }}
         fn inverse(x: F) -> F requires x != 0 ensures result != 1 {{ return inv(x); }}
         protocol P {{ role A {{}} role B {{}}
           step s {{ A {{ let x: UInt<512> = 1 << 400; let y: F = 3; }} A -> B: x; A -> B: y;
             B {{ let h = half(x); let i = inverse(y); }} }}
           verify B {{ assert h * 2 == x && i * y == 1; }} }}"
    );
    let program = program(&source);
    let direct = program.direct().unwrap().unwrap().with_contracts();
    let run = engines(&direct, &[], &[]);
    assert_eq!(run.session().accepted, [false, true]);
    let number = |n: u64, len| Integer::from(n).to_be_bytes(len);
    let mut odd = vec![0; 64];
    (odd[0], odd[63]) = (1, 1);
    for (message, payload, clause) in [
        (0, number(9, 64), "requires x > 1 << 300"),
        (0, odd, "ensures result * 2 == x"),
        (1, number(0, 33), "requires x != 0"),
        (1, number(1, 33), "ensures result != 1"),
    ] {
        let run = engines(&direct, &[(message, &payload)], &[]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(text(&source, site.span), clause);
    }
}

#[test]
fn an_instance_with_type_arguments_crosses_a_message_and_state() {
    let program = program(
        "field F = 97;
         struct Pair<A, B> { a: A, b: B }
         struct Row<T, const N: usize> { cells: [T; N] }
         fn swap<A, B>(p: Pair<A, B>) -> Pair<B, A> { return Pair { a: p.b, b: p.a }; }
         fn push<T, const N: usize>(r: Row<T, N>, x: T) -> Row<T, N + 1> {
           let mut cells = [x; N + 1];
           for i in 0..N { cells[i] = r.cells[i]; }
           return Row { cells: cells };
         }
         fn or_else<T>(c: Checked<T>, d: T) -> T { if c.ok { return c.v; } return d; }
         protocol P {
           role A { let base: Pair<F, [i8; 2]> = Pair { a: 96, b: [-1, 2] }; } role B {}
           step s { A { let p = swap(base); } A -> B: p; }
           step t {
             B {
               let row: Row<Pair<[i8; 2], F>, 0> = Row { cells: [] };
               let q = push(push(row, p), swap(swap(p)));
               let n = or_else::<u16>(checked_mul(256u16, 256), 9);
             }
             B -> A: q;
           }
           verify A { assert q.cells == [swap(base), p]; }
           verify B { assert n == 9 && swap(p).a + 1 == 0; }
         }",
    );
    let run = on_both(&program, &[]);
    assert_eq!(run.sent(0), [0xff, 2, 96]);
    assert_eq!(run.sent(1), [0xff, 2, 96, 0xff, 2, 96]);
    assert_eq!(run.session().accepted, [true, true]);
    let high: Script = &[(0, &[0xff, 2, 97])];
    let refused = on_both(&program, high);
    blocked_or_rejected(&refused, 1);
}

#[test]
fn a_structure_with_wide_type_arguments_crosses_a_message_and_state() {
    let program = program(&format!(
        "field F = {P257};
         struct Pair<A, B> {{ a: A, b: B }}
         fn id<T>(x: T) -> T {{ return x; }}
         fn swap<A, B>(p: Pair<A, B>) -> Pair<B, A> {{ return Pair {{ a: p.b, b: p.a }}; }}
         fn widened<T, const N: usize>(t: T, x: UInt<N>) -> Pair<T, UInt<2 * N>> {{
           return Pair {{ a: t, b: x as UInt<2 * N> }};
         }}
         protocol P {{
           role A {{ secret x = random(F); secret w = random(UInt<512>); }}
           role B {{}}
           step s {{
             A {{ let drawn = swap(Pair {{ a: x, b: id(w) }});
               let p: Pair<UInt<512>, F> = Pair {{ a: 1 << 300, b: -1 }};
               let q = widened([p], p.a); }}
             A -> B: p; A -> B: q;
             B {{ let r = swap(p); let sum = q.b + 1; let kept = id(r.a) + 1 == 0; }}
             B -> A: r;
           }}
           verify A {{ assert swap(r) == p; }}
           verify B {{ assert kept && q.a[0] == p && sum == (1 << 300) + 1; }}
         }}"
    ));
    let record = unhex(ZERO_SEED_SLOTS);
    let run = replayed(&program, &[], &record);
    assert_eq!(run.session().accepted, [true, true]);
    let (_, x) = Integer::from_be_bytes(&record[..49])
        .div_rem(&modulus(P257))
        .unwrap();
    let (x, w) = (x.to_be_bytes(33), &record[64..128]);
    let one = Integer::from(1);
    let a = Integer::power_of_two(300);
    let b = (&modulus(P257) - &one).to_be_bytes(33);
    let p = [&a.to_be_bytes(64)[..], &b].concat();
    let q = [&p[..], &a.to_be_bytes(128)].concat();
    let r = [&b[..], &a.to_be_bytes(64)].concat();
    for (message, bytes) in [&p, &q, &r].into_iter().enumerate() {
        assert_eq!(run.sent(message), bytes, "{message}");
    }
    let state = [&x[..], w, w, &x, &p, &q, &r].concat();
    assert_eq!(run.session().states[0], Some(state));
    let high = [&p[..64], &modulus(P257).to_be_bytes(33)].concat();
    let refused = replayed(&program, &[(0, &high)], &record);
    let site = blocked_or_rejected(&refused, 1);
    assert_eq!(site.kind, AssertKind::Decode(0));
}

#[test]
fn a_generic_item_cannot_take_the_name_of_an_entry() {
    for (item, name) in [
        ("struct A_State<T> { x: T }", "A_State"),
        ("fn A_step_s_0<T>(x: T) -> T { return x; }", "A_step_s_0"),
    ] {
        let source = format!(
            "{item} protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ let q = 3u64; }} A -> B: q; }} verify B {{ assert q == 3; }} }}"
        );
        let error = program(&source).direct().err().unwrap();
        let message = format!("the name `{name}` is needed for an entry");
        assert!(format!("{error:?}").contains(&message), "{error:?}");
    }
}

#[test]
fn malformed_match_plans_fail_validation() {
    use milkybar_lang::Type;
    use milkybar_lang::ir::{Arm, Expr, Stmt, Variant};
    use milkybar_lang::preview;
    use milkybar_proto::plan::Program;

    let source = "struct Choice { index: u32, some: u8 }
        protocol P { role A {} step s { A { let c = Choice { index: 0, some: 1 }; let x = 7u8; let y = 0u8; } } }";
    let loaded = preview::check("typed.mb", |_| Some(source.to_string()));
    let mut checked = loaded.checked.unwrap();
    checked.program.structs[0].variants = [("Some", 1..2), ("None", 2..2)]
        .map(|(name, fields)| Variant {
            name: name.into(),
            fields,
        })
        .into();
    let program = Program::new("typed.mb", loaded.sources, checked).unwrap();
    let at = Span::new(0, 0);
    let byte = || Type::U(Bits::B8);
    let read = |name: &str, ty| Expr::Local {
        name: name.into(),
        ty,
        span: at,
    };
    let arms = vec![
        Arm {
            variant: 1,
            bindings: Vec::new(),
            value: read("x", byte()),
            span: at,
        },
        Arm {
            variant: 0,
            bindings: vec![("v".into(), byte())],
            value: read("v", byte()),
            span: at,
        },
    ];
    let choice = read("c", Type::Struct(0));
    type Break = fn(&mut Expr, &mut Vec<Arm>, &mut Type);
    let cases: [Break; 8] = [
        |_, arms, _| arms.truncate(1),
        |_, arms, _| arms[1] = arms[0].clone(),
        |_, arms, _| arms.push(arms[0].clone()),
        |_, arms, _| arms[0].variant = 2,
        |_, arms, _| arms[1].bindings[0].1 = Type::U(Bits::B16),
        |_, arms, _| arms[0].bindings.push(("w".into(), Type::U(Bits::B8))),
        |_, _, ty| *ty = Type::Bool,
        |subject, _, _| {
            *subject = Expr::Bool {
                value: true,
                span: Span::new(0, 0),
            };
        },
    ];
    for (id, corrupt) in cases.into_iter().enumerate() {
        let (mut subject, mut arms, mut ty) = (choice.clone(), arms.clone(), byte());
        corrupt(&mut subject, &mut arms, &mut ty);
        let mut broken = program.plan().unwrap().clone();
        let Stmt::Let { value, .. } = &mut broken.sequence.computations[2] else {
            panic!("a binding");
        };
        *value = Expr::Match {
            subject: Box::new(subject),
            arms,
            ty,
            span: at,
        };
        let error = broken.validate("typed.mb", program.checked());
        let error = error.expect_err(&format!("case {id}"));
        assert!(error.message.contains("not well typed"), "{id}: {error:?}");
    }
}

#[test]
fn wide_payloads_of_variants_agree_on_both_engines() {
    let source = format!(
        "field F = {P257};
         enum Amount {{ None, Small(u16), Big(UInt<512>), Pair(Int<768>, F), All([UInt<512>; 2]) }}
         enum Num<const B: usize> {{ Zero, Wide(UInt<B>), Signed(Int<B>) }}
         struct Two {{ a: UInt<512>, b: UInt<512> }}
         const BIG: Amount = Amount::Big(1 << 511u32);
         const SOME: [Option<F>; 2] = [Option::Some(-5), Option::None];
         fn total(a: Amount) -> UInt<1024> {{
             return match a {{
                 Amount::Pair(i, f) => ((i + 5) as UInt<1024>) + (F::value(f) as UInt<1024>),
                 Amount::Small(x) => x as UInt<1024>,
                 Amount::Big(x) => (x as UInt<1024>) * (x as UInt<1024>),
                 Amount::All(xs) => (xs[0] - xs[1]) as UInt<1024>,
                 Amount::None => 0,
             }};
         }}
         fn number<const B: usize>(x: UInt<B>) -> Num<B> {{
             if x == 0 {{ return Num::Zero; }}
             return Num::Wide(x);
         }}
         fn widened<const B: usize>(n: Num<B>) -> UInt<B> {{
             return match n {{ Num::Zero => 0, Num::Wide(x) => x, Num::Signed(x) => x as UInt<B> }};
         }}
         fn swapped(p: Two, o: Option<UInt<512>>) -> Two {{
             let mut q = p;
             q = match o {{ Option::Some(x) => Two {{ a: q.b + x, b: q.a }}, Option::None => q }};
             return q;
         }}
         fn doubled(o: Option<UInt<512>>) -> Option<UInt<512>> {{
             return match o {{ Option::Some(x) => Option::Some(x + x), Option::None => o }};
         }}
         fn divided(a: UInt<512>, b: UInt<512>) -> Result<UInt<512>, Int<512>> {{
             if b == 0 {{ return Result::Err(-1); }}
             return Result::Ok(a / b);
         }}
         test \"values\" {{
             assert total(BIG) == 1 << 1022u32 && total(Amount::None) == 0;
             assert total(Amount::Pair(-2, 7)) == 10 && total(Amount::Small(9)) == 9;
             assert total(Amount::All([1 << 300u32, 1])) == (1 << 300u32) - 1;
             assert match SOME[0] {{ Option::Some(f) => f * f == 25, Option::None => false }};
             assert SOME[1] == Option::None && SOME[1] != Option::Some(0);
         }}
         test \"equality\" {{
             assert BIG == Amount::Big(1 << 511u32) && BIG != Amount::Big(1 << 510u32);
             assert Amount::Big(0) != Amount::None && Amount::Pair(-1, 2) == Amount::Pair(-1, 2);
             assert divided(100, 7) == Result::Ok(14) && divided(100, 0) == Result::Err(-1);
         }}
         test \"generics\" {{
             assert widened(number::<512>(1 << 511u32)) == 1 << 511u32;
             assert widened(number::<768>(0)) == 0 && widened(number::<64>(7)) == 7;
             assert number::<256>(7) == Num::Wide(7);
         }}
         test \"copies\" {{
             let p = swapped(Two {{ a: 1, b: 2 << 300u32 }}, Option::Some(3));
             assert p == Two {{ a: (2 << 300u32) + 3, b: 1 }} && swapped(p, Option::None) == p;
             let mut kept: Option<UInt<512>> = Option::Some(1);
             let mut sum: UInt<512> = 0;
             for i in 0..300 {{
                 sum = match kept {{ Option::Some(x) => sum ^ x, Option::None => sum }};
                 kept = match kept {{ Option::Some(x) => doubled(Option::Some(x)), Option::None => kept }};
             }}
             assert sum == (1 << 300u32) - 1 && kept == Option::Some(1 << 300u32);
         }}
         test \"overflow\" {{ assert doubled(Option::Some(1 << 511u32)) == Option::None; }}
         test \"cast\" {{ assert total(Amount::Pair(-6, 0)) == 0; }}
         test \"unsigned\" {{ assert total(Amount::All([1, 2])) == 0; }}"
    );
    let overflow = |at| (Some(TrapKind::ArithmeticOverflow), at);
    let mut expected = vec![(None, ""); 4];
    expected.extend(["x + x", "((i + 5) as UInt<1024>)", "(xs[0] - xs[1])"].map(overflow));
    assert_eq!(test_ends(&source), expected);
}

#[test]
fn a_wide_type_that_only_an_arm_computes_with_is_linked() {
    let source = "fn third(o: Option<Int<768>>) -> bool {
             return match o { Option::Some(x) => x / 3 == -2, Option::None => false };
         }
         fn held(o: Option<UInt<512>>) -> bool {
             return match o { Option::Some(x) => true, Option::None => false };
         }
         test \"t\" { assert third(Option::Some(-7)) && held(Option::Some(1)); }";
    assert_eq!(test_ends(source), [(None, "")]);
}

#[test]
fn the_zeros_of_other_variants_use_the_budget_of_a_constant() {
    let source = |bits| {
        format!(
            "enum Table {{ All([UInt<{bits}>; 4096]), Key(u8) }} const KEY: Table = Table::Key(1);
             test \"t\" {{ assert KEY == KEY; }}"
        )
    };
    assert!(load(&source(2048)).is_ok());
    let errors = load(&source(4096)).unwrap_err().diagnostics;
    assert_eq!(errors.len(), 1, "{errors:?}");
    let message = "constant is too large to fold (needs 65537 words";
    assert!(errors[0].message.starts_with(message), "{errors:?}");
}

#[test]
fn wide_variants_cross_messages_and_stay_in_state() {
    let source = format!(
        "field F = {P257} encoding little_endian;
         enum Offer {{ None, Bid(UInt<512>, u8), Pair([F; 2]) }}
         protocol P {{ role A {{ public x = random(F); public n = random(UInt<512>); }} role B {{}}
           step s {{ A {{ let pair = Offer::Pair([-1, 5]); let done: Result<Int<512>, F> = Result::Err(7);
               let kept = Offer::Bid(n, 9); let share: Option<F> = Option::Some(x); }}
             A -> B: pair; A -> B: done;
             B {{ let big: UInt<512> = match pair {{
                   Offer::Pair(p) => F::value(p[0] * p[1]), Offer::Bid(a, b) => a, Offer::None => 0 }};
                  let echo = Offer::Bid(big, 3); }}
             B -> A: echo; }}
           verify A {{ assert share == Option::Some(x) && echo != kept && match echo {{
               Offer::Bid(a, b) => a > 5 && b == 3, Offer::Pair(p) => false, Offer::None => false }}; }}
           verify B {{ assert match done {{ Result::Err(f) => f != 0, Result::Ok(i) => i == -2 }}; }} }}"
    );
    let program = program(&source);
    let record = unhex(ZERO_SEED_SLOTS);
    let run = replayed(&program, &[], &record[..128]);
    assert_eq!(run.session().accepted, [true, true]);

    let m = modulus(P257);
    let little = |x: &Integer| {
        let mut bytes = x.to_be_bytes(33);
        bytes.reverse();
        bytes
    };
    let [less_one, five] = [&m - &1.into(), 5.into()].map(|x: Integer| little(&x));
    let echoed = (&m - &5.into()).to_be_bytes(64);
    let pair = [&[0, 0, 0, 2][..], &less_one, &five].concat();
    let done = [&[0, 0, 0, 1][..], &little(&7.into())].concat();
    let echo = [&[0, 0, 0, 1][..], &echoed, &[3]].concat();
    for (message, bytes) in [&pair, &done, &echo].into_iter().enumerate() {
        assert_eq!(run.sent(message), bytes, "{message}");
    }
    let state = [
        [&[0, 0, 0, 2][..], &[0; 65], &less_one, &five].concat(),
        [&[0, 0, 0, 1][..], &[0; 64], &little(&7.into())].concat(),
        echoed,
        [&echo[..], &[0; 66]].concat(),
    ]
    .concat();
    assert_eq!(run.session().states[1], Some(state));
    let a = run.session().states[0].as_ref().unwrap();
    let (x, n) = (&a[..33], &a[33..97]);
    assert_ne!(x, [0; 33]);
    let kept = [&[0, 0, 0, 1][..], n, &[9], &[0; 66]].concat();
    let share = [&[0, 0, 0, 1][..], x].concat();
    assert!(a.ends_with(&[&kept[..], &share, &echo, &[0; 66]].concat()));

    let ok = [&[0; 4][..], &[0xff; 63], &[0xfe]].concat();
    let script: [(usize, &[u8]); 1] = [(1, &ok)];
    let run = replayed(&program, &script, &record[..128]);
    assert_eq!(run.session().accepted, [true, true]);

    let not_canonical = [&[0, 0, 0, 2][..], &five, &little(&m)].concat();
    let unknown = [&[0, 0, 0, 3][..], &[0; 66]].concat();
    let direct = program.direct().unwrap().unwrap();
    for (message, payload, component) in [
        (0, &not_canonical[..], "pair.Pair.0[1]"),
        (0, &unknown, "pair"),
        (0, &pair[..69], "pair.Pair.0[1]"),
        (1, &ok[..67], "done.Ok.0"),
        (1, &[&ok[..], &[0]].concat(), "done"),
    ] {
        let run = replayed(&program, &[(message, payload)], &record[..128]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(message), "{payload:?}");
        let malformed = direct.malformed(message, payload).unwrap();
        assert_eq!(malformed.component, component, "{payload:?}");
    }
    let run = replayed(&program, &[(0, &not_canonical)], &record[..128]);
    assert_eq!(run.session().states[1], None);
}

#[test]
fn e10_a_match_on_a_variant_with_a_secret_wide_payload_is_refused() {
    for ty in ["UInt<512>", "F"] {
        let protocol = |compute: &str| {
            program(&format!(
                "field F = {P257};
                 protocol P {{ role A {{ secret x = random({ty}); let o: Option<{ty}> = Option::Some(x); }}
                   step s {{ A {{ let on = true; {compute} }} }} }}"
            ))
        };
        let kept = protocol("let copy = o; let same = copy == o;");
        let direct = kept.direct().unwrap().unwrap();
        assert!(direct.lower(&Profile::default_profile()).is_ok(), "{ty}");
        for compute in [
            "let y = match o { Option::Some(v) => 1u8, Option::None => 2 };",
            "if o == Option::None { let z = 1u8; }",
        ] {
            let program = protocol(compute);
            let errors = program.direct().unwrap_err();
            let codes: Vec<_> = errors.iter().map(|error| error.code).collect();
            assert_eq!(codes, [codes::SECRET_BRANCH], "{compute}: {errors:?}");
        }
    }
}
