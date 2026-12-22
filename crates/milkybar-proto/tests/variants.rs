mod common;

use common::session::{End, blocked_or_rejected, load, on_both, program, text};
use milkybar_core::codes::SECRET_SENT;
use milkybar_lang::{TrapKind, codes};
use milkybar_proto::AssertKind;
use milkybar_proto::encoding::Defect;
use milkybar_proto::manifest::direct_to_json;
use milkybar_proto::plan::compile;
use milkybar_vm::Profile;

const DECISION: &str = "enum Decision { Accepted(u64), Declined, Split(u16, bool) }
    struct Order { number: u16, decision: Decision, paid: bool }
    fn amount(d: Decision) -> u64 {
        return match d {
            Decision::Split(n, up) => n as u64 + (up as u64),
            Decision::Accepted(n) => n,
            Decision::Declined => 0,
        };
    }
    protocol P { role A {} role B {}
      step s { A { let one = Decision::Accepted(258); let none = Decision::Declined;
          let order = Order { number: 7, decision: Decision::Split(3, true), paid: true };
          let all = [Decision::Declined, one, Decision::Split(9, false)]; }
        A -> B: one; A -> B: none; A -> B: order; A -> B: all;
        B { let sum = amount(one) + amount(none) + amount(order.decision) + amount(all[1]);
          let back = all; }
        B -> A: sum; B -> A: back; }
      verify A { assert back == all && sum == 520; }
      verify B { assert none == Decision::Declined && order.paid && all[0] == none; } }";

const ONE: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2];
const ORDER: [u8; 10] = [0, 7, 0, 0, 0, 2, 0, 3, 1, 1];
const ALL: [u8; 23] = [
    0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 2, 0, 9, 0,
];

#[test]
fn r6_a_variant_is_its_index_and_its_own_payload_at_any_depth() {
    let program = program(DECISION);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    assert_eq!(run.sent(0), ONE);
    assert_eq!(run.sent(1), [0, 0, 0, 1]);
    assert_eq!(run.sent(2), ORDER);
    assert_eq!(run.sent(3), ALL);
    assert_eq!(run.sent(4), [0, 0, 0, 0, 0, 0, 2, 8]);
    assert_eq!(run.sent(5), ALL);

    let direct = program.direct().unwrap().unwrap();
    let profile = Profile::default_profile();
    let manifest = direct_to_json(&direct, &direct.lower(&profile).unwrap(), &profile).unwrap();
    let decision = "enum(Accepted: u64-be, Declined, Split: (u16-be, bool-u8))";
    for layout in [
        format!("\"type\": \"Decision\", \"encoding\": \"{decision}\", \"len\": 15"),
        format!(
            "\"encoding\": \"{{number: u16-be, decision: {decision}, paid: bool-u8}}\", \"len\": 18"
        ),
        format!("\"encoding\": \"[{decision}; 3]\", \"len\": 45"),
    ] {
        assert!(manifest.contains(&layout), "{layout}: {manifest}");
    }
    let dump = program.to_string();
    for line in [
        "enum Decision { Accepted(u64), Declined, Split(u16, bool) }\n".to_string(),
        format!("binding 0 -> binding 4: {decision}, 4 to 12 bytes, step s,"),
    ] {
        assert!(dump.contains(&line), "{line}: {dump}");
    }
}

#[test]
fn m25_every_malformed_variant_rejects_before_the_receiver_computes() {
    let length = |expected, found| Defect::Length { expected, found };
    let unknown = |index| Defect::Variant { index, variants: 3 };
    let changed = |bytes: &[u8], at: usize, byte| {
        let mut bytes = bytes.to_vec();
        bytes[at] = byte;
        bytes
    };
    let cases = [
        (0, vec![], "one", length(4, 0)),
        (0, vec![0, 0, 0, 3], "one", unknown(3)),
        (0, vec![1, 0, 0, 1], "one", unknown(0x0100_0001)),
        (0, ONE[..11].to_vec(), "one.Accepted.0", length(8, 7)),
        (0, [&ONE[..], &[0]].concat(), "one", length(12, 13)),
        (0, vec![0, 0, 0, 2, 0, 3, 2], "one.Split.1", Defect::Bool(2)),
        (1, vec![0, 0, 0, 1, 0], "none", length(4, 5)),
        (2, changed(&ORDER, 5, 3), "order.decision", unknown(3)),
        (
            2,
            changed(&ORDER, 8, 9),
            "order.decision.Split.1",
            Defect::Bool(9),
        ),
        (2, changed(&ORDER, 9, 9), "order.paid", Defect::Bool(9)),
        (2, ORDER[..9].to_vec(), "order.paid", length(1, 0)),
        (3, changed(&ALL, 7, 7), "all[1]", unknown(7)),
        (3, changed(&ALL, 22, 7), "all[2].Split.1", Defect::Bool(7)),
        (3, ALL[..16].to_vec(), "all[2]", length(4, 0)),
        (3, [&ALL[..], &[0]].concat(), "all", length(23, 24)),
    ];
    let program = program(DECISION);
    let direct = program.direct().unwrap().unwrap();
    for (message, bytes, component, defect) in cases {
        let run = on_both(&program, &[(message, &bytes)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(message), "{bytes:?}");
        assert_eq!(run.session().states[1], None);
        assert_eq!(run.session().sent[4..], [None, None]);
        assert_eq!(run.session().accepted, [false, false]);
        let malformed = direct.malformed(message, &bytes).expect(component);
        assert_eq!(
            (malformed.component.as_str(), malformed.defect),
            (component, defect)
        );
    }
}

#[test]
fn m25_a_field_value_inside_a_variant_is_canonical() {
    let program = program(
        "field F = 17u256; type Id = distinct u8;
         enum E { Pair([F; 2], Id), None }
         protocol P { role A {} role B {}
           step s { A { let e = E::Pair([16, 1], Id(9)); } A -> B: e;
             B { let sum = match e { E::Pair(fs, id) => fs[0] + fs[1], E::None => 5 }; } }
           verify B { assert sum == 0; } }",
    );
    let run = on_both(&program, &[]);
    assert_eq!(run.sent(0), [0, 0, 0, 0, 16, 1, 9]);
    assert_eq!(run.session().accepted, [false, true]);
    let direct = program.direct().unwrap().unwrap();
    let malformed = direct.malformed(0, &[0, 0, 0, 0, 16, 17, 9]).unwrap();
    assert_eq!(malformed.component, "e.Pair.0[1]");
    assert_eq!(malformed.defect, Defect::Field { modulus: 17.into() });
    let run = on_both(&program, &[(0, &[0, 0, 0, 0, 16, 17, 9])]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(0));
}

#[test]
fn a_variant_is_kept_in_a_state_with_zeros_for_every_other_payload() {
    let program = program(
        "enum Phase { Open(u16), Closed, Paid(bool, u8) }
         protocol P { role A { let first = Phase::Open(258); } role B {}
           step s { A { let now = Phase::Paid(true, 7); } A -> B: now; }
           step t { B { let mut seen = [Phase::Closed; 2]; } }
           step u { B { seen[1] = now; } }
           step v { B { let same = seen[1] == now && seen[0] == Phase::Closed; } B -> A: same; }
           verify A { assert first == Phase::Open(258) && now != first && same; }
           verify B { assert same; } }",
    );
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    let paid = [0, 0, 0, 2, 0, 0, 1, 7];
    let closed = [0, 0, 0, 1, 0, 0, 0, 0];
    let states = &run.session().states;
    let first = [0, 0, 0, 0, 1, 2, 0, 0];
    let same: &[u8] = &[1];
    let a = [&first, &paid, same].concat();
    let b = [&paid[..], &closed, &paid, same].concat();
    assert_eq!(*states, [Some(a), Some(b)]);
    assert_eq!(run.sent(0), [0, 0, 0, 2, 1, 7]);
}

#[test]
fn a_role_matches_on_a_value_it_received() {
    let source = "enum Decision { Accepted(u8), Declined }
        protocol P { role A {} role B {}
          step s { A { let d = Decision::Accepted(4); } A -> B: d;
            B { let n = 9u8;
              let share = match d { Decision::Accepted(n) => 100 / n, Decision::Declined => n };
              let mut kept = 0u8;
              for i in 0u8..2 {
                if match d { Decision::Accepted(i) => i == 4, Decision::Declined => true } {
                  let n = share;
                  kept = kept + match d { Decision::Accepted(d) => d + n, Decision::Declined => i };
                }
              } } }
          verify B { assert share == 25 && kept == 58; assert n == 9; }
          verify { assert match A.d { Decision::Accepted(n) => n == 4, Decision::Declined => B.n == 0 }; } }";
    let program = program(source);
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    assert_eq!(run.session().global, Some(Ok(())));

    let run = on_both(&program, &[(0, &[0, 0, 0, 1])]);
    assert_eq!(run.session().accepted, [false, false]);
    let state = run.session().states[1].as_deref().unwrap();
    assert_eq!(state, [0, 0, 0, 1, 0, 9, 9, 1]);

    let run = on_both(&program, &[(0, &[0, 0, 0, 0, 0])]);
    let End::Trapped { kind, span, .. } = run.end else {
        panic!("{run:?}");
    };
    assert_eq!(
        (kind, text(source, span)),
        (TrapKind::DivisionByZero, "100 / n")
    );
}

#[test]
fn nested_matches_keep_their_own_bindings() {
    let program = program(
        "enum Opt { Some(u8), None }
         protocol P { role A { public x: u8 = 1; } role B {}
           step s { A { let a = Opt::Some(2); let b = Opt::Some(3); let c = Opt::None;
               let r = match a {
                 Opt::Some(x) => match b { Opt::Some(y) => x * 10 + y, Opt::None => x },
                 Opt::None => x };
               let t = match a {
                 Opt::Some(x) => match c { Opt::Some(x) => x, Opt::None => x + 40 },
                 Opt::None => x };
               let u = match c { Opt::Some(x) => x, Opt::None => x + 70 }; }
             A -> B: r; A -> B: t; A -> B: u; } }",
    );
    let run = on_both(&program, &[]);
    assert_eq!([run.sent(0), run.sent(1), run.sent(2)], [[23], [42], [71]]);
}

#[test]
fn e10_a_match_on_a_secret_is_refused_like_an_if_and_one_on_a_draw_is_not() {
    let protocol = |setup: &str, body: &str, sent: &str| {
        format!(
            "enum Opt {{ Some(u8), None }}
             protocol P {{ role A {{ {setup} public y: u8 = 5; }} role B {{}}
               step s {{ A {{ let ok = true; let on = Opt::Some(y); let d = Opt::Some(x); {body} }}
                 {sent}; }} }}"
        )
    };
    let draw = "let x = random(u8);";
    let of_d = "let r = match d { Opt::Some(n) => 1u8, Opt::None => 2 };";
    let payload = "let r = match d { Opt::Some(n) => n, Opt::None => 2 };";
    let arm = "let r = match on { Opt::Some(n) => n, Opt::None => x };";
    let clean = "let r = match on { Opt::Some(n) => n, Opt::None => 1 };";
    let test = "if d == Opt::None { let r = 1u8; }";
    let division = "let r = match on { Opt::Some(n) => n / x, Opt::None => 2 };";
    let direct = |source: &str| load(source).expect(source).direct().map(|_| ());
    for body in [of_d, payload, arm, clean, division] {
        assert_eq!(direct(&protocol(draw, body, "A -> B: r")), Ok(()), "{body}");
    }
    assert_eq!(direct(&protocol(draw, test, "A -> B: ok")), Ok(()));
    for setup in ["secret x = random(u8);", "nonce x = random(u8);"] {
        assert_eq!(direct(&protocol(setup, clean, "A -> B: r")), Ok(()));
        assert_eq!(direct(&protocol(setup, arm, "A -> B: ok")), Ok(()));
        for (body, code, site) in [
            (of_d, codes::SECRET_BRANCH, "d"),
            (payload, codes::SECRET_BRANCH, "d"),
            (test, codes::SECRET_BRANCH, "d == Opt::None"),
            (division, codes::SECRET_DIVISION, "x"),
        ] {
            let source = protocol(setup, body, "A -> B: ok");
            let errors = direct(&source).expect_err(body);
            let found: Vec<_> = (errors.iter())
                .map(|d| (d.code, text(&source, d.span)))
                .collect();
            assert_eq!(found, [(code, site)], "{source}");
        }
        for body in [of_d, payload, arm, division] {
            let source = protocol(setup, body, "A -> B: r");
            let errors = load(&source).expect_err(body).diagnostics;
            let found: Vec<_> = (errors.iter())
                .map(|d| (d.code, text(&source, d.span)))
                .collect();
            assert_eq!(found, [(SECRET_SENT, "r")], "{source}");
        }
    }
}

#[test]
fn a_role_draws_no_enum_and_keeps_no_unbounded_one() {
    let protocol = |body: &str| {
        format!(
            "enum Opt {{ Some(u8), None }} enum Text {{ Of(bytes), None }}
             protocol P {{ role A {{}} role B {{}}
               step s {{ A {{ {body} }} A -> B: n; }} verify B {{ assert n == 2; }} }}"
        )
    };
    for (body, reason) in [
        (
            "let n = 1u8; let o = random(Opt);",
            "a draw of type `Opt` is not supported",
        ),
        (
            "let n = 1u8; let t = Text::Of(b\"ab\");",
            "type `Text` has no message layout",
        ),
    ] {
        let errors = load(&protocol(body)).expect_err(body).diagnostics;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, codes::UNSUPPORTED, "{errors:?}");
        assert!(errors[0].message.contains(reason), "{errors:?}");
    }
}

#[test]
fn e10_a_secret_variant_is_kept_without_a_branch_on_it() {
    let protocol = |compute: &str| {
        format!(
            "enum Opt {{ Some(u8), None, Pair(u16, bool) }}
             protocol P {{ role A {{ secret x = random(u8); let d = Opt::Some(x); }}
               step s {{ A {{ let mut kept = [Opt::None; 2]; }} }}
               step t {{ A {{ kept[1] = d; {compute} }} }}
               verify A {{ assert kept[1] == d; }} }}"
        )
    };
    let refused = |compute| {
        let program = program(&protocol(compute));
        let errors = program.direct().unwrap_err();
        errors.into_iter().map(|e| e.code).collect::<Vec<_>>()
    };
    let program = program(&protocol(""));
    let direct = program.direct().unwrap().unwrap();
    assert!(direct.lower(&Profile::default_profile()).is_ok());
    let matched =
        refused("let n = match d { Opt::Some(n) => 1u8, Opt::None => 2, Opt::Pair(a, b) => 3 };");
    assert_eq!(matched, [codes::SECRET_BRANCH]);
    assert_eq!(refused("if d == Opt::None { kept[0] = d; }"), matched);
}

#[test]
fn an_instance_and_an_imported_enum_cross_a_message_and_a_state() {
    let main = "import \"lib.mb\" as lib;
        enum Slot<const N: usize> { Full([u8; N]), Empty }
        fn first(s: Slot<3>) -> u8 {
            return match s { Slot::Full(xs) => xs[0], Slot::Empty => 0 };
        }
        protocol P { role A {} role B {}
          step s { A { let s: Slot<3> = Slot::Full([7, 8, 9]); let u = lib::unit(true); }
            A -> B: s; A -> B: u; }
          step t { B { let x = first(s);
              let y = match u { lib::Unit::On(n) => n, lib::Unit::Off => 1 }; } }
          verify B { assert x == 7 && y == 5; } }";
    let lib = "pub enum Unit { On(u16), Off }
        pub fn unit(on: bool) -> Unit { if on { return Unit::On(5); } return Unit::Off; }";
    let program = compile("typed.mb", |path| match path {
        "typed.mb" => Some(main.to_string()),
        "lib.mb" => Some(lib.to_string()),
        _ => None,
    });
    let run = on_both(&program.unwrap(), &[]);
    assert_eq!(run.sent(0), [0, 0, 0, 0, 7, 8, 9]);
    assert_eq!(run.sent(1), [0, 0, 0, 0, 0, 5]);
    assert_eq!(run.session().accepted, [false, true]);
}

#[test]
fn c160_option_and_result_have_fixed_indices() {
    let program = program(
        "protocol P { role A {} role B {}
           step s { A { let none: Option<u8> = Option::None; let some = Option::Some(7u8);
               let ok: Result<u8, u16> = Result::Ok(7); let err: Result<u8, u16> = Result::Err(258); }
             A -> B: none; A -> B: some; A -> B: ok; A -> B: err; }
           verify B { assert none == Option::None && some == Option::Some(7);
             assert ok == Result::Ok(7) && err == Result::Err(258); } }",
    );
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [false, true]);
    let sent: [&[u8]; 4] = [
        &[0, 0, 0, 0],
        &[0, 0, 0, 1, 7],
        &[0, 0, 0, 0, 7],
        &[0, 0, 0, 1, 1, 2],
    ];
    for (message, bytes) in sent.into_iter().enumerate() {
        assert_eq!(run.sent(message), bytes);
        let run = on_both(&program, &[(message, &[0, 0, 0, 2])]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(message));
    }
}

#[test]
fn t2_an_option_and_a_result_cross_a_message() {
    let program = program(
        "type OrderId = distinct u64;
        enum Fault { Empty, Late(u16) }
        enum Decision { Accepted(OrderId), Declined }
        struct Reply { decision: Decision, note: Option<[u8; 2]>, status: Result<u8, Fault> }
        fn code(r: Result<u8, Fault>) -> u16 {
            return match r {
                Result::Ok(v) => v as u16,
                Result::Err(f) => match f { Fault::Late(n) => n, Fault::Empty => 1 },
            };
        }
        protocol P { role A {} role B {}
          step s { A {
              let r = Reply { decision: Decision::Accepted(OrderId(7)), note: Option::Some([1, 2]),
                  status: Result::Err(Fault::Late(300)) };
              let none: Option<u8> = Option::None; }
            A -> B: r; A -> B: none;
            B { let late = code(r.status);
              let empty = match none { Option::Some(x) => false, Option::None => true };
              let first = match r.note { Option::Some(xs) => Option::Some(xs[0]), Option::None => none }; }
            B -> A: first; }
          verify A { assert first == Option::Some(1); }
          verify B { assert late == 300 && empty && r.note != Option::None; } }",
    );
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    let reply = [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 1, 1, 2, 0, 0, 0, 1, 0, 0, 0, 1, 1, 44,
    ];
    assert_eq!(run.sent(0), reply);
    assert_eq!(run.sent(1), [0, 0, 0, 0]);
    assert_eq!(run.sent(2), [0, 0, 0, 1, 1]);
    let run = on_both(&program, &[(1, &[0, 0, 0, 1])]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(1));
}

#[test]
fn a_role_reads_a_checked_payload_and_keeps_none() {
    let protocol = |compute: &str| {
        format!(
            "enum Sum {{ Of(Checked<u8>), None }}
             fn next(x: u8) -> Option<Checked<u8>> {{ return Option::Some(checked_add(x, 1)); }}
             protocol P {{ role A {{ public x: u8 = 200; }} role B {{}}
               step s {{ A {{ {compute} }} A -> B: y; }} verify B {{ assert y == 201; }} }}"
        )
    };
    for compute in [
        "let y = match next(x) { Option::Some(c) => c.v, Option::None => 0 };",
        "let y = match Sum::Of(checked_add(x, 1)) { Sum::Of(c) => c.v, Sum::None => 0 };",
        "let y = match Option::Some(checked_add(x, 100)) {
           Option::Some(c) => select(c.ok, 0u8, 201), Option::None => 0 };",
    ] {
        let run = on_both(&program(&protocol(compute)), &[]);
        assert_eq!(run.session().accepted, [false, true], "{compute}");
    }
    for (compute, ty) in [
        ("let y = next(x);", "Option<Checked<u8>>"),
        ("let y = Sum::Of(checked_add(x, 1));", "Sum"),
        (
            "let y = match next(x) { Option::Some(c) => c, Option::None => checked_add(x, 1) };",
            "Checked<u8>",
        ),
    ] {
        let errors = load(&protocol(compute).replace("y == 201", "true"))
            .expect_err(compute)
            .diagnostics;
        assert_eq!(errors[0].code, codes::UNSUPPORTED, "{errors:?}");
        let message = format!("no protocol plan: type `{ty}` has no message layout");
        assert_eq!(errors[0].message, message);
    }
}

#[test]
fn m22_a_role_makes_a_field_value_from_an_integer_it_received() {
    const P257: &str = "176294205570907903168525235085961847471320173404275294799733057832924615327969 by { 2^5: 7, 3^59: 2, 1219480277: 2 }";
    for (modulus, len) in [("17u256", 1), (P257, 33)] {
        let program = program(&format!(
            "field F = {modulus};
             fn or_two(slot: Option<F>) -> F {{
                 return match slot {{ Option::Some(v) => v, Option::None => 2 }};
             }}
             protocol P {{ role A {{ public x: UInt<512> = 16; }} role B {{}}
               step s {{ A -> B: x; B {{ let made = F::new(x); let y = or_two(made); }} B -> A: made; }}
               step t {{ B {{ let back = or_two(made); }} B -> A: back; }}
               verify A {{ assert back == or_two(made); }}
               verify B {{ assert made == Option::Some(16) && y == 16; }} }}"
        ));
        let run = on_both(&program, &[]);
        assert_eq!(run.session().accepted, [true, true], "{modulus}");
        let some = |last: u8| {
            let mut bytes = vec![0; 4 + len];
            (bytes[3], bytes[3 + len]) = (1, last);
            bytes
        };
        assert_eq!(run.sent(1), some(16));

        let run = on_both(&program, &[(0, &[255; 64])]);
        assert_eq!(run.session().accepted, [true, false], "{modulus}");
        assert_eq!(run.sent(1), [0, 0, 0, 0]);
        assert_eq!(run.sent(2)[len - 1], 2);
    }
}

#[test]
fn e9_a_received_variant_with_a_secret_field_is_checked_before_it_is_kept() {
    let source = "struct Key { k: secret u8, id: u8 } enum Held { None, One(Key) }
        protocol P { role A { let h = Held::One(Key { k: 7, id: 1 }); } role B {}
          step s { reveal A -> B: h; B { let back = h; } reveal B -> A: back; } }";
    let program = program(source);
    let run = on_both(&program, &[]);
    assert_eq!(run.sent(1), [0, 0, 0, 1, 7, 1]);
    let run = on_both(&program, &[(0, &[0, 0, 0, 2])]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(0));
}
