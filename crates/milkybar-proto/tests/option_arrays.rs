mod common;

use common::session::{End, Run, blocked_or_rejected, load, on_both, program, text};
use milkybar_core::codes::SECRET_SENT;
use milkybar_lang::{TrapKind, codes};
use milkybar_proto::AssertKind;

const HELPERS: &str = "fn is_some<V>(slot: Option<V>) -> bool {
        return match slot { Option::Some(v) => true, Option::None => false };
    }
    fn filled<V, const N: usize>(slots: [Option<V>; N]) -> u64 {
        let mut count = 0u64;
        for i in 0u64..N { if is_some(slots[i]) { count = count + 1; } }
        return count;
    }";

fn two_deliveries(member: u64, handler: &str) -> String {
    format!(
        "{HELPERS}
         protocol P {{ role Member {{ let member = {member}u64; }} role Desk {{}}
           step first {{ Member {{ let a = 7u8; let i = member; }} Member -> Desk: a; Member -> Desk: i; }}
           step open {{ Desk {{ let mut slots: [Option<u8>; 3] = [Option::None; 3]; }} }}
           step keep {{ Desk {{ slots[i] = Option::Some(a); let count = filled(slots); }}
             Desk -> Member: count; }}
           step second {{ Member {{ let b = 8u8; }} Member -> Desk: b;
             Desk {{ {handler} }} }}
           step end {{ Desk {{ let sent = slots; }} Desk -> Member: sent; }} }}"
    )
}

const ASSERTING: &str = "assert !is_some(slots[i]); slots[i] = Option::Some(b);";
const TOLERATING: &str = "if !is_some(slots[i]) { slots[i] = Option::Some(b); }";

const FULL: &str = "slots[i] = Option::Some(b);";

const EMPTY: [u8; 5] = [0; 5];

fn some(value: u8) -> [u8; 5] {
    [0, 0, 0, 1, value]
}

fn slots(run: &Run) -> &[u8] {
    &run.session().states[1].as_deref().expect("a state")[9..24]
}

#[test]
fn c83_an_asserting_receiver_rejects_a_duplicate_and_a_tolerating_one_keeps_the_first() {
    let kept = [EMPTY, some(7), EMPTY].concat();
    let asserting = two_deliveries(1, ASSERTING);
    let run = on_both(&program(&asserting), &[]);
    let site = blocked_or_rejected(&run, 1);
    assert_eq!(site.kind, AssertKind::Protocol);
    assert_eq!(text(&asserting, site.span), "assert !is_some(slots[i])");
    assert_eq!(slots(&run), kept);
    assert_eq!(run.session().sent[4], None);

    let run = on_both(&program(&two_deliveries(1, TOLERATING)), &[]);
    assert_eq!(slots(&run), kept);
    assert_eq!(run.sent(2), [0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(run.sent(4), [0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 0]);

    let run = on_both(&program(&two_deliveries(1, FULL)), &[]);
    assert_eq!(slots(&run), [EMPTY, some(8), EMPTY].concat());
}

#[test]
fn h14_the_last_slot_can_be_filled_and_the_next_index_traps() {
    for handler in [ASSERTING, TOLERATING] {
        let source = two_deliveries(2, handler);
        let run = on_both(&program(&source), &[(3, &[9])]);
        let filled_twice = handler == ASSERTING;
        assert_eq!(run.session().aborted[1].is_some(), filled_twice);
        assert_eq!(slots(&run), [EMPTY, EMPTY, some(7)].concat());

        let run = on_both(&program(&source), &[(1, &[0, 0, 0, 0, 0, 0, 0, 3])]);
        let End::Trapped { symbol, kind, span } = &run.end else {
            panic!("{run:?}");
        };
        assert_eq!(symbol, "Desk_step_keep_0");
        assert_eq!(*kind, TrapKind::IndexOutOfBounds);
        assert_eq!(text(&source, *span), "i");
        let last = run.entries.last().expect("an entry");
        assert_eq!(last.1[0][9..24], [EMPTY; 3].concat());
    }
}

#[test]
fn h14_an_array_of_empty_slots_is_a_message_and_a_state_from_setup_on() {
    let program = program(
        "protocol P { role A { let none: [Option<u16>; 3] = [Option::None; 3]; } role B {}
           step s { A { let nothing: [Option<u8>; 0] = [Option::None; 0]; }
             A -> B: none; A -> B: nothing; }
           verify A { assert none == [Option::None; 3]; }
           verify B { assert none == [Option::None; 3] && nothing == [Option::None; 0]; } }",
    );
    let run = on_both(&program, &[]);
    assert_eq!(run.sent(0), [0; 12]);
    assert!(run.sent(1).is_empty());
    assert_eq!(run.session().states[1], Some(vec![0; 18]));
    assert_eq!(run.session().accepted, [true, true]);
    let some = [0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    let run = on_both(&program, &[(0, &some)]);
    assert_eq!(run.session().accepted, [true, false]);
    for bytes in [&some[..12], &[0; 8], &[0; 13]] {
        let run = on_both(&program, &[(0, bytes)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(0), "{bytes:?}");
    }
}

#[test]
fn e10_a_secret_reaches_neither_the_index_of_a_slot_nor_a_test_for_it() {
    let protocol = |compute: &str| {
        format!(
            "{HELPERS}
             protocol P {{ role A {{ secret v = random(u8); public on: u64 = 1; }}
               step s {{ A {{ let mut slots: [Option<u8>; 3] = [Option::None; 3]; }} }}
               step t {{ A {{ {compute} }} }}
               verify A {{ assert on == 1; }} }}"
        )
    };
    let direct = |compute: &str| program(&protocol(compute)).direct().map(|_| ());
    direct("slots[on] = Option::Some(v);").unwrap();
    for (compute, code) in [
        ("slots[v as u64] = Option::Some(1);", codes::SECRET_INDEX),
        ("let one = slots[v as u64];", codes::SECRET_INDEX),
        (
            "slots[1] = Option::Some(v); if slots[0] == Option::None { slots[2] = Option::None; }",
            codes::SECRET_BRANCH,
        ),
        (
            "slots[1] = Option::Some(v); let n = filled(slots);",
            codes::SECRET_IN_CALLEE,
        ),
    ] {
        let errors = direct(compute).expect_err(compute);
        assert_eq!(errors[0].code, code, "{compute}: {errors:?}");
    }
    let sent = |draw: &str, assign: &str| {
        format!(
            "protocol P {{ role A {{ {draw} }} role B {{}}
               step s {{ A {{ let mut slots: [Option<u8>; 3] = [Option::None; 3]; {assign}
                   let other = slots[0]; }} A -> B: other; }} }}"
        )
    };
    for assign in [
        "slots[1] = Option::Some(v);",
        "slots[v as u64] = Option::Some(1);",
    ] {
        let source = sent("secret v = random(u8);", assign);
        let errors = load(&source).expect_err(assign).diagnostics;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, SECRET_SENT, "{errors:?}");
        assert_eq!(text(&source, errors[0].span), "other");
        assert!(
            program(&sent("let v = random(u8);", assign))
                .direct()
                .is_ok()
        );
    }
}

#[test]
fn h14_persistent_slots_are_refused_where_they_are_declared_and_set() {
    let field = "state public slots: [Option<u8>; 3] = [Option::None; 3];";
    let update = "set slots[1] = Option::Some(1);";
    for (role, step, word) in [(field, "", "state"), ("", update, "set")] {
        let source = format!(
            "protocol P {{ role A {{ {role} }} role B {{}} step s {{ A {{ {step} let x = 1u8; }} }} }}"
        );
        let errors = load(&source).expect_err(word).diagnostics;
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, codes::UNSUPPORTED);
        assert_eq!(text(&source, errors[0].span), word);
        let (note, _) = &errors[0].notes[0];
        assert!(note.contains("no persistent field yet"), "{errors:?}");
    }
}
