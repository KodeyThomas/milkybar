mod common;

use common::session::{load, program, sessions, text};
use milkybar_lang::{Diagnostic, codes};
use milkybar_proto::drive::{Abort, Session};
use milkybar_proto::plan::{Program, Site};

const TICKETS: &str = "protocol Tickets {
    role Desk {
        state public counter: u64 = 0u64;

        fn increment() -> u64 effects(state) {
            counter = counter + 1u64;
            return counter;
        }
    }
    role Client {}

    step issue {
        Desk {
            let ticket = increment();
            assert ticket <= 2u64;
        }
        Desk -> Client: ticket;
    }

    verify Client { assert ticket > 0u64; }
}
";

fn honest(_: usize, _: usize, sent: &[u8]) -> Vec<u8> {
    sent.to_vec()
}

fn errors(source: &str) -> Vec<Diagnostic> {
    load(source).expect_err(source).diagnostics
}

fn changed(from: &str, to: &str) -> String {
    assert_eq!(TICKETS.matches(from).count(), 1, "{from}");
    TICKETS.replace(from, to)
}

/// The number at the start of the state of the desk, and the one that it sent.
fn issued(program: &Program, count: usize) -> Vec<(u64, Option<u64>, Session<Site>)> {
    let number = |bytes: &[u8]| u64::from_be_bytes(bytes[..8].try_into().unwrap());
    let ran = sessions(program, count, &honest).into_iter();
    ran.map(|s| {
        let counter = number(s.states[0].as_ref().unwrap());
        (counter, s.sent[0].as_deref().map(number), s)
    })
    .collect()
}

#[test]
fn c20_the_third_ticket_is_not_issued() {
    let ran = issued(&program(TICKETS), 3);
    let numbers: Vec<_> = ran
        .iter()
        .map(|(counter, sent, _)| (*counter, *sent))
        .collect();
    assert_eq!(numbers, [(1, Some(1)), (2, Some(2)), (2, None)]);
    let ends: Vec<_> = ran.iter().map(|(.., s)| s.accepted[1]).collect();
    assert_eq!(ends, [true, true, false]);
    let last = &ran[2].2.aborted;
    assert!(matches!(last[1], Some(Abort::Blocked(0))));
    let Some(Abort::Rejected(site)) = &last[0] else {
        panic!("{last:?}")
    };
    assert_eq!(text(TICKETS, site.span), "assert ticket <= 2u64");
}

#[test]
fn c21_a_helper_without_the_permission_names_no_field() {
    let source = changed(" effects(state)", "");
    let [error] = &errors(&source)[..] else {
        panic!("{:?}", errors(&source))
    };
    assert_eq!(
        (error.code, text(&source, error.span)),
        (codes::EFFECT, "counter")
    );
    assert!(
        error
            .message
            .contains("`increment` has no `effects(state)`"),
        "{error:?}"
    );
    assert!(error.help.as_ref().unwrap().contains("effects(state)"));
    let field = error.notes[0].1.unwrap();
    assert_eq!(field.start, source.find("counter").unwrap());

    let reading = changed("counter = counter + 1u64;", "").replace(" effects(state)", "");
    assert_eq!(errors(&reading).len(), 1);
}

#[test]
fn c22_a_pure_helper_cannot_call_one_with_state_even_in_a_dead_branch() {
    let source = changed(
        "        fn increment()",
        "        fn quiet() -> u64 { if false { return increment(); } return 0; }\n        fn increment()",
    );
    let found = errors(&source);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        (found[0].code, text(&source, found[0].span)),
        (codes::EFFECT, "increment()")
    );
    assert!(
        found[0].message.contains("`quiet` has no `effects(state)`"),
        "{found:?}"
    );
    let (note, at) = &found[0].notes[0];
    assert_eq!(note, "a helper of `Desk`");
    assert_eq!(text(&source, at.unwrap()), "increment");
}

#[test]
fn c23_a_helper_has_the_permission_state_and_no_other() {
    for (list, at, hint) in [
        ("effects(send)", "send", "A -> B: value;"),
        ("effects(random)", "random", "as an argument"),
        ("effects(state, state)", "state", "once"),
        ("effects()", ")", "leave the list out"),
        ("effects(pure)", "pure", "effects(state)"),
    ] {
        let source = changed("effects(state)", list);
        let error = errors(&source).swap_remove(0);
        assert_eq!(
            (error.code, text(&source, error.span)),
            (codes::EFFECT, at),
            "{list}"
        );
        assert!(error.help.as_ref().unwrap().contains(hint), "{error:?}");
    }
    let module = format!("fn f() -> u64 effects(state) {{ return 1; }} {TICKETS}");
    let error = errors(&module).swap_remove(0);
    assert_eq!(
        (error.code, text(&module, error.span)),
        (codes::EFFECT, "effects")
    );
}

#[test]
fn c26_two_calls_on_one_path_change_the_field_twice() {
    let once = "let ticket = increment();";
    for (body, second) in [
        (
            "let first = increment(); let ticket = increment();",
            "increment()",
        ),
        ("set counter = 5; let ticket = increment();", "increment()"),
        ("increment(); let ticket = increment();", "increment()"),
        (
            "if counter == 0 { increment(); } let ticket = increment();",
            "increment()",
        ),
        (
            "for i in 0..2u64 { increment(); } let ticket = counter;",
            "increment()",
        ),
    ] {
        let source = changed(once, body);
        let found = errors(&source);
        assert_eq!(found.len(), 1, "{body}: {found:?}");
        assert_eq!(
            (found[0].code, text(&source, found[0].span)),
            (codes::BAD_SET, second)
        );
        assert_eq!(
            found[0].span.start,
            source.rfind("increment()").unwrap(),
            "{body}"
        );
    }
    for body in [
        "counter = counter + 1u64; counter = 3;",
        "if counter == 0 { counter = 1; } counter = 3;",
        "for i in 0..counter { counter = i; }",
    ] {
        let source = changed("counter = counter + 1u64;", body);
        let found = errors(&source);
        assert_eq!(found[0].code, codes::BAD_SET, "{body}: {found:?}");
    }
    for body in [
        "if counter == 7 { counter = 1; return 1; } set counter = counter + 1;",
        "if counter == 7 { counter = 1; } else { counter = counter + 1; }",
        "for i in 0..1u64 { counter = counter + 1; }",
    ] {
        let program = program(&changed("counter = counter + 1u64;", body));
        assert_eq!(issued(&program, 2)[1].0, 2, "{body}");
    }
}

#[test]
fn n5_a_helper_calls_helpers_and_functions_and_changes_several_fields() {
    let program = program(
        "struct Range { low: u64, high: u64 }
        fn double(x: u64) -> u64 { return x + x; }
        protocol P {
            role A {
                state public total: u64 = 3;
                state public calls: Counter = 0;
                state public last: [u64; 2] = [0; 2];
                state secret hidden: u8 = 1;
                fn doubled() -> u64 effects(state) { return double(total); }
                fn scaled(x: u64) -> u64 { return double(x) + 1; }
                fn note(x: u64) effects(state) {
                    if x == 0 { return; }
                    set calls = calls + 1;
                    last[1] = x;
                }
                fn add(x: u64) -> Range effects(state) {
                    let low = total;
                    note(x);
                    total = scaled(x) + low;
                    return Range { low: low, high: total };
                }
                fn next(by: u8) -> u8 effects(state) { hidden = hidden +% by; return hidden; }
                public start = doubled();
            }
            role B {}
            step s {
                A { let range = add(2); let sum = doubled(); let n = calls; let at = last;
                    if sum > 100 { let x = next(9); assert x != 0; } else { let y = next(1); }
                    let h = hidden; }
                A -> B: start; A -> B: range; A -> B: sum; A -> B: n; A -> B: at; reveal A -> B: h;
            }
            verify A { assert doubled() == sum; }
        }",
    );
    let ran = sessions(&program, 2, &honest);
    let numbers = |bytes: &[u8]| -> Vec<u64> {
        bytes
            .chunks(8)
            .map(|b| u64::from_be_bytes(b.try_into().unwrap()))
            .collect()
    };
    let sent = |session: usize| -> Vec<Vec<u64>> {
        let sent = ran[session].sent[..5].iter();
        sent.map(|bytes| numbers(bytes.as_ref().unwrap())).collect()
    };
    assert_eq!(
        sent(0),
        [vec![6], vec![3, 8], vec![16], vec![1], vec![0, 2]]
    );
    assert_eq!(
        sent(1),
        [vec![6], vec![8, 13], vec![26], vec![2], vec![0, 2]]
    );
    let hidden = ran.iter().map(|s| s.sent[5].clone().unwrap());
    assert_eq!(hidden.collect::<Vec<_>>(), [[2], [3]]);
    assert!(ran.iter().all(|s| s.accepted[0]));
}

#[test]
fn a_helper_belongs_to_its_role_and_its_names_are_its_own() {
    let line = "        fn increment()";
    let with = |item: &str| changed(line, &format!("        {item}\n{line}"));
    for (source, code, at) in [
        (
            with("fn increment() -> u8 { return 1; }"),
            codes::DUPLICATE,
            "increment",
        ),
        (
            with("fn counter() -> u8 { return 1; }"),
            codes::DUPLICATE,
            "counter",
        ),
        (
            with("fn f(counter: u8) -> u8 { return counter; }"),
            codes::DUPLICATE,
            "counter",
        ),
        (
            with("fn f() -> u8 { let counter = 1u8; return counter; }"),
            codes::DUPLICATE,
            "let counter = 1u8;",
        ),
        (
            with("public x = 1u8; fn f() -> u8 effects(state) { return x; }"),
            codes::EFFECT,
            "x",
        ),
        (
            with("fn f() -> u8 { return ticket; }"),
            codes::UNKNOWN_NAME,
            "ticket",
        ),
        (
            with("public first = increment();"),
            codes::EFFECT,
            "increment()",
        ),
        (
            with("fn f() -> u8 { return random(u8); }"),
            codes::EFFECT,
            "random(u8)",
        ),
        (
            with("fn f<T>(x: T) -> T { return x; }"),
            codes::UNSUPPORTED,
            "f",
        ),
        (
            with("fn f(x: u8) -> u8 requires x < 3 { return x; }"),
            codes::UNSUPPORTED,
            "requires x < 3",
        ),
        (
            changed("assert ticket > 0u64;", "assert increment() > 0u64;"),
            codes::EFFECT,
            "increment()",
        ),
        (
            changed("assert ticket <= 2u64;", "assert increment() <= 2u64;")
                .replace("let ticket = increment();", "let ticket = 1u64;"),
            codes::UNSUPPORTED,
            "increment()",
        ),
        (
            changed("increment();\n", "increment(1);\n"),
            codes::ARITY,
            "increment(1)",
        ),
        (
            changed(
                "state public counter: u64 = 0u64;",
                "state public counter = 0u64;",
            ),
            codes::UNSUPPORTED,
            "counter",
        ),
        (
            changed(
                "let ticket = increment();",
                "if true { let counter = 1u8; let t = increment(); } let ticket = 1u64;",
            ),
            codes::DUPLICATE,
            "increment()",
        ),
        (
            format!("fn f() -> u64 {{ return increment(); }} {TICKETS}"),
            codes::UNKNOWN_NAME,
            "increment()",
        ),
        (
            format!("fn increment() -> u64 {{ return 1; }} {TICKETS}"),
            codes::DUPLICATE,
            "increment",
        ),
    ] {
        let found = errors(&source);
        assert_eq!(found[0].code, code, "{source}: {found:?}");
        assert_eq!(text(&source, found[0].span), at, "{found:?}");
    }
    let source = changed(
        "fn increment() -> u64 effects(state) {",
        "fn increment() effects(state) {",
    )
    .replace("            return counter;\n", "");
    assert_eq!(errors(&source)[0].code, codes::TYPE_MISMATCH);
    let recursive = with("fn f() -> u64 effects(state) { return f(); }");
    assert_eq!(errors(&recursive)[0].code, codes::RECURSION);
}

#[test]
fn n5_a_role_cannot_call_a_helper_of_another_role() {
    let source = |in_helper: &str, in_step: &str| {
        format!(
            "protocol P {{
              role A {{ fn f(x: u8) -> u8 {{ return x; }} }}
              role B {{ fn g(x: u8) -> u8 {{ return x; }}
                fn h(x: u8) -> u8 {{ return {in_helper}(x); }} }}
              step s {{ A {{ let x = f(1u8); }} A -> B: x;
                B {{ let y = {in_step}(x); let z = h(x); }} }} }}"
        )
    };
    let ran = sessions(&program(&source("g", "g")), 1, &honest);
    assert_eq!(ran[0].sent[0].as_deref(), Some(&[1][..]));
    for source in [source("f", "g"), source("g", "f")] {
        let found = errors(&source);
        let [error] = &found[..] else {
            panic!("{source}: {found:?}")
        };
        assert_eq!(
            (error.code, text(&source, error.span)),
            (codes::EFFECT, "f(x)"),
            "{source}"
        );
        assert_eq!(
            error.message,
            "`f` is a helper of `A`, which only `A` can call"
        );
    }
}

#[test]
fn a_helper_gives_no_permission_to_send_a_secret() {
    let source = |keep: &str| {
        format!(
            "protocol P {{ role A {{ secret key = random(u8); state public seen: u8 = 0;
                state secret kept: u8 = 0;
                fn store(x: u8) effects(state) {{ {keep} = x; }}
                fn mixed(x: u8) -> u8 effects(state) {{ return x ^ kept; }} }}
              role B {{}} step s {{ A {{ store(key); let m = mixed(1); }} A -> B: m; }} }}"
        )
    };
    let found = errors(&source("seen"));
    assert_eq!(found[0].code, codes::BAD_SET, "{found:?}");
    let source = source("kept");
    let found = errors(&source);
    assert_eq!(
        (found[0].code, text(&source, found[0].span)),
        ("M0501", "m")
    );
    let revealed = source.replace("A -> B: m", "reveal A -> B: m");
    sessions(&program(&revealed), 1, &honest);
}

#[test]
fn a_helper_takes_group_values_and_a_secret_through_it_stays_one() {
    let source = |call: &str| {
        format!(
            "protocol P {{ group G = Ristretto255; role A {{ secret a = random(Scalar);
                fn pk(s: Scalar) -> Point {{ return s * G; }}
                fn same(s: Scalar) -> Scalar {{ return s; }} }}
              role B {{}} step s {{ A {{ let m = {call}; }} A -> B: m; }} }}"
        )
    };
    let ran = sessions(&program(&source("pk(a)")), 1, &honest);
    assert!(ran[0].sent[0].is_some());
    let leaking = source("same(a)");
    let found = errors(&leaking);
    assert_eq!(
        (found[0].code, text(&leaking, found[0].span)),
        ("M0501", "m")
    );
}
