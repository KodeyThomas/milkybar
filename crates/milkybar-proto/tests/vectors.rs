mod common;

use common::session::{End, blocked_or_rejected, load, on_both, program, text};
use milkybar_core::codes::SECRET_SENT;
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, TrapKind, codes};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_proto::AssertKind;
use milkybar_proto::encoding::Defect;
use milkybar_proto::manifest::direct_to_json;
use milkybar_proto::plan::compile;
use milkybar_vm::Profile;

const HELPERS: &str = "fn or<T, const N: usize>(r: Result<Vec<T, N>, CapacityError>, xs: Vec<T, N>) -> Vec<T, N> {
        return match r { Result::Ok(ys) => ys, Result::Err(full) => xs };
    }
    fn with<T, const N: usize>(xs: Vec<T, N>, value: T) -> Vec<T, N> { return or(push(xs, value), xs); }
    fn count<T, const N: usize>(xs: Vec<T, N>) -> u64 {
        let mut n = 0u64;
        for i in 0..N { n = n + match get(xs, i) { Option::Some(x) => 1, Option::None => 0 }; }
        return n;
    }";

fn trap(source: &str) -> Option<(TrapKind, &str)> {
    let report = run_tests_differential(
        &program(source).checked().program,
        &Profile::default_profile(),
        &InterpOptions::default(),
    );
    let [test] = &report.tests[..] else {
        panic!("{report:?}");
    };
    assert_eq!(
        test.verdict,
        DifferentialVerdict::Agree,
        "{source}: {test:?}"
    );
    match &test.interpreter {
        Some(InterpTestOutcome::Ok { .. }) => None,
        Some(InterpTestOutcome::Trap { kind, span, .. }) => Some((*kind, text(source, *span))),
        other => panic!("{source}: {other:?}"),
    }
}

#[test]
fn c162_a_vector_grows_to_its_capacity_and_no_further() {
    for (ty, [a, b, c]) in [
        ("u8", ["1", "2", "3"]),
        ("UInt<512>", ["1", "~0", "3"]),
        ("[u16; 2]", ["[1, 2]", "[3, 4]", "[5, 6]"]),
        (
            "Option<u8>",
            ["Option::None", "Option::Some(0)", "Option::Some(3)"],
        ),
        (
            "Vec<u8, 2>",
            [
                "with(Vec::empty(), 1)",
                "Vec::empty()",
                "with(with(Vec::empty(), 0), 0)",
            ],
        ),
    ] {
        let source = format!(
            "{HELPERS}
             test \"t\" {{
                let none: Vec<{ty}, 2> = Vec::empty();
                let a: {ty} = {a}; let b: {ty} = {b}; let c: {ty} = {c};
                let one = with(none, a);
                assert count(none) == 0 && count(one) == 1 && one != none;
                assert get(none, 0) == Option::None && get(one, 0) == Option::Some(a);
                assert get(one, 1) == Option::None && get(one, 2) == Option::None;
                assert get(one, 18446744073709551615) == Option::None;
                let two = with(one, b);
                assert push(one, b) == Result::Ok(two) && count(one) == 1;
                assert two[0] == a && two[1] == b && get(two, 2) == Option::None;
                assert push(two, c) == Result::Err(CapacityError::Full);
                assert with(two, c) == two && two == with(with(none, a), b);
                let mut changed = two;
                changed[1] = c;
                assert changed == with(one, c) && two[1] == b && count(changed) == 2;
                let no: Vec<{ty}, 0> = Vec::empty();
                assert push(no, a) == Result::Err(CapacityError::Full) && get(no, 0) == Option::None;
             }}"
        );
        assert_eq!(trap(&source), None, "{ty}");
    }
}

#[test]
fn c162_an_index_from_the_length_on_traps() {
    for (body, site) in [
        ("let x = one[i];", "one[i]"),
        ("let x = with(one, 2)[i + 1];", "with(one, 2)[i + 1]"),
        ("let mut ys = one; ys[i] = 9;", "i"),
        ("let x = row[0].xs[i];", "row[0].xs[i]"),
        ("let mut rows = row; rows[0].xs[i] = 9;", "i"),
        ("let big = ~0u256; let x = one[big];", "one[big]"),
        (
            "let none: Vec<u8, 3> = Vec::empty(); let x = none[i - 1];",
            "none[i - 1]",
        ),
        (
            "let none: Vec<Vec<u8, 3>, 2> = Vec::empty(); let mut nested = with(none, one); nested[0][i] = 1;",
            "i",
        ),
    ] {
        let source = format!(
            "{HELPERS} struct Row {{ xs: Vec<u8, 3> }}
             test \"t\" {{ let i = 1u64; let no: Vec<u8, 3> = Vec::empty(); let one = with(no, 7); let row = [Row {{ xs: one }}]; {body} assert i == 1; }}"
        );
        assert_eq!(
            trap(&source),
            Some((TrapKind::IndexOutOfBounds, site)),
            "{body}"
        );
    }
}

fn protocol() -> String {
    format!(
        "{HELPERS} enum Mark {{ Off, On(bool) }}
         protocol P {{ role A {{ let none: Vec<u16, 3> = Vec::empty(); }} role B {{}}
           step s {{ A {{ let some = with(with(none, 258), 7);
               let marks: Vec<Mark, 2> = with(Vec::empty(), Mark::On(true));
               let r = push(some, 9); }}
             A -> B: none; A -> B: some; A -> B: marks; A -> B: r; }}
           step t {{ B {{ let mut back = some; back[0] = 1; let n = count(some) + count(none) * 10; }}
             B -> A: back; B -> A: n; }}
           verify A {{ assert back == with(with(none, 1), 7) && n == 2; }}
           verify B {{ assert none == Vec::empty(); assert get(marks, 0) == Option::Some(Mark::On(true));
             assert r == Result::Ok(with(some, 9)); }} }}"
    )
}

#[test]
fn c163_a_vector_is_its_count_and_that_many_elements() {
    let program = program(&protocol());
    let run = on_both(&program, &[]);
    assert_eq!(run.session().accepted, [true, true]);
    assert_eq!(run.sent(0), [0, 0, 0, 0]);
    assert_eq!(run.sent(1), [0, 0, 0, 2, 1, 2, 0, 7]);
    assert_eq!(run.sent(2), [0, 0, 0, 1, 0, 0, 0, 1, 1]);
    assert_eq!(run.sent(3), [0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 0, 7, 0, 9]);
    assert_eq!(run.sent(4), [0, 0, 0, 2, 0, 1, 0, 7]);
    let state = run.session().states[0].as_deref().unwrap();
    assert_eq!(
        state[..20],
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 2, 0, 7, 0, 0]
    );

    let run = on_both(&program, &[(1, &[0, 0, 0, 3, 0, 1, 0, 2, 0, 3])]);
    assert_eq!(run.sent(4), [0, 0, 0, 3, 0, 1, 0, 2, 0, 3]);
    let run = on_both(&program, &[(1, &[0, 0, 0, 0])]);
    let End::Trapped { kind, .. } = run.end else {
        panic!("{run:?}");
    };
    assert_eq!(kind, TrapKind::IndexOutOfBounds);

    let direct = program.direct().unwrap().unwrap();
    let profile = Profile::default_profile();
    let manifest = direct_to_json(&direct, &direct.lower(&profile).unwrap(), &profile).unwrap();
    let layout = "\"type\": \"Vec<u16, 3>\", \"encoding\": \"vec(u16-be; 3)\", \"len\": 10";
    assert!(manifest.contains(layout), "{manifest}");
}

#[test]
fn c163_a_wrong_count_rejects_before_the_receiver_computes() {
    let program = program(&protocol());
    let direct = program.direct().unwrap().unwrap();
    let length = |expected, found| Defect::Length { expected, found };
    let count = |count, capacity| Defect::Count { count, capacity };
    let cases: [(usize, &[u8], &str, Defect); 11] = [
        (0, &[], "none", length(4, 0)),
        (0, &[0, 0, 0, 0, 0], "none", length(4, 5)),
        (0, &[0, 0, 0], "none", length(4, 3)),
        (
            1,
            &[0, 0, 0, 4, 0, 1, 0, 2, 0, 3, 0, 4],
            "some",
            count(4, 3),
        ),
        (1, &[0xff; 10], "some", count(u32::MAX, 3)),
        (1, &[0, 0, 0, 2, 1, 2, 0], "some[1]", length(2, 1)),
        (1, &[0, 0, 0, 2, 1, 2, 0, 7, 0, 0], "some", length(8, 10)),
        (1, &[0, 0, 0, 1], "some[0]", length(2, 0)),
        (
            2,
            &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 2],
            "marks[1].On.0",
            Defect::Bool(2),
        ),
        (
            2,
            &[0, 0, 0, 1, 0, 0, 0, 2],
            "marks[0]",
            Defect::Variant {
                index: 2,
                variants: 2,
            },
        ),
        (3, &[0, 0, 0, 0, 0, 0, 0, 4], "r.Ok.0", count(4, 3)),
    ];
    for (message, bytes, component, defect) in cases {
        let run = on_both(&program, &[(message, bytes)]);
        let site = blocked_or_rejected(&run, 1);
        assert_eq!(site.kind, AssertKind::Decode(message), "{bytes:?}");
        assert_eq!(run.session().states[1], None);
        let malformed = direct.malformed(message, bytes).expect(component);
        assert_eq!(
            (malformed.component.as_str(), malformed.defect),
            (component, defect)
        );
    }
}

fn secret_protocol(setup: &str, compute: &str, sends: &str) -> String {
    format!(
        "{HELPERS} protocol P {{ role A {{ {setup} public on: u8 = 5; }} role B {{}}
           step s {{ A {{ let ok = true; let mut open: Vec<u8, 2> = with(Vec::empty(), on);
               let mut slots: [Option<u8>; 2] = [Option::None; 2]; }} }}
           step t {{ A {{ {compute} }} {sends} }} verify A {{ assert ok; }} }}"
    )
}

fn found(source: &str) -> Vec<(&'static str, &str)> {
    let errors = match load(source) {
        Ok(program) => match program.direct() {
            Ok(_) => Vec::new(),
            Err(errors) => errors,
        },
        Err(rejected) => rejected.diagnostics,
    };
    (errors.iter())
        .map(|d| (d.code, text(source, d.span)))
        .collect()
}

#[test]
fn e10_a_secret_vector_is_kept_and_neither_sent_nor_read_by_its_length() {
    let draws = ["secret x = random(u8);", "nonce x = random(u8);"];
    for setup in draws {
        let kept = secret_protocol(setup, "let r = push(open, x);", "A -> B: ok;");
        let kept = program(&kept);
        let direct = kept.direct().unwrap().unwrap();
        assert!(direct.lower(&Profile::default_profile()).is_ok());
        for (compute, sent, refused) in [
            ("open[0] = x;", "open", &[(codes::SECRET_INDEX, "0")][..]),
            (
                "open[0] = x; open[0] = 1;",
                "open",
                &[(codes::SECRET_INDEX, "0"); 2],
            ),
            (
                "open[0] = x; let v = open[0];",
                "v",
                &[(codes::SECRET_INDEX, "0"), (codes::SECRET_INDEX, "open")],
            ),
            (
                "open[x as u64] = 1;",
                "open",
                &[(codes::SECRET_INDEX, "x as u64")],
            ),
            (
                "let v = open[x as u64];",
                "v",
                &[(codes::SECRET_INDEX, "x as u64")],
            ),
            (
                "let v = get(open, x as u64);",
                "v",
                &[(codes::SECRET_IN_CALLEE, "get(open, x as u64)")],
            ),
            (
                "let v = with(open, x);",
                "v",
                &[(codes::SECRET_IN_CALLEE, "with(open, x)")],
            ),
        ] {
            let source = secret_protocol(setup, compute, "A -> B: ok;");
            assert_eq!(found(&source), refused, "{source}");
            let source = secret_protocol(setup, compute, &format!("A -> B: {sent};"));
            assert_eq!(found(&source), [(SECRET_SENT, sent)], "{source}");
            let source = secret_protocol(setup, compute, &format!("reveal A -> B: {sent};"));
            if setup.starts_with("secret") {
                assert_eq!(found(&source), refused, "{source}");
            }
        }
    }
    for (setup, compute) in [
        ("", "open[0] = 6; let v = open[0];"),
        ("let x = random(u8);", "open[0] = x; let v = open[0];"),
    ] {
        let public = program(&secret_protocol(setup, compute, "A -> B: open; A -> B: v;"));
        if setup.is_empty() {
            let run = on_both(&public, &[]);
            assert_eq!(run.sent(0), [0, 0, 0, 1, 6]);
            assert_eq!(run.sent(1), [6]);
        }
        assert!(public.direct().is_ok(), "{setup}");
    }
}

#[test]
fn e3_a_secret_length_and_a_secret_presence_need_a_release() {
    let setup = "secret x: u8 = 7; secret hidden: Vec<u8, 2> = with(Vec::empty(), 7);
        secret slot: Option<u8> = Option::None;";
    for (compute, value, wire) in [
        ("let same = on;", "hidden", &[0, 0, 0, 1, 7][..]),
        ("let same = on;", "slot", &[0; 4]),
        (
            "let r = push(open, x);",
            "r",
            &[0, 0, 0, 0, 0, 0, 0, 2, 5, 7],
        ),
        ("let none = hidden == Vec::empty();", "none", &[0]),
        ("let empty = slot == Option::None;", "empty", &[1]),
        (
            "slots[1] = Option::Some(x);",
            "slots",
            &[0, 0, 0, 0, 0, 0, 0, 1, 7],
        ),
        (
            "slots[1] = Option::Some(x); let first = slots[0];",
            "first",
            &[0; 4],
        ),
        ("slots[1] = slot;", "slots", &[0; 8]),
        (
            "let rows = [open, hidden];",
            "rows",
            &[0, 0, 0, 1, 5, 0, 0, 0, 1, 7],
        ),
        (
            "let some = Option::Some(hidden);",
            "some",
            &[0, 0, 0, 1, 0, 0, 0, 1, 7],
        ),
    ] {
        let source = secret_protocol(setup, compute, &format!("A -> B: {value};"));
        assert_eq!(found(&source), [(SECRET_SENT, value)], "{source}");
        let source = secret_protocol(setup, compute, &format!("reveal A -> B: {value};"));
        assert_eq!(on_both(&program(&source), &[]).sent(0), wire, "{source}");
    }
    for (compute, value, refused) in [
        (
            "let v = hidden[0];",
            "v",
            &[(codes::SECRET_INDEX, "hidden")][..],
        ),
        (
            "let v = get(hidden, 0);",
            "v",
            &[(codes::SECRET_IN_CALLEE, "get(hidden, 0)")][..],
        ),
        (
            "let v = push(hidden, 1);",
            "v",
            &[(codes::SECRET_IN_CALLEE, "push(hidden, 1)")][..],
        ),
        (
            "let v = count(hidden);",
            "v",
            &[(codes::SECRET_IN_CALLEE, "count(hidden)")][..],
        ),
        (
            "let v = match slot { Option::Some(n) => 1u8, Option::None => 0 };",
            "v",
            &[(codes::SECRET_BRANCH, "slot")][..],
        ),
        (
            "let v = match push(open, x) { Result::Ok(ys) => 1u8, Result::Err(full) => 0 };",
            "v",
            &[(codes::SECRET_BRANCH, "push(open, x)")][..],
        ),
        (
            "if slot == Option::None { slots[0] = Option::Some(1); }",
            "slots",
            &[(codes::SECRET_BRANCH, "slot == Option::None")][..],
        ),
        (
            "if slot == Option::None { open = with(open, 1); }",
            "open",
            &[
                (codes::SECRET_BRANCH, "slot == Option::None"),
                (codes::SECRET_IN_CALLEE, "with(open, 1)"),
            ][..],
        ),
    ] {
        let source = secret_protocol(setup, compute, &format!("A -> B: {value};"));
        assert_eq!(found(&source), [(SECRET_SENT, value)], "{source}");
        for sends in ["A -> B: ok;", &format!("reveal A -> B: {value};")] {
            let source = secret_protocol(setup, compute, sends);
            let mut found = found(&source);
            found.dedup();
            assert_eq!(found, refused, "{source}");
        }
    }
}

#[test]
fn e9_a_vector_of_elements_with_a_secret_field_needs_a_release() {
    let source = |sent: &str| {
        format!(
            "struct Key {{ k: secret u8, id: u8 }}
             fn one() -> Vec<Key, 2> {{
                 let none: Vec<Key, 2> = Vec::empty();
                 return none;
             }}
             protocol P {{ role A {{ let keys = one(); }} role B {{}}
               step s {{ {sent} A -> B: keys; B {{ let back = keys; }} {sent} B -> A: back; }} }}"
        )
    };
    let unreleased = source("");
    assert_eq!(found(&unreleased), [(SECRET_SENT, "keys")]);
    let program = program(&source("reveal"));
    let run = on_both(&program, &[]);
    assert_eq!([run.sent(0), run.sent(1)], [[0; 4]; 2]);
    let two = [0, 0, 0, 2, 7, 1, 8, 2];
    let run = on_both(&program, &[(0, &two)]);
    assert_eq!(run.sent(1), two);
    let run = on_both(&program, &[(0, &[0, 0, 0, 3, 7, 1, 8, 2, 9, 3])]);
    assert_eq!(blocked_or_rejected(&run, 1).kind, AssertKind::Decode(0));
}

#[test]
fn t3_a_capacity_that_no_count_can_give_is_refused() {
    let source = "protocol P { role A {} role B {}
        step s { A { let xs: Vec<[u8; 0], 4294967296> = Vec::empty(); } A -> B: xs; } }";
    let errors = load(source).unwrap_err().diagnostics;
    assert!(
        errors[0].message.contains("has a capacity over 4294967295"),
        "{errors:?}"
    );
}

#[test]
fn m25_a_vector_in_a_role_holds_no_values_of_a_group() {
    let load = |compute: &str| {
        let source = format!(
            "{HELPERS} protocol P {{ group G = Ristretto255; role A {{}} role B {{}}
               step s {{ A {{ {compute} let ok = true; }} A -> B: ok; }} verify A {{ assert ok; }} }}"
        );
        compile("typed.mb", |path| match path {
            "typed.mb" => Some(source.clone()),
            _ => std_file(path),
        })
    };
    let scalars = "let none: Vec<Scalar, 2> = Vec::empty();";
    let errors = load(scalars).unwrap_err().diagnostics;
    assert!(
        errors[0].message.contains("holds values of a group"),
        "{errors:?}"
    );
    let points = "let none: Vec<Point, 2> = Vec::empty();";
    let errors = load(points).unwrap_err().diagnostics;
    assert!(
        errors[0].message.contains("holds values of a group"),
        "{errors:?}"
    );
}

#[test]
fn t5_a_wide_index_and_a_wide_element_agree_on_both_engines() {
    for (index, site) in [("1", None), ("2", Some("two[i]")), ("~0", Some("two[i]"))] {
        let source = format!(
            "{HELPERS} test \"t\" {{ let none: Vec<UInt<512>, 3> = Vec::empty();
                 let two = with(with(none, 5), ~0); let i: UInt<512> = {index};
                 assert two[i] == ~0; }}"
        );
        let expected = site.map(|site| (TrapKind::IndexOutOfBounds, site));
        assert_eq!(trap(&source), expected, "{index}");
    }
    let program = program(
        "protocol P { role A { let xs: Vec<UInt<512>, 2> = Vec::empty(); } role B {}
           step s { A -> B: xs; } verify B { assert get(xs, 0) == Option::Some(258); } }",
    );
    let mut wire = [0; 68];
    (wire[3], wire[66], wire[67]) = (1, 1, 2);
    let run = on_both(&program, &[(0, &wire)]);
    assert_eq!(run.sent(0), [0; 4]);
    assert_eq!(run.session().accepted, [false, true]);
}

#[test]
fn a_local_without_a_layout_is_refused_where_it_is_bound() {
    let source = "struct S { c: Checked<u8>, xs: Vec<u8, 2> }
        protocol P { role A {} role B {} step s { A { let ok = true; if ok {
            let mut s = S { c: checked_add(1u8, 1), xs: Vec::empty() }; s.xs[1] = 5; } }
          A -> B: ok; } }";
    let errors = load(source).unwrap_err().diagnostics;
    assert!(
        text(source, errors[0].span).starts_with("let mut s"),
        "{errors:?}"
    );
}
