mod common;
#[path = "common/families.rs"]
mod families;

use std::collections::BTreeMap;

use common::repo_root;
use families::{
    Asymmetric, Buffers, Builtins, Bytes, Family, Goals, Group, Hash, Helpers, Labels, Needs, Scan,
    Secp256k1, Secrecy, Setup, Shapes, State, Statements, Symmetric, Timed, Types, legacy_roots,
    protocol_needs,
};
use milkybar_core::span::Severity;
use milkybar_core::{analyzer, lexer, parser};
use milkybar_lang::{Diagnostic, codes, module, preview};
use milkybar_proto::EntryKind;
use milkybar_proto::plan::{self, Global, Program, Sequence, legacy};
use milkybar_source::Stage;

const PAIRED: [(&str, &str); 2] = [("M0304", codes::UNKNOWN_NAME), ("M0302", codes::DUPLICATE)];

enum Unified {
    Accepted(Box<Program>),
    Rejected(Diagnostic),
    Unavailable(Diagnostic),
}

fn unified(path: &str, legacy: &str) -> Unified {
    let text = milkybar_convert::convert(legacy).unwrap_or_else(|e| panic!("{path}: {e:?}"));
    let source = |wanted: &str| match wanted.strip_prefix("std/") {
        Some(_) => module::std_file(wanted),
        None => (wanted == path).then(|| text.clone()),
    };
    let loaded = preview::check(path, source);
    let unavailable = |d: &Diagnostic, stage| stage == Stage::Parse || d.code == codes::UNSUPPORTED;
    let errors = match &loaded.checked {
        Err(errors) => (errors.iter())
            .map(|d| (d.clone(), unavailable(d, loaded.stage(d))))
            .collect::<Vec<_>>(),
        Ok(_) => match plan::compile(path, source) {
            Ok(program) => return Unified::Accepted(Box::new(program)),
            Err(rejected) => (rejected.diagnostics.into_iter())
                .map(|d| {
                    let missing = unavailable(&d, Stage::Lower);
                    (d, missing)
                })
                .collect(),
        },
    };
    let missing = errors.iter().find(|(_, missing)| *missing);
    match missing {
        Some((error, _)) => Unified::Unavailable(error.clone()),
        None => Unified::Rejected(errors[0].0.clone()),
    }
}

fn legacy_error(source: &str) -> Option<&'static str> {
    let found = match parser::parse_str(source) {
        Ok(protocol) => analyzer::analyze(&protocol),
        Err(errors) => errors,
    };
    let first = found.into_iter().find(|d| d.severity == Severity::Error);
    first.map(|d| d.code)
}

fn probe(family: Family) -> &'static str {
    match family {
        Types | Statements | Buffers | Labels | Builtins => {
            panic!("no protocol root needs {family:?}")
        }
        Scan => panic!("the frontend does not scan"),
        Setup => {
            "protocol P {
                role A { secret k = false; knows B.on; }
                role B { public on = true; let c = on; }
                step s { B { let d = c; } B -> A: d; }
                verify A { assert d == on; }
            }"
        }
        Group => {
            "protocol P {
                group G = Ristretto255;
                role A { secret x = random(Scalar); let X = inv(x) * G; }
                role B {}
                step s { A { let same = X + G == 2 * X; } A -> B: same; }
                verify B { assert same; }
            }"
        }
        Secrecy => {
            "protocol P {
                role A { secret k = true; }
                role B {}
                step s { reveal A -> B: k; }
            }"
        }
        Goals => {
            "protocol P {
                role A { let on = true; }
                role B {}
                step s { A -> B: on; }
                verify B { assert on; }
                threat { sessions A = 1, B = 1; network active; }
                goal agreement B accepts with A on { on };
            }"
        }
        Bytes => {
            r#"protocol P {
                role A { nonce n = random(Bytes); let b: Bytes<4> = 0x0102 ++ b"cd"; let h = b[0..2]; }
                role B {}
                step s { A -> B: h; }
            }"#
        }
        Hash => {
            r#"protocol P {
                hash H = sha256;
                role A { let h = H.hash("t", 0x01); let same = h == hash("t", 0x01); }
                role B {}
                step s { A -> B: h, same; }
            }"#
        }
        Shapes => {
            "protocol P {
                role A { let on = true; }
                verify A {}
                verify { assert A.on; }
            }"
        }
        Helpers => {
            "protocol P {
                group G = Ristretto255;
                fn twice(x: Scalar) -> Point { let y = x + x; y * G }
                role A { let X = twice(3); }
                role B {}
                step s { A -> B: X; }
            }"
        }
        Secp256k1 => {
            "protocol P {
                group G = Secp256k1 encoding sec1_compressed hash sha256;
                role A { let x: Scalar = 2; let X = x * G; }
                role B {}
                step s { A -> B: X; }
            }"
        }
        Symmetric => {
            "protocol P {
                mac M = hmac_sha256;
                psk k: M.Key shared A, B;
                role A { let t = M.mac(k, 0x01); }
                role B { let t = M.mac(k, 0x01); }
                step s { B { assert t == t; } }
            }"
        }
        Asymmetric => {
            "protocol P {
                sig S = ed25519;
                role A { secret sk = random(S.Sk); public pk = S.pk(sk); }
                role B { knows A.pk; }
                step s { B { assert pk == pk; } }
            }"
        }
        State => {
            "protocol P {
                role A { state public n: Counter = 0; }
                role B {}
                step s { A { set n = n + 1; let b = be_bytes(n); } A -> B: b; }
            }"
        }
        Timed => {
            "protocol P {
                role A { let on = true; }
                role B {}
                step s { A -> B: on; }
                threat { corrupt B after step s; }
                goal secrecy A.on forward after step s;
            }"
        }
    }
}

fn landed(needed: &Needs) -> Needs {
    let accepts = |family: &Family| match unified("probe.mb", probe(*family)) {
        Unified::Accepted(_) => true,
        Unified::Unavailable(_) => false,
        Unified::Rejected(error) => panic!("the probe of {family:?} is wrong: {}", error.message),
    };
    needed.iter().copied().filter(accepts).collect()
}

fn frontend(needs: &Needs) -> Needs {
    needs.iter().copied().filter(|f| *f != Scan).collect()
}

type Ends = (String, String);

#[derive(Debug, PartialEq, Eq)]
struct Schedule {
    entries: Vec<(String, EntryKind, usize, usize)>,
    messages: Vec<(Option<String>, bool, Ends, Ends)>,
    draws: Vec<Ends>,
}

fn schedule<C>(sequence: &Sequence<C>) -> Schedule {
    let ends = |binding: usize| {
        let binding = &sequence.bindings[binding];
        (sequence.roles[binding.role].clone(), binding.name.clone())
    };
    Schedule {
        entries: (sequence.transitions.iter())
            .map(|t| {
                let role = sequence.roles[t.role].clone();
                (role, t.kind.clone(), t.receives.len(), t.draws.len())
            })
            .collect(),
        messages: (sequence.messages.iter())
            .map(|m| (m.step.clone(), m.reveal, ends(m.source), ends(m.target)))
            .collect(),
        draws: sequence.draws.iter().map(|&draw| ends(draw)).collect(),
    }
}

fn assert_same_meaning(path: &str, source: &str, program: &Program) {
    let protocol = parser::parse_str(source).unwrap();
    let before = legacy::translate(&protocol).unwrap_or_else(|d| panic!("{path}: {}", d.message));
    let after = program.plan().expect("a protocol has a plan");
    assert_eq!(
        schedule(&after.sequence),
        schedule(&before.sequence),
        "{path}"
    );
    assert_eq!(
        whole_check(&after.sequence, after.global.as_ref()),
        whole_check(&before.sequence, before.global.as_ref()),
        "{path}"
    );
}

fn whole_check<C>(
    sequence: &Sequence<C>,
    global: Option<&Global<C>>,
) -> Option<(Vec<Ends>, usize)> {
    let global = global?;
    let reads = global.reads.iter().map(|&id| {
        let binding = &sequence.bindings[id];
        (sequence.roles[binding.role].clone(), binding.name.clone())
    });
    Some((reads.collect(), global.asserts.len()))
}

fn assert_paired(path: &str, source: &str, found: &Diagnostic) {
    let legacy = legacy_error(source)
        .unwrap_or_else(|| panic!("{path}: only the unified frontend rejects this: {found:?}"));
    assert!(
        PAIRED.contains(&(legacy, found.code)),
        "{path}: {legacy} became {}: {}",
        found.code,
        found.message
    );
}

#[test]
fn every_legacy_root_is_accepted_rejected_alike_or_waits_for_a_family() {
    let (roots, _) = legacy_roots();
    let needed: Needs = roots.iter().flat_map(|r| frontend(&r.needs)).collect();
    let landed = landed(&needed);
    let mut waiting: BTreeMap<Needs, usize> = BTreeMap::new();
    for root in &roots {
        let source = std::fs::read_to_string(repo_root().join(&root.path)).expect("example");
        let missing: Needs = frontend(&root.needs).difference(&landed).copied().collect();
        let settled = || {
            assert!(
                missing.is_empty(),
                "{}: settled although the probe of {missing:?} is refused",
                root.path
            );
        };
        match unified(&root.path, &source) {
            Unified::Accepted(program) => {
                settled();
                assert!(root.accepted, "{}: legacy rejects this root", root.path);
                assert_same_meaning(&root.path, &source, &program);
            }
            Unified::Rejected(error) => {
                settled();
                assert_paired(&root.path, &source, &error);
            }
            Unified::Unavailable(error) => {
                assert!(
                    !missing.is_empty(),
                    "{}: every family it needs has landed, but: {}",
                    root.path,
                    error.message
                );
                *waiting.entry(missing).or_default() += 1;
            }
        }
    }
    println!("landed: {landed:?}");
    for (missing, count) in waiting {
        println!("{count} roots wait for {missing:?}");
    }
}

const RELAY: &str = "protocol Relay {
    step hop { A { let on = seed; let off = on == false; } A -> B: on, off; }
    role A { knows B.start; public seed = start; }
    verify B { assert (on == seed) == true; }
    step back { B { let again = on; } B -> A: again; A { assert again == on; } }
    role B { public start = true; knows A.seed; secret k = false; }
}";

#[test]
fn a_converted_protocol_over_booleans_keeps_its_schedule() {
    let Unified::Accepted(program) = unified("relay.mb", RELAY) else {
        panic!("the frontend refuses the converted protocol");
    };
    assert_same_meaning("relay.mb", RELAY, &program);
    let sequence = &program.plan().unwrap().sequence;
    let names = sequence
        .messages
        .iter()
        .map(|m| &sequence.bindings[m.source].name);
    let names: Vec<_> = names.collect();
    assert_eq!(names, ["start", "seed", "on", "off", "again"]);

    for (from, to) in [
        ("A -> B: on, off;", "A -> B: off, on;"),
        ("B -> A: again;", "B -> A: again; B -> A: k;"),
        ("secret k = false", "secret k = random(Bytes)"),
        ("verify B {", "verify A {"),
    ] {
        let changed = RELAY.replace(from, to);
        assert_ne!(changed, RELAY);
        let protocol = parser::parse_str(&changed).unwrap();
        let changed = legacy::translate(&protocol).unwrap();
        assert_ne!(schedule(sequence), schedule(&changed.sequence), "{to}");
    }
}

#[test]
fn c113_c114_a_converted_protocol_keeps_its_verification() {
    let shapes = [
        "protocol P { verify {} role A { public on = true; } verify A {} role B { knows A.on; }
            verify { assert A.on == B.on; } verify { assert B.on; assert true; } }",
        "protocol P { role A {} role B {} verify B { assert true; } verify A {} }",
        "protocol P { role A { secret k = true; } role B {} step s { B { let ok = true; } }
            verify { assert A.k; } verify B {} }",
    ];
    for source in shapes {
        let Unified::Accepted(program) = unified("shapes.mb", source) else {
            panic!("the frontend refuses the converted protocol: {source}");
        };
        assert_same_meaning("shapes.mb", source, &program);
    }

    let Unified::Accepted(program) = unified("shapes.mb", shapes[1]) else {
        panic!("the frontend refuses the converted protocol");
    };
    let sequence = &program.plan().unwrap().sequence;
    for (from, to) in [
        (" verify A {}", ""),
        ("verify A {}", "verify A {} verify B {}"),
    ] {
        let changed = shapes[1].replace(from, to);
        assert_ne!(changed, shapes[1]);
        let protocol = parser::parse_str(&changed).unwrap();
        let legacy = legacy::translate(&protocol).unwrap();
        let same = schedule(sequence) == schedule(&legacy.sequence);
        assert_eq!(same, !to.is_empty(), "{changed}");
    }
}

#[test]
fn a_converted_error_is_rejected_with_the_paired_code() {
    for to in ["let again = onn;", "let again = on; let again = on;"] {
        let source = RELAY.replace("let again = on;", to);
        let Unified::Rejected(error) = unified("relay.mb", &source) else {
            panic!("{to} is not rejected");
        };
        assert_paired("relay.mb", &source, &error);
    }
}

#[test]
fn a_probe_is_a_legacy_protocol_that_needs_its_family() {
    let (roots, _) = legacy_roots();
    let needed: Needs = roots.iter().flat_map(|r| frontend(&r.needs)).collect();
    for family in needed {
        let source = probe(family);
        assert_eq!(legacy_error(source), None, "{family:?}");
        let tokens = lexer::lex(source).unwrap();
        let needs = protocol_needs(&parser::parse_raw(&tokens).unwrap());
        assert!(needs.contains(&family), "{family:?}: {needs:?}");
    }
}
