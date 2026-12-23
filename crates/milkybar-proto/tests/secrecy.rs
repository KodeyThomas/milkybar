mod common;

use common::replay::{self, Frontend, Root};
use milkybar_core::codes::SECRET_SENT;
use milkybar_lang::codes::{NOT_COMPILABLE, SECRET_BRANCH, SECRET_IN_CALLEE};
use milkybar_lang::{Label, module};
use milkybar_proto::EntryKind;

/// The program of an accepted root has no secrecy error, and has the labels that its record says.
#[test]
fn unified_programs_check_with_the_qualifiers_of_their_records() {
    let examples = [replay::examples(), replay::twins()].concat();
    let checked = replay::in_parallel(&examples, |(name, source)| {
        let root = Frontend::Unified.read(source).ok()?;
        let Root::Unified(unified) = root else {
            unreachable!("a unified root")
        };
        if !unified.plan().unwrap().leaks.is_empty() {
            return None;
        }
        let direct = match unified.direct() {
            Ok(direct) => direct.unwrap(),
            Err(errors) => {
                let is_refused = errors.iter().all(|d| d.code == NOT_COMPILABLE);
                assert!(is_refused, "{name}: {errors:?}");
                return None;
            }
        };
        let prog = direct.program();
        let structs = |n: &str| prog.structs.iter().find(|s| s.name == n);
        let (mut secret, mut outboxes) = (0, 0);
        for r in direct.roles.iter().filter(|r| !r.entries.is_empty()) {
            let labels: Vec<_> = (r.labels.iter())
                .map(|l| l.secret.then_some(Label::Secret))
                .collect();
            secret += labels.iter().flatten().count();
            if !labels.is_empty() {
                let state = structs(&format!("{}_State", r.name)).expect("state struct");
                assert_eq!(state.labels, labels, "{name}: {}", r.name);
            }
            for e in &r.entries {
                let f = prog.function(&e.symbol).expect("entry");
                let given = f.labels.params.iter().chain(std::iter::repeat(&None));
                for ((p, _), l) in f.params.iter().zip(given) {
                    let want = (p != "msgs").then_some(Label::Secret);
                    assert_eq!(*l, want, "{name}: {}({p})", e.symbol);
                }
                if e.kind == EntryKind::Verify || r.state_len == 0 {
                    assert_eq!(f.labels.ret, None, "{name}: {}", e.symbol);
                } else if e.outbox_len == 0 {
                    assert_eq!(f.labels.ret, Some(Label::Secret), "{name}: {}", e.symbol);
                } else {
                    outboxes += 1;
                    let out = structs(&format!("{}_Out", e.symbol)).expect("result struct");
                    let want = [Some(Label::Secret), Some(Label::Public)];
                    assert_eq!(out.labels, want, "{name}: {}", e.symbol);
                }
            }
        }
        if let Some(v) = &direct.global_verify {
            let f = prog.function(&v.symbol).expect("global verify");
            assert!(f.labels.params.iter().all(|l| *l == Some(Label::Secret)));
        }
        Some((secret, outboxes))
    });
    let checked: Vec<_> = checked.into_iter().flatten().collect();
    let secret: usize = checked.iter().map(|(secret, _)| secret).sum();
    let outboxes: usize = checked.iter().map(|(_, outboxes)| outboxes).sum();
    assert!(
        checked.len() >= 180 && secret > 0 && outboxes > 0,
        "{} programs, {secret} secret fields, {outboxes} outboxes",
        checked.len()
    );
}

#[test]
fn a_secret_sink_in_a_unified_role_is_refused() {
    let refused = |block: &str, sends: &str| {
        let source = format!(
            "import \"std/ed25519.mb\" as ed;
             protocol P {{
                 group G = Ristretto255;
                 role A {{ secret x = random(Scalar); }}
                 role B {{ }}
                 step s {{ A {{ let on = true; {block} }} {sends} }}
             }}"
        );
        let program = replay::load(&source, module::std_file).unwrap();
        let in_entries = program.direct().map(|_| ()).err().unwrap_or_default();
        let leaks = &program.plan().unwrap().leaks;
        let errors = leaks.iter().chain(&in_entries);
        errors.map(|d| d.code).collect::<Vec<_>>()
    };
    assert_eq!(refused("let y = x * x;", ""), [""; 0]);
    assert_eq!(refused("", "reveal A -> B: x;"), [""; 0]);
    for (block, sends, code) in [
        ("if x == 0 { assert on; }", "", SECRET_BRANCH),
        (
            "let mut n: Scalar = 1; if x == 0 { n = 2; }",
            "",
            SECRET_BRANCH,
        ),
        (
            "let y = ed::mulmod(to_u256(x), to_u256(x), ed::L);",
            "",
            SECRET_IN_CALLEE,
        ),
        ("", "A -> B: x;", SECRET_SENT),
    ] {
        let found = refused(block, sends);
        assert!(found.contains(&code), "{block} {sends}: {found:?}");
    }
}
