mod common;

use common::replay::{self, Frontend, Root};
use milkybar_core::codes::SECRET_SENT;
use milkybar_lang::codes::{NOT_COMPILABLE, SECRET_BRANCH, SECRET_IN_CALLEE, SECRET_TO_PUBLIC};
use milkybar_lang::{Label, ir::Program, module};
use milkybar_proto::gaps::known_gap;
use milkybar_proto::{EntryKind, Generated};

fn compile(name: &str, g: &Generated) -> Program {
    milkybar_lang::compile(&g.program())
        .unwrap_or_else(|d| panic!("{name}: generated source does not type-check: {d:?}"))
}

#[test]
fn qualifiers_are_the_manifest_labels() {
    let (mut secret, mut outboxes) = (0, 0);
    for (name, _, proto) in common::runnable().into_iter().chain(common::secp256k1()) {
        let g = milkybar_proto::generate(&proto).unwrap();
        let prog = compile(&name, &g);
        let structs = |n: &str| prog.structs.iter().find(|s| s.name == n);
        for r in g.roles.iter().filter(|r| !r.entries.is_empty()) {
            let state = structs(&format!("{}_State", r.name)).expect("state struct");
            let labels: Vec<_> = r
                .labels
                .iter()
                .map(|l| l.secret.then_some(Label::Secret))
                .collect();
            assert_eq!(state.labels, labels, "{name}: {}", r.name);
            secret += labels.iter().flatten().count();
            for e in &r.entries {
                let f = prog.function(&e.symbol).expect("entry");
                let params: Vec<_> = f
                    .params
                    .iter()
                    .zip(f.labels.params.iter().chain(std::iter::repeat(&None)))
                    .map(|((p, _), l)| (p.as_str(), *l))
                    .collect();
                for (p, l) in params {
                    let want = (p != "msgs").then_some(Label::Secret);
                    assert_eq!(l, want, "{name}: {}({p})", e.symbol);
                }
                let out = structs(&format!("{}_Out", e.symbol));
                match (&e.kind, e.outbox_len) {
                    (EntryKind::Verify, _) => assert_eq!(f.labels.ret, None, "{name}"),
                    (_, 0) => assert_eq!(f.labels.ret, Some(Label::Secret), "{name}"),
                    _ => {
                        outboxes += 1;
                        let out = out.unwrap_or_else(|| panic!("{name}: {}_Out", e.symbol));
                        let want = [Some(Label::Secret), Some(Label::Public)];
                        assert_eq!(out.labels, want, "{name}: {}", e.symbol);
                    }
                }
            }
        }
        if let Some(v) = &g.global_verify {
            let f = prog.function(&v.symbol).expect("global verify");
            assert!(f.labels.params.iter().all(|l| *l == Some(Label::Secret)));
        }
    }
    assert!(
        secret > 0 && outboxes > 0,
        "{secret} secret fields, {outboxes} outboxes"
    );
}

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

#[test]
fn generated_programs_check_up_to_library_gaps() {
    let (mut clean, mut gaps, mut bool_stores) = (0, 0, 0);
    for (name, _, proto) in common::runnable().into_iter().chain(common::secp256k1()) {
        let g = milkybar_proto::generate(&proto).unwrap();
        let source = g.program();
        bool_stores += g.source.matches(" as u8;").count();
        let diags = milkybar_lang::secrecy::check(&compile(&name, &g));
        clean += usize::from(diags.is_empty());
        for d in &diags {
            let line = source.lines().nth(d.span.line_col(&source).0 - 1).unwrap();
            let (code, message, line) = (d.code, &d.message, line.trim());
            assert!(known_gap(&g, d), "{name}: {code:?} {message} at `{line}`");
            gaps += 1;
        }
    }
    assert!(
        clean >= 200 && gaps == 0 && bool_stores > 0,
        "{clean} clean, {gaps} gaps, {bool_stores} Bool stores"
    );
}

#[test]
fn a_new_secret_sink_is_not_a_known_gap() {
    let src = "protocol P {
        group G = Ristretto255;
        role A { secret x = random(Scalar); let y = x * x; }
    }";
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    let mut g = milkybar_proto::generate(&proto).unwrap();
    let gaps = |g: &Generated| {
        let diags = milkybar_lang::secrecy::check(&compile("P", g));
        let (gaps, refused): (Vec<_>, Vec<_>) = diags.into_iter().partition(|d| known_gap(g, d));
        (gaps.len(), refused)
    };
    let (known, refused) = gaps(&g);
    assert!(
        known == 0 && refused.is_empty(),
        "{known} known, {refused:#?}"
    );
    for (planted, code) in [
        ("    if st.v_x == 0u256 { return out; }\n", SECRET_BRANCH),
        (
            "    if st.v_x == 0u256 { out[0u64] = 1u8; }\n",
            SECRET_BRANCH,
        ),
        (
            "    st.v_y = ed::mulmod(st.v_x, st.v_x, g::MBG_Q);\n",
            SECRET_IN_CALLEE,
        ),
    ] {
        let at = g.source.find("    return out;").unwrap();
        g.source.insert_str(at, planted);
        let (_, refused) = gaps(&g);
        assert!(
            refused.iter().any(|d| d.code == code),
            "{planted}: {refused:#?}"
        );
        g.source = g.source.replacen(planted, "", 1);
    }
    let leak = "protocol Leak {
        group G = Ristretto255;
        role A { secret x = random(Scalar); }
        role B { }
        step s { A -> B: x; }
    }";
    let g = milkybar_proto::generate(&milkybar_core::parser::parse_str(leak).unwrap()).unwrap();
    let (_, refused) = gaps(&g);
    assert!(refused.iter().any(|d| d.code == SECRET_TO_PUBLIC));
}

#[test]
fn a_secret_sent_without_reveal_is_l0409() {
    let src = "protocol Leak {
        group G = Ristretto255;
        role A { secret x = random(Scalar); }
        role B { }
        step s { A -> B: x; }
    }";
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    let g = milkybar_proto::generate(&proto).unwrap();
    let diags = milkybar_lang::secrecy::check(&compile("Leak", &g));
    assert!(
        diags.iter().any(|d| d.code == SECRET_TO_PUBLIC),
        "{diags:#?}"
    );
    let revealed = src.replace("A -> B: x;", "reveal A -> B: x;");
    let proto = milkybar_core::parser::parse_str(&revealed).unwrap();
    let g = milkybar_proto::generate(&proto).unwrap();
    let diags = milkybar_lang::secrecy::check(&compile("Reveal", &g));
    assert!(diags.is_empty(), "{diags:#?}");
}
