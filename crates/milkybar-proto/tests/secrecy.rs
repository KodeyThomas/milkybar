//! WS14 M8: the generated program carries the labels as `secret`/`public` qualifiers, and the
//! secrecy checker accepts it except where a library function is not yet constant-time.

mod common;

use milkybar_lang::codes::{SECRET_BRANCH, SECRET_IN_CALLEE, SECRET_TO_PUBLIC};
use milkybar_lang::{Label, ir::Program};
use milkybar_proto::gaps::known_gap;
use milkybar_proto::{EntryKind, Generated};

fn compile(name: &str, g: &Generated) -> Program {
    milkybar_lang::compile(&g.program())
        .unwrap_or_else(|d| panic!("{name}: generated source does not type-check: {d:?}"))
}

/// The state struct's qualifiers are exactly the manifest labels; every role entry takes a
/// secret state and draws and public messages, and returns its state secret and its outbox
/// public.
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

/// Every runnable protocol's program checks clean but for the known gaps of
/// [`milkybar_proto::gaps`], of which there are none left. In particular no secret reaches an
/// outbox (L0409), a protocol check (L0408), a needless `declassify` (L0412), a library sink
/// (L0402) or a branch (L0401).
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

/// A secret sink the gap list does not name is not a known gap, so `milkybar compile` refuses
/// it: a planted secret branch in generated code, a secret reaching a library branch (the old
/// `mulmod(.., MBG_Q)` scalar product, L0402), and a secret sent without `reveal` (L0409).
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
            "    st.v_y = mulmod(st.v_x, st.v_x, MBG_Q);\n",
            SECRET_IN_CALLEE,
        ),
    ] {
        let at = g.source.find("    return out;").unwrap();
        g.source.insert_str(at, planted);
        let (_, refused) = gaps(&g);
        assert!(
            refused.iter().any(|d| d.code == Some(code)),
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
    assert!(refused.iter().any(|d| d.code == Some(SECRET_TO_PUBLIC)));
}

/// A secret sent without `reveal` reaches the public outbox: the analyzer's error is also the
/// language's (L0409), with nothing generated to hide it.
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
        diags.iter().any(|d| d.code == Some(SECRET_TO_PUBLIC)),
        "{diags:#?}"
    );
    let revealed = src.replace("A -> B: x;", "reveal A -> B: x;");
    let proto = milkybar_core::parser::parse_str(&revealed).unwrap();
    let g = milkybar_proto::generate(&proto).unwrap();
    let diags = milkybar_lang::secrecy::check(&compile("Reveal", &g));
    assert!(diags.is_empty(), "{diags:#?}");
}
