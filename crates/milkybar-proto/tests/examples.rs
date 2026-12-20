//! Every protocol under `examples/` that `milkybar run` accepts generates source that type-checks.
//! A protocol the generator rejects must be listed in `REJECTED` with its reason.

mod common;

use milkybar_lang::module;

/// `(example, line, reason)`; empty while every runnable example is in the supported slice.
const REJECTED: &[(&str, usize, &str)] = &[];

#[test]
fn runnable_examples_generate_checked_source() {
    let examples = common::runnable();
    assert!(
        examples.len() >= 90,
        "only {} runnable examples",
        examples.len()
    );
    let mut rejected = Vec::new();
    for (name, source, proto) in &examples {
        match milkybar_proto::generate(proto) {
            Ok(g) => {
                if let Err(d) = milkybar_lang::compile(&g.program()) {
                    panic!("{name}: generated source does not type-check: {:?}", d[0]);
                }
            }
            Err(d) => {
                let line = d.span.line_col(source).0;
                rejected.push((name.as_str(), line, d.message));
            }
        }
    }
    let expected: Vec<_> = REJECTED
        .iter()
        .map(|&(n, l, m)| (n, l, m.to_string()))
        .collect();
    assert_eq!(rejected, expected);
}

/// Every example without an ill-formed error generates source that type-checks, under its own
/// group profile: a discipline error (labels, nonce use) still compiles for `attack` (symvm
/// README §3, C3).
#[test]
fn every_checked_example_generates() {
    let examples = common::checked();
    let disciplined = examples
        .iter()
        .filter(|(_, _, p)| {
            let diags = milkybar_core::analyzer::analyze(p);
            diags.iter().any(|d| d.discipline)
        })
        .count();
    assert!(
        examples.len() >= 130 && disciplined >= 35,
        "{} checked examples, {disciplined} with discipline errors",
        examples.len()
    );
    for (name, _, proto) in &examples {
        let g = milkybar_proto::generate(proto).unwrap_or_else(|d| panic!("{name}: {}", d.message));
        // A root that imports the `lib/lang` modules it uses, each of them used (no L0450).
        let program = g.program();
        let loaded = milkybar_lang::compile_root(module::SOURCE, |p| match p {
            module::SOURCE => Some(program.clone()),
            _ => module::std_file(p),
        });
        if let Err(d) = loaded.program {
            panic!("{name}: generated source does not type-check: {:?}", d[0]);
        }
        assert!(loaded.warnings.is_empty(), "{name}: {:?}", loaded.warnings);
    }
}

/// The source map is ordered without overlaps and covers every `assert` with its own span.
#[test]
fn source_map_covers_every_assert() {
    for (name, _, proto) in &common::runnable() {
        let g = milkybar_proto::generate(proto).unwrap();
        assert!(!g.source_map.is_empty(), "{name}");
        for w in g.source_map.windows(2) {
            assert!(w[0].first <= w[0].last && w[0].last < w[1].first, "{name}");
        }
        let header = g.program().lines().count() - g.source.lines().count();
        assert_eq!(header, g.imports.lines().count(), "{name}");
        for a in &g.asserts {
            assert_eq!(g.span_at(g.program_line(a.line)), Some(a.span), "{name}");
        }
    }
}

#[test]
fn schnorr_layout() {
    use milkybar_proto::{Channel, EntryKind, Ty};
    let src = include_str!("../../../examples/schnorr.mb");
    let g = milkybar_proto::generate(&milkybar_core::parser::parse_str(src).unwrap()).unwrap();
    let [prover, verifier] = &g.roles[..] else {
        panic!()
    };
    let fields = |r: &milkybar_proto::Role| -> Vec<(String, Ty, usize)> {
        r.state
            .iter()
            .map(|v| (v.name.clone(), v.ty, v.offset))
            .collect()
    };
    let f = |n: &str, t, o| (n.to_string(), t, o);
    assert_eq!(
        fields(prover),
        [
            f("x", Ty::Scalar, 0),
            f("X", Ty::Point, 32),
            f("k", Ty::Scalar, 160),
            f("R", Ty::Point, 192),
            f("c", Ty::Scalar, 320),
            f("s", Ty::Scalar, 352)
        ]
    );
    assert_eq!((prover.state_len, verifier.state_len), (384, 320));
    let shape = |r: &milkybar_proto::Role| -> Vec<(String, bool, usize, usize, usize)> {
        r.entries
            .iter()
            .map(|e| {
                (
                    e.symbol.clone(),
                    e.takes_state,
                    e.inbox_len,
                    e.outbox_len,
                    e.draws.len(),
                )
            })
            .collect()
    };
    let e = |s: &str, st, i, o, d| (s.to_string(), st, i, o, d);
    assert_eq!(
        shape(prover),
        [
            e("Prover_setup", false, 0, 32, 1),
            e("Prover_step_commit_0", true, 0, 32, 1),
            e("Prover_step_challenge_0", true, 32, 0, 0),
            e("Prover_step_respond_0", true, 0, 32, 0),
        ]
    );
    assert_eq!(
        shape(verifier),
        [
            e("Verifier_setup", false, 32, 0, 0),
            e("Verifier_step_commit_0", true, 32, 0, 0),
            e("Verifier_step_challenge_0", true, 0, 32, 1),
            e("Verifier_step_respond_0", true, 32, 0, 0),
            e("Verifier_verify", true, 0, 0, 0),
        ]
    );
    assert_eq!(verifier.entries[4].kind, EntryKind::Verify);
    let order: Vec<&str> = g
        .schedule
        .iter()
        .map(|c| g.roles[c.role].entries[c.entry].symbol.as_str())
        .collect();
    assert_eq!(
        order,
        [
            "Prover_setup",
            "Verifier_setup",
            "Prover_step_commit_0",
            "Verifier_step_commit_0",
            "Verifier_step_challenge_0",
            "Prover_step_challenge_0",
            "Prover_step_respond_0",
            "Verifier_step_respond_0",
            "Verifier_verify",
        ]
    );
    let draws: Vec<_> = g
        .draws
        .iter()
        .map(|d| (d.role.as_str(), d.var.as_str(), d.step.as_deref()))
        .collect();
    assert_eq!(
        draws,
        [
            ("Prover", "x", None),
            ("Prover", "k", Some("commit")),
            ("Verifier", "c", Some("challenge"))
        ]
    );
    let wire: Vec<_> = g
        .messages
        .iter()
        .map(|m| (m.var.as_str(), matches!(m.channel, Channel::Known)))
        .collect();
    assert_eq!(
        wire,
        [("X", true), ("R", false), ("c", false), ("s", false)]
    );
    // The verify assert, and a decode check for each received scalar or point (X, R, c, s).
    assert_eq!(g.asserts.len(), 5);
}
