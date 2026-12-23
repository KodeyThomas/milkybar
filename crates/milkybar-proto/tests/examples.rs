mod common;

use common::expected::Expected;
use common::passing::passing;
use common::replay::{self, Frontend, on_both};
use milkybar_core::group::Profile as Group;
use milkybar_lang::module;
use milkybar_vm::Profile;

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
fn every_runnable_example_runs_from_its_unified_text() {
    let unified = [replay::examples(), replay::twins()].concat();
    let expected = Expected::read("runnable", "over");
    let names = [
        ("ristretto255", common::runnable(), Group::LEGACY),
        ("secp256k1", common::secp256k1(), Group::SECP256K1),
    ]
    .map(|(curve, examples, group)| {
        let runs: String = (examples.iter())
            .flat_map(|(name, ..)| [name.as_str(), "\n"])
            .collect();
        let kept = expected.kept(curve, &runs);
        let names = kept.lines().map(|name| (name.to_string(), group));
        names.collect::<Vec<_>>()
    })
    .concat();
    expected.finish();
    assert!(names.len() >= 180, "only {} runnable examples", names.len());
    let missing = replay::in_parallel(&names, |(name, group)| {
        let source = unified.iter().find(|(n, _)| n == name);
        let runs = source.is_some_and(|(_, s)| passing(Frontend::Unified, s, *group).is_some());
        (!runs).then(|| name.clone())
    });
    let missing: Vec<_> = missing.into_iter().flatten().collect();
    assert!(missing.is_empty(), "{missing:#?}");
}

#[test]
fn every_unified_example_has_a_record_of_its_roles() {
    use milkybar_lang::preview::counter::is_increment;
    use milkybar_proto::AssertKind;
    let checked = replay::in_parallel(&replay::examples(), |(name, source)| {
        let root = Frontend::Unified.read(source).ok()?;
        let (g, artifacts) = root.lowered(&Profile::default_profile())?;
        for site in &g.asserts {
            let (start, _, text) = artifacts.sources.file(site.span.start);
            let at = &text[site.span.start - start..site.span.end - start];
            match site.kind {
                AssertKind::Protocol if is_increment(&site.function) => {
                    assert!(at.ends_with("+ 1"), "{name}: {at}");
                }
                AssertKind::Protocol => assert!(at.starts_with("assert"), "{name}: {at}"),
                AssertKind::Decode(message) | AssertKind::Encode(Some(message)) => {
                    assert_eq!(at, g.messages[message].var, "{name}");
                }
                AssertKind::Encode(None) | AssertKind::Decrypt => assert!(!at.is_empty()),
                AssertKind::Draw(_) => panic!("{name}: a draw on demand"),
            }
        }
        for tag in artifacts.all().flat_map(|set| &set.rejection_tags) {
            let mut sites = g.asserts.iter();
            assert!(
                !is_increment(&tag.function)
                    || sites.any(|s| (&s.function, s.tag) == (&tag.function, tag.tag)),
                "{name}: {tag:?}"
            );
        }
        Some(root.has_errors())
    });
    let checked: Vec<_> = checked.into_iter().flatten().collect();
    let leaking = checked.iter().filter(|has_errors| **has_errors).count();
    assert!(
        checked.len() >= 130 && leaking >= 30,
        "{} examples, {leaking} with secrecy errors",
        checked.len()
    );
}

#[test]
fn schnorr_layout() {
    on_both(schnorr_has_its_layout);
}

fn schnorr_has_its_layout(frontend: Frontend) {
    use milkybar_proto::{Channel, EntryKind, Ty};
    let src = include_str!("../../../examples/schnorr.mb");
    let root = frontend.read(src).unwrap();
    let (g, _) = root.lower(&Profile::default_profile()).unwrap();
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
    assert_eq!(g.asserts.len(), 5);
}
