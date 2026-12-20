//! The run seam (WS18 M9a): the engine builds every run through its [`RunSource`], and a
//! source that reports a gap gets no `HOLDS`.

use std::cell::Cell;
use std::mem::discriminant;

use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, OsRng, RngCore};

use super::bind::TagBinding;
use super::driver::attack_in;
use super::goals::Agreement;
use super::schedule::Event;
use super::sim::{MarkerPlan, Opt, RunData, SimError};
use super::soundness::SoundnessShape;
use super::source::{Ast, RunSource};
use super::tests::{is_holds, verdict};
use super::{AttackOptions, AttackReport, Verdict, attack};
use crate::ast::Protocol;

/// The AST engine, counting its runs and reporting `gap`.
struct Probe<'p> {
    ast: Ast<'p>,
    runs: Cell<usize>,
    gap: Option<&'static str>,
}

impl RunSource<Scalar> for Probe<'_> {
    fn run_on<'a, R: RngCore + CryptoRng>(
        &self,
        rng: &'a mut R,
        sessions: usize,
        config: &[Opt<Scalar>],
        rewind: Option<&str>,
        markers: Option<&MarkerPlan>,
        events: &[Event],
    ) -> Result<RunData<'a, R, Scalar>, SimError> {
        self.runs.set(self.runs.get() + 1);
        self.ast
            .run_on(rng, sessions, config, rewind, markers, events)
    }

    fn sequential(&self, sessions: usize) -> Vec<Event> {
        RunSource::<Scalar>::sequential(&self.ast, sessions)
    }

    fn gap(&self) -> Option<String> {
        self.gap.map(Into::into)
    }

    fn tag_binding(&self, goal: &Agreement<'_>) -> Option<TagBinding> {
        RunSource::<Scalar>::tag_binding(&self.ast, goal)
    }

    fn special_soundness<R: RngCore + CryptoRng>(
        &self,
        run: &RunData<'_, R, Scalar>,
        verifier: &str,
        owner: &str,
        witness: &str,
    ) -> Option<String> {
        self.ast.special_soundness(run, verifier, owner, witness)
    }

    fn analyze_soundness(
        &self,
        verifier: &str,
        owner: &str,
        witness: &str,
    ) -> SoundnessShape<Scalar> {
        RunSource::<Scalar>::analyze_soundness(&self.ast, verifier, owner, witness)
    }

    fn in_fragment(&self, verifier: &str) -> Result<(), String> {
        RunSource::<Scalar>::in_fragment(&self.ast, verifier)
    }

    fn agreement_coverage_gap(&self, goal: &crate::ast::GoalKind) -> Option<String> {
        RunSource::<Scalar>::agreement_coverage_gap(&self.ast, goal)
    }

    fn secrecy_coverage_gap(&self) -> Option<String> {
        RunSource::<Scalar>::secrecy_coverage_gap(&self.ast)
    }

    fn oracle_slots(&self, verifier: &str) -> Vec<crate::attack::oracle::Slot<'_>> {
        RunSource::<Scalar>::oracle_slots(&self.ast, verifier)
    }

    fn replay(
        &self,
        trace: &crate::attack::AttackTrace,
    ) -> Result<Box<dyn crate::attack::declared::Replayed + '_>, String> {
        RunSource::<Scalar>::replay(&self.ast, trace)
    }
}

fn schnorr() -> Protocol {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/goals/schnorr.mb"
    );
    crate::parser::parse_str(&std::fs::read_to_string(path).unwrap()).expect("parse")
}

fn probe(proto: &Protocol, gap: Option<&'static str>) -> (AttackReport, usize) {
    let src = Probe {
        ast: Ast(proto),
        runs: Cell::new(0),
        gap,
    };
    let report = attack_in::<_, Scalar, _>(proto, &src, &AttackOptions::default(), &mut OsRng)
        .expect("attack");
    (report, src.runs.get())
}

#[test]
fn every_run_goes_through_the_source() {
    let proto = schnorr();
    let (report, runs) = probe(&proto, None);
    let ast = attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert!(runs > 0);
    assert_eq!(report.exhaustive, ast.exhaustive);
    let kinds = |r: &AttackReport| -> Vec<_> {
        r.results.iter().map(|g| discriminant(&g.verdict)).collect()
    };
    assert_eq!(kinds(&report), kinds(&ast));
    assert!(is_holds(verdict(&report, "secrecy")));
}

#[test]
fn a_gap_in_the_source_gives_no_holds() {
    let proto = schnorr();
    let (report, _) = probe(&proto, Some("a lift was UNKNOWN"));
    assert!(!report.exhaustive);
    for prefix in ["secrecy", "soundness"] {
        assert!(
            matches!(verdict(&report, prefix), Verdict::Unknown(m) if m.ends_with("but a lift was UNKNOWN")),
            "{prefix}: {:?}",
            verdict(&report, prefix)
        );
    }
}
