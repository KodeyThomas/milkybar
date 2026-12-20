//! The seam between the attacker search and the runs it searches over (WS18 M9a; the
//! symbolic VM's README, section 4.6).
//!
//! The solver consumes [`RunData`] and never asks how it was built. [`RunSource`] is the one
//! way the engine builds it: [`Ast`] evaluates the protocol's expressions (`sim.rs`), and the
//! symbolic VM will evaluate the lifted entry summaries of the compiled artifact
//! (`simulate_vm`, WS18 M9b). Everything else the engine reads from the protocol stays on the
//! AST until WS18 M10 rebases it.

use rand_core::{CryptoRng, RngCore};

use super::schedule::{self, Event};
use super::sim::{MarkerPlan, Opt, RunData, SimError, simulate_on};
use crate::ast::Protocol;
use crate::group::Field;

/// Builds one run of `sessions` sessions under the attacker's delivery `config`, with the
/// owner of `rewind` rewound and the marker run of `markers`, if any.
pub(super) trait RunSource<F: Field> {
    /// The run over an explicit schedule of `sessions` sessions' events.
    fn run_on<'a, R: RngCore + CryptoRng>(
        &self,
        rng: &'a mut R,
        sessions: usize,
        config: &[Opt<F>],
        rewind: Option<&str>,
        markers: Option<&MarkerPlan>,
        events: &[Event],
    ) -> Result<RunData<'a, R, F>, SimError>;

    /// The sequential schedule: sessions one after another, each message delivered as soon
    /// as it is sent.
    fn sequential(&self, sessions: usize) -> Vec<Event>;

    /// Why some run this source was asked for could not be built faithfully, if any: the
    /// driver then reports no goal as holding. The engine skips a configuration whose run
    /// fails, which is sound only when the failure is the protocol's (an evaluation error);
    /// a source that cannot tell (the symbolic VM's `UNKNOWN` lift) records it here instead.
    fn gap(&self) -> Option<String> {
        None
    }

    /// [`RunSource::run_on`] over the sequential schedule.
    fn run<'a, R: RngCore + CryptoRng>(
        &self,
        rng: &'a mut R,
        sessions: usize,
        config: &[Opt<F>],
        rewind: Option<&str>,
        markers: Option<&MarkerPlan>,
    ) -> Result<RunData<'a, R, F>, SimError> {
        let events = self.sequential(sessions);
        self.run_on(rng, sessions, config, rewind, markers, &events)
    }
}

/// The AST engine: runs evaluate the protocol's expressions.
#[derive(Clone, Copy)]
pub(super) struct Ast<'p>(pub(super) &'p Protocol);

impl<F: Field> RunSource<F> for Ast<'_> {
    fn run_on<'a, R: RngCore + CryptoRng>(
        &self,
        rng: &'a mut R,
        sessions: usize,
        config: &[Opt<F>],
        rewind: Option<&str>,
        markers: Option<&MarkerPlan>,
        events: &[Event],
    ) -> Result<RunData<'a, R, F>, SimError> {
        simulate_on(self.0, rng, sessions, config, rewind, markers, events)
    }

    fn sequential(&self, sessions: usize) -> Vec<Event> {
        schedule::sequential(self.0, sessions)
    }
}
