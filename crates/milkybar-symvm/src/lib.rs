//! The symbolic VM (WS18; see `README.md`). At M7 it is the concrete half only: a step loop of
//! its own over a [`VerifiedArtifact`], whose outcome (output, status, trap and gas) and event
//! trace equal [`VerifiedArtifact::execute`]'s. M8 adds tags to this loop; [`lockstep`] is the
//! cross-check every lifted call runs (section 4.9, rule 3). [`pin`] is the intrinsic binding
//! check of section 4.4 against pinned function hashes.

pub mod pin;
mod step;

use std::fmt;

use milkybar_vm::{
    HostError, NoObserver, Observer, Outcome, Profile, TrapKind, U256, VerifiedArtifact,
};

use step::{Frame, Machine};

/// Runs `entry` with `args` under `profile` on this crate's step loop, with the host checks of
/// [`VerifiedArtifact::execute`].
pub fn execute(
    artifact: &VerifiedArtifact,
    entry: usize,
    args: &[U256],
    profile: &Profile,
) -> Result<Outcome, HostError> {
    execute_observed(artifact, entry, args, profile, &mut NoObserver)
}

/// [`execute`], reporting every event to `observer` as
/// [`VerifiedArtifact::execute_observed`] does.
pub fn execute_observed<O: Observer + ?Sized>(
    artifact: &VerifiedArtifact,
    entry: usize,
    args: &[U256],
    profile: &Profile,
    observer: &mut O,
) -> Result<Outcome, HostError> {
    let funcs = artifact.funcs();
    let f = funcs.get(entry).ok_or(HostError::EntryOutOfRange(entry))?;
    if args.len() != f.nargs as usize {
        return Err(HostError::WrongArgumentCount {
            expected: f.nargs.into(),
            got: args.len(),
        });
    }
    if f.fflags != 0 {
        return Err(HostError::EntryUsesBuffer {
            entry,
            fflags: f.fflags,
        });
    }
    if profile.stack_words_per_frame < artifact.profile_stack_limit() {
        return Err(HostError::ProfileStackTooSmall {
            profile: profile.stack_words_per_frame,
            verified: artifact.profile_stack_limit(),
        });
    }
    if profile.gas_schedule_id != artifact.gas_schedule_id() {
        return Err(HostError::GasScheduleMismatch {
            artifact: artifact.gas_schedule_id(),
            profile: profile.gas_schedule_id,
        });
    }
    profile.validate().map_err(HostError::InvalidProfile)?;
    let mut m = Machine {
        code: artifact.code(),
        funcs,
        region_end: (0..funcs.len()).map(|i| artifact.region_end(i)).collect(),
        imports: (0..funcs.len()).map(|i| artifact.imports(i)).collect(),
        isa: artifact.isa(),
        profile,
        frames: vec![Frame::new(entry, f.entry_pc, args.to_vec())],
        remaining: profile.gas_limit,
        obs: observer,
    };
    if m.live_mem() > profile.memory_bytes {
        return Ok(Outcome::Trap {
            kind: TrapKind::MemoryLimit,
            pc: f.entry_pc,
            gas_used: 0,
        });
    }
    Ok(m.run())
}

/// The two step loops disagreed on one call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drift {
    pub entry: usize,
    pub vm: Result<Outcome, HostError>,
    pub symvm: Result<Outcome, HostError>,
}

impl fmt::Display for Drift {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "symvm drift at entry {}: vm {:?}, symvm {:?}",
            self.entry, self.vm, self.symvm
        )
    }
}

impl std::error::Error for Drift {}

/// Runs `entry` on both [`VerifiedArtifact::execute`] and [`execute`]: the outcome when they
/// agree on output, status, trap and gas (or refuse alike), else the [`Drift`].
pub fn lockstep(
    artifact: &VerifiedArtifact,
    entry: usize,
    args: &[U256],
    profile: &Profile,
) -> Result<Result<Outcome, HostError>, Drift> {
    let vm = artifact.execute(entry, args, profile);
    let symvm = execute(artifact, entry, args, profile);
    match vm == symvm {
        true => Ok(vm),
        false => Err(Drift { entry, vm, symvm }),
    }
}
