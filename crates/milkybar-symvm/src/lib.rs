mod cfg;
mod group;
mod lift;
mod meaning;
pub mod pin;
mod step;
pub mod summary;
mod term;

use std::fmt;

use milkybar_vm::{
    HostError, NoObserver, Observer, Outcome, Profile, TrapKind, U256, VerifiedArtifact,
};

pub use group::{Group, Point};
pub use lift::{Intrinsic, Reason, Unknown};
pub use term::{ByteTag, Codec, Endian, Node, NodeId, Tag, Val};

use lift::Lifter;
use step::{Frame, Hook, Machine};

pub fn execute(
    artifact: &VerifiedArtifact,
    entry: usize,
    args: &[U256],
    profile: &Profile,
) -> Result<Outcome, HostError> {
    execute_observed(artifact, entry, args, profile, &mut NoObserver)
}

pub fn execute_observed<O: Observer + ?Sized>(
    artifact: &VerifiedArtifact,
    entry: usize,
    args: &[U256],
    profile: &Profile,
    observer: &mut O,
) -> Result<Outcome, HostError> {
    run(artifact, entry, args, profile, observer, ()).map(|(outcome, ())| outcome)
}

fn run<O: Observer, H: Hook>(
    artifact: &VerifiedArtifact,
    entry: usize,
    args: &[U256],
    profile: &Profile,
    observer: O,
    hook: H,
) -> Result<(Outcome, H), HostError> {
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
        hook,
    };
    if m.live_mem() > profile.memory_bytes {
        let trap = Outcome::Trap {
            kind: TrapKind::MemoryLimit,
            pc: f.entry_pc,
            gas_used: 0,
        };
        return Ok((trap, m.hook));
    }
    let outcome = m.run();
    Ok((outcome, m.hook))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    Clear(U256),
    Scalar(U256),
    Point(Vec<U256>),
    Bytes(Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Lift {
    pub outcome: Outcome,
    pub nodes: Vec<(Node, Val)>,
    pub constraints: Vec<(NodeId, bool)>,
    pub guards: Vec<(NodeId, bool)>,
    pub output: Vec<ByteTag>,
}

pub fn lift(
    artifact: &VerifiedArtifact,
    entry: usize,
    inputs: &[Input],
    group: &Group,
    intrinsics: &[Intrinsic],
    profile: &Profile,
) -> Result<Result<Lift, Unknown>, HostError> {
    let unknown = |reason| Ok(Err(Unknown { pc: 0, reason }));
    let mut lifter = Lifter::new(artifact, group, intrinsics, profile.memory_bytes);
    let mut args = Vec::new();
    for (i, input) in (0..).zip(inputs) {
        match lifter.input(i, input) {
            Some(words) => args.extend(words),
            None => return unknown(Reason::BadInput),
        }
    }
    let (words, tags): (Vec<U256>, Vec<Tag>) = args.into_iter().unzip();
    lifter.seed(tags);
    let (outcome, lifter) = run(artifact, entry, &words, profile, NoObserver, lifter)?;
    if artifact.execute(entry, &words, profile).as_ref() != Ok(&outcome) {
        return unknown(Reason::Drift);
    }
    if let Some(u) = lifter.unknown {
        return Ok(Err(u));
    }
    Ok(Ok(Lift {
        outcome,
        nodes: lifter.nodes,
        constraints: lifter.constraints,
        guards: lifter.guards,
        output: lifter.output,
    }))
}

pub const MAX_PATHS: usize = 16;

pub fn same_path(honest: &Lift, other: &Lift) -> bool {
    let nodes = |l: &Lift| l.nodes.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    let (a, b) = (nodes(honest), nodes(other));
    match other.outcome {
        Outcome::Success { .. } => {
            a == b
                && honest.constraints == other.constraints
                && honest.guards == other.guards
                && honest.output == other.output
        }
        Outcome::Revert { .. } => {
            let Some((&(n, v), before)) = other.constraints.split_last() else {
                return false;
            };
            let at = before.len();
            a.starts_with(&b)
                && honest.guards.starts_with(&other.guards)
                && honest.constraints.starts_with(before)
                && honest.constraints.get(at) == Some(&(n, !v))
        }
        _ => false,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn lift_paths(
    artifact: &VerifiedArtifact,
    entry: usize,
    initial: &[Input],
    probes: &[Vec<Input>],
    group: &Group,
    intrinsics: &[Intrinsic],
    profile: &Profile,
    max_paths: usize,
) -> Result<Result<Vec<Lift>, Unknown>, HostError> {
    if max_paths == 0 {
        return Ok(Err(Unknown {
            pc: 0,
            reason: Reason::PathLimit,
        }));
    }
    let first = match lift(artifact, entry, initial, group, intrinsics, profile)? {
        Ok(l) => l,
        Err(u) => return Ok(Err(u)),
    };
    let mut leaves = vec![first];
    for inputs in probes {
        let other = match lift(artifact, entry, inputs, group, intrinsics, profile)? {
            Ok(l) => l,
            Err(u) => return Ok(Err(u)),
        };
        if leaves.iter().any(|l| same_path(l, &other)) {
            continue;
        }
        match other.outcome {
            Outcome::Success { .. } => {
                if leaves.len() >= max_paths {
                    return Ok(Err(Unknown {
                        pc: 0,
                        reason: Reason::PathLimit,
                    }));
                }
                leaves.push(other);
            }
            _ => {
                return Ok(Err(Unknown {
                    pc: 0,
                    reason: Reason::PathLimit,
                }));
            }
        }
    }
    Ok(Ok(leaves))
}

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
