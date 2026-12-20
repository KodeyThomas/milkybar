//! The symbolic VM (WS18; see `README.md`). A step loop of its own over a
//! [`VerifiedArtifact`], whose outcome (output, status, trap and gas) and event trace equal
//! [`VerifiedArtifact::execute`]'s; [`lockstep`] is the cross-check every lifted call runs
//! (section 4.9, rule 3). [`lift`] runs it with tags (M8a, sections 4.2, 4.3 and 4.5).
//! [`pin`] is the intrinsic binding check of section 4.4 against pinned function hashes.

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
    run(artifact, entry, args, profile, observer, ()).map(|(outcome, ())| outcome)
}

/// The step loop with the host checks of [`VerifiedArtifact::execute`], and `hook` around
/// every instruction.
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

/// One argument group of a lifted entry, with its concrete words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Input {
    /// A word that is no input: a constant.
    Clear(U256),
    /// A scalar below the group order: one input node.
    Scalar(U256),
    /// A point's coordinates, as the precompiles hold them: one input node.
    Point(Vec<U256>),
    /// A `[u8; N]`, packed 32 bytes a word as `Manifest::encode_args` packs it: one input
    /// node, each byte a part of it.
    Bytes(Vec<u8>),
}

/// One concrete run of an entry with tags: the nodes over its inputs, what must hold for it
/// to succeed, the branch directions it assumed, and the tag of every output byte.
#[derive(Clone, Debug)]
pub struct Lift {
    pub outcome: Outcome,
    /// The node arena, each node with its concrete value on this run.
    pub nodes: Vec<(Node, Val)>,
    /// Bool nodes and the value each must have, or the entry rejects (asserts, decode and
    /// `inv(0)` checks).
    pub constraints: Vec<(NodeId, bool)>,
    /// Bool nodes and the direction this run took; the lift holds only along them.
    pub guards: Vec<(NodeId, bool)>,
    /// The tag of each byte the entry returned.
    pub output: Vec<ByteTag>,
}

/// Lifts `entry` on `inputs` over `group`: one tagged run of this crate's step loop, also run
/// on [`VerifiedArtifact::execute`] and compared (section 4.9, rule 3). A call of one of the
/// manifest's `intrinsics` is bound to its pinned meaning (section 4.4). `Err` is the host's
/// refusal; `Ok(Err)` an `UNKNOWN` lift.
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

/// Maximum number of guarded execution paths (leaves) retained per entry (`README.md` §4.5).
pub const MAX_PATHS: usize = 16;

/// Whether `other`, a lift of the same entry on other inputs, follows `honest`'s path: the same
/// nodes, constraints, guards and output tags, or a prefix of them that ends in the rejection
/// of one of `honest`'s constraints.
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

/// Lifts `entry` on `initial` and every input set in `probes`, keeping up to `max_paths` distinct
/// accepting guard paths (each lockstep-checked against `VerifiedArtifact::execute`). A `Revert`
/// must match the prefix of an existing path ending in a negated constraint. Exceeding
/// `max_paths` returns `Ok(Err(Unknown { pc: 0, reason: Reason::PathLimit }))`.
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
