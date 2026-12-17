//! `milkybar-vm`: the `vm-isa-1` reference VM.
//!
//! A 256-bit stack machine with no program-addressable registers, no
//! precompiles, no ambient IO and no program-visible gas. Execution is
//! deterministic and gas-metered; operand stack, call depth, total live
//! memory and gas are bounded by a named resource profile with hard ceilings.
//!
//! Any limit exhaustion is a sticky execution-wide failure that maps to
//! `UNKNOWN` (`OutcomeClass::Unknown`), never to a normal rejection and never
//! to an accept. Only an executing `REVERT` produces the decidable
//! non-accept `Revert`.
//!
//! See `design/vm-isa-spec.md` for the normative text. This crate is a
//! reference implementation: it is not wired into the attack/verdict engine.

pub mod asm;
pub mod gas;
pub mod opcode;
pub mod outcome;
pub mod profile;
pub mod programs;
pub mod sha256;
pub mod u256;
pub mod verifier;
pub mod vm;

pub use outcome::{Outcome, OutcomeClass, TrapKind};
pub use profile::{
    AdmissionError, Cap, GAS_ABS_MAX, HARD_MAX_CALL_DEPTH, HARD_MAX_MEMORY_BYTES,
    HARD_MAX_STACK_WORDS_PER_FRAME, Profile, ProfileError, ProfileName,
};
pub use u256::U256;
pub use verifier::{FuncMeta, RejectReason, VerifiedArtifact, verify};
pub use vm::HostError;

/// Version identifiers recorded in reports and artifact identity (spec §8).
pub const ISA_VERSION: u16 = 1;
pub const VERIFIER_VERSION: u16 = 1;
pub const VM_VERSION: u16 = 1;
