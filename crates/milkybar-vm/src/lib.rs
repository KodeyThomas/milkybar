//! `vm-isa-1`: a deterministic, gas-metered 256-bit stack VM with no
//! precompiles, and `vm-isa-2`, which adds the `XOP` precompile prefix (field,
//! curve, MSM and hash ops at 256 bits; see `README.md`), `CSELECT` and call
//! buffers (`ARGDATA*`). Any trap or limit exhaustion
//! maps to `UNKNOWN`; only `REVERT` is a normal rejection.

pub mod asm;
pub mod gas;
pub mod observe;
pub mod opcode;
pub mod outcome;
pub mod precompile;
pub mod profile;
mod sha256;
pub mod u256;
pub mod verifier;
pub mod vm;

pub use observe::{Event, NoObserver, Observer, TraceDigest, TraceRecorder};
pub use opcode::Isa;
pub use outcome::{Outcome, OutcomeClass, RevertOrigin, TrapKind};
pub use profile::{
    AdmissionError, Cap, GAS_ABS_MAX, HARD_MAX_CALL_DEPTH, HARD_MAX_MEMORY_BYTES,
    HARD_MAX_STACK_WORDS_PER_FRAME, Profile, ProfileError, ProfileName,
};
pub use u256::U256;
pub use verifier::{FuncMeta, RejectReason, VerifiedArtifact, verify};
pub use vm::HostError;
