//! Outcome taxonomy and verdict mapping, spec §2.5 and §5.4.
//!
//! Sticky execution-wide failure (any trap, any limit exhaustion, gas
//! exhaustion) maps to `UNKNOWN`; a normal declared rejection (`Revert`) is a
//! decidable non-accept. Nothing here can produce an accept from a failure.

use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrapKind {
    StackUnderflow,
    StackOverflow,
    CallDepth,
    MemoryLimit,
    InvalidJump,
    InvalidOpcode,
    InvalidCallTarget,
    InvalidReturn,
    ReturndataOutOfBounds,
    User(u8),
}

impl TrapKind {
    /// True for profile-limit exhaustion: the sticky class that must map to
    /// `UNKNOWN` and can never be a normal rejection.
    pub fn is_exhaustion(self) -> bool {
        matches!(
            self,
            TrapKind::StackOverflow | TrapKind::CallDepth | TrapKind::MemoryLimit
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TrapKind::StackUnderflow => "StackUnderflow",
            TrapKind::StackOverflow => "StackOverflow",
            TrapKind::CallDepth => "CallDepth",
            TrapKind::MemoryLimit => "MemoryLimit",
            TrapKind::InvalidJump => "InvalidJump",
            TrapKind::InvalidOpcode => "InvalidOpcode",
            TrapKind::InvalidCallTarget => "InvalidCallTarget",
            TrapKind::InvalidReturn => "InvalidReturn",
            TrapKind::ReturndataOutOfBounds => "ReturndataOutOfBounds",
            TrapKind::User(_) => "User",
        }
    }
}

impl fmt::Display for TrapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrapKind::User(r) => write!(f, "User({r})"),
            other => f.write_str(other.as_str()),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Outcome {
    Success {
        output: Vec<u8>,
        gas_used: u64,
    },
    Revert {
        output: Vec<u8>,
        gas_used: u64,
    },
    Trap {
        kind: TrapKind,
        pc: u32,
        gas_used: u64,
    },
    OutOfGas {
        gas_used: u64,
    },
}

/// The only three verdict classes the VM can hand to the verdict layer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutcomeClass {
    /// Concrete successful execution.
    Accept,
    /// Normal declared rejection: decidable non-accept.
    NormalRejection,
    /// Sticky failure or limit exhaustion: `UNKNOWN`.
    Unknown,
}

impl Outcome {
    pub fn class(&self) -> OutcomeClass {
        match self {
            Outcome::Success { .. } => OutcomeClass::Accept,
            Outcome::Revert { .. } => OutcomeClass::NormalRejection,
            Outcome::Trap { .. } | Outcome::OutOfGas { .. } => OutcomeClass::Unknown,
        }
    }

    pub fn gas_used(&self) -> u64 {
        match self {
            Outcome::Success { gas_used, .. }
            | Outcome::Revert { gas_used, .. }
            | Outcome::Trap { gas_used, .. }
            | Outcome::OutOfGas { gas_used } => *gas_used,
        }
    }

    pub fn output(&self) -> Option<&[u8]> {
        match self {
            Outcome::Success { output, .. } | Outcome::Revert { output, .. } => Some(output),
            _ => None,
        }
    }

    pub fn trap_kind(&self) -> Option<TrapKind> {
        match self {
            Outcome::Trap { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    pub fn trap_pc(&self) -> Option<u32> {
        match self {
            Outcome::Trap { pc, .. } => Some(*pc),
            _ => None,
        }
    }

    /// True when the outcome is a sticky limit exhaustion. Such an outcome
    /// must never be reported as `HOLDS` or converted to a rejection.
    pub fn is_exhaustion(&self) -> bool {
        match self {
            Outcome::OutOfGas { .. } => true,
            Outcome::Trap { kind, .. } => kind.is_exhaustion(),
            _ => false,
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Success { output, gas_used } => {
                write!(
                    f,
                    "Success {{ output: {} bytes, gas_used: {gas_used} }}",
                    output.len()
                )
            }
            Outcome::Revert { output, gas_used } => {
                write!(
                    f,
                    "Revert {{ output: {} bytes, gas_used: {gas_used} }}",
                    output.len()
                )
            }
            Outcome::Trap { kind, pc, gas_used } => {
                write!(f, "Trap {{ kind: {kind}, pc: {pc}, gas_used: {gas_used} }}")
            }
            Outcome::OutOfGas { gas_used } => write!(f, "OutOfGas {{ gas_used: {gas_used} }}"),
        }
    }
}
