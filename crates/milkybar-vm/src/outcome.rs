//! Execution outcomes. Every trap and exhaustion maps to `UNKNOWN`; `Revert` is
//! the only normal rejection.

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
    /// `vm-isa-2`: an `ARGDATACOPY` past the end of the argument buffer.
    ArgdataOutOfBounds,
    User(u8),
}

impl TrapKind {
    /// Profile-limit exhaustion.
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
            TrapKind::ArgdataOutOfBounds => "ArgdataOutOfBounds",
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

/// Where a `REVERT` executed: the function's global index and the `REVERT`'s pc relative to
/// that function's `entry_pc`. In `vm-isa-1`, where a callee's `REVERT` returns to its caller,
/// it is the top-level `REVERT` that ended the execution.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct RevertOrigin {
    pub function: u32,
    pub offset: u32,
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
        origin: RevertOrigin,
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OutcomeClass {
    Accept,
    NormalRejection,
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

    /// Out of gas or a profile-limit trap.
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
            Outcome::Revert {
                output,
                gas_used,
                origin,
            } => {
                write!(
                    f,
                    "Revert {{ output: {} bytes, gas_used: {gas_used}, function: {}, offset: {} }}",
                    output.len(),
                    origin.function,
                    origin.offset
                )
            }
            Outcome::Trap { kind, pc, gas_used } => {
                write!(f, "Trap {{ kind: {kind}, pc: {pc}, gas_used: {gas_used} }}")
            }
            Outcome::OutOfGas { gas_used } => write!(f, "OutOfGas {{ gas_used: {gas_used} }}"),
        }
    }
}
