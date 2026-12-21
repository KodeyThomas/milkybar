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
    ArgdataOutOfBounds,
    User(u8),
}

impl TrapKind {
    pub fn is_exhaustion(self) -> bool {
        matches!(
            self,
            Self::StackOverflow | Self::CallDepth | Self::MemoryLimit
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::StackUnderflow => "StackUnderflow",
            Self::StackOverflow => "StackOverflow",
            Self::CallDepth => "CallDepth",
            Self::MemoryLimit => "MemoryLimit",
            Self::InvalidJump => "InvalidJump",
            Self::InvalidOpcode => "InvalidOpcode",
            Self::InvalidCallTarget => "InvalidCallTarget",
            Self::InvalidReturn => "InvalidReturn",
            Self::ReturndataOutOfBounds => "ReturndataOutOfBounds",
            Self::ArgdataOutOfBounds => "ArgdataOutOfBounds",
            Self::User(_) => "User",
        }
    }
}

impl fmt::Display for TrapKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(r) => write!(f, "User({r})"),
            other => f.write_str(other.as_str()),
        }
    }
}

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
            Self::Success { .. } => OutcomeClass::Accept,
            Self::Revert { .. } => OutcomeClass::NormalRejection,
            Self::Trap { .. } | Self::OutOfGas { .. } => OutcomeClass::Unknown,
        }
    }

    pub fn gas_used(&self) -> u64 {
        match self {
            Self::Success { gas_used, .. }
            | Self::Revert { gas_used, .. }
            | Self::Trap { gas_used, .. }
            | Self::OutOfGas { gas_used } => *gas_used,
        }
    }

    pub fn is_exhaustion(&self) -> bool {
        match self {
            Self::OutOfGas { .. } => true,
            Self::Trap { kind, .. } => kind.is_exhaustion(),
            _ => false,
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success { output, gas_used } => {
                write!(
                    f,
                    "Success {{ output: {} bytes, gas_used: {gas_used} }}",
                    output.len()
                )
            }
            Self::Revert {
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
            Self::Trap { kind, pc, gas_used } => {
                write!(f, "Trap {{ kind: {kind}, pc: {pc}, gas_used: {gas_used} }}")
            }
            Self::OutOfGas { gas_used } => write!(f, "OutOfGas {{ gas_used: {gas_used} }}"),
        }
    }
}
