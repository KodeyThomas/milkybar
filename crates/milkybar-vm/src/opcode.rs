//! The `vm-isa-1` opcode table, and `vm-isa-2` as a delta over it. Unlisted
//! bytes (including `0x5A`, EVM `GAS`) are invalid.

use crate::gas::*;

/// Static facts for one opcode. `stack` is `(needs, pushes)`: the minimum
/// pre-pop height and the height afterwards is `h - needs + pushes`. It is
/// `None` for `CALL`/`RET`, whose effect depends on a function signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    pub len: usize,
    pub gas: u64,
    pub stack: Option<(u64, u64)>,
}

macro_rules! isa {
    ($($name:ident = $byte:literal, $len:literal, $gas:ident, $stack:expr;)*) => {
        $(pub const $name: u8 = $byte;)*

        /// `None` for an unassigned byte.
        pub fn info(op: u8) -> Option<Info> {
            let (len, gas, stack) = match op {
                $($byte => ($len, $gas, $stack),)*
                PUSH1..=PUSH32 => ((op - PUSH1) as usize + 2, G_VERYLOW, Some((0, 1))),
                DUP1..=DUP16 => {
                    let n = (op - DUP1) as u64 + 1;
                    (1, G_VERYLOW, Some((n, n + 1)))
                }
                SWAP1..=SWAP16 => {
                    let n = (op - SWAP1) as u64 + 2;
                    (1, G_VERYLOW, Some((n, n)))
                }
                _ => return None,
            };
            Some(Info { len, gas, stack })
        }
    };
}

const fn s(needs: u64, pushes: u64) -> Option<(u64, u64)> {
    Some((needs, pushes))
}

// name           byte  len  base gas         (needs, pushes)
isa! {
    STOP           = 0x00, 1, G_ZERO,        s(0, 0);
    ADD            = 0x01, 1, G_VERYLOW,     s(2, 1);
    MUL            = 0x02, 1, G_LOW,         s(2, 1);
    SUB            = 0x03, 1, G_VERYLOW,     s(2, 1);
    DIV            = 0x04, 1, G_LOW,         s(2, 1);
    SDIV           = 0x05, 1, G_LOW,         s(2, 1);
    MOD            = 0x06, 1, G_LOW,         s(2, 1);
    SMOD           = 0x07, 1, G_LOW,         s(2, 1);
    ADDMOD         = 0x08, 1, G_MID,         s(3, 1);
    MULMOD         = 0x09, 1, G_MID,         s(3, 1);
    EXP            = 0x0A, 1, G_EXP_BASE,    s(2, 1);
    MULHI          = 0x0B, 1, G_LOW,         s(2, 1);
    LT             = 0x10, 1, G_VERYLOW,     s(2, 1);
    GT             = 0x11, 1, G_VERYLOW,     s(2, 1);
    SLT            = 0x12, 1, G_VERYLOW,     s(2, 1);
    SGT            = 0x13, 1, G_VERYLOW,     s(2, 1);
    EQ             = 0x14, 1, G_VERYLOW,     s(2, 1);
    ISZERO         = 0x15, 1, G_VERYLOW,     s(1, 1);
    AND            = 0x16, 1, G_VERYLOW,     s(2, 1);
    OR             = 0x17, 1, G_VERYLOW,     s(2, 1);
    XOR            = 0x18, 1, G_VERYLOW,     s(2, 1);
    NOT            = 0x19, 1, G_VERYLOW,     s(1, 1);
    SHL            = 0x1B, 1, G_VERYLOW,     s(2, 1);
    SHR            = 0x1C, 1, G_VERYLOW,     s(2, 1);
    SAR            = 0x1D, 1, G_VERYLOW,     s(2, 1);
    ROL            = 0x1E, 1, G_VERYLOW,     s(2, 1);
    ROR            = 0x1F, 1, G_VERYLOW,     s(2, 1);
    RETURNDATASIZE = 0x3D, 1, G_BASE,        s(0, 1);
    RETURNDATACOPY = 0x3E, 1, G_VERYLOW,     s(3, 0);
    POP            = 0x50, 1, G_BASE,        s(1, 0);
    MLOAD          = 0x51, 1, G_VERYLOW,     s(1, 1);
    MSTORE         = 0x52, 1, G_VERYLOW,     s(2, 0);
    MSTORE8        = 0x53, 1, G_VERYLOW,     s(2, 0);
    MLOAD8         = 0x54, 1, G_VERYLOW,     s(1, 1);
    MEXPAND        = 0x55, 1, G_VERYLOW,     s(1, 0);
    JUMP           = 0x56, 5, G_MID,         s(0, 0);
    JUMPI          = 0x57, 5, G_JUMPI,       s(1, 0);
    JUMPDEST       = 0x5B, 1, G_JUMPDEST,    s(0, 0);
    MCOPY          = 0x5E, 1, G_VERYLOW,     s(3, 0);
    PUSH0          = 0x5F, 1, G_BASE,        s(0, 1);
    CALL           = 0xF0, 5, G_CALL,        None;
    RET            = 0xF1, 1, G_LOW,         None;
    RETURN         = 0xF3, 1, G_RETURN_BASE, s(2, 0);
    REVERT         = 0xFD, 1, G_RETURN_BASE, s(2, 0);
    TRAP           = 0xFE, 2, G_ZERO,        s(0, 0);
}

/// `vm-isa-2` precompile prefix `XOP op mode`; invalid in `vm-isa-1`. No
/// precompile is assigned yet, so the verifier rejects every `(op, mode)`.
pub const XOP: u8 = 0xC0;
pub const PUSH1: u8 = 0x60;
pub const PUSH32: u8 = 0x7F;
pub const DUP1: u8 = 0x80;
pub const DUP16: u8 = 0x8F;
pub const SWAP1: u8 = 0x90;
pub const SWAP16: u8 = 0x9F;

/// Opcodes that end the frame's instruction stream.
pub fn is_terminal(op: u8) -> bool {
    matches!(op, STOP | RETURN | REVERT | TRAP | RET)
}

/// The instruction set an artifact declares, each paired with its gas schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isa {
    /// `vm-isa-1` under `mb-vm-gas-v1`.
    V1,
    /// `vm-isa-2` under `mb-vm-gas-v2`: version 1 plus `XOP`, with `MULMOD`
    /// repriced.
    V2,
}

impl Isa {
    pub fn from_version(version: u16) -> Option<Isa> {
        match version {
            1 => Some(Isa::V1),
            2 => Some(Isa::V2),
            _ => None,
        }
    }

    pub fn version(self) -> u16 {
        match self {
            Isa::V1 => 1,
            Isa::V2 => 2,
        }
    }

    pub fn gas_schedule_id(self) -> u32 {
        self.version().into()
    }

    /// [`info`] under this ISA and its schedule; `None` for an unassigned byte.
    pub fn info(self, op: u8) -> Option<Info> {
        match (self, op) {
            // Gas and stack effect depend on `(op, mode)`: `precompile::info`.
            (Isa::V2, XOP) => Some(Info {
                len: 3,
                gas: G_ZERO,
                stack: None,
            }),
            (Isa::V2, MULMOD) => info(op).map(|i| Info {
                gas: G_MULMOD_V2,
                ..i
            }),
            _ => info(op),
        }
    }
}
