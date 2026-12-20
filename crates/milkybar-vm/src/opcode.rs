//! The `vm-isa-2` opcode table. Unlisted bytes (including `0x5A`, EVM `GAS`)
//! are invalid.

use crate::gas::*;
use std::sync::LazyLock;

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
    ($($variant:ident: $name:ident = $byte:literal, $len:literal, $gas:ident, $stack:expr;)*
     @isa2 $($variant2:ident: $name2:ident = $byte2:literal, $len2:literal, $gas2:ident, $stack2:expr;)*) => {
        $(pub const $name: u8 = $byte;)*
        $(pub const $name2: u8 = $byte2;)*

        /// The table without `XOP`, whose gas and stack effect depend on its
        /// `(op, mode)` ([`Isa::info`]); `None` for a byte it does not assign.
        pub fn info(op: u8) -> Option<Info> {
            let (len, gas, stack) = match op {
                $($byte => ($len, $gas, $stack),)*
                $($byte2 => ($len2, $gas2, $stack2),)*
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

        /// Every assigned opcode byte, from the same table as the constants and
        /// [`info`], so a `match` on it needs no wildcard arm (`crates/milkybar-symvm`,
        /// section 4.9). API only: the interpreter still dispatches on the byte.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Op {
            $($variant,)*
            $($variant2,)*
            /// `PUSH1..=PUSH32`: the immediate's byte count, `1..=32`.
            Push(u8),
            /// `DUP1..=DUP16`: the depth copied, `1..=16`.
            Dup(u8),
            /// `SWAP1..=SWAP16`: the depth swapped with the top, `1..=16`.
            Swap(u8),
            /// The `vm-isa-2` precompile prefix; its pair is a [`crate::precompile::XopOp`].
            Xop,
        }

        impl Op {
            /// The opcode a byte names; whether `isa` admits it is [`Isa::info`].
            pub fn decode(byte: u8) -> Option<Op> {
                Some(match byte {
                    $($byte => Op::$variant,)*
                    $($byte2 => Op::$variant2,)*
                    PUSH1..=PUSH32 => Op::Push(byte - PUSH1 + 1),
                    DUP1..=DUP16 => Op::Dup(byte - DUP1 + 1),
                    SWAP1..=SWAP16 => Op::Swap(byte - SWAP1 + 1),
                    XOP => Op::Xop,
                    _ => return None,
                })
            }

            /// The opcode byte: `Op::decode(op.byte()) == Some(op)`.
            pub fn byte(self) -> u8 {
                match self {
                    $(Op::$variant => $byte,)*
                    $(Op::$variant2 => $byte2,)*
                    Op::Push(n) => PUSH1 + n - 1,
                    Op::Dup(n) => DUP1 + n - 1,
                    Op::Swap(n) => SWAP1 + n - 1,
                    Op::Xop => XOP,
                }
            }
        }
    };
}

const fn s(needs: u64, pushes: u64) -> Option<(u64, u64)> {
    Some((needs, pushes))
}

// variant        name             byte  len  base gas         (needs, pushes)
isa! {
    Stop:           STOP           = 0x00, 1, G_ZERO,        s(0, 0);
    Add:            ADD            = 0x01, 1, G_VERYLOW,     s(2, 1);
    Mul:            MUL            = 0x02, 1, G_LOW,         s(2, 1);
    Sub:            SUB            = 0x03, 1, G_VERYLOW,     s(2, 1);
    Div:            DIV            = 0x04, 1, G_LOW,         s(2, 1);
    SDiv:           SDIV           = 0x05, 1, G_LOW,         s(2, 1);
    Mod:            MOD            = 0x06, 1, G_LOW,         s(2, 1);
    SMod:           SMOD           = 0x07, 1, G_LOW,         s(2, 1);
    AddMod:         ADDMOD         = 0x08, 1, G_MID,         s(3, 1);
    MulMod:         MULMOD         = 0x09, 1, G_MULMOD,      s(3, 1);
    Exp:            EXP            = 0x0A, 1, G_EXP_BASE,    s(2, 1);
    MulHi:          MULHI          = 0x0B, 1, G_LOW,         s(2, 1);
    Lt:             LT             = 0x10, 1, G_VERYLOW,     s(2, 1);
    Gt:             GT             = 0x11, 1, G_VERYLOW,     s(2, 1);
    SLt:            SLT            = 0x12, 1, G_VERYLOW,     s(2, 1);
    SGt:            SGT            = 0x13, 1, G_VERYLOW,     s(2, 1);
    Eq:             EQ             = 0x14, 1, G_VERYLOW,     s(2, 1);
    IsZero:         ISZERO         = 0x15, 1, G_VERYLOW,     s(1, 1);
    And:            AND            = 0x16, 1, G_VERYLOW,     s(2, 1);
    Or:             OR             = 0x17, 1, G_VERYLOW,     s(2, 1);
    Xor:            XOR            = 0x18, 1, G_VERYLOW,     s(2, 1);
    Not:            NOT            = 0x19, 1, G_VERYLOW,     s(1, 1);
    Shl:            SHL            = 0x1B, 1, G_VERYLOW,     s(2, 1);
    Shr:            SHR            = 0x1C, 1, G_VERYLOW,     s(2, 1);
    Sar:            SAR            = 0x1D, 1, G_VERYLOW,     s(2, 1);
    Rol:            ROL            = 0x1E, 1, G_VERYLOW,     s(2, 1);
    Ror:            ROR            = 0x1F, 1, G_VERYLOW,     s(2, 1);
    ReturnDataSize: RETURNDATASIZE = 0x3D, 1, G_BASE,        s(0, 1);
    ReturnDataCopy: RETURNDATACOPY = 0x3E, 1, G_VERYLOW,     s(3, 0);
    Pop:            POP            = 0x50, 1, G_BASE,        s(1, 0);
    MLoad:          MLOAD          = 0x51, 1, G_VERYLOW,     s(1, 1);
    MStore:         MSTORE         = 0x52, 1, G_VERYLOW,     s(2, 0);
    MStore8:        MSTORE8        = 0x53, 1, G_VERYLOW,     s(2, 0);
    MLoad8:         MLOAD8         = 0x54, 1, G_VERYLOW,     s(1, 1);
    MExpand:        MEXPAND        = 0x55, 1, G_VERYLOW,     s(1, 0);
    Jump:           JUMP           = 0x56, 5, G_MID,         s(0, 0);
    JumpI:          JUMPI          = 0x57, 5, G_JUMPI,       s(1, 0);
    JumpDest:       JUMPDEST       = 0x5B, 1, G_JUMPDEST,    s(0, 0);
    MCopy:          MCOPY          = 0x5E, 1, G_VERYLOW,     s(3, 0);
    Push0:          PUSH0          = 0x5F, 1, G_BASE,        s(0, 1);
    Call:           CALL           = 0xF0, 5, G_CALL,        None;
    Ret:            RET            = 0xF1, 1, G_LOW,         None;
    Return:         RETURN         = 0xF3, 1, G_RETURN_BASE, s(2, 0);
    Revert:         REVERT         = 0xFD, 1, G_RETURN_BASE, s(2, 0);
    Trap:           TRAP           = 0xFE, 2, G_ZERO,        s(0, 0);
@isa2
    // `c a b -> c != 0 ? a : b` with `c` on top, in constant time (`U256::cselect`).
    CSelect:        CSELECT        = 0x0C, 1, G_VERYLOW,     s(3, 1);
    // `RETURNDATASIZE`/`RETURNDATACOPY` on the frame's argument buffer (`FuncMeta::MARGS`).
    ArgDataSize:    ARGDATASIZE    = 0x36, 1, G_BASE,        s(0, 1);
    ArgDataCopy:    ARGDATACOPY    = 0x37, 1, G_VERYLOW,     s(3, 0);
}

/// `vm-isa-2` precompile prefix `XOP op mode`; the verifier rejects every
/// unassigned `(op, mode)`.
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

/// The instruction set an artifact declares, paired with its gas schedule. One
/// variant: a later ISA is an added arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isa {
    /// `vm-isa-2` under `mb-vm-gas-v2`, with `XOP`, `CSELECT`, `ARGDATASIZE`
    /// and `ARGDATACOPY`.
    V2,
}

impl Isa {
    pub fn from_version(version: u16) -> Option<Isa> {
        match version {
            2 => Some(Isa::V2),
            _ => None,
        }
    }

    pub fn version(self) -> u16 {
        match self {
            Isa::V2 => 2,
        }
    }

    pub fn gas_schedule_id(self) -> u32 {
        self.version().into()
    }

    /// The header `flags` an artifact must carry: `vm-isa-2` requires bit 0,
    /// the position-independent format, so a container from before it fails.
    pub fn header_flags(self) -> u16 {
        match self {
            Isa::V2 => 1,
        }
    }

    /// The pc a `JUMP`/`JUMPI` immediate counts from: the current function's
    /// `entry_pc`.
    pub fn jump_base(self, entry_pc: u32) -> u32 {
        match self {
            Isa::V2 => entry_pc,
        }
    }

    /// The global function a `CALL` immediate names, given the calling
    /// function's import list: entry `imm` of the list (`None` past its end).
    pub fn call_target(self, imports: &[u32], imm: u32) -> Option<u32> {
        match self {
            Isa::V2 => imports.get(imm as usize).copied(),
        }
    }

    /// [`info`] under this ISA and its schedule; `None` for an unassigned byte.
    /// A table lookup: the interpreter asks once per step.
    pub fn info(self, op: u8) -> Option<Info> {
        static V2: LazyLock<[Option<Info>; 256]> =
            LazyLock::new(|| std::array::from_fn(|op| Isa::V2.compute_info(op as u8)));
        match self {
            Isa::V2 => V2[op as usize],
        }
    }

    fn compute_info(self, op: u8) -> Option<Info> {
        match (self, op) {
            // Gas and stack effect depend on `(op, mode)`: `precompile::info`.
            (Isa::V2, XOP) => Some(Info {
                len: 3,
                gas: G_ZERO,
                stack: None,
            }),
            (Isa::V2, _) => info(op),
        }
    }
}
