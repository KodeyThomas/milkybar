use std::fmt;

use crate::gas::*;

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

        pub const fn info(op: u8) -> Option<Info> {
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

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Op {
            $($variant,)*
            $($variant2,)*
            Push(u8),
            Dup(u8),
            Swap(u8),
            Xop,
        }

        impl Op {
            pub fn decode(byte: u8) -> Option<Op> {
                static DECODED: [Option<Op>; 256] = {
                    let mut table = [None; 256];
                    let mut byte = 0;
                    while byte < table.len() {
                        table[byte] = Op::decode_byte(byte as u8);
                        byte += 1;
                    }
                    table
                };
                DECODED[byte as usize]
            }

            const fn decode_byte(byte: u8) -> Option<Op> {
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

        impl fmt::Display for Op {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$variant => f.write_str(stringify!($name)),)*
                    $(Self::$variant2 => f.write_str(stringify!($name2)),)*
                    Self::Push(n) => write!(f, "PUSH{n}"),
                    Self::Dup(n) => write!(f, "DUP{n}"),
                    Self::Swap(n) => write!(f, "SWAP{n}"),
                    Self::Xop => f.write_str("XOP"),
                }
            }
        }
    };
}

const fn s(needs: u64, pushes: u64) -> Option<(u64, u64)> {
    Some((needs, pushes))
}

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
    CSelect:        CSELECT        = 0x0C, 1, G_VERYLOW,     s(3, 1);
    ArgDataSize:    ARGDATASIZE    = 0x36, 1, G_BASE,        s(0, 1);
    ArgDataCopy:    ARGDATACOPY    = 0x37, 1, G_VERYLOW,     s(3, 0);
}

pub const XOP: u8 = 0xC0;
pub const PUSH1: u8 = 0x60;
pub const PUSH32: u8 = 0x7F;
pub const DUP1: u8 = 0x80;
pub const DUP16: u8 = 0x8F;
pub const SWAP1: u8 = 0x90;
pub const SWAP16: u8 = 0x9F;

pub fn is_terminal(op: u8) -> bool {
    matches!(op, STOP | RETURN | REVERT | TRAP | RET)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isa {
    V2,
}

impl Isa {
    pub fn from_version(version: u16) -> Option<Self> {
        match version {
            2 => Some(Self::V2),
            _ => None,
        }
    }

    pub fn version(self) -> u16 {
        match self {
            Self::V2 => 2,
        }
    }

    pub fn gas_schedule_id(self) -> u32 {
        self.version().into()
    }

    pub fn header_flags(self) -> u16 {
        match self {
            Self::V2 => 1,
        }
    }

    pub fn jump_base(self, entry_pc: u32) -> u32 {
        match self {
            Self::V2 => entry_pc,
        }
    }

    pub fn call_target(self, imports: &[u32], imm: u32) -> Option<u32> {
        match self {
            Self::V2 => imports.get(imm as usize).copied(),
        }
    }

    pub fn info(self, op: u8) -> Option<Info> {
        static V2: [Option<Info>; 256] = {
            let mut table = [None; 256];
            let mut op = 0;
            while op < table.len() {
                table[op] = Isa::V2.compute_info(op as u8);
                op += 1;
            }
            table
        };
        match self {
            Self::V2 => V2[op as usize],
        }
    }

    const fn compute_info(self, op: u8) -> Option<Info> {
        match (self, op) {
            (Self::V2, XOP) => Some(Info {
                len: 3,
                gas: G_ZERO,
                stack: None,
            }),
            (Self::V2, _) => info(op),
        }
    }
}
