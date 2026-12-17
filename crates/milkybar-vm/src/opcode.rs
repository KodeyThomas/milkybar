//! Opcode table: encoding lengths and validity, spec §3.2 and §4.2.
//!
//! Only the assigned `vm-isa-1` opcodes decode. `0x5A` (`GAS`) and every
//! unassigned/EVM-removed slot are invalid bytes.

pub const STOP: u8 = 0x00;
pub const ADD: u8 = 0x01;
pub const MUL: u8 = 0x02;
pub const SUB: u8 = 0x03;
pub const DIV: u8 = 0x04;
pub const SDIV: u8 = 0x05;
pub const MOD: u8 = 0x06;
pub const SMOD: u8 = 0x07;
pub const ADDMOD: u8 = 0x08;
pub const MULMOD: u8 = 0x09;
pub const EXP: u8 = 0x0A;
pub const MULHI: u8 = 0x0B;
pub const LT: u8 = 0x10;
pub const GT: u8 = 0x11;
pub const SLT: u8 = 0x12;
pub const SGT: u8 = 0x13;
pub const EQ: u8 = 0x14;
pub const ISZERO: u8 = 0x15;
pub const AND: u8 = 0x16;
pub const OR: u8 = 0x17;
pub const XOR: u8 = 0x18;
pub const NOT: u8 = 0x19;
pub const SHL: u8 = 0x1B;
pub const SHR: u8 = 0x1C;
pub const SAR: u8 = 0x1D;
pub const ROL: u8 = 0x1E;
pub const ROR: u8 = 0x1F;
pub const RETURNDATASIZE: u8 = 0x3D;
pub const RETURNDATACOPY: u8 = 0x3E;
pub const POP: u8 = 0x50;
pub const MLOAD: u8 = 0x51;
pub const MSTORE: u8 = 0x52;
pub const MSTORE8: u8 = 0x53;
pub const MLOAD8: u8 = 0x54;
pub const MEXPAND: u8 = 0x55;
pub const JUMP: u8 = 0x56;
pub const JUMPI: u8 = 0x57;
pub const JUMPDEST: u8 = 0x5B;
pub const MCOPY: u8 = 0x5E;
pub const PUSH0: u8 = 0x5F;
pub const PUSH1: u8 = 0x60;
pub const PUSH32: u8 = 0x7F;
pub const DUP1: u8 = 0x80;
pub const DUP16: u8 = 0x8F;
pub const SWAP1: u8 = 0x90;
pub const SWAP16: u8 = 0x9F;
pub const CALL: u8 = 0xF0;
pub const RET: u8 = 0xF1;
pub const RETURN: u8 = 0xF3;
pub const REVERT: u8 = 0xFD;
pub const TRAP: u8 = 0xFE;

/// Total encoded length of the instruction starting with `op`, or `None` when
/// the byte is not an assigned opcode.
pub fn insn_len(op: u8) -> Option<usize> {
    match op {
        STOP
        | ADD
        | MUL
        | SUB
        | DIV
        | SDIV
        | MOD
        | SMOD
        | ADDMOD
        | MULMOD
        | EXP
        | MULHI
        | LT
        | GT
        | SLT
        | SGT
        | EQ
        | ISZERO
        | AND
        | OR
        | XOR
        | NOT
        | SHL
        | SHR
        | SAR
        | ROL
        | ROR
        | RETURNDATASIZE
        | RETURNDATACOPY
        | POP
        | MLOAD
        | MSTORE
        | MSTORE8
        | MLOAD8
        | MEXPAND
        | JUMPDEST
        | MCOPY
        | PUSH0
        | DUP1..=DUP16
        | SWAP1..=SWAP16
        | RET
        | RETURN
        | REVERT => Some(1),
        JUMP | JUMPI | CALL => Some(5),
        TRAP => Some(2),
        PUSH1..=PUSH32 => Some(1 + (op - PUSH1) as usize + 1),
        _ => None,
    }
}

pub fn is_assigned(op: u8) -> bool {
    insn_len(op).is_some()
}

/// True for opcodes that end the current frame's instruction stream.
pub fn is_terminal(op: u8) -> bool {
    matches!(op, STOP | RETURN | REVERT | TRAP | RET)
}

/// Fixed base gas for the opcode (dynamic components are charged separately).
pub fn base_gas(op: u8) -> u64 {
    use crate::gas::*;
    match op {
        STOP | TRAP => G_ZERO,
        JUMPDEST => G_JUMPDEST,
        POP | PUSH0 | RETURNDATASIZE => G_BASE,
        JUMP => G_MID,
        JUMPI => G_JUMPI,
        CALL => G_CALL,
        RET => G_LOW,
        RETURN | REVERT => G_RETURN_BASE,
        EXP => G_EXP_BASE,
        ADDMOD | MULMOD => G_MID,
        MUL | MULHI | DIV | MOD | SDIV | SMOD => G_LOW,
        _ => G_VERYLOW,
    }
}

/// Minimum pre-pop stack height, or `None` when the opcode's requirement is
/// call-signature dependent (`CALL`, `RET`) and checked by the verifier.
pub fn min_height(op: u8) -> Option<u64> {
    let h = match op {
        STOP | JUMPDEST | JUMP | PUSH0 | PUSH1..=PUSH32 | RETURNDATASIZE | TRAP => 0,
        POP | ISZERO | NOT | MLOAD | MLOAD8 | MEXPAND | JUMPI | DUP1..=DUP16 => {
            if (DUP1..=DUP16).contains(&op) {
                (op - DUP1) as u64 + 1
            } else {
                1
            }
        }
        SWAP1..=SWAP16 => (op - SWAP1) as u64 + 2,
        ADD | SUB | MUL | MULHI | DIV | MOD | SDIV | SMOD | EXP | LT | GT | SLT | SGT | EQ
        | AND | OR | XOR | SHL | SHR | SAR | ROL | ROR | MSTORE | MSTORE8 | RETURN | REVERT => 2,
        ADDMOD | MULMOD | MCOPY | RETURNDATACOPY => 3,
        CALL | RET => return None,
        _ => return None,
    };
    Some(h)
}
