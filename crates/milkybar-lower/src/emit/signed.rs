use milkybar_lang::IntType;
use milkybar_lang::ir::{self, BinOp, Expr};
use milkybar_lang::span::Span;
use milkybar_lang::types::Bits;
use milkybar_vm::opcode;
use milkybar_vm::u256::U256 as VmU256;

use super::{DUP2, DUP3, DUP4, FuncEmitter, SWAP2};
use crate::error::{LowerError, LowerErrorKind};
use crate::layout::WORD_BITS;

const DUP5: u8 = opcode::DUP1 + 4;

impl FuncEmitter<'_> {
    pub(super) fn signed_binary(
        &mut self,
        op: BinOp,
        bits: Bits,
        rhs: &Expr,
        span: Span,
    ) -> Result<(), LowerError> {
        match op {
            BinOp::Add | BinOp::Sub | BinOp::Mul if bits.width() == WORD_BITS => {
                self.checked_word(op, span);
            }
            BinOp::Add | BinOp::Sub | BinOp::Mul => {
                self.exact(op);
                self.trap_unless_signed(bits, span);
            }
            BinOp::WrapAdd | BinOp::WrapSub | BinOp::WrapMul => {
                self.exact(op);
                self.sign_extend(bits);
            }
            BinOp::Div => {
                let divisor = ir::const_int(&self.program().consts, rhs);
                if divisor.is_none_or(|d| d == milkybar_lang::U256::MAX) {
                    self.ops(&[opcode::DUP1, opcode::NOT, opcode::ISZERO, DUP3]);
                    self.push_min(bits);
                    self.ops(&[opcode::EQ, opcode::AND]);
                    self.trap_if_overflow(span);
                }
                self.ops(&[opcode::SWAP1, opcode::SDIV]);
            }
            BinOp::Rem => self.ops(&[opcode::SWAP1, opcode::SMOD]),
            BinOp::Lt => self.ops(&[opcode::SWAP1, opcode::SLT]),
            BinOp::Le => self.ops(&[opcode::SLT, opcode::ISZERO]),
            BinOp::Gt => self.op(opcode::SLT),
            BinOp::Ge => self.ops(&[opcode::SWAP1, opcode::SLT, opcode::ISZERO]),
            BinOp::Eq => self.op(opcode::EQ),
            BinOp::Ne => self.ops(&[opcode::EQ, opcode::ISZERO]),
            _ => {
                return Err(LowerError {
                    span,
                    kind: LowerErrorKind::Internal("operator without a signed form in the IR"),
                });
            }
        }
        Ok(())
    }

    pub(super) fn signed_neg(&mut self, bits: Bits, span: Span) {
        self.op(opcode::DUP1);
        self.push_min(bits);
        self.op(opcode::EQ);
        self.trap_if_overflow(span);
        self.push_u64(0);
        self.op(opcode::SUB);
    }

    pub(super) fn checked_cast(&mut self, from: Option<IntType>, to: IntType, span: Span) {
        let from_signed = from.is_some_and(|from| from.signed);
        match (from_signed, to.signed) {
            (true, true) => self.trap_unless_signed(to.bits, span),
            (false, false) => self.trap_if_high(to.width(), span),
            (true, false) => self.trap_if_high(to.width().min(WORD_BITS - 1), span),
            (false, true) => self.trap_if_high(to.width() - 1, span),
        }
    }

    pub(super) fn sign_extend(&mut self, bits: Bits) {
        if bits.width() < WORD_BITS {
            self.mask_int(bits);
            self.push_sign_bit(bits);
            self.op(opcode::XOR);
            self.push_sign_bit(bits);
            self.ops(&[opcode::SWAP1, opcode::SUB]);
        }
    }

    fn trap_unless_signed(&mut self, bits: Bits, span: Span) {
        self.op(opcode::DUP1);
        self.push_sign_bit(bits);
        self.op(opcode::ADD);
        self.push_u64(bits.width().into());
        self.op(opcode::SHR);
        self.trap_if_overflow(span);
    }

    fn checked_word(&mut self, op: BinOp, span: Span) {
        match op {
            BinOp::Add => {
                self.ops(&[DUP2, DUP2, opcode::ADD, SWAP2, DUP3, opcode::XOR]);
                self.ops(&[opcode::SWAP1, DUP3, opcode::XOR, opcode::AND]);
                self.trap_if_negative(span);
            }
            BinOp::Sub => {
                self.ops(&[opcode::DUP1, DUP3, opcode::SUB, SWAP2]);
                self.ops(&[opcode::DUP1, SWAP2, opcode::XOR]);
                self.ops(&[opcode::SWAP1, DUP3, opcode::XOR, opcode::AND]);
                self.trap_if_negative(span);
            }
            _ => {
                self.ops(&[DUP2, DUP2, opcode::MUL]);
                self.ops(&[DUP3, DUP2, opcode::SDIV, DUP3, opcode::EQ]);
                self.ops(&[DUP4, opcode::ISZERO, opcode::OR]);
                self.ops(&[DUP3, DUP3, opcode::SDIV, DUP5, opcode::EQ]);
                self.ops(&[DUP4, opcode::ISZERO, opcode::OR]);
                self.ops(&[opcode::AND, opcode::ISZERO]);
                self.trap_if_overflow(span);
                self.ops(&[SWAP2, opcode::POP, opcode::POP]);
            }
        }
    }

    fn trap_if_negative(&mut self, span: Span) {
        self.push_u64((WORD_BITS - 1).into());
        self.op(opcode::SHR);
        self.trap_if_overflow(span);
    }

    fn exact(&mut self, op: BinOp) {
        match op {
            BinOp::Add | BinOp::WrapAdd => self.op(opcode::ADD),
            BinOp::Sub | BinOp::WrapSub => self.ops(&[opcode::SWAP1, opcode::SUB]),
            _ => self.op(opcode::MUL),
        }
    }

    fn push_min(&mut self, bits: Bits) {
        self.push_u256(VmU256(IntType::signed(bits).min().limbs));
    }

    fn push_sign_bit(&mut self, bits: Bits) {
        let sign = milkybar_lang::U256::ONE.wrapping_shl(bits.width() - 1);
        self.push_u256(VmU256(sign.limbs));
    }

    fn ops(&mut self, ops: &[u8]) {
        for &op in ops {
            self.op(op);
        }
    }
}
