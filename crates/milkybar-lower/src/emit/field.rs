//! Field types on `vm-isa-2` (WS16 M7, `crates/milkybar-lang/README.md` §4). A field value is
//! one canonical word, so the arithmetic is inline `XOP` on the `F_*` precompiles, whose
//! status is always 1 for canonical operands and a declared modulus. Only `/` and `inv` read
//! it: their trap on zero is the one branch, on a divisor L0427 keeps public. The conversions
//! and `select` are branch-free bytecode.

use milkybar_lang::ir::{self, Builtin, Expr, FieldFn};
use milkybar_lang::span::Span;
use milkybar_vm::opcode;
use milkybar_vm::precompile::{F_ADD, F_INV, F_MUL, F_NEG, F_POW, F_SQR, F_SQRT, F_SUB, FIELD_256};
use milkybar_vm::u256::U256 as VmU256;

use super::{FuncEmitter, Item, SWAP2};
use crate::error::{LowerError, LowerErrorKind};
use crate::{TRAP_DIVISION_BY_ZERO, is_scalar};

impl FuncEmitter<'_> {
    /// The modulus of field `id` as a VM word.
    fn modulus(&self, id: usize, span: Span) -> Result<VmU256, LowerError> {
        self.program()
            .fields
            .get(id)
            .map(|f| VmU256(f.modulus.limbs))
            .ok_or(LowerError {
                span,
                kind: LowerErrorKind::Internal("unknown field type in the IR"),
            })
    }

    /// `a + b`, `a - b`, `a * b` (`F_SQR` when both are the same local) and `a / b` in field
    /// `id`, leaving the result.
    pub(super) fn field_binary(
        &mut self,
        id: usize,
        op: ir::BinOp,
        lhs: &Expr,
        rhs: &Expr,
        span: Span,
    ) -> Result<(), LowerError> {
        use ir::BinOp::{Add, Div, Mul, Sub};
        let same_local = matches!((lhs, rhs),
            (Expr::Local { name: a, .. }, Expr::Local { name: b, .. }) if a == b);
        let a = self.word_operand(lhs, span)?;
        if op == Mul && same_local {
            return self.field_value(F_SQR, id, &[a], span);
        }
        let b = self.word_operand(rhs, span)?;
        let xop = match op {
            Add => F_ADD,
            Sub => F_SUB,
            Mul => F_MUL,
            Div => {
                let inv = self.field_inv(id, b, span)?;
                return self.field_value(F_MUL, id, &[a, inv], span);
            }
            _ => {
                return Err(LowerError {
                    span,
                    kind: LowerErrorKind::Internal("field operator reached emission"),
                });
            }
        };
        self.field_value(xop, id, &[a, b], span)
    }

    /// `-a` in field `id`.
    pub(super) fn field_neg(&mut self, id: usize, a: &Expr, span: Span) -> Result<(), LowerError> {
        let a = self.word_operand(a, span)?;
        self.field_value(F_NEG, id, &[a], span)
    }

    /// A built-in: `select`, or a field built-in of §4.2–4.3.
    pub(super) fn lower_builtin(
        &mut self,
        builtin: Builtin,
        args: &[Expr],
        span: Span,
    ) -> Result<(), LowerError> {
        let Builtin::Field(id, f) = builtin else {
            return self.lower_select(args);
        };
        let arg = |i: usize| {
            args.get(i).ok_or(LowerError {
                span,
                kind: LowerErrorKind::Internal("built-in arity reached emission"),
            })
        };
        let m = self.modulus(id, span)?;
        // `K = ceil(bits(m) / 8)` bytes, as `field::byte_len`.
        let k = u64::from(m.bit_len().div_ceil(8));
        match f {
            FieldFn::Inv => {
                let a = self.word_operand(arg(0)?, span)?;
                let inv = self.field_inv(id, a, span)?;
                self.push_u64(inv);
                self.op(opcode::MLOAD);
            }
            FieldFn::TryInv => {
                let a = self.word_operand(arg(0)?, span)?;
                self.field_checked(F_INV, id, &[a], span)?;
            }
            FieldFn::Sqrt => {
                let a = self.word_operand(arg(0)?, span)?;
                let z = self.program().fields[id].z;
                let z = self.const_operand(VmU256(z.limbs), span)?;
                self.field_checked(F_SQRT, id, &[a, z], span)?;
            }
            FieldFn::Pow => {
                let a = self.word_operand(arg(0)?, span)?;
                let e = self.word_operand(arg(1)?, span)?;
                self.field_value(F_POW, id, &[a, e], span)?;
            }
            FieldFn::ToU256 => self.eval_expr(arg(0)?)?,
            FieldFn::ToLeBytes | FieldFn::ToBeBytes => {
                self.eval_expr(arg(0)?)?;
                let x = self.alloc_words(1, span)?;
                self.store_slot(x);
                let out = self.alloc_words(k, span)?;
                for i in 0..k {
                    self.load_slot(x);
                    if i > 0 {
                        self.push_u64(8 * i);
                        self.op(opcode::SHR);
                    }
                    self.push_u64(0xff);
                    self.op(opcode::AND);
                    let at = if f == FieldFn::ToLeBytes {
                        i
                    } else {
                        k - 1 - i
                    };
                    self.store_slot(out + at);
                }
                self.push_u64(self.byte_offset(out));
            }
            FieldFn::FromU256 => {
                self.eval_expr(arg(0)?)?;
                self.canonical(m, span)?;
            }
            FieldFn::Reduce | FieldFn::ReduceWide => {
                let mut words = Vec::with_capacity(args.len());
                for a in args {
                    self.eval_expr(a)?;
                    let slot = self.alloc_words(1, span)?;
                    self.store_slot(slot);
                    words.push(slot);
                }
                self.reduce(id, &words, span)?;
            }
            FieldFn::FromLeBytes | FieldFn::FromBeBytes => {
                let order = byte_order(k, f == FieldFn::FromLeBytes);
                let words = self.assemble(arg(0)?, &order, span)?;
                self.load_slot(words[0]);
                self.canonical(m, span)?;
            }
            FieldFn::ReduceLeBytes | FieldFn::ReduceBeBytes => {
                let order = byte_order(2 * k, f == FieldFn::ReduceLeBytes);
                let words = self.assemble(arg(0)?, &order, span)?;
                self.reduce(id, &words, span)?;
            }
        }
        Ok(())
    }

    /// `select(c, a, b)` via `CSELECT`: one word, no branch.
    fn lower_select(&mut self, args: &[Expr]) -> Result<(), LowerError> {
        for a in args {
            self.eval_expr(a)?;
        }
        // [c, a, b] -> [b, a, c] -> [r] (`CSELECT` pops c, a, b).
        self.op(SWAP2);
        self.op(opcode::CSELECT);
        Ok(())
    }

    /// The byte address of a one-word operand: a scalar local's own slot, else a fresh slot
    /// holding the value. `XOP` reads its operands in place.
    fn word_operand(&mut self, e: &Expr, span: Span) -> Result<u64, LowerError> {
        if let Expr::Local { name, .. } = e
            && let Some(binding) = self.lookup(name)
            && is_scalar(&binding.ty)
        {
            return Ok(self.byte_offset(binding.base));
        }
        self.eval_expr(e)?;
        let slot = self.alloc_words(1, span)?;
        self.store_slot(slot);
        Ok(self.byte_offset(slot))
    }

    fn const_operand(&mut self, v: VmU256, span: Span) -> Result<u64, LowerError> {
        let slot = self.alloc_words(1, span)?;
        self.push_u256(v);
        self.store_slot(slot);
        Ok(self.byte_offset(slot))
    }

    /// Byte address of the prologue-initialized slot holding field `id`'s modulus.
    fn field_modulus_addr(&mut self, id: usize, span: Span) -> Result<u64, LowerError> {
        if let Some(&slot) = self.field_moduli.get(&id) {
            return Ok(self.byte_offset(slot));
        }
        let _ = self.modulus(id, span)?;
        let slot = self.alloc_words(1, span)?;
        self.field_moduli.insert(id, slot);
        Ok(self.byte_offset(slot))
    }

    /// `XOP op` in field `id` on the operands at byte addresses `inputs`, into a fresh
    /// `{ ok, v }` pair whose word index it returns; the status is left on the stack.
    fn field_xop(
        &mut self,
        op: u8,
        id: usize,
        inputs: &[u64],
        span: Span,
    ) -> Result<u64, LowerError> {
        let base = self.alloc_words(2, span)?;
        let desc = self.field_modulus_addr(id, span)?;
        self.xop_at(op, self.byte_offset(base + 1), inputs, desc, span);
        Ok(base)
    }

    /// `XOP op` writing `dst` from `inputs` and the modulus at `desc`, all byte addresses.
    fn xop_at(&mut self, op: u8, dst: u64, inputs: &[u64], desc: u64, span: Span) {
        self.push_u64(desc);
        for &a in inputs.iter().rev() {
            self.push_u64(a);
        }
        self.push_u64(dst);
        self.record(span);
        self.emit(Item::Xop(op, FIELD_256));
    }

    /// An op whose status is always 1: drop it and leave the value.
    fn field_value(
        &mut self,
        op: u8,
        id: usize,
        inputs: &[u64],
        span: Span,
    ) -> Result<(), LowerError> {
        let base = self.field_xop(op, id, inputs, span)?;
        self.op(opcode::POP);
        self.load_slot(base + 1);
        Ok(())
    }

    /// An op whose status is the `ok` of a `Checked`: leave the pair's address.
    fn field_checked(
        &mut self,
        op: u8,
        id: usize,
        inputs: &[u64],
        span: Span,
    ) -> Result<(), LowerError> {
        let base = self.field_xop(op, id, inputs, span)?;
        self.store_slot(base);
        self.push_u64(self.byte_offset(base));
        Ok(())
    }

    /// `a^-1` for the operand at byte address `a`, trapping `TRAP_DIVISION_BY_ZERO` on zero,
    /// the only value `F_INV` gives status 0 for in a prime field. Returns the inverse's byte
    /// address.
    fn field_inv(&mut self, id: usize, a: u64, span: Span) -> Result<u64, LowerError> {
        let base = self.field_xop(F_INV, id, &[a], span)?;
        let ok = self.fresh();
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_DIVISION_BY_ZERO);
        self.label(&ok);
        Ok(self.byte_offset(base + 1))
    }

    /// `Checked { ok: x < m, v: x if ok else 0 }` for the word `x` on top of the stack, leaving
    /// the pair's address. `ok` is the borrow out of `x - m`, computed without a comparison.
    fn canonical(&mut self, m: VmU256, span: Span) -> Result<(), LowerError> {
        let base = self.alloc_words(2, span)?;
        let x = base + 1;
        self.store_slot(x);
        // ((~x & m) | (~(x ^ m) & (x - m))) >> 255
        self.load_slot(x);
        self.op(opcode::NOT);
        self.push_u256(m);
        self.op(opcode::AND);
        self.load_slot(x);
        self.push_u256(m);
        self.op(opcode::XOR);
        self.op(opcode::NOT);
        self.push_u256(m);
        self.load_slot(x);
        self.op(opcode::SUB);
        self.op(opcode::AND);
        self.op(opcode::OR);
        self.push_u64(255);
        self.op(opcode::SHR);
        self.op(opcode::DUP1);
        self.store_slot(base);
        self.op(opcode::PUSH0);
        self.op(opcode::SUB);
        self.load_slot(x);
        self.op(opcode::AND);
        self.store_slot(x);
        self.push_u64(self.byte_offset(base));
        Ok(())
    }

    /// The array of `u8` that `e` evaluates to, as words of `order`'s bytes: `order[j]` lists
    /// the element indices of word `j` (least significant word first), most significant byte
    /// first. Returns the words' slots.
    fn assemble(
        &mut self,
        e: &Expr,
        order: &[Vec<u64>],
        span: Span,
    ) -> Result<Vec<u64>, LowerError> {
        self.eval_expr(e)?;
        let array = self.alloc_words(1, span)?;
        self.store_slot(array);
        let words = self.alloc_words(order.len() as u64, span)?;
        for (j, bytes) in order.iter().enumerate() {
            for (n, &i) in bytes.iter().enumerate() {
                if n > 0 {
                    self.push_u64(8);
                    self.op(opcode::SHL);
                }
                self.load_slot(array);
                if i > 0 {
                    self.push_u64(32 * i);
                    self.op(opcode::ADD);
                }
                self.op(opcode::MLOAD);
                if n > 0 {
                    self.op(opcode::OR);
                }
            }
            self.store_slot(words + j as u64);
        }
        Ok((words..words + order.len() as u64).collect())
    }

    /// `(sum of words[j] * 2^(256 j)) mod m`, leaving the result. No precompile reduces a
    /// non-canonical operand, so this is Horner's rule over chunks of `w = bits(m) - 1` bits:
    /// each chunk is below `2^w < m`, so canonical, and `acc = acc * 2^w + chunk` is one
    /// `F_MUL` and one `F_ADD` on canonical operands. The chunks are fixed by `m`, so the
    /// code is branch-free and its trace does not depend on the value.
    fn reduce(&mut self, id: usize, words: &[u64], span: Span) -> Result<(), LowerError> {
        let m = self.modulus(id, span)?;
        let w = u64::from(m.bit_len()) - 1;
        let total = 256 * words.len() as u64;
        let chunks = total.div_ceil(w);
        let scale = self.const_operand(VmU256::ONE.shift_left(w as u32), span)?;
        let desc = self.field_modulus_addr(id, span)?;
        let slots = self.alloc_words(2, span)?;
        let (acc, chunk) = (self.byte_offset(slots), self.byte_offset(slots + 1));
        for j in (0..chunks).rev() {
            self.chunk(words, j * w, w, total);
            if j == chunks - 1 {
                self.push_u64(acc);
                self.op(opcode::MSTORE);
                continue;
            }
            self.push_u64(chunk);
            self.op(opcode::MSTORE);
            self.xop_at(F_MUL, acc, &[acc, scale], desc, span);
            self.op(opcode::POP);
            self.xop_at(F_ADD, acc, &[acc, chunk], desc, span);
            self.op(opcode::POP);
        }
        self.push_u64(acc);
        self.op(opcode::MLOAD);
        Ok(())
    }

    /// Pushes bits `s..s + w` of the little-endian word sequence in `words`' slots.
    fn chunk(&mut self, words: &[u64], s: u64, w: u64, total: u64) {
        let (q, r) = ((s / 256) as usize, s % 256);
        self.load_slot(words[q]);
        if r > 0 {
            self.push_u64(r);
            self.op(opcode::SHR);
        }
        if r + w > 256
            && let Some(&next) = words.get(q + 1)
        {
            self.load_slot(next);
            self.push_u64(256 - r);
            self.op(opcode::SHL);
            self.op(opcode::OR);
        }
        if s + w < total {
            self.push_u256(VmU256::MAX.shift_right((256 - w) as u32));
            self.op(opcode::AND);
        }
    }
}

/// For an `n`-byte array in little-endian (`le`) or big-endian order, the element indices of
/// each 32-byte word, least significant word first and most significant byte first.
fn byte_order(n: u64, le: bool) -> Vec<Vec<u64>> {
    (0..n.div_ceil(32))
        .map(|j| {
            (32 * j..n.min(32 * j + 32))
                .rev()
                .map(|s| if le { s } else { n - 1 - s })
                .collect()
        })
        .collect()
}
