use milkybar_lang::IntType;
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{self, BinOp, Bound, Builtin, Expr, FieldFn, IntFn, UnOp};
use milkybar_lang::span::Span;
use milkybar_lang::types::{Bits, Type};
use milkybar_lang::wide::WideInt;
use milkybar_vm::opcode;
use milkybar_vm::u256::U256 as VmU256;

use super::field::byte_order;
use super::{Flow, FuncEmitter, RetConv, SWAP2};
use crate::TRAP_DIVISION_BY_ZERO;
use crate::error::{LowerError, LowerErrorKind};
use crate::layout::{WORD_BITS, WORD_BYTES};
use crate::runtime::{self, field_function, uint_function, word_slots};

fn internal(what: &'static str, span: Span) -> LowerError {
    LowerError {
        span,
        kind: LowerErrorKind::Internal(what),
    }
}

impl FuncEmitter<'_> {
    fn wide_words(&self, ty: &Type) -> Option<u64> {
        self.layout().wide_words(ty)
    }

    /// Evaluates an operator that takes or makes a value of several words, and returns the first
    /// slot of its result. Gives none, and evaluates nothing, for any other expression.
    pub(super) fn wide_result(&mut self, e: &Expr) -> Result<Option<u64>, LowerError> {
        let words = self.wide_words(&ir::expr_type(e));
        Ok(Some(match (e, words) {
            (Expr::Declassify { value, .. }, _) => return self.wide_result(value),
            (
                Expr::Builtin {
                    builtin,
                    args,
                    ty,
                    span,
                },
                _,
            ) => return self.wide_builtin(*builtin, args, ty, *span),
            (Expr::Wide { value, span, .. }, Some(words)) => {
                self.wide_literal(value, words, *span)?
            }
            (
                Expr::Unary {
                    op,
                    operand,
                    ty,
                    span,
                },
                Some(words),
            ) => self.wide_unary(*op, operand, (ty, words), *span)?,
            (
                Expr::Binary {
                    op,
                    lhs,
                    rhs,
                    ty: Type::Field(id),
                    span,
                    ..
                },
                Some(words),
            ) => self.wide_field_binary(*id, *op, (lhs, rhs), words, *span)?,
            (
                Expr::Binary {
                    op,
                    lhs,
                    rhs,
                    ty: Type::Wide(int),
                    bound,
                    span,
                },
                _,
            ) => self.wide_binary(*op, (lhs, rhs), *int, *bound, *span)?,
            (
                Expr::Cast {
                    value,
                    ty: Type::Wide(int),
                    bound,
                    span,
                },
                _,
            ) => self.widened(value, *int, *bound, *span)?,
            _ => return Ok(None),
        }))
    }

    /// Evaluates `e`, which takes several words, and returns its first slot.
    pub(super) fn wide_slots(&mut self, e: &Expr) -> Result<u64, LowerError> {
        if let Expr::Local { name, .. } = e
            && let Some(binding) = self.lookup(name)
        {
            return Ok(binding.base);
        }
        if let Some(base) = self.wide_result(e)? {
            return Ok(base);
        }
        self.eval_expr(e)?;
        let words = self.stride(&ir::expr_type(e));
        let base = self.alloc_words(words, e.span())?;
        self.copy_words(base, words);
        Ok(base)
    }

    /// Evaluates an unsigned index or amount to one word, which is all ones if it needs more.
    pub(super) fn eval_word(&mut self, e: &Expr) -> Result<(), LowerError> {
        let Some(words) = self.wide_words(&ir::expr_type(e)) else {
            return self.eval_expr(e);
        };
        let base = self.wide_slots(e)?;
        self.ones_if_any(base + 1, words - 1);
        self.load_slot(base);
        self.op(opcode::OR);
        Ok(())
    }

    fn ones_if_any(&mut self, base: u64, words: u64) {
        self.any_bit(base, words);
        for op in [opcode::ISZERO, opcode::ISZERO] {
            self.op(op);
        }
        self.push_u64(0);
        self.op(opcode::SUB);
    }

    fn any_bit(&mut self, base: u64, words: u64) {
        self.load_slot(base);
        for j in 1..words {
            self.load_slot(base + j);
            self.op(opcode::OR);
        }
    }

    fn push_words(&mut self, base: u64, words: u64) {
        for j in 0..words {
            self.load_slot(base + j);
        }
    }

    fn call_runtime(&mut self, name: &str, span: Span) -> Result<RetConv, LowerError> {
        let Some(&index) = self.functions.get(name) else {
            return Err(LowerError {
                span,
                kind: LowerErrorKind::UnknownFunction(name.to_string()),
            });
        };
        let sig = self.signatures.get(index).and_then(Option::as_ref);
        let ret = (sig.map(|sig| sig.ret.clone()))
            .ok_or_else(|| internal("callee signature missing during emission", span))?;
        self.call_index(index, span)?;
        Ok(ret)
    }

    fn runtime_slots(&mut self, name: &str, span: Span) -> Result<u64, LowerError> {
        let RetConv::Flat { words } = self.call_runtime(name, span)? else {
            return Err(internal("a runtime function returned a scalar", span));
        };
        self.store_result(words, span)
    }

    fn trap_overflow_unless(&mut self, ok: u64, span: Span) {
        self.load_slot(ok);
        self.op(opcode::ISZERO);
        self.trap_if_overflow(span);
    }

    fn trap_division_unless_top(&mut self, span: Span) {
        let ok = self.fresh();
        self.jumpi(&ok);
        self.record(span);
        self.trap(TRAP_DIVISION_BY_ZERO);
        self.label(&ok);
    }

    fn wide_literal(&mut self, value: &Integer, words: u64, span: Span) -> Result<u64, LowerError> {
        let base = self.alloc_words(words, span)?;
        self.store_words(value, words, base);
        Ok(base)
    }

    pub(super) fn store_words(&mut self, value: &Integer, words: u64, base: u64) {
        for (word, slot) in word_slots(value, words).into_iter().zip(base..) {
            self.push_u256(VmU256(word.limbs));
            self.store_slot(slot);
        }
    }

    fn wide_unary(
        &mut self,
        op: UnOp,
        operand: &Expr,
        (ty, words): (&Type, u64),
        span: Span,
    ) -> Result<u64, LowerError> {
        let a = self.wide_slots(operand)?;
        if op == UnOp::BitNot {
            let out = self.alloc_words(words, span)?;
            for j in 0..words {
                self.load_slot(a + j);
                self.op(opcode::NOT);
                self.store_slot(out + j);
            }
            return Ok(out);
        }
        self.push_words(a, words);
        if let Type::Field(id) = ty {
            return self.runtime_slots(&field_function(*id, "neg"), span);
        }
        let out = self.runtime_slots(&uint_function(words, "neg"), span)?;
        self.trap_overflow_unless(out, span);
        Ok(out + 1)
    }

    fn wide_binary(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&Expr, &Expr),
        int: WideInt,
        bound: Bound,
        span: Span,
    ) -> Result<u64, LowerError> {
        let words = int.words();
        let a = self.wide_slots(lhs)?;
        let bitwise = match op {
            BinOp::BitAnd => Some(opcode::AND),
            BinOp::BitOr => Some(opcode::OR),
            BinOp::BitXor => Some(opcode::XOR),
            _ => None,
        };
        if let Some(bitwise) = bitwise {
            let b = self.wide_slots(rhs)?;
            let out = self.alloc_words(words, span)?;
            for j in 0..words {
                self.load_slot(a + j);
                self.load_slot(b + j);
                self.op(bitwise);
                self.store_slot(out + j);
            }
            return Ok(out);
        }
        let name = runtime::operator(op, int.signed, !bound.fits)
            .map(|name| uint_function(words, name))
            .ok_or_else(|| internal("operator without a wide form in the IR", span))?;
        if matches!(op, BinOp::Shl | BinOp::Shr) {
            self.eval_word(rhs)?;
            let amount = self.alloc_words(1, span)?;
            self.store_slot(amount);
            self.push_words(a, words);
            self.load_slot(amount);
            return self.runtime_slots(&name, span);
        }
        let b = self.wide_slots(rhs)?;
        if matches!(op, BinOp::Div | BinOp::Rem) {
            self.any_bit(b, words);
            self.trap_division_unless_top(span);
        }
        self.push_words(a, words);
        self.push_words(b, words);
        let out = self.runtime_slots(&name, span)?;
        Ok(match op {
            BinOp::Div if int.signed => {
                self.trap_overflow_unless(out, span);
                out + 1
            }
            BinOp::Rem if int.signed => out + 1 + words,
            BinOp::Div => out,
            BinOp::Rem => out + words,
            BinOp::Mul if bound.fits => out,
            BinOp::WrapMul => out,
            BinOp::Add | BinOp::Sub | BinOp::Mul if !bound.fits => {
                self.trap_overflow_unless(out, span);
                out + 1
            }
            _ => out + 1,
        })
    }

    pub(super) fn wide_order(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&Expr, &Expr),
        int: WideInt,
        span: Span,
    ) -> Result<(), LowerError> {
        let (a, b) = (self.wide_slots(lhs)?, self.wide_slots(rhs)?);
        let (a, b) = match op {
            BinOp::Lt | BinOp::Ge => (a, b),
            _ => (b, a),
        };
        self.less(int, a, b, span)?;
        if matches!(op, BinOp::Le | BinOp::Ge) {
            self.op(opcode::ISZERO);
        }
        Ok(())
    }

    fn less(&mut self, int: WideInt, a: u64, b: u64, span: Span) -> Result<(), LowerError> {
        let words = int.words();
        self.push_words(a, words);
        self.push_words(b, words);
        self.call_runtime(&uint_function(words, runtime::less(int.signed)), span)?;
        Ok(())
    }

    fn fill(&mut self, top: u64) {
        self.load_slot(top);
        self.push_u64((WORD_BITS - 1).into());
        self.op(opcode::SHR);
        self.push_u64(0);
        self.op(opcode::SUB);
    }

    fn trap_if_dropped(
        &mut self,
        (dropped, words): (u64, u64),
        kept_sign: Option<u64>,
        span: Span,
    ) -> Result<(), LowerError> {
        if words == 0 {
            return Ok(());
        }
        let Some(top) = kept_sign else {
            self.any_bit(dropped, words);
            self.trap_if_overflow(span);
            return Ok(());
        };
        let fill = self.alloc_words(1, span)?;
        self.fill(top);
        self.store_slot(fill);
        for j in 0..words {
            self.load_slot(dropped + j);
            self.load_slot(fill);
            self.op(opcode::XOR);
            if j > 0 {
                self.op(opcode::OR);
            }
        }
        self.trap_if_overflow(span);
        Ok(())
    }

    fn widened(
        &mut self,
        value: &Expr,
        to: WideInt,
        bound: Bound,
        span: Span,
    ) -> Result<u64, LowerError> {
        let from = ir::expr_type(value);
        let to_words = to.words();
        let (src, src_words) = if let Some(words) = self.wide_words(&from) {
            (self.wide_slots(value)?, words)
        } else {
            self.eval_expr(value)?;
            let slot = self.alloc_words(1, span)?;
            self.store_slot(slot);
            (slot, 1)
        };
        let out = self.alloc_words(to_words, span)?;
        let copied = src_words.min(to_words);
        for j in 0..copied {
            self.load_slot(src + j);
            self.store_slot(out + j);
        }
        for j in copied..to_words {
            if from.is_signed() {
                self.fill(src + src_words - 1);
            } else {
                self.push_u64(0);
            }
            self.store_slot(out + j);
        }
        if bound.fits {
            return Ok(out);
        }
        let dropped = (src + copied, src_words - copied);
        let kept_sign = out + to_words - 1;
        let sign = match (from.is_signed(), to.signed) {
            (true, true) => {
                self.trap_if_dropped(dropped, Some(kept_sign), span)?;
                return Ok(out);
            }
            (true, false) => Some(src + src_words - 1),
            (false, true) if src_words >= to_words => Some(kept_sign),
            (false, _) => None,
        };
        self.trap_if_dropped(dropped, None, span)?;
        if let Some(sign) = sign {
            self.load_slot(sign);
            self.push_u64((WORD_BITS - 1).into());
            self.op(opcode::SHR);
            self.trap_if_overflow(span);
        }
        Ok(out)
    }

    pub(super) fn narrowed(
        &mut self,
        value: &Expr,
        to: IntType,
        fits: bool,
        span: Span,
    ) -> Result<(), LowerError> {
        let from = ir::expr_type(value);
        let base = self.wide_slots(value)?;
        if fits {
            self.load_slot(base);
            return Ok(());
        }
        let words = self.stride(&from);
        let word = IntType {
            signed: from.is_signed() && to.signed,
            bits: Bits::B256,
        };
        self.trap_if_dropped((base + 1, words - 1), word.signed.then_some(base), span)?;
        self.load_slot(base);
        if word != to {
            self.checked_cast(Some(word), to, span);
        }
        Ok(())
    }

    fn wide_builtin(
        &mut self,
        builtin: Builtin,
        args: &[Expr],
        ty: &Type,
        span: Span,
    ) -> Result<Option<u64>, LowerError> {
        let argument = args.first().map(ir::expr_type);
        let argument_words = argument.as_ref().and_then(|ty| self.wide_words(ty));
        match builtin {
            Builtin::Int(f) if argument_words.is_some() => {
                let saturates = !matches!(ty, Type::Struct(_));
                self.wide_int_builtin(f, args, saturates, span).map(Some)
            }
            Builtin::Reinterpret if argument_words.is_some() || self.wide_words(ty).is_some() => {
                self.wide_slots(&args[0]).map(Some)
            }
            Builtin::Select if self.wide_words(ty).is_some() => {
                self.wide_select(args, span).map(Some)
            }
            Builtin::Field(id, f) if self.program().fields[id].is_wide() => {
                self.wide_field_builtin(id, f, args, span).map(Some)
            }
            _ => Ok(None),
        }
    }

    fn wide_int_builtin(
        &mut self,
        f: IntFn,
        args: &[Expr],
        saturates: bool,
        span: Span,
    ) -> Result<u64, LowerError> {
        let words = self.stride(&ir::expr_type(&args[0]));
        let (a, b) = (self.wide_slots(&args[0])?, self.wide_slots(&args[1])?);
        let name = runtime::operator(f.op, false, true)
            .ok_or_else(|| internal("integer built-in on a non-integer type", span))?;
        self.push_words(a, words);
        self.push_words(b, words);
        let ok = self.runtime_slots(&uint_function(words, name), span)?;
        if !saturates {
            return Ok(ok);
        }
        for slot in ok + 1..=ok + words {
            if f.op == BinOp::Sub {
                self.load_slot(ok);
                self.push_u64(0);
                self.op(opcode::SUB);
                self.load_slot(slot);
                self.op(opcode::AND);
            } else {
                self.push_u64(1);
                self.load_slot(ok);
                self.op(opcode::SUB);
                self.load_slot(slot);
                self.op(opcode::OR);
            }
            self.store_slot(slot);
        }
        Ok(ok + 1)
    }

    fn wide_select(&mut self, args: &[Expr], span: Span) -> Result<u64, LowerError> {
        let [c, a, b] = args else {
            return Err(internal("built-in arity reached emission", span));
        };
        self.eval_expr(c)?;
        let condition = self.alloc_words(1, span)?;
        self.store_slot(condition);
        let words = self.stride(&ir::expr_type(a));
        let (a, b) = (self.wide_slots(a)?, self.wide_slots(b)?);
        let out = self.alloc_words(words, span)?;
        for j in 0..words {
            self.load_slot(condition);
            self.load_slot(a + j);
            self.load_slot(b + j);
            self.op(SWAP2);
            self.op(opcode::CSELECT);
            self.store_slot(out + j);
        }
        Ok(out)
    }

    fn wide_field_binary(
        &mut self,
        id: usize,
        op: BinOp,
        (lhs, rhs): (&Expr, &Expr),
        words: u64,
        span: Span,
    ) -> Result<u64, LowerError> {
        let (a, mut b) = (self.wide_slots(lhs)?, self.wide_slots(rhs)?);
        let name = match op {
            BinOp::Add => "add",
            BinOp::Sub => "sub",
            BinOp::Mul => "mul",
            BinOp::Div => {
                b = self.wide_inverse(id, b, words, span)?;
                "mul"
            }
            _ => return Err(internal("field operator reached emission", span)),
        };
        self.push_words(a, words);
        self.push_words(b, words);
        self.runtime_slots(&field_function(id, name), span)
    }

    fn wide_inverse(
        &mut self,
        id: usize,
        a: u64,
        words: u64,
        span: Span,
    ) -> Result<u64, LowerError> {
        self.push_words(a, words);
        let ok = self.runtime_slots(&field_function(id, "inverse"), span)?;
        self.load_slot(ok);
        self.trap_division_unless_top(span);
        Ok(ok + 1)
    }

    fn wide_field_builtin(
        &mut self,
        id: usize,
        f: FieldFn,
        args: &[Expr],
        span: Span,
    ) -> Result<u64, LowerError> {
        let field = &self.program().fields[id];
        let (words, len) = (field.words(), field.byte_len());
        let [first, rest @ ..] = args else {
            return Err(internal("built-in arity reached emission", span));
        };
        match f {
            FieldFn::Value => self.wide_slots(first),
            FieldFn::Inv => {
                let a = self.wide_slots(first)?;
                self.wide_inverse(id, a, words, span)
            }
            FieldFn::TryInv | FieldFn::Sqrt => {
                let a = self.wide_slots(first)?;
                self.push_words(a, words);
                let name = if f == FieldFn::Sqrt {
                    "root"
                } else {
                    "inverse"
                };
                self.runtime_slots(&field_function(id, name), span)
            }
            FieldFn::Pow => {
                let a = self.wide_slots(first)?;
                let e = rest
                    .first()
                    .ok_or_else(|| internal("built-in arity reached emission", span))?;
                let (e, e_words, bits) = self.unsigned_operand(e, span)?;
                let mut r = self.wide_literal(&1.into(), words, span)?;
                for slot in (e..e + e_words).rev() {
                    self.push_words(r, words);
                    self.push_words(a, words);
                    self.load_slot(slot);
                    self.push_u64(bits);
                    r = self.runtime_slots(&field_function(id, "pow_word"), span)?;
                }
                Ok(r)
            }
            FieldFn::ToLeBytes | FieldFn::ToBeBytes => {
                let a = self.wide_slots(first)?;
                let out = self.alloc_words(len, span)?;
                for i in 0..len {
                    self.load_slot(a + i / WORD_BYTES);
                    if !i.is_multiple_of(WORD_BYTES) {
                        self.push_u64(8 * (i % WORD_BYTES));
                        self.op(opcode::SHR);
                    }
                    self.push_u64(0xff);
                    self.op(opcode::AND);
                    let at = if f == FieldFn::ToLeBytes {
                        i
                    } else {
                        len - 1 - i
                    };
                    self.store_slot(out + at);
                }
                Ok(out)
            }
            FieldFn::FromLeBytes | FieldFn::FromBeBytes => {
                let order = byte_order(len, f == FieldFn::FromLeBytes);
                let x = self.assemble(first, &order, span)?;
                self.push_words(x[0], words);
                self.runtime_slots(&field_function(id, "canonical"), span)
            }
            FieldFn::Reduce => {
                let (x, x_words, _) = self.unsigned_operand(first, span)?;
                self.wide_reduce(id, (x, x_words), words, span)
            }
            FieldFn::New => {
                let (x, x_words, _) = self.unsigned_operand(first, span)?;
                let excess = x_words.saturating_sub(words);
                let ones = if excess > 0 {
                    let ones = self.alloc_words(1, span)?;
                    self.ones_if_any(x + words, excess);
                    self.store_slot(ones);
                    Some(ones)
                } else {
                    None
                };
                for j in 0..words {
                    if j < x_words {
                        self.load_slot(x + j);
                    } else {
                        self.push_u64(0);
                    }
                    if let Some(ones) = ones {
                        self.load_slot(ones);
                        self.op(opcode::OR);
                    }
                }
                self.runtime_slots(&field_function(id, "canonical"), span)
            }
            FieldFn::ReduceLeBytes | FieldFn::ReduceBeBytes => {
                let order = byte_order(2 * len, f == FieldFn::ReduceLeBytes);
                let x = self.assemble(first, &order, span)?;
                self.wide_reduce(id, (x[0], x.len() as u64), words, span)
            }
            FieldFn::ToU256 | FieldFn::FromU256 | FieldFn::ReduceWide => {
                Err(internal("a `u256` function of a wide field", span))
            }
        }
    }

    /// Evaluates an unsigned integer to its first slot, its number of words and the bits of each.
    pub(super) fn unsigned_operand(
        &mut self,
        e: &Expr,
        span: Span,
    ) -> Result<(u64, u64, u64), LowerError> {
        let ty = ir::expr_type(e);
        if let Some(words) = self.wide_words(&ty) {
            return Ok((self.wide_slots(e)?, words, WORD_BITS.into()));
        }
        self.eval_expr(e)?;
        let slot = self.alloc_words(1, span)?;
        self.store_slot(slot);
        let bits = ty.int().map_or(WORD_BITS, IntType::width);
        Ok((slot, 1, bits.into()))
    }

    fn wide_reduce(
        &mut self,
        id: usize,
        (x, x_words): (u64, u64),
        words: u64,
        span: Span,
    ) -> Result<u64, LowerError> {
        let first = x_words.min(words - 1);
        let mut r = self.alloc_words(words, span)?;
        for j in 0..words {
            if j < first {
                self.load_slot(x + x_words - first + j);
            } else {
                self.push_u64(0);
            }
            self.store_slot(r + j);
        }
        for slot in (x..x + x_words - first).rev() {
            self.push_words(r, words);
            self.load_slot(slot);
            r = self.runtime_slots(&field_function(id, "shift_in"), span)?;
        }
        Ok(r)
    }

    pub(super) fn wide_for(
        &mut self,
        var: &str,
        int: WideInt,
        (start, end): (&Expr, &Expr),
        body: &ir::Block,
        span: Span,
    ) -> Result<Flow, LowerError> {
        let words = int.words();
        let (head, done) = (self.fresh(), self.fresh());
        let mark = self.mark(self.heap_temps(start) || self.heap_temps(end), span)?;
        let first = self.wide_slots(start)?;
        let counter = self.alloc_words(words, span)?;
        self.push_u64(self.byte_offset(first));
        self.copy_words(counter, words);
        let last = self.wide_slots(end)?;
        let bound = self.alloc_words(words, span)?;
        self.push_u64(self.byte_offset(last));
        self.copy_words(bound, words);
        self.release(mark);

        self.label(&head);
        self.less(int, counter, bound, span)?;
        self.op(opcode::ISZERO);
        self.jumpi(&done);

        self.push_scope();
        self.declare(var, counter, Type::Wide(int));
        self.loops += 1;
        let flow = self.lower_block(body);
        self.loops -= 1;
        let flow = flow?;
        self.pop_scope();

        if flow == Flow::Falls {
            self.push_words(counter, words);
            let next = self.runtime_slots(&uint_function(words, "next"), span)?;
            self.push_u64(self.byte_offset(next));
            self.copy_words(counter, words);
            self.jump(&head);
        }
        self.label(&done);
        Ok(Flow::Falls)
    }
}
