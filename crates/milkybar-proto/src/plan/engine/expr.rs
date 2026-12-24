use milkybar_core::ast::{BinaryOp, ExprKind};
use milkybar_lang::ast::{BinOp, UnOp};
use milkybar_lang::ir::{Builtin, Expr, FieldFn, expr_type};
use milkybar_lang::preview::{counter, group};
use milkybar_lang::{Diagnostic, Span, Type};

use super::expansion::Expansion;
use super::{
    GENERATOR, Operation, Scope, Term, Translator, Ty, binary, call, comparison, node, operands,
};

/// The term of a value, or none if the engine does not know the value.
type Known<'a> = Result<Option<Term<'a>>, Diagnostic>;

fn term(kind: ExprKind, ty: Ty<'_>, span: Span) -> Option<Term<'_>> {
    Some(Term {
        expr: node(kind, span),
        ty: Some(ty),
    })
}

impl<'a> Translator<'a> {
    pub(super) fn expr(&mut self, e: &Expr, scope: Scope<'_, 'a>) -> Result<Term<'a>, Diagnostic> {
        if scope.depth > 0 {
            self.nodes += 1;
        }
        match self.known(e, scope)? {
            Some(term) => Ok(term),
            None => self.opaque(e, scope),
        }
    }

    /// Each level of a value needs the stack of this function and of those that it calls. A debug
    /// build reserves room for every value that a function names, so this one names few.
    fn known(&mut self, e: &Expr, scope: Scope<'_, 'a>) -> Known<'a> {
        let span = e.span();
        match e {
            Expr::Local { name, .. } => self.read(name, scope, span).map(Some),
            Expr::Const { name, ty, .. } => Ok(self.constant(name, ty, span)),
            Expr::StructLit { name, fields, .. } => self.structure(e, name, fields, scope),
            Expr::Builtin {
                builtin, args, ty, ..
            } => self.built_in(builtin, args, ty, scope, span),
            Expr::Bool { value, .. } => Ok(term(ExprKind::Bool(*value), Ty::Bool, span)),
            Expr::Declassify { value, .. } => self.expr(value, scope).map(Some),
            Expr::Match {
                subject, arms, ty, ..
            } => {
                self.report(self.construct(e), span);
                let parts = self.matched(subject, arms, scope)?;
                Ok(Some(Term::opaque(self.engine_type(ty), parts, span)))
            }
            Expr::Int { value, ty, .. } if self.engine_type(ty).is_some() => {
                let value = value.to_u64();
                Ok(value.and_then(|value| term(ExprKind::Int(value), Ty::Scalar, span)))
            }
            Expr::Unary {
                op: UnOp::Neg,
                operand,
                ty,
                ..
            } if self.engine_type(ty).is_some() => {
                Ok(term(self.negation(operand, scope)?, Ty::Scalar, span))
            }
            Expr::Unary {
                op: UnOp::Not,
                operand,
                ..
            } => self.inequality(operand, scope, span),
            Expr::Binary { op, lhs, rhs, .. } => self.binary_operator(e, *op, (lhs, rhs), scope),
            Expr::Call { name, args, .. } if **name == *counter::NEXT => {
                let counted = self.expr(&args[0], scope)?.expr;
                let one = node(ExprKind::Int(1), span);
                Ok(term(binary(BinaryOp::Add, counted, one), Ty::Counter, span))
            }
            Expr::Call { name, args, .. } => self.called(e, name, args, scope),
            _ => Ok(None),
        }
    }

    fn opaque(&mut self, e: &Expr, scope: Scope<'_, 'a>) -> Result<Term<'a>, Diagnostic> {
        self.report(self.construct(e), e.span());
        let mut parts = Vec::new();
        operands(e, &mut |operand, _| {
            parts.push(self.value(operand, scope)?.expr);
            Ok(())
        })?;
        let hashing = match e {
            Expr::Call { name, .. } if self.hashes(name) => Some(&**name),
            _ => None,
        };
        let ty = self.engine_type(&expr_type(e));
        Ok(Term::opaque_call(ty, parts, hashing, e.span()))
    }

    fn constant(&mut self, name: &str, ty: &Type, span: Span) -> Option<Term<'a>> {
        if group::is_generator(name) {
            let name = self.generator(name, ty)?;
            return term(ExprKind::Ident(name), Ty::Point, span);
        }
        let structs = &self.program.structs;
        ty.fixed_bytes(structs)?;
        let constant = self.program.const_by_name(name)?;
        let value = constant.value.fixed_bytes(structs)?;
        let ty = Ty::Bytes(value.len());
        term(ExprKind::Bytes(value), ty, span)
    }

    fn structure(
        &mut self,
        e: &Expr,
        name: &str,
        fields: &[(usize, String, Expr)],
        scope: Scope<'_, 'a>,
    ) -> Known<'a> {
        let span = e.span();
        match fields {
            [(_, _, Expr::Int { value, .. })] if name == counter::TYPE => {
                if let Some(value) = value.to_u64() {
                    return Ok(term(ExprKind::Int(value), Ty::Counter, span));
                }
            }
            [(_, _, Expr::Call { name, args, .. })] if **name == *counter::TO_BYTES => {
                let counted = self.expr(&args[0], scope)?;
                return Ok(Some(Term {
                    expr: call("be_bytes", vec![counted.expr], span),
                    ty: Some(Ty::Bytes(8)),
                }));
            }
            _ => {}
        }
        let value = e.fixed_bytes(&self.program.structs);
        Ok(value.and_then(|value| {
            let ty = Ty::Bytes(value.len());
            term(ExprKind::Bytes(value), ty, span)
        }))
    }

    fn built_in(
        &mut self,
        builtin: &Builtin,
        args: &[Expr],
        ty: &Type,
        scope: Scope<'_, 'a>,
        span: Span,
    ) -> Known<'a> {
        match builtin {
            Builtin::Join => {
                let ([left, right], Some(ty)) = (args, self.engine_type(ty)) else {
                    return Ok(None);
                };
                let joined = self.binary(BinaryOp::Concat, left, right, scope)?;
                Ok(term(joined, ty, span))
            }
            Builtin::Slice => self.sliced(args, ty, scope, span),
            Builtin::Hash => self.hashed(args, ty, scope, span),
            Builtin::Primitive(primitive) => {
                let name = primitive.written_name(&self.program.structs);
                self.primitive(&name, args, ty, scope, span)
            }
            Builtin::Field(_, FieldFn::Inv) if self.engine_type(ty).is_some() => {
                let operand = self.expr(&args[0], scope)?;
                Ok(Some(Term {
                    expr: call("inv", vec![operand.expr], span),
                    ty: Some(Ty::Scalar),
                }))
            }
            _ => Ok(None),
        }
    }

    fn sliced(&mut self, args: &[Expr], ty: &Type, scope: Scope<'_, 'a>, span: Span) -> Known<'a> {
        let (
            [
                target,
                Expr::Int { value: start, .. },
                Expr::Int { value: end, .. },
            ],
            Some(ty),
        ) = (args, self.engine_type(ty))
        else {
            return Ok(None);
        };
        let slice = ExprKind::Slice {
            expr: Box::new(self.expr(target, scope)?.expr),
            start: start.as_u64(),
            end: end.as_u64(),
        };
        Ok(term(slice, ty, span))
    }

    fn hashed(&mut self, args: &[Expr], ty: &Type, scope: Scope<'_, 'a>, span: Span) -> Known<'a> {
        let ([Expr::Bytes { value, span: at }, hashed @ ..], Some(ty)) =
            (args, self.engine_type(ty))
        else {
            return Ok(None);
        };
        let tag = String::from_utf8_lossy(value).into_owned();
        let mut args = vec![node(ExprKind::String(tag), *at)];
        for operand in hashed {
            args.push(self.expr(operand, scope)?.expr);
        }
        let name = if ty == Ty::Scalar {
            "hash_scalar"
        } else {
            "hash"
        };
        Ok(Some(Term {
            expr: call(name, args, span),
            ty: Some(ty),
        }))
    }

    fn primitive(
        &mut self,
        name: &str,
        args: &[Expr],
        ty: &Type,
        scope: Scope<'_, 'a>,
        span: Span,
    ) -> Known<'a> {
        let mut operands = Vec::with_capacity(args.len());
        for arg in args {
            operands.push(match arg {
                Expr::Bytes { value, span } => {
                    let text = String::from_utf8_lossy(value).into_owned();
                    node(ExprKind::String(text), *span)
                }
                arg => self.value(arg, scope)?.expr,
            });
        }
        Ok(Some(Term {
            expr: call(name, operands, span),
            ty: self.engine_type(ty),
        }))
    }

    /// The term of `!operand`, which the engine knows for an equality only.
    fn inequality(&mut self, operand: &Expr, scope: Scope<'_, 'a>, span: Span) -> Known<'a> {
        if let Expr::Call {
            name,
            args,
            span: inner,
            ..
        } = operand
            && let (Some(Operation::Equal), [l, r]) = (self.operation(name), &args[..])
            && *inner == span
        {
            let unequal = self.binary(BinaryOp::Neq, l, r, scope)?;
            return Ok(term(unequal, Ty::Bool, span));
        }
        Ok(None)
    }

    fn binary_operator(
        &mut self,
        e: &Expr,
        op: BinOp,
        (lhs, rhs): (&Expr, &Expr),
        scope: Scope<'_, 'a>,
    ) -> Known<'a> {
        let span = e.span();
        if let [Some(l), Some(r)] = [lhs, rhs].map(|e| self.counted(e))
            && let Some(op) = comparison(op)
        {
            return Ok(term(self.binary(op, l, r, scope)?, Ty::Bool, span));
        }
        if self.engine_type(&expr_type(lhs)).is_none() {
            return Ok(None);
        }
        let (op, ty) = match op {
            BinOp::Add => (BinaryOp::Add, Ty::Scalar),
            BinOp::Sub => (BinaryOp::Sub, Ty::Scalar),
            BinOp::Mul => (BinaryOp::Mul, Ty::Scalar),
            BinOp::Eq => (BinaryOp::Eq, Ty::Bool),
            BinOp::Ne => (BinaryOp::Neq, Ty::Bool),
            _ => return Ok(None),
        };
        let (l, r) = (self.expr(lhs, scope)?, self.expr(rhs, scope)?);
        if l.ty.is_some() && r.ty.is_some() {
            return Ok(term(binary(op, l.expr, r.expr), ty, span));
        }
        self.report(self.construct(e), span);
        let parts = vec![l.expr, r.expr];
        Ok(Some(Term::opaque(Some(ty), parts, span)))
    }

    fn called(&mut self, e: &Expr, name: &str, args: &[Expr], scope: Scope<'_, 'a>) -> Known<'a> {
        if let Some(operation) = self.operation(name) {
            return self.operated(operation, e, args, scope);
        }
        let Some((function, lets, value)) = self.inlined(name, scope) else {
            return Ok(None);
        };
        let span = e.span();
        if function.span.start == function.span.end {
            self.report(self.construct(e), span);
        }
        let outer = self.expansion.as_ref().map_or(0, Expansion::calls);
        let result = self.inline(function, lets, value, args, scope, span)?;
        if let (Some(expansion), ExprKind::Ident(name)) = (&mut self.expansion, &result.expr.kind) {
            expansion.call(outer, e, name);
        }
        Ok(Some(result))
    }

    /// The term of a call of a function that is an operation of a group.
    fn operated(
        &mut self,
        operation: Operation,
        e: &Expr,
        args: &[Expr],
        scope: Scope<'_, 'a>,
    ) -> Known<'a> {
        let span = e.span();
        let (kind, ty) = match (operation, args) {
            (Operation::Generator, []) => {
                let Some(name) = self.generator(GENERATOR, &expr_type(e)) else {
                    return Ok(None);
                };
                (ExprKind::Ident(name), Ty::Point)
            }
            (Operation::ScaleLeft, [p, k]) => (self.scaled(p, k, scope)?, Ty::Point),
            (Operation::Scale, [k, p]) => {
                let (l, r) = if p.span().start < k.span().start {
                    (p, k)
                } else {
                    (k, p)
                };
                (self.scaled(l, r, scope)?, Ty::Point)
            }
            (
                Operation::Add,
                [
                    l,
                    Expr::Call {
                        name,
                        args,
                        span: at,
                        ..
                    },
                ],
            ) if self.operation(name) == Some(Operation::Neg) && *at == span => {
                let kind = self.binary(BinaryOp::Sub, l, &args[0], scope)?;
                (kind, Ty::Point)
            }
            (Operation::Add, [l, r]) => (self.binary(BinaryOp::Add, l, r, scope)?, Ty::Point),
            (Operation::Neg, [operand]) => (self.negation(operand, scope)?, Ty::Point),
            (Operation::Equal, [l, r]) => (self.binary(BinaryOp::Eq, l, r, scope)?, Ty::Bool),
            _ => return Ok(None),
        };
        Ok(term(kind, ty, span))
    }

    /// The product of a scalar and a point, whose operands are judged one by one.
    fn scaled(
        &mut self,
        left: &Expr,
        right: &Expr,
        scope: Scope<'_, 'a>,
    ) -> Result<ExprKind, Diagnostic> {
        let l = self.value(left, scope)?.expr;
        let r = self.value(right, scope)?.expr;
        Ok(binary(BinaryOp::Mul, l, r))
    }
}
