use milkybar_source::scan::{self, ExprKind};

use super::{Parser, binary_operator, integer, span, unescaped, unsupported};
use crate::ast::{Expr, Length, UnOp};
use crate::codes;
use crate::span::{Diagnostic, Span};

impl Parser<'_> {
    /// Each level of an expression needs the stack of this function and of one that it calls. A
    /// debug build reserves room for every value that a function names, so this one names few.
    pub(super) fn expression(&mut self, e: scan::Expr) -> Result<Expr, Diagnostic> {
        let at = span(e.span);
        self.mark_expression(&e);
        if let Some(ty) = self.drawn(&e) {
            return self.misplaced_draw(ty, at);
        }
        let is_tagged = Self::is_tagged(&e);
        match e.kind {
            ExprKind::Call { name, args, .. } if is_tagged => self.tagged_hash(&name, args, at),
            ExprKind::Bool(value) => Ok(Expr::Bool { value, span: at }),
            ExprKind::Int { .. } | ExprKind::Hex { .. } => self.integer_expr(at),
            ExprKind::Name(name) => Ok(Expr::Local { name, span: at }),
            ExprKind::Unary { op, operand } => self.unary_expr(op, operand, at),
            ExprKind::Binary { op, left, right } => self.binary_expr(op, left, right, at),
            ExprKind::Cast { value, .. } => self.cast_expr(value, at),
            ExprKind::Call {
                name,
                type_args,
                args,
            } if name == crate::DECLASSIFY && type_args.is_empty() => self.release(args, at),
            ExprKind::Call {
                name,
                type_args,
                args,
            } => self.call_expr(name, type_args, args, at),
            ExprKind::Field { base, field } => self.field_expr(base, field, at),
            ExprKind::Index { base, index } => self.index_expr(base, index, at),
            ExprKind::ArrayLit { elements } => self.array_expr(elements, at),
            ExprKind::ArrayRepeat { element, count } => self.repeat_expr(element, count, at),
            ExprKind::StructLit { name, fields } => self.struct_expr(name, fields, at),
            ExprKind::Match { subject, arms } => self.match_expr(subject, arms, at),
            ExprKind::Slice {
                base,
                lo: Some(lo),
                hi: Some(hi),
            } => self.slice_expr(base, lo, hi, at),
            ExprKind::Slice { .. } => {
                Err(
                    Diagnostic::error(codes::SYNTAX, "expected both bounds of the slice", at)
                        .with_help("write `b[0..n]` for a prefix or `b[n..len(b)]` for the rest"),
                )
            }
            ExprKind::Bytes(value) => {
                unescaped(self.literal(at))?;
                Ok(Expr::Bytes { value, span: at })
            }
            ExprKind::Str(_) => Err(unsupported("a string value", at)),
            ExprKind::Unit => Err(unsupported("the value `()`", at)),
        }
    }

    /// Where the type of a draw begins, if `e` is one and stands in a protocol.
    fn drawn(&self, e: &scan::Expr) -> Option<usize> {
        if self.in_protocol
            && let ExprKind::Call {
                name,
                type_args,
                args,
            } = &e.kind
            && name == "random"
            && type_args.is_empty()
            && let [ty] = &args[..]
            && !self.declares("fn", "random")
        {
            return Some(ty.span.start);
        }
        None
    }

    fn boxed(&mut self, e: Box<scan::Expr>) -> Result<Box<Expr>, Diagnostic> {
        self.expression(*e).map(Box::new)
    }

    fn integer_expr(&mut self, at: Span) -> Result<Expr, Diagnostic> {
        let (value, suffix) = integer(self.literal(at))?;
        Ok(Expr::Int {
            value,
            ty: suffix,
            span: at,
        })
    }

    fn unary_expr(
        &mut self,
        op: scan::UnOp,
        operand: Box<scan::Expr>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::Unary {
            op: match op {
                scan::UnOp::Not => UnOp::Not,
                scan::UnOp::BitNot => UnOp::BitNot,
                scan::UnOp::Neg => UnOp::Neg,
            },
            operand: self.boxed(operand)?,
            span: at,
        })
    }

    fn binary_expr(
        &mut self,
        op: scan::BinOp,
        left: Box<scan::Expr>,
        right: Box<scan::Expr>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        let Some(op) = binary_operator(op) else {
            return self.join_expr(*left, *right, at);
        };
        Ok(Expr::Binary {
            op,
            lhs: self.boxed(left)?,
            rhs: self.boxed(right)?,
            span: at,
        })
    }

    fn join_expr(
        &mut self,
        left: scan::Expr,
        right: scan::Expr,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::Call {
            name: crate::JOIN.to_string(),
            type_args: Vec::new(),
            args: vec![self.expression(left)?, self.expression(right)?],
            span: at,
        })
    }

    fn cast_expr(&mut self, value: Box<scan::Expr>, at: Span) -> Result<Expr, Diagnostic> {
        let word = (self.tokens).partition_point(|t| t.span.start < value.span.end);
        let value = self.boxed(value)?;
        let (ty, _) = self.type_at(word + 1)?;
        Ok(Expr::Cast {
            value,
            ty,
            span: at,
        })
    }

    fn call_expr(
        &mut self,
        name: String,
        type_args: Vec<scan::TypeArg>,
        args: Vec<scan::Expr>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        let is_dotted = name.contains('.');
        Ok(Expr::Call {
            name,
            type_args: (type_args.into_iter())
                .map(|arg| self.type_arg(arg))
                .collect::<Result<_, _>>()?,
            args: (args.into_iter())
                .map(|arg| match arg.kind {
                    ExprKind::Str(text) if is_dotted => self.text_operand(text, arg.span),
                    _ => self.expression(arg),
                })
                .collect::<Result<_, _>>()?,
            span: at,
        })
    }

    fn field_expr(
        &mut self,
        base: Box<scan::Expr>,
        field: String,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::Field {
            base: self.boxed(base)?,
            field,
            span: at,
        })
    }

    fn index_expr(
        &mut self,
        base: Box<scan::Expr>,
        index: Box<scan::Expr>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::Index {
            base: self.boxed(base)?,
            index: self.boxed(index)?,
            span: at,
        })
    }

    fn slice_expr(
        &mut self,
        base: Box<scan::Expr>,
        lo: Box<scan::Expr>,
        hi: Box<scan::Expr>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::Slice {
            target: self.boxed(base)?,
            lo: self.boxed(lo)?,
            hi: self.boxed(hi)?,
            span: at,
        })
    }

    fn array_expr(&mut self, elements: Vec<scan::Expr>, at: Span) -> Result<Expr, Diagnostic> {
        Ok(Expr::ArrayLit {
            elements: (elements.into_iter())
                .map(|e| self.expression(e))
                .collect::<Result<_, _>>()?,
            span: at,
        })
    }

    fn repeat_expr(
        &mut self,
        element: Box<scan::Expr>,
        count: Box<scan::Expr>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        let element = self.boxed(element)?;
        let count = self.expression(*count)?;
        let literal = match &count {
            Expr::Int { value, .. } => value.to_u64(),
            _ => None,
        };
        Ok(Expr::ArrayRepeat {
            element,
            count: literal.map_or_else(|| Length::Expr(Box::new(count)), Length::from),
            span: at,
        })
    }

    fn struct_expr(
        &mut self,
        name: String,
        fields: Vec<(String, scan::Expr)>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::StructLit {
            name,
            fields: (fields.into_iter())
                .map(|(field, value)| Ok((field, self.expression(value)?)))
                .collect::<Result<_, _>>()?,
            span: at,
        })
    }

    fn match_expr(
        &mut self,
        subject: Box<scan::Expr>,
        arms: Vec<scan::Arm>,
        at: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::Match {
            subject: self.boxed(subject)?,
            arms: (arms.into_iter())
                .map(|arm| self.arm(arm))
                .collect::<Result<_, _>>()?,
            span: at,
        })
    }
}
