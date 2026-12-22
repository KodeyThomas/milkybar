use super::{Checker, ExprFlow, Scope, binop_str};
use crate::ast::{BinOp, Expr, UnOp};
use crate::constant::Size;
use crate::preview::{Curve, GroupLine};
use crate::span::{Diagnostic, Span};
use crate::types::Type;
use crate::{codes, ir};
#[derive(Clone, Copy)]
pub(super) struct Group {
    curve: Curve,
    scalar: usize,
    point: usize,
}

impl Group {
    pub(super) fn scalar<N>(self) -> Type<N> {
        Type::Field(self.scalar)
    }

    pub(super) fn point<N>(self) -> Type<N> {
        Type::Struct(self.point)
    }
}

impl<N: Size> Checker<'_, N> {
    pub(super) fn enter_group(&mut self, lines: &[GroupLine]) {
        self.group = Curve::of(lines).map(|curve| Group {
            curve,
            scalar: self.field_ids[&curve.item("Scalar")],
            point: self.struct_ids[&curve.item("Point")],
        });
    }

    pub(super) fn point_type(&self) -> Option<Type<N>> {
        self.group.map(Group::point)
    }

    pub(super) fn is_scalar(&self, ty: &Type<N>) -> bool {
        self.group.is_some_and(|group| *ty == group.scalar())
    }

    pub(super) fn is_point(&self, ty: &Type<N>) -> bool {
        self.group.is_some_and(|group| *ty == group.point())
    }

    pub(super) fn is_equatable(&self, ty: &Type<N>) -> bool {
        let is_opaque = |ty: &Type<N>| matches!(ty, Type::Struct(id) if self.is_opaque(*id));
        ty.is_equatable(&self.structs)
            && !ty.holds(&self.structs, &|ty| self.is_point(ty) || is_opaque(ty))
    }
    pub(super) fn denotes_point(&self, e: &Expr, scope: &Scope<N>) -> bool {
        self.group.is_some()
            && match e {
                Expr::Local { name, .. } => match scope.lookup(name) {
                    Some(info) => self.is_point(&info.ty),
                    None => (self.consts.iter()).any(|c| c.name == *name && self.is_point(&c.ty)),
                },
                Expr::Unary {
                    op: UnOp::Neg,
                    operand,
                    ..
                } => self.denotes_point(operand, scope),
                Expr::Binary {
                    op: BinOp::Add | BinOp::Sub | BinOp::Mul,
                    lhs,
                    rhs,
                    ..
                } => self.denotes_point(lhs, scope) || self.denotes_point(rhs, scope),
                Expr::Index { base, .. } => self.denotes_points(base, scope),
                _ => false,
            }
    }

    fn denotes_points(&self, array: &Expr, scope: &Scope<N>) -> bool {
        match array {
            Expr::ArrayLit { elements, .. } => {
                (elements.iter()).any(|element| self.denotes_point(element, scope))
            }
            Expr::ArrayRepeat { element, .. } => self.denotes_point(element, scope),
            Expr::Local { name, .. } => (scope.lookup(name))
                .and_then(|info| self.element(&info.ty))
                .is_some_and(|element| self.is_point(&element)),
            _ => false,
        }
    }

    pub(super) fn negated_point(
        &mut self,
        operand: &Expr,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let point = self.group?.point();
        let operand = self.check_expr(operand, Some(point), flow.scope, flow.edges)?;
        self.operation("neg", vec![operand], span)
    }

    pub(super) fn point_operator(
        &mut self,
        op: BinOp,
        lhs: &Expr,
        rhs: &Expr,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let group = self.group?;
        let points = [lhs, rhs].map(|e| self.denotes_point(e, flow.scope));
        let refused = |message: String, help: &str| {
            Diagnostic::error(codes::TYPE_MISMATCH, message, span).with_help(help)
        };
        let error = match op {
            BinOp::Mul if points == [true; 2] => Some(refused(
                "`*` is not defined on two `Point` values".into(),
                "multiply a `Point` by a `Scalar`",
            )),
            BinOp::Mul | BinOp::Add | BinOp::Sub | BinOp::Eq | BinOp::Ne => None,
            _ => Some(refused(
                format!("`{}` is not defined on `Point`", binop_str(op)),
                "a `Point` has `+`, `-`, `==`, `!=` and a product with a `Scalar`",
            )),
        };
        if let Some(error) = error {
            self.errors.push(error);
            return None;
        }
        let mut operand = |e, is_point| {
            let ty = if is_point || op != BinOp::Mul {
                group.point()
            } else {
                group.scalar()
            };
            self.check_expr(e, Some(ty), flow.scope, flow.edges)
        };
        let l = operand(lhs, points[0])?;
        let r = operand(rhs, points[1])?;
        match op {
            BinOp::Mul if points[0] => self.operation("scale", vec![r, l], span),
            BinOp::Mul => self.operation("scale", vec![l, r], span),
            BinOp::Add => self.operation("add", vec![l, r], span),
            BinOp::Sub => {
                let negated = self.operation("neg", vec![r], span)?;
                self.operation("add", vec![l, negated], span)
            }
            _ => {
                let equal = self.operation("equal", vec![l, r], span)?;
                Some(if op == BinOp::Eq {
                    equal
                } else {
                    ir::Expr::Unary {
                        op: UnOp::Not,
                        operand: Box::new(equal),
                        ty: Type::Bool,
                        span,
                    }
                })
            }
        }
    }

    fn operation(&mut self, name: &str, args: Vec<ir::Expr<N>>, span: Span) -> Option<ir::Expr<N>> {
        let name = self.group?.curve.item(name);
        let ret = self.fn_sigs.get(&name)?.ret.clone();
        Some(ir::Expr::Call {
            name: name.into(),
            args,
            ret,
            span,
        })
    }

    pub(super) fn refuse_zero_inverse(&mut self, operand: &ir::Expr<N>) -> Option<()> {
        let mut value = operand;
        while let ir::Expr::Unary {
            op: UnOp::Neg,
            operand,
            ..
        } = value
        {
            value = operand;
        }
        let zero = matches!(value, ir::Expr::Int { value, .. } if value.is_zero());
        if self.is_scalar(&ir::expr_type(operand)) && zero {
            self.errors.push(Diagnostic::error(
                codes::INV_ZERO,
                "`inv(0)` is a division by zero",
                operand.span(),
            ));
            return None;
        }
        Some(())
    }

    pub(super) fn refuse_coordinates(&mut self, ty: &Type<N>, span: Span) -> Option<()> {
        let opens_counter = self.opens_counter(ty, span);
        let name = if opens_counter { "Counter" } else { "Point" };
        if self.is_point(ty) || opens_counter {
            self.errors.push(Diagnostic::error(
                codes::PRIVATE_ITEM,
                format!("the fields of a `{name}` are private"),
                span,
            ));
            return None;
        }
        Some(())
    }
}
