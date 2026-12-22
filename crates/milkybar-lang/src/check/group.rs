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
    pub(super) fn find_groups(&mut self) {
        if !self.is_mixed() {
            return;
        }
        let known = Curve::ALL.into_iter().filter_map(|curve| {
            Some(Group {
                curve,
                scalar: *self.field_ids.get(&curve.item("Scalar"))?,
                point: *self.struct_ids.get(&curve.item("Point"))?,
            })
        });
        self.groups = known.collect();
    }

    pub(super) fn enter_group(&mut self, lines: &[GroupLine]) {
        let curve = Curve::of(lines);
        let mut groups = self.groups.iter().copied();
        self.group = groups.find(|group| Some(group.curve) == curve);
    }

    fn line_group(&self, span: Span) -> Option<Group> {
        let module = self.module_of(span).checked_sub(1)?;
        let curve = self.ast.scopes[module].group_line?;
        (self.groups.iter().copied()).find(|group| group.curve == curve)
    }

    pub(super) fn module_scalar(&self, span: Span) -> Option<Type<N>> {
        self.line_group(span).map(Group::scalar)
    }

    pub(super) fn is_group_value(&self, ty: &Type<N>, span: Span) -> bool {
        let line = self.line_group(span);
        (self.groups.iter())
            .filter(|group| line.is_none_or(|line| line.curve == group.curve))
            .any(|group| *ty == group.scalar() || *ty == group.point())
    }

    fn is_scalar(&self, ty: &Type<N>) -> bool {
        self.groups.iter().any(|group| *ty == group.scalar())
    }

    pub(super) fn is_point(&self, ty: &Type<N>) -> bool {
        self.group.is_some_and(|group| *ty == group.point())
    }

    pub(super) fn is_catalog_point(&self, ty: &Type<N>) -> bool {
        self.groups.iter().any(|group| *ty == group.point())
    }

    pub(super) fn is_equatable(&self, ty: &Type<N>) -> bool {
        let is_opaque = |ty: &Type<N>| matches!(ty, Type::Struct(id) if self.is_opaque(*id));
        ty.is_equatable(&self.structs)
            && !ty.holds(&self.structs, &|ty| self.is_point(ty) || is_opaque(ty))
    }

    /// The group of the `group` line of the module around `e`, if `e` is a point of it.
    pub(super) fn point_group(&mut self, e: &Expr, scope: &Scope<N>) -> Option<Group> {
        let group = self.line_group(e.span())?;
        self.denotes_point(group, e, scope).then_some(group)
    }

    fn denotes_point(&mut self, group: Group, e: &Expr, scope: &Scope<N>) -> bool {
        match e {
            Expr::Unary {
                op: UnOp::Neg,
                operand,
                ..
            } => self.denotes_point(group, operand, scope),
            Expr::Binary {
                op: BinOp::Add | BinOp::Sub | BinOp::Mul,
                lhs,
                rhs,
                ..
            } => self.denotes_point(group, lhs, scope) || self.denotes_point(group, rhs, scope),
            Expr::Unary { .. } | Expr::Binary { .. } => false,
            _ => (self.known_type(e, scope)).is_some_and(|ty| ty == group.point()),
        }
    }

    pub(super) fn negated_point(
        &mut self,
        operand: &Expr,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let group = self.point_group(operand, flow.scope)?;
        let operand = self.check_expr(operand, Some(group.point()), flow.scope, flow.edges)?;
        self.operation(group, "neg", vec![operand], span)
    }

    pub(super) fn point_operator(
        &mut self,
        group: Group,
        op: BinOp,
        lhs: &Expr,
        rhs: &Expr,
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let points = [lhs, rhs].map(|e| self.point_group(e, flow.scope).is_some());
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
            BinOp::Mul if points[0] => self.operation(group, "scale", vec![r, l], span),
            BinOp::Mul => self.operation(group, "scale", vec![l, r], span),
            BinOp::Add => self.operation(group, "add", vec![l, r], span),
            BinOp::Sub => {
                let negated = self.operation(group, "neg", vec![r], span)?;
                self.operation(group, "add", vec![l, negated], span)
            }
            _ => {
                let equal = self.operation(group, "equal", vec![l, r], span)?;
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

    fn operation(
        &self,
        group: Group,
        name: &str,
        args: Vec<ir::Expr<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        let name = group.curve.item(name);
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

    /// Whether code at `span` uses the coordinates of a point, which only its module can.
    fn opens_point(&self, ty: &Type<N>, span: Span) -> bool {
        let Type::Struct(id) = ty else {
            return false;
        };
        let home = self.struct_declaration(*id);
        self.is_catalog_point(ty)
            && !self.trusted
            && home.is_none_or(|def| self.module_of(def.span) != self.module_of(span))
    }

    pub(super) fn refuse_coordinates(&mut self, ty: &Type<N>, span: Span) -> Option<()> {
        let opens_counter = self.opens_counter(ty, span);
        let name = if opens_counter { "Counter" } else { "Point" };
        if self.opens_point(ty, span) || opens_counter {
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
