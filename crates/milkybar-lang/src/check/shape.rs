use super::counter::LEN as BE_BYTES_LEN;
use super::group::Group;
use super::{Checker, Choice, Resolved, Scope, joins_literal};
use crate::ast::{BinOp, Expr, UnOp};
use crate::constant::Size;
use crate::preview::linked_primitive;
use crate::span::Span;
use crate::types::{Bits, Type};

/// What is known of the type of an operand before its context gives it one.
pub(super) enum Shape<N> {
    Unknown,
    Known(Type<N>),
    /// An array whose elements are not `Known`.
    Array(Box<Self>, N),
}

/// What is known of an operand, and whether it denotes a point of the group around it.
struct Operand<N> {
    ty: Option<Type<N>>,
    is_point: bool,
}

impl<N> Shape<N> {
    fn array(elem: Self, len: N) -> Self {
        match elem {
            Self::Known(elem) => Self::Known(Type::Array(Box::new(elem), len)),
            elem => Self::Array(Box::new(elem), len),
        }
    }

    fn known(self) -> Option<Type<N>> {
        match self {
            Self::Known(ty) => Some(ty),
            _ => None,
        }
    }
}

impl<N: Size> Checker<'_, N> {
    pub(super) fn shape(&mut self, e: &Expr, scope: &Scope<N>) -> Shape<N> {
        match e {
            Expr::ArrayLit { elements, .. } => {
                let elem = (elements.first()).map_or(Shape::Unknown, |e| self.shape(e, scope));
                Shape::array(elem, (elements.len() as u64).into())
            }
            Expr::ArrayRepeat { element, count, .. } => {
                let elem = self.shape(element, scope);
                match self.quietly(|this| this.length(count)) {
                    Some(len) => Shape::array(elem, len),
                    None => Shape::Unknown,
                }
            }
            Expr::Index { base, .. } => match self.shape(base, scope) {
                Shape::Known(ty) => self.element(&ty).map_or(Shape::Unknown, Shape::Known),
                Shape::Array(elem, _) => *elem,
                _ => Shape::Unknown,
            },
            Expr::Declassify { value, .. } => self.shape(value, scope),
            _ => self.own_type(e, scope).map_or(Shape::Unknown, Shape::Known),
        }
    }

    pub(super) fn has_own_type(&mut self, e: &Expr, scope: &Scope<N>) -> bool {
        matches!(self.shape(e, scope), Shape::Known(_))
    }

    pub(super) fn known_type(&mut self, e: &Expr, scope: &Scope<N>) -> Option<Type<N>> {
        self.shape(e, scope).known()
    }

    /// Looks at each operand once, since that can take as long as checking it. A second look at
    /// every level doubles the work with each of them.
    fn operand(&mut self, e: &Expr, group: Option<Group>, scope: &Scope<N>) -> Operand<N> {
        let plain = |ty| Operand {
            ty,
            is_point: false,
        };
        let (op, lhs, rhs, span) = match e {
            Expr::Unary { op: UnOp::Not, .. } => return plain(Some(Type::Bool)),
            Expr::Unary {
                op: UnOp::Neg,
                operand,
                ..
            } => return self.operand(operand, group, scope),
            Expr::Unary { operand, .. } => return plain(self.operand(operand, group, scope).ty),
            Expr::Binary { op, lhs, rhs, span } => (*op, lhs, rhs, *span),
            _ => {
                let ty = self.known_type(e, scope);
                let is_point = group.is_some_and(|group| ty == Some(group.point()));
                return Operand { ty, is_point };
            }
        };
        if matches!(op, BinOp::And | BinOp::Or) || op.is_comparison() {
            return plain(Some(Type::Bool));
        }
        let gives_points = group.is_some() && matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul);
        let joins = op == BinOp::Add && joins_literal(lhs, rhs);
        if joins && !gives_points {
            return plain(Some(Type::Bytes));
        }
        let left = self.operand(lhs, group, scope);
        let mut right = None;
        if gives_points {
            if left.is_point {
                return left;
            }
            let operand = self.operand(rhs, group, scope);
            if operand.is_point {
                return operand;
            }
            right = Some(operand.ty);
        }
        if joins {
            return plain(Some(Type::Bytes));
        }
        let counts = op == BinOp::Add && left.ty.as_ref().is_some_and(|ty| self.is_counter(ty));
        if counts || matches!(op, BinOp::Shl | BinOp::Shr) {
            return plain(left.ty);
        }
        let is_unsuffixed = self.is_unsuffixed(lhs, scope);
        let has_interfaces = self.has_interfaces();
        if !is_unsuffixed && !has_interfaces {
            return plain(left.ty);
        }
        let right = right.unwrap_or_else(|| self.operand(rhs, group, scope).ty);
        if !has_interfaces {
            return plain(right);
        }
        plain(
            match self.choose(op, (lhs, left.ty), (rhs, right), None, scope, span) {
                Choice::Interface(_, ty) => Some(ty),
                Choice::BuiltIn(_, right) if is_unsuffixed => right,
                Choice::BuiltIn(left, _) => left,
                Choice::Refused(..) => None,
            },
        )
    }

    fn own_type(&mut self, e: &Expr, scope: &Scope<N>) -> Option<Type<N>> {
        Some(match e {
            Expr::Int { ty, .. } => (*ty)?.into(),
            Expr::Bool { .. } => Type::Bool,
            Expr::Unit { .. } => Type::Unit,
            Expr::Bytes { .. } => return None,
            Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => match self.slice_type(target, [lo, hi], scope, *span) {
                Some(fixed) => fixed?,
                None => Type::Bytes,
            },
            Expr::Len { .. } => Type::U(Bits::B64),
            Expr::Local { name, .. } => match scope.lookup(name) {
                Some(info) => info.ty.clone(),
                None if self.is_nat(e, scope) => return None,
                None if self.is_member(name) => Type::U(Bits::B64),
                None if self.is_type_param(name) => return None,
                None if self.binding(name).is_some() => Type::U(Bits::B64),
                None => self.constant(name)?.ty.clone(),
            },
            Expr::Unary { .. } | Expr::Binary { .. } => {
                let group = self.line_group(e.span());
                self.operand(e, group, scope).ty?
            }
            Expr::Cast { ty, span, .. } => self.quietly(|this| this.resolve_type(ty, *span))?,
            Expr::Field { base, field, .. } => {
                let Type::Struct(id) = self.known_type(base, scope)? else {
                    return None;
                };
                let def = &self.structs[id];
                def.fields[def.field(field)?].1.clone()
            }
            Expr::Call {
                name,
                type_args,
                args,
                span,
            } if self.is_member(name) => {
                self.quietly(|this| this.member_result((name, type_args, args), scope, *span))?
            }
            Expr::StructLit { name, .. } | Expr::Call { name, .. } if self.is_type_param(name) => {
                return None;
            }
            Expr::StructLit { name, fields, span } => {
                Type::Struct(match self.generic_structs.get(name.as_str()) {
                    Some(&decl) => {
                        self.quietly(|this| this.struct_literal(decl, fields, None, scope, *span))?
                    }
                    None => self.named_struct(name, *span)?,
                })
            }
            Expr::Variant {
                ty,
                variant,
                args,
                span,
            } => {
                let args = args.as_deref().unwrap_or_default();
                Type::Struct(
                    self.quietly(|this| this.variant_type(ty, variant, args, None, scope, *span))?,
                )
            }
            Expr::Match { subject, arms, .. } => {
                self.quietly(|this| this.match_type_of(subject, arms, scope))?
            }
            Expr::Call {
                name,
                type_args,
                args,
                span,
            } => {
                if let Some(&f) = self.generic_fns.get(name.as_str()) {
                    return self.quietly(|this| {
                        let bound = this.call_arguments(
                            f,
                            Vec::new(),
                            (type_args, args),
                            None,
                            scope,
                            *span,
                        )?;
                        this.within(name, bound, None, *span, |this| {
                            this.resolve_declared(&f.ret, f.span).map(|(ty, _)| ty)
                        })
                    });
                }
                if name == crate::TARGET_ISA {
                    return Some(Type::U(Bits::B16));
                }
                match self.builtin(name) {
                    Some(builtin) => {
                        self.quietly(|this| this.builtin_type(builtin, args, scope, *span))?
                    }
                    None => self.fn_sigs.get(name)?.ret.clone(),
                }
            }
            Expr::ArrayLit { .. }
            | Expr::ArrayRepeat { .. }
            | Expr::Index { .. }
            | Expr::Declassify { .. } => self.known_type(e, scope)?,
        })
    }

    fn builtin_type(
        &mut self,
        builtin: Resolved,
        args: &[Expr],
        scope: &Scope<N>,
        span: Span,
    ) -> Option<Type<N>> {
        Some(match builtin {
            Resolved::Select => self.pair_type(args.get(1..3)?, scope)?,
            Resolved::Int(f) => {
                let ty = self.pair_type(args.get(..2)?, scope);
                if f.saturating {
                    ty?
                } else {
                    let ty = ty.unwrap_or(Type::U(Bits::B64));
                    if !ty.is_unsigned() {
                        return None;
                    }
                    self.checked_type(ty)
                }
            }
            Resolved::Reinterpret => {
                let from = self.known_type(args.first()?, scope)?;
                self.reinterpreted(&from, None)?
            }
            Resolved::Join => self.join_type(args, scope)?,
            Resolved::BeBytes => Type::Struct(self.fixed_bytes(BE_BYTES_LEN.into(), span)?),
            Resolved::Hash(curve) => self.digest_type(curve, span)?,
            Resolved::Primitive(name) => self.primitive_type(&linked_primitive(&name)?)?,
            Resolved::Free(f) => match self.known_type(args.first()?, scope)? {
                Type::Field(id) => self.field_result(id, f, span)?,
                _ => return None,
            },
            Resolved::Associated(id, f) => self.field_result(id, f.ok()?, span)?,
        })
    }

    fn pair_type(&mut self, pair: &[Expr], scope: &Scope<N>) -> Option<Type<N>> {
        let [a, b] = pair else {
            return None;
        };
        let first = if self.is_unsuffixed(a, scope) { b } else { a };
        self.known_type(first, scope)
    }
}
