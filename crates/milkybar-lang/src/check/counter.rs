use super::{Checker, ExprFlow, Scope, binop_str};
use crate::ast::{BinOp, Expr, Place};
use crate::constant::Size;
use crate::integer::Integer;
use crate::ir;
use crate::preview::counter;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};
use crate::{CONTENT, VALUE, codes};

pub(super) const LEN: u64 = 8;
const OPERATORS: &str =
    "a `Counter` has `c + 1`, and `==`, `!=`, `<`, `<=`, `>` and `>=` with another `Counter`";

impl<N: Size> Checker<'_, N> {
    pub(super) fn find_counter(&mut self) {
        self.counter = self.struct_ids.get(counter::TYPE).copied();
    }

    /// Whether code at `span` uses the fields of a `Counter`, which only its module can.
    pub(super) fn opens_counter(&self, ty: &Type<N>, span: Span) -> bool {
        let home = self.counter.and_then(|id| self.struct_declaration(id));
        self.is_counter(ty)
            && !self.trusted
            && home.is_none_or(|def| self.module_of(def.span) != self.module_of(span))
    }

    pub(super) fn is_counter(&self, ty: &Type<N>) -> bool {
        matches!(ty, Type::Struct(id) if self.counter == Some(*id))
    }

    pub(super) fn denotes_counter(&mut self, e: &Expr, scope: &Scope<N>) -> bool {
        self.counter.is_some()
            && self
                .known_type(e, scope)
                .is_some_and(|ty| self.is_counter(&ty))
    }

    pub(super) fn counter_literal(&mut self, value: &Integer, span: Span) -> Option<ir::Expr<N>> {
        let value = self.int_literal(&Type::U(Bits::B64), value, span)?;
        Some(ir::Expr::StructLit {
            name: counter::TYPE.into(),
            id: self.counter?,
            fields: vec![(0, VALUE.into(), value)],
            span,
        })
    }

    pub(super) fn counter_operator(
        &mut self,
        op: BinOp,
        (lhs, rhs): (&Expr, &Expr),
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let ty = Type::Struct(self.counter?);
        let is_one = matches!(rhs, Expr::Int { value, ty: None, .. } if *value == Integer::from(1));
        if op == BinOp::Add && is_one && self.denotes_counter(lhs, flow.scope) {
            if flow.scope.global {
                let message = "`c + 1` is not supported in a check over all roles";
                let error = Diagnostic::error(codes::UNSUPPORTED, message, span);
                (self.errors).push(error.with_help("compute it in a role block"));
                return None;
            }
            let operand = self.check_expr(lhs, Some(ty.clone()), flow.scope, flow.edges)?;
            flow.edges.push(counter::NEXT.into());
            return Some(ir::Expr::Call {
                name: counter::NEXT.into(),
                args: vec![operand],
                ret: ty,
                span,
            });
        }
        if !op.is_comparison() {
            let message = format!("`{}` cannot compute with this `Counter`", binop_str(op));
            let error = Diagnostic::error(codes::COUNTER_OP, message, span);
            self.errors.push(error.with_help(OPERATORS));
            return None;
        }
        let mut operand = |e: &Expr| {
            let checked = self.check_expr(e, Some(ty.clone()), flow.scope, flow.edges)?;
            Some(Box::new(ir::Expr::Field {
                span: checked.span(),
                base: Box::new(checked),
                field: 0,
                field_name: VALUE.into(),
                ty: Type::U(Bits::B64),
            }))
        };
        let (lhs, rhs) = (operand(lhs)?, operand(rhs)?);
        Some(ir::Expr::Binary {
            op,
            lhs,
            rhs,
            ty: Type::Bool,
            bound: ir::Bound::UNKNOWN,
            span,
        })
    }

    pub(super) fn check_be_bytes(
        &mut self,
        args: &[Expr],
        span: Span,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let [arg] = args else {
            self.check_arity(counter::BYTES, 1, args.len(), span)?;
            return None;
        };
        let counted = self.check_expr(arg, None, flow.scope, flow.edges)?;
        let found = ir::expr_type(&counted);
        if !self.is_counter(&found) {
            let found = self.type_str(&found);
            let message = format!("`{}` takes a `Counter`, found `{found}`", counter::BYTES);
            (self.errors).push(Diagnostic::error(codes::COUNTER_OP, message, arg.span()));
            return None;
        }
        flow.edges.push(counter::TO_BYTES.into());
        let id = self.fixed_bytes(LEN.into(), span)?;
        let content = ir::Expr::Call {
            name: counter::TO_BYTES.into(),
            args: vec![counted],
            ret: Type::bytes(LEN),
            span,
        };
        Some(ir::Expr::StructLit {
            name: self.structs[id].name.clone(),
            id,
            fields: vec![(0, CONTENT.into(), content)],
            span,
        })
    }

    pub(super) fn check_update(
        &mut self,
        set: bool,
        place: &Place,
        scope: &Scope<N>,
    ) -> Option<()> {
        let (name, at) = place.root();
        let persistent = scope.is_persistent(name);
        if set == persistent || scope.failed.contains(name) {
            return Some(());
        }
        let error = |message, help| Diagnostic::error(codes::BAD_SET, message, at).with_help(help);
        self.errors.push(if set {
            error(
                format!("`{name}` is no persistent field of this role"),
                "`state public name = value;` in the role declares one, and a `let mut` binding \
                 changes with `name = value;`"
                    .to_string(),
            )
        } else {
            error(
                format!("`{name}` is a persistent field"),
                format!("write `set {name} = ..;`"),
            )
        });
        None
    }
}
