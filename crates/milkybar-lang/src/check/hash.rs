use super::{Checker, ExprFlow};
use crate::ast::Expr;
use crate::constant::Size;
use crate::preview::{Curve, counter};
use crate::span::{Diagnostic, Span};
use crate::types::Type;
use crate::{codes, ir};

const DIGEST_LEN: u64 = 32;

impl<N: Size> Checker<'_, N> {
    pub(super) fn digest_type(&mut self, curve: Option<Curve>, span: Span) -> Option<Type<N>> {
        match curve {
            Some(curve) => (self.field_ids.get(&curve.item("Scalar"))).map(|&id| Type::Field(id)),
            None => self.fixed_bytes(DIGEST_LEN.into(), span).map(Type::Struct),
        }
    }

    fn is_hashable(&self, ty: &Type<N>, span: Span) -> bool {
        self.is_encoded(ty, span)
            || matches!(ty, Type::Struct(id) if self.structs[*id].name == counter::TYPE)
    }

    pub(super) fn check_hash(
        &mut self,
        args: &[Expr],
        flow: ExprFlow<'_, N>,
    ) -> Option<Vec<ir::Expr<N>>> {
        let (tag, operands) = args.split_first()?;
        let ExprFlow { scope, edges } = flow;
        let mut checked = vec![self.check_expr(tag, Some(Type::Bytes), scope, edges)?];
        for operand in operands {
            let operand = self.check_encoded(operand, ExprFlow { scope, edges })?;
            let ty = ir::expr_type(&operand);
            if !self.is_hashable(&ty, operand.span()) {
                let message = format!("a value of type `{}` cannot be hashed", self.type_str(&ty));
                let error = Diagnostic::error(codes::HASH_ARGS, message, operand.span());
                self.errors.push(error.with_help(
                    "a hash takes the `Scalar` and `Point` of a `group` line, `Bytes<N>`, `Counter` and the types of a declared primitive",
                ));
                return None;
            }
            checked.push(operand);
        }
        Some(checked)
    }
}
