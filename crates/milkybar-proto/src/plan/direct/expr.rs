use milkybar_lang::ast::{Arm, BinOp, Expr, Type, UnOp};
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{Builtin, FieldFn};
use milkybar_lang::preview::{Operation, Primitive, group, text_operand};
use milkybar_lang::{Bits, Diagnostic, HASH, HASH_SCALAR, IntType, Span, ir};

use super::stmt::Lowering;
use super::{At, invalid, nested, sized};

const PRODUCT: &str = "the product of a generator with a scalar is public";
const INVERSE: &str = "`inv` shows only whether its operand is zero";
const OPERATION: &str = "this operation of a declared primitive releases its result";
const VERIFIED: &str = "the time to check a signature depends on what was signed";
const NO_LOWERING: &str = "this expression has no lowering";

pub(super) fn on_state(
    e: &ir::Expr,
    lowering: &Lowering,
    locals: &[&str],
) -> Result<Expr, Diagnostic> {
    OnState { lowering, locals }.expr(e)
}

/// Reads every name from the state of the role, except for `locals`.
#[derive(Clone, Copy)]
struct OnState<'a> {
    lowering: &'a Lowering<'a>,
    locals: &'a [&'a str],
}

impl OnState<'_> {
    /// Each level of a value needs the stack of this function and of those that it calls. A debug
    /// build reserves room for every value that a function names, so this one names few.
    fn expr(self, e: &ir::Expr) -> Result<Expr, Diagnostic> {
        let released = self.lowering.flow.released.contains(&e.span());
        match e {
            ir::Expr::Call {
                name, args, span, ..
            } if released => self.product(name, args, *span),
            ir::Expr::Call {
                name, args, span, ..
            } => self.call(name.to_string(), args, *span),
            ir::Expr::Builtin {
                builtin,
                args,
                ty,
                span,
            } => self.built_in(builtin, args, ty, *span, released),
            ir::Expr::Cast {
                value, ty, span, ..
            } => self.cast(value, ty, *span),
            ir::Expr::Unary {
                op, operand, span, ..
            } => self.unary(*op, operand, *span),
            ir::Expr::Binary {
                op, lhs, rhs, span, ..
            } => self.binary(*op, lhs, rhs, *span),
            ir::Expr::Field {
                base,
                field_name,
                span,
                ..
            } => self.field(base, field_name, *span),
            ir::Expr::Index {
                base, index, span, ..
            } => self.index(base, index, *span),
            ir::Expr::Slice {
                target,
                lo,
                hi,
                span,
            } => self.slice(target, lo, hi, *span),
            ir::Expr::Len { target, span } => self.len(target, *span),
            ir::Expr::ArrayLit { elements, span, .. } => self.array(elements, *span),
            ir::Expr::ArrayRepeat {
                element,
                count,
                span,
                ..
            } => self.repeat(element, *count, *span),
            ir::Expr::StructLit {
                name, fields, span, ..
            } => self.structure(name, fields, *span),
            ir::Expr::Match {
                subject,
                arms,
                span,
                ..
            } => self.matched(subject, arms, *span),
            ir::Expr::Declassify {
                value,
                reason,
                span,
            } => self.declassified(value, reason, *span),
            leaf => self.leaf(leaf),
        }
    }

    fn all(self, values: &[ir::Expr]) -> Result<Vec<Expr>, Diagnostic> {
        values.iter().map(|value| self.expr(value)).collect()
    }

    fn boxed(self, e: &ir::Expr) -> Result<Box<Expr>, Diagnostic> {
        self.expr(e).map(Box::new)
    }

    /// A value without parts.
    fn leaf(self, e: &ir::Expr) -> Result<Expr, Diagnostic> {
        let program = self.lowering.types.program;
        Ok(match e {
            ir::Expr::Int {
                value,
                ty: ir::Type::Field(id),
                span,
            } if group::member(&program.fields[*id].name).is_some() => At(*span).call(
                format!("{}::reduce", program.fields[*id].name),
                literal((*value).into(), Some(IntType::unsigned(Bits::B256)), *span),
            ),
            ir::Expr::Int { value, ty, span } => {
                let int = ty.int();
                let value = int.map_or_else(|| (*value).into(), |int| int.value(*value));
                literal(value, int, *span)
            }
            ir::Expr::Wide { value, span, .. } => literal(value.clone(), None, *span),
            ir::Expr::Bytes { value, span } => Expr::Bytes {
                value: value.clone(),
                span: *span,
            },
            ir::Expr::Bool { value, span } => Expr::Bool {
                value: *value,
                span: *span,
            },
            ir::Expr::Local { name, span, .. } if self.locals.contains(&name.as_str()) => {
                Expr::Local {
                    name: nested(name),
                    span: *span,
                }
            }
            ir::Expr::Local { name, span, .. } => At(*span).var(name),
            ir::Expr::Const { name, span, .. } => Expr::Local {
                name: name.clone(),
                span: *span,
            },
            other => return invalid(NO_LOWERING, other.span()),
        })
    }

    fn call(self, name: String, args: &[ir::Expr], span: Span) -> Result<Expr, Diagnostic> {
        Ok(Expr::Call {
            name,
            type_args: Vec::new(),
            args: self.all(args)?,
            span,
        })
    }

    fn product(self, name: &str, args: &[ir::Expr], span: Span) -> Result<Expr, Diagnostic> {
        let product = self.call(name.to_string(), args, span)?;
        Ok(At(span).declassify(product, PRODUCT))
    }

    fn built_in(
        self,
        builtin: &Builtin,
        args: &[ir::Expr],
        ty: &ir::Type,
        span: Span,
        released: bool,
    ) -> Result<Expr, Diagnostic> {
        let program = self.lowering.types.program;
        let name = match builtin {
            Builtin::Field(id, FieldFn::Inv) if released => {
                return self.inverse(&program.fields[*id].name, builtin, args, span);
            }
            Builtin::Field(id, function) if function.is_associated() => {
                format!("{}::{}", program.fields[*id].name, function.name())
            }
            Builtin::Field(_, function) => function.name().into(),
            Builtin::Select | Builtin::Int(_) | Builtin::Join => builtin.name().into(),
            Builtin::Hash => {
                let scalar = match ty {
                    ir::Type::Field(id) => group::split_item(&program.fields[*id].name),
                    _ => None,
                };
                scalar.map_or_else(|| HASH.into(), |(curve, _)| curve.item(HASH_SCALAR))
            }
            Builtin::Primitive(primitive) => {
                return self.primitive(*primitive, args, span, released);
            }
            Builtin::Slice => {
                let [target, lo, hi] = args else {
                    return invalid("a slice has two bounds", span);
                };
                return self.slice(target, lo, hi, span);
            }
            _ => return invalid(NO_LOWERING, span),
        };
        self.call(name, args, span)
    }

    fn inverse(
        self,
        field: &str,
        builtin: &Builtin,
        args: &[ir::Expr],
        span: Span,
    ) -> Result<Expr, Diagnostic> {
        let Some((curve, _)) = group::split_item(field) else {
            return invalid("only the inverse of a `Scalar` is released", span);
        };
        let at = At(span);
        let operand = at.declassify(self.expr(&args[0])?, INVERSE);
        Ok(at.call(
            curve.item("conceal"),
            at.call(builtin.name().into(), operand),
        ))
    }

    fn primitive(
        self,
        primitive: Primitive,
        args: &[ir::Expr],
        span: Span,
        released: bool,
    ) -> Result<Expr, Diagnostic> {
        let (flow, structs) = (self.lowering.flow, &self.lowering.types.program.structs);
        let verifies = primitive.operation == Operation::Verify;
        let verified = |e: &ir::Expr| verifies && flow.verified.contains(&e.span());
        let operand = |e: &ir::Expr| match e {
            ir::Expr::Bytes { value, span } => Ok(text_operand(value.clone(), *span)),
            e if verified(e) => Ok(At(e.span()).declassify(self.expr(e)?, VERIFIED)),
            e => self.expr(e),
        };
        let result = Expr::Call {
            name: primitive.linked_name(structs),
            type_args: Vec::new(),
            args: args.iter().map(operand).collect::<Result<_, _>>()?,
            span,
        };
        Ok(if released {
            At(span).declassify(result, OPERATION)
        } else if flow.public_operations.contains(&span) {
            let name = primitive.written_name(structs);
            let reason = format!("every operand of `{name}` is public, so its result is (E3)");
            At(span).declassify(result, &reason)
        } else {
            result
        })
    }

    fn cast(self, value: &ir::Expr, ty: &ir::Type, span: Span) -> Result<Expr, Diagnostic> {
        let to: Type = match ty {
            ir::Type::Wide(int) => sized(*int),
            ir::Type::U(bits) => IntType::unsigned(*bits).into(),
            ir::Type::I(bits) => IntType::signed(*bits).into(),
            _ => return invalid(NO_LOWERING, span),
        };
        Ok(At(span).cast(self.expr(value)?, to))
    }

    fn unary(self, op: UnOp, operand: &ir::Expr, span: Span) -> Result<Expr, Diagnostic> {
        Ok(Expr::Unary {
            op,
            operand: self.boxed(operand)?,
            span,
        })
    }

    fn binary(
        self,
        op: BinOp,
        lhs: &ir::Expr,
        rhs: &ir::Expr,
        span: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::Binary {
            op,
            lhs: self.boxed(lhs)?,
            rhs: self.boxed(rhs)?,
            span,
        })
    }

    fn field(self, base: &ir::Expr, field: &str, span: Span) -> Result<Expr, Diagnostic> {
        Ok(Expr::Field {
            base: self.boxed(base)?,
            field: field.to_string(),
            span,
        })
    }

    fn index(self, base: &ir::Expr, index: &ir::Expr, span: Span) -> Result<Expr, Diagnostic> {
        Ok(Expr::Index {
            base: self.boxed(base)?,
            index: self.boxed(index)?,
            span,
        })
    }

    fn slice(
        self,
        target: &ir::Expr,
        lo: &ir::Expr,
        hi: &ir::Expr,
        span: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::Slice {
            target: self.boxed(target)?,
            lo: self.boxed(lo)?,
            hi: self.boxed(hi)?,
            span,
        })
    }

    fn len(self, target: &ir::Expr, span: Span) -> Result<Expr, Diagnostic> {
        Ok(Expr::Len {
            target: self.boxed(target)?,
            span,
        })
    }

    fn array(self, elements: &[ir::Expr], span: Span) -> Result<Expr, Diagnostic> {
        Ok(Expr::ArrayLit {
            elements: self.all(elements)?,
            span,
        })
    }

    fn repeat(self, element: &ir::Expr, count: u64, span: Span) -> Result<Expr, Diagnostic> {
        Ok(Expr::ArrayRepeat {
            element: self.boxed(element)?,
            count: count.into(),
            span,
        })
    }

    fn structure(
        self,
        name: &str,
        fields: &[(usize, String, ir::Expr)],
        span: Span,
    ) -> Result<Expr, Diagnostic> {
        Ok(Expr::StructLit {
            name: name.to_string(),
            fields: (fields.iter())
                .map(|(_, field, value)| Ok((field.clone(), self.expr(value)?)))
                .collect::<Result<_, _>>()?,
            span,
        })
    }

    fn matched(self, subject: &ir::Expr, arms: &[ir::Arm], span: Span) -> Result<Expr, Diagnostic> {
        let ir::Type::Struct(id) = ir::expr_type(subject) else {
            return invalid("a `match` is over no `enum`", span);
        };
        let def = &self.lowering.types.program.structs[id];
        Ok(Expr::Match {
            subject: self.boxed(subject)?,
            arms: (arms.iter())
                .map(|arm| self.arm(def, arm))
                .collect::<Result<_, _>>()?,
            span,
        })
    }

    fn arm(self, def: &ir::StructDef, arm: &ir::Arm) -> Result<Arm, Diagnostic> {
        let names = arm.bindings.iter().map(|(name, _)| name.as_str());
        let visible: Vec<_> = self.locals.iter().copied().chain(names.clone()).collect();
        let bindings: Vec<_> = names.map(|name| (nested(name), arm.span)).collect();
        Ok(Arm {
            ty: def.name.clone(),
            variant: def.variants[arm.variant].name.clone(),
            bindings: (!bindings.is_empty()).then_some(bindings),
            value: on_state(&arm.value, self.lowering, &visible)?,
            span: arm.span,
        })
    }

    fn declassified(self, value: &ir::Expr, reason: &str, span: Span) -> Result<Expr, Diagnostic> {
        Ok(At(span).declassify(self.expr(value)?, reason))
    }
}

fn literal(value: Integer, int: Option<IntType>, span: Span) -> Expr {
    let negative = value.is_negative();
    let magnitude = Expr::Int {
        value: if negative { -value } else { value },
        ty: int,
        span,
    };
    if !negative {
        return magnitude;
    }
    Expr::Unary {
        op: UnOp::Neg,
        operand: Box::new(magnitude),
        span,
    }
}
