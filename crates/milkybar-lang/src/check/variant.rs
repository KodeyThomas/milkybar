use std::sync::Arc;

use super::wide::wide_value;
use super::{Checker, LocalInfo, Scope, known_width};
use crate::ast;
use crate::codes;
use crate::constant::Size;
use crate::int::IntType;
use crate::integer::Integer;
use crate::ir::{self, ConstValue};
use crate::preview::Site;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type, Variant};
use crate::u256::U256;
use crate::wide::Wide;

pub(crate) const EMPTY: &str = "empty";

/// The most parts, counting each array element type once, that the payloads of an enum may have.
pub(super) const MAX_PARTS: usize = 1 << 12;

fn tag<N>(variant: usize, span: Span) -> ir::Expr<N> {
    ir::Expr::Int {
        value: U256::from_u64(variant as u64),
        ty: Type::U(Bits::B32),
        span,
    }
}

impl<'a, N: Size> Checker<'a, N> {
    fn declared_at(&self, id: usize) -> Option<Span> {
        let span = self.struct_declaration(id)?.span;
        (span.start < span.end).then_some(span)
    }

    fn unknown_variant(&mut self, name: &str, variant: &str, at: Option<Span>, span: Span) {
        let error = Diagnostic::error(
            codes::UNKNOWN_NAME,
            format!("enum `{name}` has no variant `{variant}`"),
            span,
        );
        self.errors.push(match at {
            Some(at) => error.with_note(format!("`{name}` is defined here"), Some(at)),
            None => error,
        });
    }

    /// The enum that a variant with these arguments belongs to, once its parameters are known.
    pub(super) fn variant_type(
        &mut self,
        ty: &str,
        variant: &str,
        args: &[ast::Expr],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<usize> {
        if let Some(&decl) = self.generic_structs.get(ty) {
            let def = &self.ast.structs[decl];
            if def.is_vector() {
                return if self.has_type_cycle {
                    None
                } else if let Some(id) = self.expected_instance(decl, expected) {
                    Some(id)
                } else {
                    self.inferred_struct(decl, &[], scope, span)
                };
            }
            let Some(found) = def.variants.iter().find(|v| v.name == variant) else {
                let at = (def.span.start < def.span.end).then_some(def.span);
                self.unknown_variant(ty, variant, at, span);
                return None;
            };
            if self.has_type_cycle {
                return None;
            }
            if let Some(id) = self.expected_instance(decl, expected) {
                return Some(id);
            }
            let values: Vec<_> = found.fields.clone().zip(args).collect();
            return self.or_operand_error(args, scope, |this| {
                this.inferred_struct(decl, &values, scope, span)
            });
        }
        let id = self
            .named_struct(ty, span)
            .filter(|_| !self.has_type_cycle)?;
        let def = &self.structs[id];
        if def.vector().is_some() || def.variants.iter().any(|v| v.name == variant) {
            return Some(id);
        }
        self.unknown_variant(ty, variant, self.declared_at(id), span);
        None
    }

    fn check_payload(
        &mut self,
        id: usize,
        variant: usize,
        found: Option<usize>,
        span: Span,
    ) -> Option<()> {
        let def = &self.structs[id];
        let Variant { name, fields } = &def.variants[variant];
        let wanted = (!fields.is_empty()).then_some(fields.len());
        if found == wanted {
            return Some(());
        }
        let message = match wanted {
            Some(wanted) => format!(
                "`{}::{name}` has {wanted} payload value(s), found {}",
                def.name,
                found.unwrap_or(0)
            ),
            None => format!(
                "`{}::{name}` has no payload and takes no parentheses",
                def.name
            ),
        };
        let mut error = Diagnostic::error(codes::ARITY, message, span);
        if let Some(at) = self.declared_at(id) {
            error = error.with_note("defined here", Some(at));
        }
        self.errors.push(error);
        None
    }

    fn check_empty(&mut self, id: usize, args: Option<&[ast::Expr]>, span: Span) -> Option<()> {
        if args.is_some_and(<[_]>::is_empty) {
            return Some(());
        }
        let message = format!(
            "`{EMPTY}` of `{}` is a function without arguments",
            self.structs[id].name
        );
        let error = Diagnostic::error(codes::ARITY, message, span);
        self.errors
            .push(error.with_help(format!("write `{EMPTY}()`")));
        None
    }

    fn variant_index(&self, id: usize, variant: &str) -> Option<usize> {
        self.structs[id]
            .variants
            .iter()
            .position(|v| v.name == variant)
    }

    pub(super) fn check_variant(
        &mut self,
        e: &ast::Expr,
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let ast::Expr::Variant {
            ty,
            variant,
            args,
            span,
        } = e
        else {
            unreachable!("callers match a variant")
        };
        let values = args.as_deref().unwrap_or_default();
        let id = self.variant_type(ty, variant, values, expected, scope, *span)?;
        if self.structs[id].vector().is_some() {
            self.check_empty(id, args.as_deref(), *span)?;
            let empty = self.zero(&Type::Struct(id), *span, &mut { MAX_PARTS });
            return empty.or_else(|| self.too_many_parts(id, *span));
        }
        let at = self.variant_index(id, variant)?;
        self.check_payload(id, at, args.as_ref().map(Vec::len), *span)?;
        let mut checked = Vec::with_capacity(values.len());
        for (field, value) in self.structs[id].variants[at].fields.clone().zip(values) {
            let ty = self.structs[id].fields[field].1.clone();
            checked.push(self.check_expr(value, Some(ty), scope, edges)?);
        }
        self.variant_value(id, at, checked, *span)
    }

    pub(super) fn variant_value(
        &mut self,
        id: usize,
        variant: usize,
        payload: Vec<ir::Expr<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        let def = &self.structs[id];
        let held = &def.variants[variant].fields;
        let mut payload = payload.into_iter();
        let mut parts = MAX_PARTS;
        let fields = (def.fields.iter().enumerate())
            .map(|(at, (name, ty))| {
                let value = match at {
                    0 => tag(variant, span),
                    _ if held.contains(&at) => payload.next()?,
                    _ => self.zero(ty, span, &mut parts)?,
                };
                Some((at, name.clone(), value))
            })
            .collect::<Option<_>>();
        let Some(fields) = fields else {
            return self.too_many_parts(id, span);
        };
        Some(ir::Expr::StructLit {
            name: self.structs[id].name.clone(),
            id,
            fields,
            span,
        })
    }

    pub(super) fn too_many_parts<T>(&mut self, id: usize, span: Span) -> Option<T> {
        self.errors.push(Diagnostic::error(
            codes::LIMIT,
            format!(
                "`{}` has more than {MAX_PARTS} parts, the most a value can have here",
                self.structs[id].name
            ),
            span,
        ));
        None
    }

    pub(super) fn zero(&self, ty: &Type<N>, span: Span, parts: &mut usize) -> Option<ir::Expr<N>> {
        *parts = parts.checked_sub(1)?;
        let is_wide = match ty {
            Type::Wide(_) => true,
            Type::Field(id) => self.fields[*id].is_wide(),
            _ => false,
        };
        Some(match ty {
            _ if is_wide => ir::Expr::Wide {
                value: Integer::ZERO,
                ty: ty.clone(),
                span,
            },
            Type::U(_) | Type::I(_) | Type::Wide(_) | Type::Field(_) => ir::Expr::Int {
                value: U256::ZERO,
                ty: ty.clone(),
                span,
            },
            Type::Bool => ir::Expr::Bool { value: false, span },
            Type::Bytes => ir::Expr::Bytes {
                value: Vec::new(),
                span,
            },
            Type::Unit | Type::Param(_) => ir::Expr::Unit { span },
            Type::Array(elem, count) => ir::Expr::ArrayRepeat {
                element: Box::new(self.zero(elem, span, parts)?),
                count: count.clone(),
                elem_ty: (**elem).clone(),
                span,
            },
            Type::Struct(id) => {
                let def = &self.structs[*id];
                ir::Expr::StructLit {
                    name: def.name.clone(),
                    id: *id,
                    fields: (def.fields.iter().enumerate())
                        .map(|(at, (name, ty))| {
                            Some((at, name.clone(), self.zero(ty, span, parts)?))
                        })
                        .collect::<Option<_>>()?,
                    span,
                }
            }
        })
    }

    pub(super) fn eval_const_variant(
        &mut self,
        e: &ast::Expr,
        expected: Option<&Type<N>>,
    ) -> Option<ConstValue> {
        let ast::Expr::Variant {
            ty,
            variant,
            args,
            span,
        } = e
        else {
            unreachable!("callers match a variant")
        };
        let values = args.as_deref().unwrap_or_default();
        let id = self.variant_type(ty, variant, values, expected, &Scope::new(), *span)?;
        if self.structs[id].vector().is_some() {
            self.check_empty(id, args.as_deref(), *span)?;
            let ty = Type::Struct(id);
            let Some(words) = self.zero_words(&ty, &mut { MAX_PARTS }) else {
                return self.too_many_parts(id, *span);
            };
            self.charge_const_size(words, *span)?;
            return self.const_zero(&ty);
        }
        let at = self.variant_index(id, variant)?;
        self.check_payload(id, at, args.as_ref().map(Vec::len), *span)?;
        let held = self.structs[id].variants[at].fields.clone();
        let mut values = values.iter();
        let mut parts = MAX_PARTS;
        let mut items = Vec::with_capacity(self.structs[id].fields.len());
        for field in 0..self.structs[id].fields.len() {
            let ty = self.structs[id].fields[field].1.clone();
            items.push(if field == 0 {
                ConstValue::Int(U256::from_u64(at as u64), IntType::unsigned(Bits::B32))
            } else if held.contains(&field) {
                self.eval_const(values.next()?, Some(&ty))?
            } else {
                let Some(words) = self.zero_words(&ty, &mut parts) else {
                    return self.too_many_parts(id, *span);
                };
                self.charge_const_size(words, *span)?;
                self.const_zero(&ty)?
            });
        }
        self.charge_const_size(1, *span)?;
        Some(ConstValue::Struct(id, items))
    }

    fn zero_words(&self, ty: &Type<N>, parts: &mut usize) -> Option<u64> {
        *parts = parts.checked_sub(1)?;
        Some(match ty {
            Type::Array(elem, len) => {
                let elem = self.zero_words(elem, parts)?;
                len.known()
                    .map_or(0, |len| len.saturating_mul(elem))
                    .saturating_add(1)
            }
            Type::Struct(id) => (self.structs[*id].fields.iter())
                .try_fold(1u64, |sum, (_, ty)| {
                    Some(sum.saturating_add(self.zero_words(ty, parts)?))
                })?,
            Type::Wide(int) => known_width(int).map_or(0, |int| int.words()),
            Type::Field(id) => self.fields[*id].words(),
            _ => 1,
        })
    }

    fn const_zero(&self, ty: &Type<N>) -> Option<ConstValue> {
        Some(match ty {
            Type::U(bits) => ConstValue::Int(U256::ZERO, IntType::unsigned(*bits)),
            Type::I(bits) => ConstValue::Int(U256::ZERO, IntType::signed(*bits)),
            Type::Wide(int) => wide_value(Integer::ZERO, known_width(int)?),
            Type::Field(id) => match self.fields[*id].words() {
                1 => ConstValue::Field(U256::ZERO, *id),
                words => {
                    let value = Integer::ZERO;
                    ConstValue::WideField(Wide { value, words }, *id)
                }
            },
            Type::Bool => ConstValue::Bool(false),
            Type::Bytes => ConstValue::Bytes(Vec::new()),
            Type::Unit | Type::Param(_) => ConstValue::Unit,
            Type::Array(elem, len) => {
                let len = usize::try_from(len.known()?).ok()?;
                ConstValue::Array(vec![self.const_zero(elem)?; len])
            }
            Type::Struct(id) => ConstValue::Struct(
                *id,
                (self.structs[*id].fields.iter())
                    .map(|(_, ty)| self.const_zero(ty))
                    .collect::<Option<_>>()?,
            ),
        })
    }

    fn enum_declared_at(&self, name: &str) -> Option<Span> {
        if let Some(&decl) = self.generic_structs.get(name) {
            let span = self.ast.structs[decl].span;
            return (span.start < span.end).then_some(span);
        }
        self.declared_at(*self.struct_ids.get(name)?)
    }

    fn names_enum(&mut self, ty: &str, id: usize, span: Span) -> bool {
        if let Some(&decl) = self.generic_structs.get(ty) {
            self.is_instance_of(id, decl)
        } else {
            self.named_struct(ty, span) == Some(id)
        }
    }

    pub(super) fn check_match(
        &mut self,
        subject: &ast::Expr,
        arms: &[ast::Arm],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        let subject = self.check_expr(subject, None, scope, edges)?;
        let ty = ir::expr_type(&subject);
        let id = match ty {
            Type::Struct(id) if self.structs[id].is_enum() => id,
            _ => {
                self.errors.push(Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    format!("`match` needs an enum, found `{}`", self.type_str(&ty)),
                    subject.span(),
                ));
                return None;
            }
        };
        let covered = self.check_patterns(id, arms, span)?;
        let mut scope = scope.clone();
        let mut result = expected
            .cloned()
            .or_else(|| self.quietly(|this| this.arm_type(id, arms, &mut scope)));
        let mut checked = Vec::with_capacity(arms.len());
        for (arm, variant) in arms.iter().zip(covered) {
            scope.push();
            let bindings = self.bind_payload(id, variant, arm, &mut scope);
            let value = self.check_expr(&arm.value, result.clone(), &scope, edges);
            scope.pop();
            let value = value?;
            let ty = ir::expr_type(&value);
            if ty.is_unit() {
                self.errors.push(Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    "an arm of a `match` needs a value, found `()`",
                    arm.value.span(),
                ));
                return None;
            }
            result.get_or_insert(ty);
            checked.push(ir::Arm {
                variant,
                bindings,
                value,
                span: arm.span,
            });
        }
        Some(ir::Expr::Match {
            subject: Box::new(subject),
            arms: checked,
            ty: result?,
            span,
        })
    }

    /// The type of the first arm that has one without its context.
    fn arm_type(&mut self, id: usize, arms: &[ast::Arm], scope: &mut Scope<N>) -> Option<Type<N>> {
        arms.iter().find_map(|arm| {
            let variant = self.variant_index(id, &arm.variant)?;
            scope.push();
            self.bind_payload(id, variant, arm, scope);
            let ty = self.known_type(&arm.value, scope);
            scope.pop();
            ty
        })
    }

    pub(super) fn match_type_of(
        &mut self,
        subject: &ast::Expr,
        arms: &[ast::Arm],
        scope: &Scope<N>,
    ) -> Option<Type<N>> {
        let Type::Struct(id) = self.known_type(subject, scope)? else {
            return None;
        };
        self.arm_type(id, arms, &mut scope.clone())
    }

    fn bind_payload(
        &mut self,
        id: usize,
        variant: usize,
        arm: &ast::Arm,
        scope: &mut Scope<N>,
    ) -> Vec<(String, Type<N>)> {
        let fields = self.structs[id].variants[variant].fields.clone();
        let mut bindings = Vec::with_capacity(fields.len());
        for (field, (name, at)) in fields.zip(arm.bindings.iter().flatten()) {
            let ty = self.structs[id].fields[field].1.clone();
            self.record_type(Site::name(*at), name, &ty);
            let info = LocalInfo {
                ty: ty.clone(),
                mutable: false,
                span: *at,
            };
            if !scope.declare(name, info) {
                self.errors.push(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("`{name}` is already defined in this pattern"),
                    *at,
                ));
            }
            bindings.push((name.clone(), ty));
        }
        bindings
    }

    /// The variant of each arm, if every variant has exactly one.
    fn check_patterns(&mut self, id: usize, arms: &[ast::Arm], span: Span) -> Option<Vec<usize>> {
        let errors = self.errors.len();
        let mut seen: Vec<Option<Span>> = vec![None; self.structs[id].variants.len()];
        let mut covered = Vec::with_capacity(arms.len());
        for arm in arms {
            if !self.names_enum(&arm.ty, id, arm.span) {
                let error = Diagnostic::error(
                    codes::TYPE_MISMATCH,
                    format!(
                        "expected a variant of `{}`, found `{}::{}`",
                        self.structs[id].name, arm.ty, arm.variant
                    ),
                    arm.span,
                );
                let error = self.with_declarations(error, &[&Type::Struct(id)]);
                let found = self.enum_declared_at(&arm.ty);
                self.errors.push(match found {
                    Some(at) => error.with_note(format!("`{}` is declared here", arm.ty), Some(at)),
                    None => error,
                });
                continue;
            }
            let Some(variant) = self.variant_index(id, &arm.variant) else {
                let name = self.structs[id].name.clone();
                self.unknown_variant(&name, &arm.variant, self.declared_at(id), arm.span);
                continue;
            };
            if let Some(first) = seen[variant].replace(arm.span) {
                self.errors.push(
                    Diagnostic::error(
                        codes::DUPLICATE,
                        format!("variant `{}` has more than one arm", arm.variant),
                        arm.span,
                    )
                    .with_note("the first is here", Some(first)),
                );
                continue;
            }
            self.check_payload(id, variant, arm.bindings.as_ref().map(Vec::len), arm.span);
            covered.push(variant);
        }
        let def = &self.structs[id];
        let missing: Vec<_> = (def.variants.iter().zip(&seen))
            .filter(|(_, arm)| arm.is_none())
            .map(|(variant, _)| format!("`{}::{}`", def.name, variant.name))
            .collect();
        if self.errors.len() == errors && !missing.is_empty() {
            let error = Diagnostic::error(
                codes::NON_EXHAUSTIVE,
                format!("non-exhaustive `match`: no arm for {}", missing.join(", ")),
                span,
            );
            let at = self.declared_at(id);
            self.errors.push(match at {
                Some(at) => error.with_note(format!("`{}` is defined here", def.name), Some(at)),
                None => error,
            });
        }
        (self.errors.len() == errors).then_some(covered)
    }
}
