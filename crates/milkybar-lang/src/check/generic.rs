use std::fmt::Display;
use std::sync::Arc;

use super::length::{Item, Order, names_in_arg};
use super::operator::Purpose;
use super::shape::Shape;
use super::traits::Definition;
use super::{Checker, Scope, Signature, is_untyped_int_literal, literal};
use crate::ast::{
    self, ConstKind, Expr, FuncDef, GenericParam, Generics, Length, ParamKind, StructDef, TypeArg,
};
use crate::codes;
use crate::constant::{NormalForm, Size};
use crate::integer::Integer;
use crate::ir;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};

const MAX_INSTANCES: usize = 4096;
pub(super) const MAX_NESTING: usize = 64;
const MAX_TYPE_LEN: usize = 1 << 14;

#[derive(Debug, Clone)]
pub(crate) struct NamedInstance {
    name: String,
    item: String,
    args: Vec<NamedArgument>,
}

#[derive(Debug, Clone)]
enum NamedArgument {
    Type(ast::Type),
    Const(Integer),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Argument<N> {
    Type(Type<N>),
    Const(NormalForm),
}

#[derive(Debug, Clone)]
pub(super) struct Binding<'a, N> {
    pub param: &'a GenericParam,
    pub value: Argument<N>,
}

#[derive(Clone)]
pub(super) struct Instance<'a, N> {
    def: &'a FuncDef,
    bound: Vec<Binding<'a, N>>,
    name: String,
    site: Span,
    caller: Option<usize>,
}

impl<N> Binding<'_, N> {
    pub(super) fn form(&self) -> Option<NormalForm> {
        match &self.value {
            Argument::Const(form) => Some(form.clone()),
            Argument::Type(_) => None,
        }
    }
}

pub(super) struct StructInstance<N> {
    decl: usize,
    args: Vec<Argument<N>>,
    depth: usize,
}

pub(super) type Found<N> = Vec<Option<Argument<N>>>;
type Arguments<N> = Vec<(Argument<N>, Span)>;

pub(super) fn symbolic<N>(params: &[GenericParam]) -> Vec<Binding<'_, N>> {
    let bind = |param| Binding {
        param,
        value: match param.kind {
            ParamKind::Type => Argument::Type(Type::Param(param.name.clone())),
            ParamKind::Const(_) => Argument::Const(NormalForm::parameter(&param.name)),
        },
    };
    params.iter().map(bind).collect()
}

pub(super) fn bindings<N>(
    generics: &Generics,
    values: impl Iterator<Item = Argument<N>>,
) -> Vec<Binding<'_, N>> {
    let bind = |(param, value)| Binding { param, value };
    generics.params.iter().zip(values).map(bind).collect()
}

fn arguments<N: Clone>(bound: &[Binding<'_, N>]) -> Vec<Argument<N>> {
    bound.iter().map(|b| b.value.clone()).collect()
}

pub(super) fn related(mut error: Diagnostic, name: &str, site: Span) -> Diagnostic {
    let at = std::mem::replace(&mut error.span, site);
    error.notes.insert(0, (format!("in `{name}`"), Some(at)));
    error
}

fn noun(are_types: impl Iterator<Item = bool>) -> &'static str {
    let (mut types, mut constants) = (false, false);
    for is_type in are_types {
        types |= is_type;
        constants |= !is_type;
    }
    match (types, constants) {
        (true, true) => "type or constant",
        (true, false) => "type",
        _ => "constant",
    }
}

pub(crate) fn no_arguments(item: &str, args: &[TypeArg], span: Span) -> Diagnostic {
    let noun = noun(args.iter().map(|arg| matches!(arg, TypeArg::Type(..))));
    Diagnostic::error(
        codes::ARITY,
        format!("{item} takes no {noun} arguments"),
        span,
    )
}

fn fix<N: Size>(
    generics: &Generics,
    name: &str,
    value: impl FnOnce() -> Argument<N>,
    found: &mut Found<N>,
) {
    if let Some(i) = generics.position(name)
        && found[i].is_none()
    {
        let value = value();
        let is_type = matches!(value, Argument::Type(_));
        if is_type == (generics.params[i].kind == ParamKind::Type) {
            found[i] = Some(value);
        }
    }
}

fn fix_const<N: Size>(generics: &Generics, e: &Expr, form: &NormalForm, found: &mut Found<N>) {
    if let Expr::Local { name, .. } = e {
        fix(generics, name, || Argument::Const(form.clone()), found);
    }
}

impl<'a, N: Size> Checker<'a, N> {
    pub(super) fn binding(&self, name: &str) -> Option<&Binding<'a, N>> {
        self.bound.iter().find(|b| b.param.name == name)
    }

    pub(super) fn binding_form(&self, name: &str) -> Option<NormalForm> {
        self.binding(name)?.form()
    }

    fn const_kind(&self, name: &str) -> Option<ConstKind> {
        match self.binding(name)?.param.kind {
            ParamKind::Const(kind) => Some(kind),
            ParamKind::Type => None,
        }
    }

    /// Whether `path` is a type parameter or starts with one.
    pub(super) fn is_type_param(&self, path: &str) -> bool {
        let first = path.split("::").next().unwrap_or(path);
        first == crate::SELF && self.this_type().is_some()
            || (self.binding(first)).is_some_and(|b| b.param.kind == ParamKind::Type)
    }

    pub(super) fn refuse_type_param(&mut self, path: &str, wanted: &str, span: Span) {
        let message = match path.split_once("::") {
            Some((param, item)) => format!("the type parameter `{param}` has no item `{item}`"),
            None => format!("`{path}` is a type parameter, not {wanted}"),
        };
        self.errors
            .push(Diagnostic::error(codes::UNKNOWN_NAME, message, span));
    }

    pub(super) fn param_type(&mut self, ty: &ast::Type, span: Span) -> Option<Type<N>> {
        match ty {
            ast::Type::Named(name) => {
                if let Some(Argument::Type(ty)) = self.binding(name).map(|b| &b.value) {
                    return Some(ty.clone());
                }
                if name == crate::SELF {
                    return self.this_type().cloned();
                }
                if self.is_member(name) {
                    let ty = self.member_type(name, span);
                    return self.or_unresolved(name, span, ty);
                }
                self.refuse_type_param(name, "a type", span);
            }
            ast::Type::Instance(name, args) => {
                let item = format!("the type parameter `{name}`");
                self.errors.push(no_arguments(&item, args, span));
            }
            _ => {}
        }
        None
    }

    pub(super) fn is_nat(&self, e: &Expr, scope: &Scope<N>) -> bool {
        matches!(e, Expr::Local { name, .. }
            if scope.lookup(name).is_none()
                && self.const_kind(name).or_else(|| self.member_kind(name)) == Some(ConstKind::Nat))
    }

    pub(super) fn parameter(
        &mut self,
        name: &str,
        expected: Option<&Type<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        let Some((kind, value)) = self.const_kind(name).zip(self.binding_form(name)) else {
            self.refuse_type_param(name, "a value", span);
            return None;
        };
        self.exact_operand(name, (kind, value), expected, span)
    }

    /// The number of a parameter or an associated constant in an ordinary expression.
    pub(super) fn exact_operand(
        &mut self,
        name: &str,
        (kind, value): (ConstKind, NormalForm),
        expected: Option<&Type<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        let int = match kind {
            ConstKind::Usize => Type::U(Bits::B64),
            ConstKind::Nat => {
                let Some(int) = expected.filter(|ty| ty.is_int()).cloned() else {
                    self.errors.push(
                        Diagnostic::error(
                            codes::CANNOT_INFER,
                            format!("the `nat` constant `{name}` needs an expected integer type"),
                            span,
                        )
                        .with_help(format!("bind it first, as in `let n: u256 = {name};`")),
                    );
                    return None;
                };
                int
            }
        };
        let Some(number) = value.number() else {
            return Some(ir::Expr::Const {
                name: format!("<{name}>"),
                ty: int,
                span,
            });
        };
        let literal = literal(&int, &number, span);
        if literal.is_none() {
            self.errors.push(Diagnostic::error(
                codes::OUT_OF_RANGE,
                format!("`{name}` is {number}, which does not fit `{int}`"),
                span,
            ));
        }
        literal
    }

    /// Runs with the parameters of a definition bound to themselves. Those of its `impl` block come
    /// first and were checked with the block.
    pub(super) fn define(
        &mut self,
        generics: &'a Generics,
        owner: Option<usize>,
        span: Span,
        run: impl FnOnce(&mut Self),
    ) {
        let first = owner.map_or(0, |at| self.ast.impls[at].generics.params.len());
        for (i, p) in generics.params.iter().enumerate().skip(first) {
            if generics.position(&p.name) != Some(i) {
                self.duplicate_parameter(&p.name, p.span);
            }
            if p.kind == ParamKind::Type
                && (ir::Builtin::is_item(&p.name) || ast::Type::scalar(&p.name).is_some())
            {
                self.errors.push(Diagnostic::error(
                    codes::BUILTIN_REDEFINED,
                    format!("`{}` is a built-in and cannot be redefined", p.name),
                    p.span,
                ));
            }
        }
        if N::SYMBOLIC {
            self.check_param_bounds(generics, first);
        }
        self.enter(generics, owner, span);
        self.check_predicates(generics);
        run(self);
        self.leave();
    }

    /// Binds the parameters of a definition to themselves. Its instances are counted alone, since
    /// the names that other definitions give their parameters do not matter.
    pub(super) fn enter(&mut self, generics: &'a Generics, owner: Option<usize>, span: Span) {
        self.bound = symbolic(&generics.params);
        self.definition = Definition::new(&generics.params, span);
        if N::SYMBOLIC {
            self.counted_from = self.instance_ids.len();
        }
        self.enter_owner(owner);
    }

    pub(super) fn leave(&mut self) {
        self.bound.clear();
        self.this = None;
        self.definition = Definition::default();
    }

    pub(super) fn duplicate_parameter(&mut self, name: &str, span: Span) {
        self.errors.push(Diagnostic::error(
            codes::DUPLICATE,
            format!("duplicate parameter name `{name}`"),
            span,
        ));
    }

    pub(super) fn within<T>(
        &mut self,
        name: &str,
        bound: Vec<Binding<'a, N>>,
        owner: Option<usize>,
        site: Span,
        run: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<T> {
        let outer = std::mem::replace(&mut self.bound, bound);
        let this = self.this.take();
        let errors = self.errors.len();
        let out = match self.enter_owner(owner) {
            Some(()) => run(self),
            None => None,
        };
        self.bound = outer;
        self.this = this;
        if self.errors.len() == errors {
            return out;
        }
        let first = self.errors.swap_remove(errors);
        self.errors.truncate(errors);
        self.errors.push(related(first, name, site));
        None
    }

    pub(super) fn quietly<T>(&mut self, run: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        let errors = self.errors.len();
        let out = run(self);
        self.errors.truncate(errors);
        out
    }

    pub(super) fn check_predicates(&mut self, generics: &Generics) -> Option<()> {
        for p in &generics.predicates {
            const WHAT: &str = "`where` predicate";
            let lhs = self.constant_form(&p.lhs, WHAT)?;
            let rhs = self.constant_form(&p.rhs, WHAT)?;
            if let Some((l, r)) = lhs.number().zip(rhs.number())
                && p.op.compare(&l, &r) == Some(false)
            {
                let op = crate::pretty::binop_str(p.op);
                self.errors.push(Diagnostic::error(
                    codes::UNSATISFIED,
                    format!("a `where` predicate is false: {l} {op} {r}"),
                    p.span,
                ));
                return None;
            }
        }
        Some(())
    }

    fn bind(
        &mut self,
        generics: &'a Generics,
        values: impl IntoIterator<Item = (Argument<N>, Span)>,
    ) -> Option<Vec<Binding<'a, N>>> {
        let mut bound = Vec::with_capacity(generics.params.len());
        for (p, (value, span)) in generics.params.iter().zip(values) {
            if let (ParamKind::Const(kind), Argument::Const(form)) = (p.kind, &value)
                && let Some(n) = form.number()
            {
                self.check_constant(kind, &n, span)?;
            }
            bound.push(Binding { param: p, value });
        }
        Some(bound)
    }

    pub(super) fn check_constant(
        &mut self,
        kind: ConstKind,
        n: &Integer,
        span: Span,
    ) -> Option<()> {
        match kind {
            ConstKind::Usize => self.size(n, "constant argument", span).map(|_| ()),
            ConstKind::Nat if n.is_negative() => {
                self.errors.push(Diagnostic::error(
                    codes::OUT_OF_RANGE,
                    format!("constant argument {n} is negative"),
                    span,
                ));
                None
            }
            ConstKind::Nat if n.bit_len() > self.max_integer_bits => {
                self.errors.push(Diagnostic::error(
                    codes::LIMIT,
                    format!(
                        "a constant argument of {} bits is over the limit of {} bits",
                        n.bit_len(),
                        self.max_integer_bits
                    ),
                    span,
                ));
                None
            }
            ConstKind::Nat => Some(()),
        }
    }

    pub(super) fn explicit(
        &mut self,
        name: &str,
        params: &[GenericParam],
        args: &[TypeArg],
        span: Span,
    ) -> Option<Arguments<N>> {
        let wanted = params.len();
        if args.len() != wanted {
            let noun = noun(params.iter().map(|p| p.kind == ParamKind::Type));
            self.errors.push(Diagnostic::error(
                codes::ARITY,
                format!(
                    "`{name}` expects {wanted} {noun} argument(s), found {}",
                    args.len()
                ),
                span,
            ));
            return None;
        }
        let mut values = Vec::with_capacity(wanted);
        for (param, arg) in params.iter().zip(args) {
            values.push(match (param.kind, arg) {
                (ParamKind::Type, TypeArg::Type(ty, at)) => {
                    (Argument::Type(self.resolve_type(ty, *at)?), *at)
                }
                (ParamKind::Const(_), TypeArg::Const(e)) => {
                    let form = self.constant_form(e, "constant argument")?;
                    (Argument::Const(form), e.span())
                }
                (ParamKind::Type, TypeArg::Const(e)) => {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("`{}` of `{name}` is a type, found a constant", param.name),
                        e.span(),
                    ));
                    return None;
                }
                (ParamKind::Const(_), TypeArg::Type(_, at)) => {
                    self.errors.push(Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!("`{}` of `{name}` is a constant, found a type", param.name),
                        *at,
                    ));
                    return None;
                }
            });
        }
        Some(values)
    }

    fn inferred(
        &mut self,
        name: &str,
        generics: &'a Generics,
        found: Found<N>,
        help: &str,
        span: Span,
    ) -> Option<Vec<Binding<'a, N>>> {
        if let Some(i) = found.iter().position(Option::is_none) {
            let param = &generics.params[i];
            let noun = noun([param.kind == ParamKind::Type].into_iter());
            let message = format!("cannot infer the {noun} `{}` of `{name}`", param.name);
            self.errors
                .push(Diagnostic::error(codes::CANNOT_INFER, message, span).with_help(help));
            return None;
        }
        self.bind(generics, found.into_iter().flatten().map(|f| (f, span)))
    }

    pub(super) fn match_shape(
        &self,
        generics: &Generics,
        pattern: &ast::Type,
        actual: &Shape<N>,
        found: &mut Found<N>,
    ) {
        match (pattern, actual) {
            (_, Shape::Known(actual)) => self.match_type(generics, pattern, actual, found),
            (ast::Type::Array(elem, len), Shape::Array(actual, n)) => {
                if let Length::Expr(e) = len {
                    fix_const(generics, e, &n.form(), found);
                }
                self.match_shape(generics, elem, actual, found);
            }
            (ast::Type::Qualified(_, pattern), _) => {
                self.match_shape(generics, pattern, actual, found);
            }
            _ => {}
        }
    }

    pub(super) fn match_type(
        &self,
        generics: &Generics,
        pattern: &ast::Type,
        actual: &Type<N>,
        found: &mut Found<N>,
    ) {
        match (pattern, actual) {
            (ast::Type::Named(name), _) if name == crate::SELF && self.pattern.is_some() => {
                if let Some(pattern) = self.pattern {
                    self.match_type(generics, pattern, actual, found);
                }
            }
            (ast::Type::Named(name), _) => {
                fix(generics, name, || Argument::Type(actual.clone()), found);
            }
            (ast::Type::Array(elem, len), Type::Array(actual, n)) => {
                if let Length::Expr(e) = len {
                    fix_const(generics, e, &n.form(), found);
                }
                self.match_type(generics, elem, actual, found);
            }
            (ast::Type::Instance(name, args), Type::Struct(_)) if name == crate::STD_BYTES => {
                if let ([TypeArg::Const(e)], Some(width)) = (&args[..], self.width_of(actual)) {
                    fix_const(generics, e, &width.form(), found);
                }
            }
            (ast::Type::Instance(name, args), Type::Struct(id)) => {
                if let Some(instance) = self.struct_instances.get(id)
                    && self.ast.structs[instance.decl].name == *name
                {
                    for arg in args.iter().zip(&instance.args) {
                        match arg {
                            (TypeArg::Type(pattern, _), Argument::Type(actual)) => {
                                self.match_type(generics, pattern, actual, found);
                            }
                            (TypeArg::Const(e), Argument::Const(form)) => {
                                fix_const(generics, e, form, found);
                            }
                            _ => {}
                        }
                    }
                }
            }
            (
                ast::Type::Sized {
                    signed,
                    bits: Length::Expr(e),
                },
                actual,
            ) if actual.is_int() && actual.is_signed() == *signed => match (actual, actual.int()) {
                (Type::Wide(int), _) => fix_const(generics, e, &int.bits.form(), found),
                (_, Some(int)) => {
                    fix_const(generics, e, &u64::from(int.width()).into(), found);
                }
                _ => {}
            },
            (ast::Type::Qualified(_, pattern), _) => {
                self.match_type(generics, pattern, actual, found);
            }
            (ast::Type::Checked(pattern), Type::Struct(id)) => {
                if let Some((actual, _)) = self.checked.iter().find(|(_, checked)| checked == id) {
                    self.match_type(generics, pattern, actual, found);
                }
            }
            _ => {}
        }
    }

    /// The arguments of a call of `f`, some of which may be `found` already. A written list names
    /// the parameters of the function without those of its `impl` block.
    pub(super) fn call_arguments(
        &mut self,
        f: &'a FuncDef,
        mut found: Found<N>,
        (type_args, args): (&[TypeArg], &[Expr]),
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<Vec<Binding<'a, N>>> {
        let generics = &f.generics;
        let owner = f.owner.map(|at| &self.ast.impls[at]);
        let shared = owner.map_or(0, |imp| imp.generics.params.len());
        found.resize(generics.params.len(), None);
        if !type_args.is_empty() {
            for arg in type_args {
                self.constant_lengths(names_in_arg(arg), scope)?;
            }
            let own = &generics.params[shared..];
            let values = self.explicit(&f.name, own, type_args, span)?;
            if shared == 0 {
                return self.bind(generics, values);
            }
            for (at, (value, _)) in values.into_iter().enumerate() {
                found[shared + at] = Some(value);
            }
        }
        for (p, a) in f.params.iter().zip(args) {
            if found.iter().any(Option::is_none) {
                let actual = self.shape(a, scope);
                self.pattern = owner.map(|imp| &imp.ty);
                self.match_shape(generics, &p.ty, &actual, &mut found);
                self.pattern = None;
            }
        }
        if let Some(expected) = expected {
            self.pattern = owner.map(|imp| &imp.ty);
            self.match_type(generics, &f.ret, expected, &mut found);
            self.pattern = None;
        }
        let help = if shared > 0 {
            "name the type, as in `type NAME = ..;`, or give the result a type".to_string()
        } else {
            let names: Vec<_> = generics.params.iter().map(|p| p.name.as_str()).collect();
            format!(
                "write every argument, as in `{}::<{}>(..)`",
                f.name,
                names.join(", ")
            )
        };
        self.inferred(&f.name, generics, found, &help, span)
    }

    fn fixed_by(&mut self, f: &'a FuncDef, at: usize, actual: &Shape<N>) -> Found<N> {
        let mut found = vec![None; f.generics.params.len()];
        self.pattern = f.owner.map(|owner| &self.ast.impls[owner].ty);
        self.match_shape(&f.generics, &f.params[at].ty, actual, &mut found);
        self.pattern = None;
        found
    }

    pub(super) fn relate_inference(
        &mut self,
        f: &'a FuncDef,
        args: &[Expr],
        checked: &[ir::Expr<N>],
        scope: &Scope<N>,
    ) {
        let wrong = &args[checked.len()];
        let is_mismatch = |e: &Diagnostic| e.code == codes::TYPE_MISMATCH && e.span == wrong.span();
        if !self.errors.last().is_some_and(is_mismatch) {
            return;
        }
        let actual = self.shape(wrong, scope);
        let wanted = self.fixed_by(f, checked.len(), &actual);
        for (at, (arg, value)) in args.iter().zip(checked).enumerate() {
            let ty = ir::expr_type(value);
            let written = self.type_str(&ty);
            let fixed = self.fixed_by(f, at, &Shape::Known(ty));
            let differs = (fixed.iter().zip(&wanted))
                .any(|pair| matches!(pair, (Some(fixed), Some(wanted)) if fixed != wanted));
            if !differs {
                continue;
            }
            let declared = match arg {
                Expr::Local { name, .. } => scope.lookup(name).map(|info| (name, info.span)),
                _ => None,
            };
            let (note, site) = match declared {
                Some((name, site)) => (format!("`{name}` is a `{written}`, declared here"), site),
                None => (format!("this argument is a `{written}`"), arg.span()),
            };
            if let Some(error) = self.errors.last_mut() {
                error.notes.push((note, Some(site)));
            }
            return;
        }
    }

    pub(super) fn or_operand_error<'e, T>(
        &mut self,
        operands: impl IntoIterator<Item = &'e Expr>,
        scope: &Scope<N>,
        run: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<T> {
        let errors = self.errors.len();
        let out = run(self);
        let code = self.errors.get(errors).map(|e| e.code);
        if out.is_some() || code != Some(codes::CANNOT_INFER) {
            return out;
        }
        let own = self.errors.split_off(errors);
        for e in operands {
            if self.fails_alone(e, scope) {
                return None;
            }
        }
        self.errors.extend(own);
        None
    }

    fn fails_alone(&mut self, e: &Expr, scope: &Scope<N>) -> bool {
        match e {
            Expr::ArrayLit { elements, .. } => elements
                .iter()
                .any(|element| self.fails_alone(element, scope)),
            Expr::ArrayRepeat { element, .. } => self.fails_alone(element, scope),
            Expr::Bytes { .. } => false,
            _ if is_untyped_int_literal(e) || self.is_nat(e, scope) => false,
            _ => {
                (self.check_expr(e, None, scope, &mut Vec::new())).is_none()
                    && !self.errors.is_empty()
            }
        }
    }

    pub(super) fn call_generic(
        &mut self,
        f: &'a FuncDef,
        type_args: &[TypeArg],
        args: &[Expr],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<(Arc<str>, Signature<N>)> {
        self.check_arity(&f.name, f.params.len(), args.len(), span)?;
        let bound = self.or_operand_error(args, scope, |this| {
            this.call_arguments(f, Vec::new(), (type_args, args), expected, scope, span)
        })?;
        self.function_instance(f, bound, span)
    }

    pub(super) fn instance_name(&self, item: &str, bound: &[Binding<'_, N>]) -> String {
        let shown = |b: &Binding<'_, N>| match &b.value {
            Argument::Type(ty) => self.type_str(ty),
            Argument::Const(form) => form.to_string(),
        };
        let args: Vec<_> = bound.iter().map(shown).collect();
        format!("{item}<{}>", args.join(", "))
    }

    pub(super) fn function_instance(
        &mut self,
        f: &'a FuncDef,
        bound: Vec<Binding<'a, N>>,
        span: Span,
    ) -> Option<(Arc<str>, Signature<N>)> {
        let key = (f.name.as_str(), arguments(&bound));
        if let Some(name) = self.function_ids.get(&key) {
            return Some((name.clone(), self.fn_sigs[&**name].clone()));
        }
        let name = self.instance_name(&f.name, &bound);
        if !N::SYMBOLIC {
            self.charge_instance(&f.name, &name, &bound, self.deepest(&bound), span)?;
        }
        let (signature, labels) = self.within(&name, bound.clone(), f.owner, span, |this| {
            this.check_predicates(&f.generics)?;
            this.check_bounds(&f.generics)?;
            Some(this.resolve_signature(f))
        })?;
        if N::SYMBOLIC {
            return Some((f.name.as_str().into(), signature));
        }
        self.fn_labels.insert(name.clone(), labels);
        self.fn_sigs.insert(name.clone(), signature.clone());
        let shared: Arc<str> = name.as_str().into();
        self.function_ids.insert(key, shared.clone());
        self.instances.push(Instance {
            def: f,
            bound,
            name,
            site: span,
            caller: self.instance,
        });
        Some((shared, signature))
    }

    fn deepest(&self, bound: &[Binding<'_, N>]) -> usize {
        let depth = |b: &Binding<'_, N>| match &b.value {
            Argument::Type(ty) => self.depth(ty),
            Argument::Const(_) => 0,
        };
        bound.iter().map(depth).max().unwrap_or(0)
    }

    /// How many generic structures, `Checked` and arrays nest in `ty`. An array of scalars adds none.
    fn depth(&self, ty: &Type<N>) -> usize {
        let mut around = 0;
        let mut ty = ty;
        loop {
            ty = match ty {
                Type::Array(elem, _) if matches!(**elem, Type::Array(..) | Type::Struct(_)) => elem,
                Type::Struct(id) => match self.struct_instances.get(id) {
                    Some(instance) => return around + instance.depth,
                    None => match self.checked.iter().find(|(_, checked)| checked == id) {
                        Some((inner, _)) => inner,
                        None => return around,
                    },
                },
                _ => return around,
            };
            around += 1;
        }
    }

    /// Resolves the type of an element. In a field of an instance this counts the levels on the way
    /// down, which keeps the descent short before any depth is known.
    pub(super) fn resolve_element(&mut self, elem: &ast::Type, span: Span) -> Option<Type<N>> {
        let nested = matches!(elem, ast::Type::Array(..) | ast::Type::Instance(..));
        if self.nesting == 0 || !nested {
            return self.resolve_type(elem, span);
        }
        self.check_depth("an array", self.nesting + 1, span)?;
        self.nesting += 1;
        let resolved = self.resolve_type(elem, span);
        self.nesting -= 1;
        resolved
    }

    fn check_depth(&mut self, what: impl Display, depth: usize, span: Span) -> Option<()> {
        if depth <= MAX_NESTING {
            return Some(());
        }
        self.errors.push(Diagnostic::error(
            codes::LIMIT,
            format!("{what} is nested more than {MAX_NESTING} levels deep"),
            span,
        ));
        None
    }

    fn charge_instance(
        &mut self,
        item: &str,
        name: &str,
        bound: &[Binding<'_, N>],
        depth: usize,
        span: Span,
    ) -> Option<()> {
        let written = |b: &Binding<'_, N>| match &b.value {
            Argument::Type(ty) => self.type_str(ty).len(),
            Argument::Const(_) => 0,
        };
        let instances = self.instance_ids.len() - self.counted_from + self.instances.len();
        let (code, message) = if bound.iter().map(written).sum::<usize>() > MAX_TYPE_LEN {
            let message = format!(
                "the type arguments of an instance of `{item}` are longer than {MAX_TYPE_LEN} \
                 characters"
            );
            (codes::LIMIT, message)
        } else if instances >= MAX_INSTANCES {
            let message =
                format!("`{name}` is one instance more than the limit of {MAX_INSTANCES}");
            (codes::LIMIT, message)
        } else if !N::SYMBOLIC && self.instance_names.contains(name) {
            let message = format!("`{name}` is the name of two instances");
            (codes::DUPLICATE, message)
        } else {
            self.check_depth(format_args!("`{name}`"), depth, span)?;
            self.instance_names.insert(name.to_string());
            return Some(());
        };
        let error = Diagnostic::error(code, message, span);
        self.errors.push(if code == codes::DUPLICATE {
            error.with_help("rename the type or the module file that two of its arguments share")
        } else {
            error
        });
        None
    }

    pub(super) fn check_instances(&mut self) -> Vec<ir::FuncDef<N>> {
        let mut out = Vec::new();
        while let Some(instance) = self.instances.get(out.len()) {
            let Instance {
                def, bound, name, ..
            } = instance.clone();
            let at = out.len();
            self.instance = Some(at);
            self.bound = bound;
            self.enter_owner(def.owner);
            let errors = self.errors.len();
            let signature = self.fn_sigs[&name].clone();
            self.fn_spans.insert(name.clone(), def.span);
            out.push(self.check_function(def, name, signature));
            if self.errors.len() > errors {
                let first = self.errors.swap_remove(errors);
                self.errors.truncate(errors);
                let first = self.at_first_use(first, at);
                let stop = first.code == codes::LIMIT;
                self.errors.push(first);
                if stop {
                    break;
                }
            }
        }
        self.instance = None;
        self.leave();
        out
    }

    fn at_first_use(&self, mut error: Diagnostic, at: usize) -> Diagnostic {
        let mut next = Some(at);
        while let Some(at) = next {
            let instance = &self.instances[at];
            error = related(error, &instance.name, instance.site);
            next = instance.caller;
        }
        error
    }

    pub(super) fn struct_type(
        &mut self,
        name: &str,
        args: &[TypeArg],
        span: Span,
    ) -> Option<Type<N>> {
        let Some(&decl) = self.generic_structs.get(name) else {
            self.errors.push(if self.is_type(name) {
                no_arguments(&format!("type `{name}`"), args, span)
            } else {
                Diagnostic::error(codes::UNKNOWN_NAME, format!("unknown type `{name}`"), span)
            });
            return None;
        };
        let generics = &self.ast.structs[decl].generics;
        let values = self.explicit(name, &generics.params, args, span)?;
        let bound = self.bind(generics, values)?;
        self.struct_instance(decl, bound, span).map(Type::Struct)
    }

    pub(super) fn expected_instance(
        &self,
        decl: usize,
        expected: Option<&Type<N>>,
    ) -> Option<usize> {
        match expected {
            Some(Type::Struct(id)) if self.is_instance_of(*id, decl) => Some(*id),
            _ => None,
        }
    }

    pub(super) fn is_instance_of(&self, id: usize, decl: usize) -> bool {
        (self.struct_instances.get(&id)).is_some_and(|instance| instance.decl == decl)
    }

    /// The types that the name of a structure has as arguments, also that of a `Checked`.
    pub(super) fn type_arguments(&self, id: usize) -> impl Iterator<Item = &Type<N>> {
        let checked = self
            .checked
            .iter()
            .filter(move |(_, checked)| *checked == id);
        let instance = self.struct_instances.get(&id);
        let args = instance.into_iter().flat_map(|instance| &instance.args);
        let types = args.filter_map(|arg| match arg {
            Argument::Type(ty) => Some(ty),
            Argument::Const(_) => None,
        });
        checked.map(|(inner, _)| inner).chain(types)
    }

    pub(super) fn struct_declaration(&self, id: usize) -> Option<&'a StructDef> {
        match self.struct_instances.get(&id) {
            Some(instance) => Some(&self.ast.structs[instance.decl]),
            None => self.struct_decls.get(id).copied(),
        }
    }

    pub(super) fn struct_literal(
        &mut self,
        decl: usize,
        fields: &[(String, Expr)],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<usize> {
        if let Some(id) = self.expected_instance(decl, expected) {
            return Some(id);
        }
        let StructDef {
            name,
            fields: declared,
            ..
        } = &self.ast.structs[decl];
        let mut values = Vec::with_capacity(fields.len());
        for (field, value) in fields {
            let Some(at) = declared.iter().position(|(name, ..)| name == field) else {
                self.errors.push(Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("no field `{field}` on struct `{name}`"),
                    span,
                ));
                return None;
            };
            values.push((at, value));
        }
        self.inferred_struct(decl, &values, scope, span)
    }

    /// The instance that a value with these fields belongs to.
    pub(super) fn inferred_struct(
        &mut self,
        decl: usize,
        values: &[(usize, &Expr)],
        scope: &Scope<N>,
        span: Span,
    ) -> Option<usize> {
        let StructDef {
            name,
            generics,
            fields,
            ..
        } = &self.ast.structs[decl];
        let mut found = vec![None; generics.params.len()];
        for &(field, value) in values {
            let actual = self.shape(value, scope);
            self.match_shape(generics, &fields[field].1, &actual, &mut found);
        }
        let help = "give the value a type, as in `let NAME: TYPE = ..;`";
        let bound = self.inferred(name, generics, found, help, span)?;
        self.struct_instance(decl, bound, span)
    }

    pub(super) fn library_option(&self) -> Option<usize> {
        [crate::OPTION, crate::STD_OPTION]
            .into_iter()
            .filter_map(|name| self.generic_structs.get(name).copied())
            .find(|&decl| {
                let at = self.ast.structs[decl].span;
                at.start == at.end
            })
    }

    pub(super) fn option_of(&mut self, ty: Type<N>, span: Span) -> Option<Type<N>> {
        let decl = self.library_option()?;
        let generics = &self.ast.structs[decl].generics;
        let bound = self.bind(generics, [(Argument::Type(ty), span)])?;
        self.struct_instance(decl, bound, span).map(Type::Struct)
    }

    fn struct_instance(
        &mut self,
        decl: usize,
        bound: Vec<Binding<'a, N>>,
        span: Span,
    ) -> Option<usize> {
        let ast = self.ast;
        let is_open = bound.iter().any(|b| match &b.value {
            Argument::Type(ty) => self.is_open(ty),
            Argument::Const(_) => false,
        });
        let scope = if is_open { self.definition.id } else { 0 };
        let key = (decl, arguments(&bound), scope);
        if let Some(&id) = self.instance_ids.get(&key) {
            return Some(id);
        }
        let item = &ast.structs[decl].name;
        let name = self.instance_name(item, &bound);
        let depth = 1 + self.deepest(&bound);
        self.charge_instance(item, &name, &bound, depth.max(self.nesting + 1), span)?;
        self.nesting += 1;
        let def = self.within(&name, bound, None, span, |this| {
            this.check_predicates(&ast.structs[decl].generics)?;
            this.check_bounds(&ast.structs[decl].generics)?;
            Some(this.struct_fields(&ast.structs[decl]))
        });
        self.nesting -= 1;
        let mut def = def?;
        let inner = def.fields.iter().map(|(_, ty)| self.depth(ty)).max();
        let depth = depth.max(1 + inner.unwrap_or(0));
        self.check_depth(format_args!("`{name}`"), depth, span)?;
        def.name = name;
        let id = self.structs.len();
        self.structs.push(def);
        let args = key.1.clone();
        self.struct_instances
            .insert(id, StructInstance { decl, args, depth });
        self.instance_ids.insert(key, id);
        Some(id)
    }

    /// Whether the bounds of a definition may decide what a part of `ty` is.
    fn is_open(&self, ty: &Type<N>) -> bool {
        match ty.innermost() {
            Type::Param(_) => true,
            Type::Struct(id) => match self.struct_instances.get(id) {
                Some(instance) => instance.args.iter().any(|arg| match arg {
                    Argument::Type(ty) => self.is_open(ty),
                    Argument::Const(_) => false,
                }),
                None => (self.checked.iter().find(|(_, checked)| checked == id))
                    .is_some_and(|(inner, _)| self.is_open(inner)),
            },
            _ => false,
        }
    }

    /// The definition whose bounds decide what `ty` is, or 0 if none does.
    pub(super) fn bounds_scope(&self, ty: &Type<N>) -> usize {
        if self.is_open(ty) {
            self.definition.id
        } else {
            0
        }
    }

    /// The declaration and the arguments of an instance of a generic structure.
    pub(super) fn instance_parts(&self, id: usize) -> Option<(usize, Vec<Argument<N>>)> {
        let instance = self.struct_instances.get(&id)?;
        Some((instance.decl, instance.args.clone()))
    }

    pub(super) fn named_struct(&mut self, name: &str, span: Span) -> Option<usize> {
        if let Some(&id) = self.struct_ids.get(name) {
            return Some(id);
        }
        if let Some(alias) = self.alias(name) {
            return match alias {
                Some(&Type::Struct(id)) if !self.structs[id].is_checked() => Some(id),
                _ => None,
            };
        }
        let Some((item, args)) = self.known_instance(name) else {
            return self.named_bytes(name, span);
        };
        let &decl = self.generic_structs.get(item)?;
        let bound = self.bind(&self.ast.structs[decl].generics, args)?;
        self.struct_instance(decl, bound, span)
    }

    pub(super) fn named_function(&mut self, name: &str, span: Span) -> Option<Signature<N>> {
        if let Some(signature) = self.fn_sigs.get(name) {
            return Some(signature.clone());
        }
        let (item, args) = self.known_instance(name)?;
        let purpose = Purpose::ALL.into_iter().find(|p| p.instance_item() == item);
        if let (Some(purpose), [(Argument::Type(ty), at)]) = (purpose, &args[..]) {
            let name = self.supplied_function(ty, purpose, *at)?;
            return self.fn_sigs.get(&*name).cloned();
        }
        let &f = self.generic_fns.get(item)?;
        let bound = self.bind(&f.generics, args)?;
        self.function_instance(f, bound, span).map(|(_, s)| s)
    }

    fn known_instance(&mut self, name: &str) -> Option<(&'a str, Arguments<N>)> {
        let known = self.known_instances.iter().find(|i| i.name == name)?;
        let at = Span::new(0, 0);
        let mut args = Vec::with_capacity(known.args.len());
        for arg in &known.args {
            args.push(match arg {
                NamedArgument::Type(ty) => (Argument::Type(self.resolve_type(ty, at)?), at),
                NamedArgument::Const(n) => (Argument::Const(n.clone().into()), at),
            });
        }
        Some((&known.item, args))
    }

    fn named_type(&self, ty: &Type<N>) -> Option<ast::Type> {
        Some(match ty {
            Type::U(bits) => ast::Type::U(*bits),
            Type::I(bits) => ast::Type::I(*bits),
            Type::Wide(int) => ast::Type::Sized {
                signed: int.signed,
                bits: int.bits.known()?.into(),
            },
            Type::Bool => ast::Type::Bool,
            Type::Bytes => ast::Type::Bytes,
            Type::Unit => ast::Type::Unit,
            Type::Array(elem, n) => {
                ast::Type::Array(Box::new(self.named_type(elem)?), n.known()?.into())
            }
            Type::Struct(id) => match self.checked.iter().find(|(_, checked)| checked == id) {
                Some((inner, _)) => ast::Type::Checked(Box::new(self.named_type(inner)?)),
                None => ast::Type::Named(self.structs[*id].name.clone()),
            },
            Type::Field(id) => ast::Type::Named(self.fields[*id].name.clone()),
            Type::Param(_) => return None,
        })
    }

    pub(super) fn named_instances(&self) -> Vec<NamedInstance> {
        let named = |args: &mut dyn Iterator<Item = &Argument<N>>| {
            args.filter_map(|arg| match arg {
                Argument::Type(ty) => self.named_type(ty).map(NamedArgument::Type),
                Argument::Const(form) => form.number().map(NamedArgument::Const),
            })
            .collect()
        };
        let structs = (self.instance_ids.iter()).map(|((decl, args, _), &id)| NamedInstance {
            name: self.structs[id].name.clone(),
            item: self.ast.structs[*decl].name.clone(),
            args: named(&mut args.iter()),
        });
        let functions = self.instances.iter().map(|i| NamedInstance {
            name: i.name.clone(),
            item: i.def.name.clone(),
            args: named(&mut i.bound.iter().map(|b| &b.value)),
        });
        (structs.chain(functions))
            .chain(self.named_supplies())
            .collect()
    }

    pub(super) fn named_supply(
        &self,
        ty: &Type<N>,
        item: &str,
        name: String,
    ) -> Option<NamedInstance> {
        Some(NamedInstance {
            name,
            item: item.to_string(),
            args: vec![NamedArgument::Type(self.named_type(ty)?)],
        })
    }

    pub(super) fn define_struct(&mut self, decl: usize) {
        let ast = self.ast;
        let def = &ast.structs[decl];
        self.define(&def.generics, None, def.span, |this| {
            this.struct_fields(def);
        });
    }

    pub(super) fn arrange_types(&mut self, order: &mut Order) -> bool {
        let mut decls: Vec<_> = self.generic_structs.values().copied().collect();
        decls.sort_unstable();
        let distinct = (0..self.struct_decls.len()).filter(|&id| self.struct_decls[id].distinct);
        let items: Vec<_> = (decls.into_iter().map(Item::Generic))
            .chain((0..self.ast.aliases.len()).map(Item::Alias))
            .chain(distinct.map(Item::Struct))
            .collect();
        for item in items {
            if let Some(cycle) = self.arrange(item, order) {
                let (name, at) = self.declared(cycle[0]);
                let message = format!("`{name}` has a cyclic definition");
                self.cyclic(message, &cycle, at);
                return false;
            }
        }
        true
    }
}
