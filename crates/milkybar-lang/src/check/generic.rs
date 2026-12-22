use super::length::{Item, Order, names_in_expr};
use super::{Checker, Resolved, Scope, Signature, literal};
use crate::ast::{self, BinOp, ConstKind, Expr, FuncDef, Generics, Length, StructDef};
use crate::codes;
use crate::constant::{NormalForm, Size};
use crate::integer::Integer;
use crate::ir;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};

const MAX_INSTANCES: usize = 4096;
const MAX_NESTING: usize = 64;

#[derive(Debug, Clone)]
pub(crate) struct NamedInstance {
    name: String,
    item: String,
    args: Vec<Integer>,
}

#[derive(Debug, Clone)]
pub(super) struct Binding {
    pub name: String,
    kind: ConstKind,
    value: NormalForm,
}

#[derive(Clone)]
pub(super) struct Instance<'a> {
    def: &'a FuncDef,
    bound: Vec<Binding>,
    name: String,
    site: Span,
    caller: Option<usize>,
}

type Found = Vec<Option<NormalForm>>;

pub(super) fn symbolic(generics: &Generics) -> Vec<Binding> {
    let bind = |p: &ast::ConstParam| Binding {
        name: p.name.clone(),
        kind: p.kind,
        value: NormalForm::parameter(&p.name),
    };
    generics.params.iter().map(bind).collect()
}

fn instance_name(item: &str, bound: &[Binding]) -> String {
    let args: Vec<_> = bound.iter().map(|b| b.value.to_string()).collect();
    format!("{item}<{}>", args.join(", "))
}

fn related(mut error: Diagnostic, name: &str, site: Span) -> Diagnostic {
    let at = std::mem::replace(&mut error.span, site);
    error.notes.insert(0, (format!("in `{name}`"), Some(at)));
    error
}

impl<'a, N: Size> Checker<'a, N> {
    pub(super) fn binding(&self, name: &str) -> Option<&Binding> {
        self.bound.iter().find(|b| b.name == name)
    }

    pub(super) fn binding_form(&self, name: &str) -> Option<NormalForm> {
        self.binding(name).map(|b| b.value.clone())
    }

    pub(super) fn is_nat(&self, e: &Expr, scope: &Scope<N>) -> bool {
        matches!(e, Expr::Local { name, .. }
            if scope.lookup(name).is_none()
                && self.binding(name).is_some_and(|b| b.kind == ConstKind::Nat))
    }

    pub(super) fn parameter(
        &mut self,
        binding: &Binding,
        expected: Option<&Type<N>>,
        span: Span,
    ) -> Option<ir::Expr<N>> {
        let name = &binding.name;
        let int = match binding.kind {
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
        let Some(number) = binding.value.number() else {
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

    pub(super) fn define(&mut self, generics: &Generics, run: impl FnOnce(&mut Self)) {
        for (i, p) in generics.params.iter().enumerate() {
            if generics.position(&p.name) != Some(i) {
                self.duplicate_parameter(&p.name, p.span);
            }
        }
        self.bound = symbolic(generics);
        self.check_predicates(generics);
        run(self);
        self.bound.clear();
    }

    pub(super) fn duplicate_parameter(&mut self, name: &str, span: Span) {
        self.errors.push(Diagnostic::error(
            codes::DUPLICATE,
            format!("duplicate parameter name `{name}`"),
            span,
        ));
    }

    fn within<T>(
        &mut self,
        name: &str,
        bound: Vec<Binding>,
        site: Span,
        run: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<T> {
        let outer = std::mem::replace(&mut self.bound, bound);
        let errors = self.errors.len();
        let out = run(self);
        self.bound = outer;
        if self.errors.len() == errors {
            return out;
        }
        let first = self.errors.swap_remove(errors);
        self.errors.truncate(errors);
        self.errors.push(related(first, name, site));
        None
    }

    fn quietly<T>(&mut self, run: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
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
        generics: &Generics,
        values: impl IntoIterator<Item = (NormalForm, Span)>,
    ) -> Option<Vec<Binding>> {
        let mut bound = Vec::with_capacity(generics.params.len());
        for (p, (value, span)) in generics.params.iter().zip(values) {
            if let Some(n) = value.number() {
                self.check_argument(p.kind, &n, span)?;
            }
            bound.push(Binding {
                name: p.name.clone(),
                kind: p.kind,
                value,
            });
        }
        Some(bound)
    }

    fn check_argument(&mut self, kind: ConstKind, n: &Integer, span: Span) -> Option<()> {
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

    fn explicit(
        &mut self,
        name: &str,
        generics: &Generics,
        args: &[Expr],
        span: Span,
    ) -> Option<Vec<Binding>> {
        let wanted = generics.params.len();
        if args.len() != wanted {
            self.errors.push(Diagnostic::error(
                codes::ARITY,
                format!(
                    "`{name}` expects {wanted} constant argument(s), found {}",
                    args.len()
                ),
                span,
            ));
            return None;
        }
        let mut values = Vec::with_capacity(wanted);
        for arg in args {
            values.push((self.constant_form(arg, "constant argument")?, arg.span()));
        }
        self.bind(generics, values)
    }

    fn inferred(
        &mut self,
        name: &str,
        generics: &Generics,
        found: Found,
        help: &str,
        span: Span,
    ) -> Option<Vec<Binding>> {
        if let Some(i) = found.iter().position(Option::is_none) {
            let message = format!(
                "cannot infer the constant `{}` of `{name}`",
                generics.params[i].name
            );
            self.errors
                .push(Diagnostic::error(codes::CANNOT_INFER, message, span).with_help(help));
            return None;
        }
        self.bind(generics, found.into_iter().flatten().map(|f| (f, span)))
    }

    fn unify(&self, generics: &Generics, pattern: &ast::Type, actual: &Type<N>, found: &mut Found) {
        let mut fix = |e: &Expr, value: NormalForm| {
            if let Expr::Local { name, .. } = e
                && let Some(i) = generics.position(name)
                && found[i].is_none()
            {
                found[i] = Some(value);
            }
        };
        match (pattern, actual) {
            (ast::Type::Array(elem, len), Type::Array(actual, n)) => {
                if let Length::Expr(e) = len {
                    fix(e, n.form());
                }
                self.unify(generics, elem, actual, found);
            }
            (ast::Type::Instance(name, args), Type::Struct(id)) => {
                if let Some((decl, values)) = self.instance_args.get(id)
                    && self.ast.structs[*decl].name == *name
                {
                    for (e, value) in args.iter().zip(values) {
                        fix(e, value.clone());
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
                (Type::Wide(int), _) => fix(e, int.bits.form()),
                (_, Some(int)) => fix(e, u64::from(int.width()).into()),
                _ => {}
            },
            (ast::Type::Qualified(_, pattern), _) => {
                self.unify(generics, pattern, actual, found);
            }
            (ast::Type::Checked(pattern), Type::Struct(id)) => {
                if let Some((actual, _)) = self.checked.iter().find(|(_, checked)| checked == id) {
                    self.unify(generics, pattern, actual, found);
                }
            }
            _ => {}
        }
    }

    fn sized_type(&mut self, e: &Expr, scope: &Scope<N>) -> Type<N> {
        self.sized(e, scope).unwrap_or(Type::Unit)
    }

    fn sized(&mut self, e: &Expr, scope: &Scope<N>) -> Option<Type<N>> {
        Some(match e {
            Expr::Local { name, .. } => match scope.lookup(name) {
                Some(info) => info.ty.clone(),
                None if self.binding(name).is_some() => Type::Unit,
                None => self.constant(name)?.ty.clone(),
            },
            Expr::Int { ty, .. } => (*ty)?.into(),
            Expr::Cast { ty, span, .. } => self.quietly(|this| this.resolve_type(ty, *span))?,
            Expr::Unary { operand, .. } => self.sized(operand, scope)?,
            Expr::Binary { op, .. }
                if op.is_comparison() || matches!(op, BinOp::And | BinOp::Or) =>
            {
                Type::Bool
            }
            Expr::Binary { op, lhs, rhs, .. } => match self.sized(lhs, scope) {
                None if !matches!(op, BinOp::Shl | BinOp::Shr) => self.sized(rhs, scope)?,
                ty => ty?,
            },
            Expr::Declassify { value, .. } => self.sized(value, scope)?,
            Expr::Field { base, field, .. } => {
                let Type::Struct(id) = self.sized(base, scope)? else {
                    return None;
                };
                let def = &self.structs[id];
                def.fields[def.field(field)?].1.clone()
            }
            Expr::Index { base, .. } => match self.sized(base, scope)? {
                Type::Array(elem, _) => *elem,
                _ => return None,
            },
            Expr::ArrayLit { elements, .. } => {
                let elem = elements.first().map(|e| self.sized_type(e, scope));
                let len = (elements.len() as u64).into();
                Type::Array(Box::new(elem.unwrap_or(Type::Unit)), len)
            }
            Expr::ArrayRepeat { element, count, .. } => {
                let elem = self.sized_type(element, scope);
                let len = self.quietly(|this| this.length(count))?;
                Type::Array(Box::new(elem), len)
            }
            Expr::StructLit { name, fields, span } => {
                if let Some(&decl) = self.generic_structs.get(name.as_str()) {
                    let id =
                        self.quietly(|this| this.struct_literal(decl, fields, None, scope, *span))?;
                    Type::Struct(id)
                } else {
                    Type::Struct(self.named_struct(name, *span)?)
                }
            }
            Expr::Call {
                name,
                const_args,
                args,
                span,
            } => {
                if let Some(&f) = self.generic_fns.get(name.as_str()) {
                    return self.quietly(|this| {
                        let bound = this.call_arguments(f, const_args, args, None, scope, *span)?;
                        this.within(name, bound, *span, |this| {
                            this.resolve_declared(&f.ret, f.span).map(|(ty, _)| ty)
                        })
                    });
                }
                match self.builtin(name) {
                    Some(Resolved::Select) => self.sized(args.get(1)?, scope)?,
                    Some(Resolved::Free(f)) => match self.sized(args.first()?, scope)? {
                        Type::Field(id) => self.field_result(id, f),
                        _ => return None,
                    },
                    Some(Resolved::Associated(id, Ok(f))) => self.field_result(id, f),
                    Some(_) => return None,
                    None => self.fn_sigs.get(name)?.ret.clone(),
                }
            }
            _ => return None,
        })
    }

    fn call_arguments(
        &mut self,
        f: &FuncDef,
        const_args: &[Expr],
        args: &[Expr],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<Vec<Binding>> {
        let generics = &f.generics;
        if !const_args.is_empty() {
            for arg in const_args {
                self.constant_lengths(names_in_expr(arg), scope)?;
            }
            return self.explicit(&f.name, generics, const_args, span);
        }
        let mut found = vec![None; generics.params.len()];
        for (p, a) in f.params.iter().zip(args) {
            if found.iter().any(Option::is_none) {
                let actual = self.sized_type(a, scope);
                self.unify(generics, &p.ty, &actual, &mut found);
            }
        }
        if let Some(expected) = expected {
            self.unify(generics, &f.ret, expected, &mut found);
        }
        let names: Vec<_> = generics.params.iter().map(|p| p.name.as_str()).collect();
        let help = format!(
            "write every constant, as in `{}::<{}>(..)`",
            f.name,
            names.join(", ")
        );
        self.inferred(&f.name, generics, found, &help, span)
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
            let has_own_type = match e {
                Expr::Local { .. } => !self.is_nat(e, scope),
                Expr::Call { .. } | Expr::StructLit { .. } => true,
                Expr::Field { .. } | Expr::Index { .. } => true,
                _ => false,
            };
            if has_own_type
                && (self.check_expr(e, None, scope, &mut Vec::new())).is_none()
                && !self.errors.is_empty()
            {
                return None;
            }
        }
        self.errors.extend(own);
        None
    }

    pub(super) fn call_generic(
        &mut self,
        f: &'a FuncDef,
        const_args: &[Expr],
        args: &[Expr],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<(String, Signature<N>)> {
        self.check_arity(&f.name, f.params.len(), args.len(), span)?;
        let bound = self.or_operand_error(args, scope, |this| {
            this.call_arguments(f, const_args, args, expected, scope, span)
        })?;
        self.function_instance(f, bound, span)
    }

    fn function_instance(
        &mut self,
        f: &'a FuncDef,
        bound: Vec<Binding>,
        span: Span,
    ) -> Option<(String, Signature<N>)> {
        let name = instance_name(&f.name, &bound);
        if !N::SYMBOLIC {
            if let Some(signature) = self.fn_sigs.get(&name) {
                return Some((name, signature.clone()));
            }
            self.charge_instance(&name, span)?;
        }
        let (signature, labels) = self.within(&name, bound.clone(), span, |this| {
            this.check_predicates(&f.generics)?;
            Some(this.resolve_signature(f))
        })?;
        if N::SYMBOLIC {
            return Some((f.name.clone(), signature));
        }
        self.fn_labels.insert(name.clone(), labels);
        self.fn_sigs.insert(name.clone(), signature.clone());
        self.instances.push(Instance {
            def: f,
            bound,
            name: name.clone(),
            site: span,
            caller: self.instance,
        });
        Some((name, signature))
    }

    fn charge_instance(&mut self, name: &str, span: Span) -> Option<()> {
        if self.instance_ids.len() + self.instances.len() < MAX_INSTANCES {
            return Some(());
        }
        self.errors.push(Diagnostic::error(
            codes::LIMIT,
            format!("`{name}` is one instance more than the limit of {MAX_INSTANCES}"),
            span,
        ));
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
            let errors = self.errors.len();
            let signature = self.fn_sigs[&name].clone();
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
        self.bound.clear();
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

    pub(super) fn struct_type(&mut self, name: &str, args: &[Expr], span: Span) -> Option<Type<N>> {
        let Some(&decl) = self.generic_structs.get(name) else {
            self.errors.push(if self.is_type(name) {
                Diagnostic::error(
                    codes::ARITY,
                    format!("type `{name}` takes no constant arguments"),
                    span,
                )
            } else {
                Diagnostic::error(codes::UNKNOWN_NAME, format!("unknown type `{name}`"), span)
            });
            return None;
        };
        let bound = self.explicit(name, &self.ast.structs[decl].generics, args, span)?;
        self.struct_instance(decl, bound, span).map(Type::Struct)
    }

    pub(super) fn struct_literal(
        &mut self,
        decl: usize,
        fields: &[(String, Expr)],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<usize> {
        if let Some(Type::Struct(id)) = expected
            && (self.instance_args.get(id)).is_some_and(|(expected, _)| *expected == decl)
        {
            return Some(*id);
        }
        let StructDef {
            name,
            generics,
            fields: declared,
            ..
        } = &self.ast.structs[decl];
        let mut found = vec![None; generics.params.len()];
        for (field, value) in fields {
            if let Some((_, pattern, _)) = declared.iter().find(|(name, ..)| name == field) {
                let actual = self.sized_type(value, scope);
                self.unify(generics, pattern, &actual, &mut found);
            }
        }
        let help = "give the value a type, as in `let NAME: TYPE = ..;`";
        let bound = self.inferred(name, generics, found, help, span)?;
        self.struct_instance(decl, bound, span)
    }

    fn struct_instance(&mut self, decl: usize, bound: Vec<Binding>, span: Span) -> Option<usize> {
        let key = (decl, bound.iter().map(|b| b.value.clone()).collect());
        if let Some(&id) = self.instance_ids.get(&key) {
            return Some(id);
        }
        let ast = self.ast;
        let name = instance_name(&ast.structs[decl].name, &bound);
        self.charge_instance(&name, span)?;
        if self.nesting == MAX_NESTING {
            self.errors.push(Diagnostic::error(
                codes::LIMIT,
                format!("`{name}` is nested more than {MAX_NESTING} levels deep"),
                span,
            ));
            return None;
        }
        self.nesting += 1;
        let def = self.within(&name, bound, span, |this| {
            this.check_predicates(&ast.structs[decl].generics)?;
            Some(this.struct_fields(&ast.structs[decl]))
        });
        self.nesting -= 1;
        let mut def = def?;
        def.name = name;
        let id = self.structs.len();
        self.structs.push(def);
        self.instance_args.insert(id, key.clone());
        self.instance_ids.insert(key, id);
        Some(id)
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
        let (item, args) = self.known_instance(name)?;
        let &decl = self.generic_structs.get(item)?;
        let bound = self.bind(&self.ast.structs[decl].generics, args)?;
        self.struct_instance(decl, bound, span)
    }

    pub(super) fn named_function(&mut self, name: &str, span: Span) -> Option<Signature<N>> {
        if let Some(signature) = self.fn_sigs.get(name) {
            return Some(signature.clone());
        }
        let (item, args) = self.known_instance(name)?;
        let &f = self.generic_fns.get(item)?;
        let bound = self.bind(&f.generics, args)?;
        self.function_instance(f, bound, span).map(|(_, s)| s)
    }

    fn known_instance(&self, name: &str) -> Option<(&'a str, Vec<(NormalForm, Span)>)> {
        let known = self.known_instances.iter().find(|i| i.name == name)?;
        let args = known.args.iter().cloned();
        let args = args.map(|n| (n.into(), Span::new(0, 0))).collect();
        Some((&known.item, args))
    }

    pub(super) fn named_instances(&self) -> Vec<NamedInstance> {
        let numbers = |forms: &mut dyn Iterator<Item = &NormalForm>| {
            forms.filter_map(NormalForm::number).collect()
        };
        let structs = (self.instance_ids.iter()).map(|((decl, args), &id)| NamedInstance {
            name: self.structs[id].name.clone(),
            item: self.ast.structs[*decl].name.clone(),
            args: numbers(&mut args.iter()),
        });
        let functions = self.instances.iter().map(|i| NamedInstance {
            name: i.name.clone(),
            item: i.def.name.clone(),
            args: numbers(&mut i.bound.iter().map(|b| &b.value)),
        });
        structs.chain(functions).collect()
    }

    pub(super) fn define_struct(&mut self, decl: usize) {
        let ast = self.ast;
        let def = &ast.structs[decl];
        self.define(&def.generics, |this| {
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
