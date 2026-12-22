use std::collections::HashMap;

use super::{Checker, MAX_CONST_WORDS, Scope};
use crate::ast::{CertFactor, Expr, FuncDef, Generics, Length, Type, TypeArg, UnOp};
use crate::codes;
use crate::constant::{self, Fault, NormalForm, Size};
use crate::integer::Integer;
use crate::ir::{self, ConstValue};
use crate::span::{Diagnostic, Span};
use crate::types;
use crate::wide::{MAX_INTEGER_BITS, WideInt};

const ARRAY_LENGTH: &str = "array length";
const INTEGER_WIDTH: &str = "integer width";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Item {
    Alias(usize),
    Struct(usize),
    Generic(usize),
    Const(usize),
    Field(usize),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mark {
    Active,
    Done,
}

#[derive(Default)]
pub(super) struct Order {
    marks: HashMap<Item, Mark>,
    items: Vec<Item>,
}

enum Reference<'a> {
    Value(&'a str, Span),
    Type(&'a str),
}

type Visit<'v, 'a> = &'v mut dyn FnMut(Reference<'a>);

fn visit_length<'a>(length: &'a Length, visit: Visit<'_, 'a>) {
    if let Length::Expr(e) = length {
        visit_expr(e, visit);
    }
}

fn visit_type<'a>(ty: &'a Type, visit: Visit<'_, 'a>) {
    match ty {
        Type::Array(elem, n) => {
            visit_type(elem, visit);
            visit_length(n, visit);
        }
        Type::Sized { bits, .. } => visit_length(bits, visit),
        Type::Checked(inner) | Type::Qualified(_, inner) => visit_type(inner, visit),
        Type::Named(name) => visit(Reference::Type(name)),
        Type::Instance(name, args) => {
            visit(Reference::Type(name));
            for arg in args {
                visit_arg(arg, visit);
            }
        }
        Type::U(_) | Type::I(_) | Type::Bool | Type::Bytes | Type::Unit => {}
    }
}

fn visit_arg<'a>(arg: &'a TypeArg, visit: Visit<'_, 'a>) {
    match arg {
        TypeArg::Type(ty, _) => visit_type(ty, visit),
        TypeArg::Const(e) => visit_expr(e, visit),
    }
}

fn visit_expr<'a>(e: &'a Expr, visit: Visit<'_, 'a>) {
    match e {
        Expr::Local { name, span } => visit(Reference::Value(name, *span)),
        Expr::Int { .. } | Expr::Bool { .. } | Expr::Bytes { .. } | Expr::Unit { .. } => {}
        Expr::Unary { operand: a, .. }
        | Expr::Field { base: a, .. }
        | Expr::Len { target: a, .. }
        | Expr::Declassify { value: a, .. } => visit_expr(a, visit),
        Expr::Binary { lhs: a, rhs: b, .. }
        | Expr::Index {
            base: a, index: b, ..
        } => {
            visit_expr(a, visit);
            visit_expr(b, visit);
        }
        Expr::Slice { target, lo, hi, .. } => {
            for part in [target, lo, hi] {
                visit_expr(part, visit);
            }
        }
        Expr::Cast { value, ty, .. } => {
            visit_expr(value, visit);
            visit_type(ty, visit);
        }
        Expr::ArrayRepeat { element, count, .. } => {
            visit_expr(element, visit);
            visit_length(count, visit);
        }
        Expr::Call {
            type_args, args, ..
        } => {
            for arg in type_args {
                visit_arg(arg, visit);
            }
            for part in args {
                visit_expr(part, visit);
            }
        }
        Expr::ArrayLit { elements, .. } => {
            for part in elements {
                visit_expr(part, visit);
            }
        }
        Expr::StructLit { name, fields, .. } => {
            visit(Reference::Type(name));
            for (_, value) in fields {
                visit_expr(value, visit);
            }
        }
        Expr::Variant { ty, args, .. } => {
            visit(Reference::Type(ty));
            for part in args.iter().flatten() {
                visit_expr(part, visit);
            }
        }
        Expr::Match { subject, arms, .. } => {
            visit_expr(subject, visit);
            for arm in arms {
                visit_expr(&arm.value, visit);
            }
        }
    }
}

fn visit_generic<'a>(
    generics: &'a Generics,
    types: impl Iterator<Item = &'a Type>,
    visit: Visit<'_, 'a>,
) {
    let mut visit = |reference: Reference<'a>| match reference {
        Reference::Value(name, _) if generics.position(name).is_some() => {}
        Reference::Type(name) if generics.has_type(name) => {}
        reference => visit(reference),
    };
    for predicate in &generics.predicates {
        visit_expr(&predicate.lhs, &mut visit);
        visit_expr(&predicate.rhs, &mut visit);
    }
    for ty in types {
        visit_type(ty, &mut visit);
    }
}

fn visit_certificate<'a>(cert: &'a [CertFactor], visit: Visit<'_, 'a>) {
    for factor in cert {
        visit_expr(&factor.prime, visit);
        visit_expr(&factor.witness, visit);
        if let Some(cert) = &factor.cert {
            visit_certificate(cert, visit);
        }
    }
}

impl Order {
    pub(super) fn into_items(self) -> Vec<Item> {
        self.items
    }
}

/// The names of the types that `ty` is made of.
pub(super) fn type_names(ty: &Type) -> Vec<&str> {
    let mut names = Vec::new();
    visit_type(ty, &mut |reference| {
        if let Reference::Type(name) = reference {
            names.push(name);
        }
    });
    names
}

type Names<'a> = Vec<(&'a str, Span)>;

fn push_value<'a>(names: &mut Names<'a>, reference: Reference<'a>) {
    if let Reference::Value(name, span) = reference {
        names.push((name, span));
    }
}

pub(super) fn names_in(length: &Length) -> Names<'_> {
    let mut names = Names::new();
    visit_length(length, &mut |r| push_value(&mut names, r));
    names
}

pub(super) fn names_in_expr(e: &Expr) -> Names<'_> {
    let mut names = Names::new();
    visit_expr(e, &mut |r| push_value(&mut names, r));
    names
}

pub(super) fn names_in_arg(arg: &TypeArg) -> Names<'_> {
    let mut names = Names::new();
    visit_arg(arg, &mut |r| push_value(&mut names, r));
    names
}

pub(super) fn names_in_type(ty: &Type) -> Names<'_> {
    let mut names = Names::new();
    visit_type(ty, &mut |r| push_value(&mut names, r));
    names
}

fn signature(f: &FuncDef) -> impl Iterator<Item = &Type> {
    f.params.iter().map(|p| &p.ty).chain([&f.ret])
}

fn article(noun: &str) -> &'static str {
    if noun.starts_with(['a', 'i']) {
        "an"
    } else {
        "a"
    }
}

fn describe(value: &ConstValue) -> &'static str {
    match value {
        ConstValue::Int(..) | ConstValue::Wide(..) => "an integer",
        ConstValue::Bool(_) => "a `bool`",
        ConstValue::Bytes(_) => "`bytes`",
        ConstValue::Unit => "`()`",
        ConstValue::Array(_) => "an array",
        ConstValue::Struct(..) => "a struct",
        ConstValue::Field(..) | ConstValue::WideField(..) => "a field value",
    }
}

impl<'a, N: Size> Checker<'a, N> {
    pub(super) fn constant(&self, name: &str) -> Option<&ir::ConstDef<N>> {
        if self
            .const_ids
            .get(name)
            .is_some_and(|&k| k >= self.visible_consts)
        {
            return None;
        }
        self.consts.iter().find(|c| c.name == name)
    }

    pub(super) fn settle_lengths(&mut self) {
        let ast = self.ast;
        let mut lengths = Names::new();
        for s in &self.struct_decls {
            let types = s.fields.iter().map(|(_, ty, _)| ty);
            visit_generic(&s.generics, types, &mut |r| push_value(&mut lengths, r));
        }
        for f in &ast.funcs {
            visit_generic(&f.generics, signature(f), &mut |r| {
                push_value(&mut lengths, r);
            });
        }
        let mut order = Order::default();
        if !self.arrange_types(&mut order) {
            self.unsettled = true;
            return;
        }
        for (name, span) in lengths {
            if let Some(&k) = self.const_ids.get(name)
                && let Some(cycle) = self.arrange(Item::Const(k), &mut order)
            {
                self.unsettled = true;
                self.cyclic_length(name, &cycle, span);
                return;
            }
        }
        for item in order.items {
            self.settle(item);
        }
    }

    pub(super) fn settle(&mut self, item: Item) {
        if !self.settled.insert(item) {
            return;
        }
        let ast = self.ast;
        match item {
            Item::Alias(k) => {
                let alias = &ast.aliases[k];
                self.alias_types[k] = self.resolve_type(&alias.ty, alias.ty_span);
            }
            Item::Struct(id) => self.resolve_struct(id),
            Item::Generic(decl) => {
                if N::SYMBOLIC {
                    self.define_struct(decl);
                }
            }
            Item::Const(k) => {
                if self.field_slots.is_some() {
                    self.visible_consts = k;
                }
                self.eval_const_decl(&ast.consts[k]);
            }
            Item::Field(f) => {
                if let Some(slots) = self.field_slots {
                    self.visible_consts = slots[f];
                }
                self.check_field_decl(&ast.fields[f]);
            }
        }
        self.visible_consts = usize::MAX;
    }

    pub(super) fn eval_consts_by_need(&mut self) {
        let mut order = Order::default();
        let consts = (0..self.ast.consts.len()).map(Item::Const);
        for item in consts.chain((0..self.ast.fields.len()).map(Item::Field)) {
            if let Some(cycle) = self.arrange(item, &mut order) {
                let (name, at) = self.declared(cycle[0]);
                let message = format!("`{name}` has a cyclic definition");
                self.cyclic(message, &cycle, at);
                self.unsettled = true;
                return;
            }
        }
        for item in order.items {
            self.settle(item);
        }
        let ast = self.ast;
        if let Some(c) = ast.consts.iter().find(|c| self.constant(&c.name).is_none()) {
            self.unsettled = true;
            if self.errors.is_empty() {
                self.errors.push(Diagnostic::error(
                    codes::NOT_CONSTANT,
                    format!("`{}` has no constant value", c.name),
                    c.span,
                ));
            }
        }
    }

    pub(super) fn arrange(&self, start: Item, order: &mut Order) -> Option<Vec<Item>> {
        if order.marks.contains_key(&start) {
            return None;
        }
        order.marks.insert(start, Mark::Active);
        let mut stack = vec![(start, self.dependencies(start).into_iter())];
        while let Some((item, pending)) = stack.last_mut() {
            let Some(next) = pending.next() else {
                order.marks.insert(*item, Mark::Done);
                order.items.push(*item);
                stack.pop();
                continue;
            };
            match order.marks.get(&next) {
                None => {
                    order.marks.insert(next, Mark::Active);
                    stack.push((next, self.dependencies(next).into_iter()));
                }
                Some(Mark::Active) => {
                    let cycle: Vec<Item> = (stack.iter().map(|(item, _)| *item))
                        .skip_while(|item| *item != next)
                        .collect();
                    let unbounded = |item: &Item| match *item {
                        Item::Alias(_) | Item::Const(_) | Item::Generic(_) => true,
                        Item::Struct(id) => self.struct_decls[id].distinct,
                        Item::Field(_) => false,
                    };
                    if cycle.iter().any(unbounded) {
                        return Some(cycle);
                    }
                }
                Some(Mark::Done) => {}
            }
        }
        None
    }

    fn dependencies(&self, item: Item) -> Vec<Item> {
        let mut out = Vec::new();
        let mut visit = |reference: Reference<'_>| match reference {
            Reference::Value(name, _) => {
                out.extend(self.const_ids.get(name).map(|&k| Item::Const(k)));
            }
            Reference::Type(name) => {
                if let Some(&id) = self.struct_ids.get(name) {
                    out.push(Item::Struct(id));
                } else if let Some(&k) = self.aliases.get(name) {
                    out.push(Item::Alias(k));
                } else if let Some(&decl) = self.generic_structs.get(name) {
                    out.push(Item::Generic(decl));
                } else if let Some(f) = self.ast.fields.iter().position(|f| f.name == name)
                    && match (self.field_slots, item) {
                        (None, _) => true,
                        (Some(slots), Item::Const(k)) => slots[f] <= k,
                        (Some(_), _) => false,
                    }
                {
                    out.push(Item::Field(f));
                }
            }
        };
        match item {
            Item::Alias(k) => visit_type(&self.ast.aliases[k].ty, &mut visit),
            Item::Struct(id) => {
                let s = self.struct_decls[id];
                visit_generic(
                    &s.generics,
                    s.fields.iter().map(|(_, ty, _)| ty),
                    &mut visit,
                );
            }
            Item::Generic(decl) => {
                let s = &self.ast.structs[decl];
                visit_generic(
                    &s.generics,
                    s.fields.iter().map(|(_, ty, _)| ty),
                    &mut visit,
                );
            }
            Item::Const(k) => {
                let c = &self.ast.consts[k];
                visit_type(&c.ty, &mut visit);
                visit_expr(&c.value, &mut visit);
            }
            Item::Field(f) => {
                let f = &self.ast.fields[f];
                visit_expr(&f.modulus, &mut visit);
                if let Some(cert) = &f.cert {
                    visit_certificate(cert, &mut visit);
                }
            }
        }
        out
    }

    pub(super) fn declared(&self, item: Item) -> (&'a str, Span) {
        match item {
            Item::Alias(k) => (&self.ast.aliases[k].name, self.ast.aliases[k].span),
            Item::Generic(decl) => (&self.ast.structs[decl].name, self.ast.structs[decl].span),
            Item::Struct(id) => (&self.struct_decls[id].name, self.struct_decls[id].span),
            Item::Const(k) => (&self.ast.consts[k].name, self.ast.consts[k].span),
            Item::Field(f) => (&self.ast.fields[f].name, self.ast.fields[f].span),
        }
    }

    fn cyclic_length(&mut self, name: &str, cycle: &[Item], span: Span) {
        let message = format!("array length `{name}` has a cyclic definition");
        self.cyclic(message, cycle, span);
    }

    pub(super) fn cyclic(&mut self, message: String, cycle: &[Item], span: Span) {
        let (first, at) = self.declared(cycle[0]);
        let mut chain: String = (cycle.iter())
            .flat_map(|item| [self.declared(*item).0, " -> "])
            .collect();
        chain.push_str(first);
        self.errors.push(
            Diagnostic::error(codes::RECURSION, message, span)
                .with_note(chain, Some(at))
                .with_help("define one of them without the others"),
        );
    }

    fn not_a_constant(&mut self, name: &str, kind: &str, span: Span) {
        self.errors.push(
            Diagnostic::error(
                codes::NOT_CONSTANT,
                format!("`{name}` is {kind}, not a constant"),
                span,
            )
            .with_help("a length or width is fixed at compile time: use an integer or a `const`"),
        );
    }

    pub(super) fn parameter_length(&mut self, f: &FuncDef) -> bool {
        for (name, span) in signature(f).flat_map(names_in_type) {
            let item = name.rsplit("::").next().unwrap_or(name);
            if !self.names_member(&f.generics, name)
                && !self.const_ids.contains_key(name)
                && f.generics.position(name).is_none()
                && f.params.iter().any(|p| p.name == item)
            {
                self.not_a_constant(name, "a parameter", span);
                self.unsettled = true;
                return true;
            }
        }
        false
    }

    pub(super) fn constant_lengths(&mut self, names: Names<'_>, scope: &Scope<N>) -> Option<()> {
        for (name, span) in names {
            if let Some(frame) = scope.frames.iter().rposition(|f| f.contains_key(name)) {
                let kind = if frame == 0 {
                    "a parameter"
                } else {
                    "a local variable"
                };
                self.not_a_constant(name, kind, span);
                return None;
            }
            if scope.failed.contains(name) {
                return None;
            }
        }
        Some(())
    }

    pub(super) fn constant_form(&mut self, e: &Expr, what: &str) -> Option<NormalForm> {
        for (name, span) in names_in_expr(e) {
            self.length_name(name, what, span)?;
        }
        self.exact_form(e, what)
    }

    pub(super) fn length(&mut self, length: &Length) -> Option<N> {
        self.measure(length, ARRAY_LENGTH)
    }

    pub(super) fn sized_integer(
        &mut self,
        signed: bool,
        bits: &Length,
        span: Span,
    ) -> Option<types::Type<N>> {
        let width = self.measure(bits, INTEGER_WIDTH)?;
        let Some(n) = width.known() else {
            return Some(types::Type::Wide(WideInt {
                signed,
                bits: width,
            }));
        };
        if let Some(bits) = types::Bits::from_width(n) {
            return Some(crate::IntType { signed, bits }.into());
        }
        let at = match bits {
            Length::Literal(_) => span,
            Length::Expr(e) => e.span(),
        };
        if !WideInt::is_width(n) {
            self.unsettled = true;
            self.errors.push(
                Diagnostic::error(
                    codes::OUT_OF_RANGE,
                    format!("an integer type cannot have {n} bits"),
                    at,
                )
                .with_help("the widths are 8, 16, 32, 64, 128 and the multiples of 256"),
            );
            return None;
        }
        let int = WideInt { signed, bits: n };
        self.within_integer_limit(&format!("`{int}`"), n, at)?;
        Some(types::Type::Wide(WideInt {
            signed,
            bits: width,
        }))
    }

    pub(super) fn within_integer_limit(&mut self, what: &str, bits: u64, at: Span) -> Option<()> {
        let limit = self.max_integer_bits;
        if bits <= limit {
            return Some(());
        }
        self.unsettled = true;
        let error = Diagnostic::error(
            codes::LIMIT,
            format!("{what} needs {bits} bits, over the limit of {limit} bits"),
            at,
        );
        self.errors.push(if limit < MAX_INTEGER_BITS {
            error.with_help(format!(
                "`max_integer_bits` is {limit} in this profile and {MAX_INTEGER_BITS} in the \
                 `researcher` profile"
            ))
        } else {
            error.with_help("no profile has a higher `max_integer_bits`")
        });
        None
    }

    fn measure(&mut self, length: &Length, what: &str) -> Option<N> {
        let e = match length {
            Length::Literal(n) => return Some((*n).into()),
            Length::Expr(e) => e,
        };
        let n = self.eval_length(e, names_in(length), what);
        if n.is_none() {
            self.unsettled = true;
            if self.errors.is_empty() {
                self.errors.push(Diagnostic::error(
                    codes::NOT_CONSTANT,
                    format!("{what} is not a constant expression"),
                    e.span(),
                ));
            }
        }
        n
    }

    fn eval_length(&mut self, e: &Expr, names: Names<'_>, what: &str) -> Option<N> {
        let mut is_generic = false;
        for (name, span) in names {
            self.length_name(name, what, span)?;
            is_generic |= self.binding(name).is_some() || self.is_member(name);
        }
        if is_generic || matches!(e, Expr::Int { ty: None, .. }) || constant::uses_size_function(e)
        {
            let form = self.exact_form(e, what)?;
            return match form.number() {
                Some(n) => self.size(&n, what, e.span()).map(N::from),
                None => N::from_form(form),
            };
        }
        if matches!(e, Expr::Unary { op: UnOp::Neg, .. }) {
            self.errors.push(Diagnostic::error(
                codes::OUT_OF_RANGE,
                format!("{what} cannot be negative"),
                e.span(),
            ));
            return None;
        }
        let n = self.integer(e, what)?;
        self.size(&n, what, e.span()).map(N::from)
    }

    fn integer(&mut self, e: &Expr, what: &str) -> Option<Integer> {
        let budget = std::mem::replace(&mut self.const_budget_words, MAX_CONST_WORDS);
        let value = self.eval_const(e, None);
        self.const_budget_words = budget;
        let value = value?;
        let message = match value {
            ConstValue::Int(n, int) if !int.signed => return Some(n.into()),
            ConstValue::Wide(wide, int) if !int.signed => return Some(wide.value),
            ConstValue::Int(_, int) => {
                format!("{what} must be an unsigned integer, found an `{int}`")
            }
            ConstValue::Wide(_, int) => {
                format!("{what} must be an unsigned integer, found an `{int}`")
            }
            _ => format!("{what} must be an integer, found {}", describe(&value)),
        };
        (self.errors).push(Diagnostic::error(codes::TYPE_MISMATCH, message, e.span()));
        None
    }

    pub(super) fn exact_size(&mut self, e: &Expr, what: &str) -> Option<u64> {
        let n = self.exact_form(e, what)?.number()?;
        self.size(&n, what, e.span())
    }

    pub(super) fn exact_integer(&mut self, e: &Expr, what: &str) -> Option<Integer> {
        self.exact_form(e, what)?.number()
    }

    fn exact_form(&mut self, e: &Expr, what: &str) -> Option<NormalForm> {
        constant::normalize(e, &mut |leaf| match leaf {
            Expr::Int {
                value, ty: None, ..
            } => Ok(value.clone().into()),
            Expr::Local { name, .. } if self.binding(name).is_some() => {
                self.binding_form(name).ok_or(None)
            }
            Expr::Local { name, span } if self.is_member(name) => {
                (self.member_constant(name, *span)).map_or(Err(None), |(_, form)| Ok(form))
            }
            _ => self.integer(leaf, what).map(NormalForm::from).ok_or(None),
        })
        .map_err(|fault| self.errors.extend(fault.as_ref().map(Fault::diagnostic)))
        .ok()
    }

    pub(super) fn size(&mut self, n: &Integer, what: &str, span: Span) -> Option<u64> {
        let size = n.to_u64();
        if size.is_none() {
            self.errors.push(
                Diagnostic::error(
                    codes::OUT_OF_RANGE,
                    format!("{what} {n} does not fit `u64`"),
                    span,
                )
                .with_help(format!("a `usize` is from 0 to {}", u64::MAX)),
            );
        }
        size
    }

    fn length_name(&mut self, name: &str, what: &str, span: Span) -> Option<()> {
        if self.is_member(name) {
            return self.member_constant(name, span).map(|_| ());
        }
        if self.is_type_param(name) {
            self.not_a_constant(name, "a type", span);
            return None;
        }
        self.demand_constant(name);
        if self.binding(name).is_some() || self.constant(name).is_some() {
            return Some(());
        }
        if let Some(&k) = self.const_ids.get(name) {
            if let Some(cycle) = self.arrange(Item::Const(k), &mut Order::default()) {
                self.cyclic_length(name, &cycle, span);
                return None;
            }
            return (k >= self.visible_consts).then_some(());
        }
        let kind = if self.ast.funcs.iter().any(|f| f.name == name) {
            "a function"
        } else if self.struct_ids.contains_key(name) || self.generic_structs.contains_key(name) {
            "a struct"
        } else if name == "bool"
            || crate::IntType::from_name(name).is_some()
            || self.aliases.contains_key(name)
        {
            "a type"
        } else if self.field_ids.contains_key(name) {
            "a field type"
        } else {
            self.errors.push(Diagnostic::error(
                codes::UNKNOWN_NAME,
                format!("unknown constant `{name}` in {} {what}", article(what)),
                span,
            ));
            return None;
        };
        self.not_a_constant(name, kind, span);
        None
    }
}
