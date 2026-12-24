use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use super::generic::{Argument, Binding, Found, MAX_NESTING, bindings, symbolic};
use super::length::{Item, Order};
use super::operator::Purpose;
use super::{Checker, ExprFlow, Resolved, Scope, Signature};
use crate::ast::{
    self, Bound, ConstKind, Expr, FuncDef, GenericParam, Generics, ImplDef, ItemBound, ItemRule,
    Length, ParamKind, TraitDef, TypeArg, TypeName,
};
use crate::constant::{NormalForm, Size};
use crate::ir::{self, ByteOrder, FieldFn};
use crate::preview::Site;
use crate::span::{Diagnostic, Span};
use crate::types::{Label, Type};
use crate::{SELF, codes};

pub(super) const EQUAL: &str = "Equal";
pub(super) const PRIME_FIELD: &str = "PrimeField";
pub(super) const CODEC: &str = "Codec";
const MODULUS: &str = "MODULUS";
const LITTLE_ENDIAN: &str = "LITTLE_ENDIAN";

/// The constants that the language supplies for each named field.
pub(super) const OF_FIELDS: [&str; 2] = [MODULUS, LITTLE_ENDIAN];

/// What `Self` stands for.
#[derive(Debug, Clone)]
pub(super) struct This<N> {
    ty: Type<N>,
    of: Option<usize>,
    /// Whether this is the type of an `impl` instead of the unknown one of a trait.
    is_impl: bool,
}

/// The definition whose parameters the `Type::Param`s of the first pass name.
#[derive(Clone, Copy, Default)]
pub(super) struct Definition<'a> {
    pub params: &'a [GenericParam],
    of: Option<usize>,
    /// Tells definitions with bounds apart, and is 0 for any other.
    pub id: usize,
}

impl<'a> Definition<'a> {
    pub fn new(params: &'a [GenericParam], span: Span) -> Self {
        let has_bounds = params.iter().any(|p| !p.bounds.is_empty());
        Self {
            params,
            of: None,
            id: if has_bounds { span.start + 1 } else { 0 },
        }
    }
}

/// Which parameters the first name of a path is among.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Space {
    Written,
    Definition,
}

/// A trait that the bounds of a path give, with the demands on its associated types.
struct Reached<'a> {
    of: usize,
    items: &'a [ItemBound],
    /// The path and the trait that `Self` means in the demands, or none in a header.
    this: Option<(String, usize)>,
}

#[derive(Debug, Clone)]
pub(super) enum Evidence<'a, N> {
    /// The bounds of the definition say so.
    Assumed,
    /// The language compares the values.
    Equality,
    /// The language encodes the parts one after another.
    Encoding,
    Impl(usize, Vec<Binding<'a, N>>),
}

/// A question that must not need its own answer.
type Goal<N> = (Type<N>, usize, String);

pub(super) struct Traits<'a, N> {
    pub ids: BTreeMap<&'a str, usize>,
    /// The implementations of each trait.
    pub impls: Vec<Vec<usize>>,
    pub inherent: Vec<usize>,
    open: Vec<Goal<N>>,
    /// By type, trait and the definition whose bounds the answer depends on.
    chosen: BTreeMap<(Type<N>, usize, usize), Evidence<'a, N>>,
    /// What the calls through a type or a trait reach.
    pub reached: Vec<(Span, Callee)>,
    /// What each supplied function that reaches anything calls.
    pub supplied: Vec<Vec<Callee>>,
}

pub(super) enum Callee {
    /// A function by the name of its declaration.
    Declared(String),
    /// A supplied function by its place in `Traits::supplied`.
    Supplied(usize),
}

impl<N> Traits<'_, N> {
    /// The declared functions that each call reaches, in the order of the calls to them.
    pub fn members(&self) -> Vec<(Span, String)> {
        let mut members = Vec::new();
        for (span, callee) in &self.reached {
            let (mut names, mut supplied) = (HashSet::new(), HashSet::new());
            let mut open = vec![callee];
            while let Some(callee) = open.pop() {
                match callee {
                    Callee::Declared(name) if names.insert(name) => {
                        members.push((*span, name.clone()));
                    }
                    Callee::Supplied(id) if supplied.insert(*id) => {
                        open.extend(self.supplied[*id].iter().rev());
                    }
                    _ => {}
                }
            }
        }
        members
    }
}

impl<N> Default for Traits<'_, N> {
    fn default() -> Self {
        Self {
            ids: BTreeMap::new(),
            impls: Vec::new(),
            inherent: Vec::new(),
            open: Vec::new(),
            chosen: BTreeMap::new(),
            reached: Vec::new(),
            supplied: Vec::new(),
        }
    }
}

enum Subject<N> {
    Trait(usize),
    /// A generic type without its arguments.
    Head(usize),
    Type(Type<N>),
    /// A type of which only these traits are known. If `or_type`, the type itself is known too.
    Bound {
        ty: Type<N>,
        traits: Vec<usize>,
        or_type: bool,
    },
}

enum Target<'a, N> {
    Function(&'a FuncDef, Found<N>),
    Field(usize, FieldFn),
    Abstract(usize, usize, Type<N>),
    Equality(Type<N>),
    Encoding(Type<N>, Purpose),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Need {
    Type,
    Const,
    Function,
}

impl Need {
    pub fn is_met_by(self, def: &TraitDef, item: &str) -> bool {
        match self {
            Self::Type => def.types.iter().any(|t| t.name == item),
            Self::Const => def.consts.iter().any(|c| c.name == item),
            Self::Function => def.funcs.iter().any(|f| f.name == item),
        }
    }

    pub fn noun(self) -> &'static str {
        match self {
            Self::Type => "associated type",
            Self::Const => "associated constant",
            Self::Function => "function",
        }
    }
}

pub(super) fn member(f: &FuncDef) -> &str {
    f.name.rsplit("::").next().unwrap_or(&f.name)
}

fn agrees<N: Size>(found: &mut Found<N>, at: usize, value: Argument<N>) -> bool {
    match &found[at] {
        Some(known) => *known == value,
        None => {
            found[at] = Some(value);
            true
        }
    }
}

impl<'a, N: Size> Checker<'a, N> {
    pub(super) fn has_members(&self) -> bool {
        !self.ast.traits.is_empty() || !self.ast.impls.is_empty()
    }

    pub(super) fn trait_def(&self, id: usize) -> &'a TraitDef {
        &self.ast.traits[id]
    }

    pub(super) fn is_library_trait(&self, id: usize, name: &str) -> bool {
        let def = self.trait_def(id);
        def.library && def.name.rsplit("::").next() == Some(name)
    }

    pub(super) fn module_of(&self, span: Span) -> usize {
        (self.ast.scopes).partition_point(|scope| scope.start <= span.start)
    }

    fn visible_traits(&self, span: Span) -> &'a [usize] {
        let module = self.module_of(span).checked_sub(1);
        module.map_or(&[], |module| &self.ast.scopes[module].traits)
    }

    /// Whether code at `span` may know the trait.
    fn is_exported(&self, id: usize, span: Span) -> bool {
        let def = self.trait_def(id);
        def.public || self.trusted || self.module_of(def.span) == self.module_of(span)
    }

    pub(super) fn list_traits(&mut self) {
        let ast = self.ast;
        self.traits.impls = vec![Vec::new(); ast.traits.len()];
        for (id, def) in ast.traits.iter().enumerate() {
            self.traits.ids.entry(&def.name).or_insert(id);
        }
        for (at, imp) in ast.impls.iter().enumerate() {
            match &imp.of {
                None => self.traits.inherent.push(at),
                Some((name, _)) => {
                    if let Some(&id) = self.traits.ids.get(name.as_str()) {
                        self.traits.impls[id].push(at);
                    }
                }
            }
        }
    }

    /// Gives `Self` the type of the `impl` block `owner`, whose parameters are bound.
    pub(super) fn enter_owner(&mut self, owner: Option<usize>) -> Option<()> {
        self.this = None;
        let Some(owner) = owner else {
            return Some(());
        };
        let imp = &self.ast.impls[owner];
        let ty = self.resolve_type(&imp.ty, imp.ty_span)?;
        self.this = Some(This {
            ty,
            of: self.trait_of(imp),
            is_impl: true,
        });
        Some(())
    }

    pub(super) fn trait_of(&self, imp: &ImplDef) -> Option<usize> {
        let (name, _) = imp.of.as_ref()?;
        self.traits.ids.get(name.as_str()).copied()
    }

    /// Runs with `Self` as `ty` in the trait `of`, where no parameter is in scope.
    pub(super) fn in_trait<T>(
        &mut self,
        of: usize,
        ty: Type<N>,
        run: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let this = This {
            ty,
            of: Some(of),
            is_impl: false,
        };
        let bound = std::mem::take(&mut self.bound);
        let outer = self.this.replace(this);
        let out = run(self);
        self.bound = bound;
        self.this = outer;
        out
    }

    pub(super) fn this_type(&self) -> Option<&Type<N>> {
        self.this.as_ref().map(|this| &this.ty)
    }

    /// Computes a constant or a field that a signature needs before its turn.
    fn demand(&mut self, item: Item) {
        let mut order = Order::default();
        if self.settled.contains(&item) || self.arrange(item, &mut order).is_some() {
            return;
        }
        let bound = std::mem::take(&mut self.bound);
        let this = self.this.take();
        let definition = std::mem::take(&mut self.definition);
        let nesting = std::mem::take(&mut self.nesting);
        for item in order.into_items() {
            self.settle(item);
        }
        self.bound = bound;
        self.this = this;
        self.definition = definition;
        self.nesting = nesting;
    }

    pub(super) fn demand_constant(&mut self, name: &str) {
        if self.has_members()
            && let Some(&k) = self.const_ids.get(name)
        {
            self.demand(Item::Const(k));
        }
    }

    fn is_subject(&self, mut path: &str) -> bool {
        loop {
            if self.traits.ids.contains_key(path)
                || self.is_type_param(path)
                || self.is_type(path)
                || ast::Type::scalar(path).is_some()
            {
                return true;
            }
            let Some((head, _)) = path.rsplit_once("::") else {
                return false;
            };
            path = head;
        }
    }

    /// Whether `name` in the signature of a definition starts with a type or a trait.
    pub(super) fn names_member(&self, generics: &Generics, name: &str) -> bool {
        let first = name.split("::").next().unwrap_or(name);
        self.has_members()
            && name.contains("::")
            && (first == SELF || generics.has_type(first) || self.is_member(name))
    }

    /// Whether `name` is an item of a type or a trait that an `impl` may supply.
    pub(super) fn is_member(&self, name: &str) -> bool {
        self.has_members()
            && (name.rsplit_once("::")).is_some_and(|(prefix, _)| self.is_subject(prefix))
            && !matches!(self.builtin(name), Some(Resolved::Associated(_, Ok(_))))
            && !(self.trusted && self.fn_sigs.contains_key(name))
    }

    fn roots(&self, name: &str, space: Space) -> Vec<Reached<'a>> {
        let of = match space {
            Space::Written => self.this.as_ref().and_then(|this| this.of),
            Space::Definition => self.definition.of,
        };
        if name == SELF {
            let root = |of| Reached {
                of,
                items: &[],
                this: None,
            };
            return of.into_iter().map(root).collect();
        }
        let param = match space {
            Space::Written => self.binding(name).map(|b| b.param),
            Space::Definition => self.definition.params.iter().find(|p| p.name == name),
        };
        let mut out = Vec::new();
        self.reach(param.map_or(&[], |p| &p.bounds), None, &mut out);
        out
    }

    fn reach(&self, bounds: &'a [Bound], this: Option<(&str, usize)>, out: &mut Vec<Reached<'a>>) {
        for bound in bounds {
            if let Some(&of) = self.traits.ids.get(bound.name.as_str()) {
                out.push(Reached {
                    of,
                    items: &bound.items,
                    this: this.map(|(path, of)| (path.to_string(), of)),
                });
            }
        }
    }

    /// The traits that the bounds of `path` give, with the traits that those require.
    fn reached(&self, path: &str, space: Space) -> Vec<Reached<'a>> {
        let mut out = match path.rsplit_once("::") {
            None => self.roots(path, space),
            Some((parent, item)) => {
                let mut out = Vec::new();
                for from in self.reached(parent, space) {
                    for demand in from.items.iter().filter(|demand| demand.name == item) {
                        if let ItemRule::Implements(bounds) = &demand.rule {
                            let this = from.this.as_ref().map(|(path, of)| (path.as_str(), *of));
                            self.reach(bounds, this, &mut out);
                        }
                    }
                    for ty in &self.trait_def(from.of).types {
                        if ty.name == item {
                            self.reach(&ty.bounds, Some((parent, from.of)), &mut out);
                        }
                    }
                }
                out
            }
        };
        let mut at = 0;
        while at < out.len() {
            let mut required = Vec::new();
            let of = out[at].of;
            self.reach(&self.trait_def(of).bounds, Some((path, of)), &mut required);
            for new in required {
                let is_known = |old: &Reached| {
                    old.of == new.of && old.this == new.this && std::ptr::eq(old.items, new.items)
                };
                if !out.iter().any(is_known) {
                    out.push(new);
                }
            }
            at += 1;
        }
        out
    }

    pub(super) fn required(&self, of: usize) -> Vec<usize> {
        let mut out = vec![of];
        let mut at = 0;
        while at < out.len() {
            for bound in &self.trait_def(out[at]).bounds {
                if let Some(&id) = self.traits.ids.get(bound.name.as_str())
                    && !out.contains(&id)
                {
                    out.push(id);
                }
            }
            at += 1;
        }
        out
    }

    /// Whether the pattern `ty` of an `impl` with these parameters fits `actual`.
    fn matches(
        &mut self,
        generics: &Generics,
        ty: &'a ast::Type,
        actual: &Type<N>,
        found: &mut Found<N>,
    ) -> bool {
        match (ty, actual) {
            (ast::Type::Named(name), _) => {
                if let Some(at) = generics.position(name) {
                    return agrees(found, at, Argument::Type(actual.clone()));
                }
                if let Some(alias) = self.alias(name) {
                    return alias == Some(actual);
                }
                match actual {
                    Type::Field(id) => self.fields[*id].name == *name,
                    Type::Struct(id) => self.struct_ids.get(name.as_str()) == Some(id),
                    _ => false,
                }
            }
            (ast::Type::Instance(name, args), _) if name == crate::STD_BYTES => {
                let width = self.width_of(actual).map(Size::form);
                match (&args[..], width) {
                    ([TypeArg::Const(e)], Some(width)) => {
                        self.matches_constant(generics, e, &width, found)
                    }
                    _ => false,
                }
            }
            (ast::Type::Instance(name, args), Type::Struct(id)) => {
                let Some((decl, actual)) = self.instance_parts(*id) else {
                    return false;
                };
                self.ast.structs[decl].name == *name
                    && args.len() == actual.len()
                    && (args.iter().zip(actual)).all(|pair| match pair {
                        (TypeArg::Type(ty, _), Argument::Type(actual)) => {
                            self.matches(generics, ty, &actual, found)
                        }
                        (TypeArg::Const(e), Argument::Const(form)) => {
                            self.matches_constant(generics, e, &form, found)
                        }
                        _ => false,
                    })
            }
            (ast::Type::Array(ty, length), Type::Array(actual, n)) => {
                self.matches(generics, ty, actual, found)
                    && self.matches_length(generics, length, &n.form(), found)
            }
            (ast::Type::Checked(ty), Type::Struct(id)) => {
                let inner = self.checked.iter().find(|(_, checked)| checked == id);
                let inner = inner.map(|(inner, _)| inner.clone());
                inner.is_some_and(|actual| self.matches(generics, ty, &actual, found))
            }
            (ast::Type::Sized { signed, bits }, _) if actual.is_int() => {
                let width = match (actual, actual.int()) {
                    (Type::Wide(int), _) => int.bits.form(),
                    (_, Some(int)) => u64::from(int.width()).into(),
                    _ => return false,
                };
                actual.is_signed() == *signed && self.matches_length(generics, bits, &width, found)
            }
            (ast::Type::U(bits), Type::U(actual)) | (ast::Type::I(bits), Type::I(actual)) => {
                bits == actual
            }
            (ast::Type::Bool, Type::Bool)
            | (ast::Type::Bytes, Type::Bytes)
            | (ast::Type::Unit, Type::Unit) => true,
            _ => false,
        }
    }

    fn matches_length(
        &mut self,
        generics: &Generics,
        length: &Length,
        actual: &NormalForm,
        found: &mut Found<N>,
    ) -> bool {
        match length {
            Length::Literal(n) => NormalForm::from(*n) == *actual,
            Length::Expr(e) => self.matches_constant(generics, e, actual, found),
        }
    }

    fn matches_constant(
        &mut self,
        generics: &Generics,
        e: &Expr,
        actual: &NormalForm,
        found: &mut Found<N>,
    ) -> bool {
        if let Expr::Local { name, .. } = e
            && let Some(at) = generics.position(name)
        {
            return agrees(found, at, Argument::Const(actual.clone()));
        }
        let form = self.quietly(|this| this.constant_form(e, "constant argument"));
        form.as_ref() == Some(actual)
    }

    /// The parameters of the `impl` block `at` for `ty`, or none if it is for other types. The
    /// names in its header do not mean the parameters that are in scope here.
    fn fit(&mut self, at: usize, ty: &Type<N>) -> Option<Found<N>> {
        let imp = &self.ast.impls[at];
        let mut found = vec![None; imp.generics.params.len()];
        let bound = std::mem::take(&mut self.bound);
        let this = self.this.take();
        let fits = (!imp.all_fields || ty.is_field())
            && self.matches(&imp.generics, &imp.ty, ty, &mut found);
        self.bound = bound;
        self.this = this;
        fits.then_some(found)
    }

    pub(super) fn fitting(&mut self, ty: &Type<N>, of: usize) -> Option<(usize, Found<N>)> {
        let impls = self.traits.impls.get(of)?.clone();
        (impls.into_iter()).find_map(|at| self.fit(at, ty).map(|found| (at, found)))
    }

    pub(super) fn is_opaque(&self, id: usize) -> bool {
        self.struct_declaration(id).is_some_and(|def| def.opaque)
    }

    pub(super) fn is_candidate(&mut self, ty: &Type<N>, of: usize) -> bool {
        match ty {
            Type::Param(_) => self.assumed(ty, of).is_some(),
            _ => self.fitting(ty, of).is_some(),
        }
    }

    /// Whether every part of `ty` has an equality, which may be an implementation of `Equal`.
    fn has_equality(&mut self, ty: &Type<N>, equal: usize) -> bool {
        let mut seen = HashSet::new();
        let mut open = vec![ty.clone()];
        while let Some(part) = open.pop() {
            let ty = part.innermost();
            let is_equatable = match ty {
                _ if self.is_point(ty) => false,
                Type::Param(_) => self.assumed(ty, equal).is_some(),
                Type::Struct(id) if self.is_opaque(*id) => self
                    .quietly(|this| this.implementation(ty, equal, Span::new(0, 0)))
                    .is_some(),
                Type::Struct(id) => {
                    if seen.insert(*id) {
                        let fields = self.structs[*id].fields.iter().rev();
                        open.extend(fields.map(|(_, ty)| ty.clone()));
                    }
                    true
                }
                _ => true,
            };
            if !is_equatable {
                return false;
            }
        }
        true
    }

    pub(super) fn require_equality(&mut self, ty: &Type<N>, span: Span) -> Option<()> {
        if self.is_equatable(ty) {
            return Some(());
        }
        let equal = (0..self.ast.traits.len()).find(|&id| self.is_library_trait(id, EQUAL));
        if equal.is_some_and(|equal| self.has_equality(ty, equal)) {
            return Some(());
        }
        let shown = self.type_str(ty);
        let is_opaque = matches!(ty, Type::Struct(id) if self.is_opaque(*id));
        let message = format!("`{shown}` does not support equality");
        let error = Diagnostic::error(codes::TYPE_MISMATCH, message, span);
        self.errors.push(if is_opaque {
            error.with_help(format!(
                "`{shown}` is opaque, so only its module can say when two values are equal: \
                 implement `{EQUAL}` of `std/algebra.mb` there"
            ))
        } else {
            error
        });
        None
    }

    pub(super) fn missing<T>(&mut self, ty: &Type<N>, of: usize, span: Span) -> Option<T> {
        let message = format!(
            "`{}` does not implement `{}`",
            self.type_str(ty),
            self.trait_def(of).name
        );
        self.errors
            .push(Diagnostic::error(codes::MISSING_IMPL, message, span));
        None
    }

    fn assumed(&mut self, ty: &Type<N>, of: usize) -> Option<Evidence<'a, N>> {
        let Type::Param(path) = ty else {
            return None;
        };
        let reached = self.reached(path, Space::Definition);
        (reached.iter().any(|r| r.of == of)).then_some(Evidence::Assumed)
    }

    /// Runs unless the answer is already being looked for.
    fn prove<T>(
        &mut self,
        goal: Goal<N>,
        span: Span,
        run: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<T> {
        if self.traits.open.contains(&goal) {
            let (ty, of, item) = &goal;
            let mut name = format!("<{} as {}>", self.type_str(ty), self.trait_def(*of).name);
            if !item.is_empty() {
                name = format!("{name}::{item}");
            }
            let message = format!("`{name}` depends on itself");
            self.errors
                .push(Diagnostic::error(codes::RECURSION, message, span));
            return None;
        }
        self.traits.open.push(goal);
        let out = run(self);
        self.traits.open.pop();
        out
    }

    /// How `ty` implements the trait `of`. Reports what is missing.
    pub(super) fn implementation(
        &mut self,
        ty: &Type<N>,
        of: usize,
        span: Span,
    ) -> Option<Evidence<'a, N>> {
        if matches!(ty, Type::Param(_)) {
            let assumed = self.assumed(ty, of);
            return assumed.or_else(|| self.missing(ty, of, span));
        }
        let key = (ty.clone(), of, self.bounds_scope(ty));
        if let Some(known) = self.traits.chosen.get(&key) {
            return Some(known.clone());
        }
        let Some((at, found)) = self.fitting(ty, of) else {
            let is_opaque = matches!(ty, Type::Struct(id) if self.is_opaque(*id));
            if self.is_library_trait(of, EQUAL) && !is_opaque && self.has_equality(ty, of) {
                return Some(Evidence::Equality);
            }
            if self.is_library_trait(of, CODEC) && self.has_parts_with_codec(ty, of) {
                return Some(Evidence::Encoding);
            }
            return self.missing(ty, of, span);
        };
        let imp = &self.ast.impls[at];
        let bound = bindings(&imp.generics, found.into_iter().flatten());
        let name = format!("<{} as {}>", self.type_str(ty), self.trait_def(of).name);
        let goal = (ty.clone(), of, String::new());
        self.prove(goal, span, |this| {
            this.within(&name, bound.clone(), Some(at), span, |this| {
                this.check_predicates(&imp.generics)?;
                this.check_bounds(&imp.generics)
            })
        })?;
        let evidence = Evidence::Impl(at, bound);
        self.traits.chosen.insert(key, evidence.clone());
        Some(evidence)
    }

    /// Checks the bounds of the parameters that are bound.
    pub(super) fn check_bounds(&mut self, generics: &'a Generics) -> Option<()> {
        for param in &generics.params {
            if param.bounds.is_empty() {
                continue;
            }
            let Some(Argument::Type(ty)) = self.binding(&param.name).map(|b| b.value.clone())
            else {
                continue;
            };
            self.check_each_bound(&ty, &param.bounds)?;
        }
        Some(())
    }

    pub(super) fn check_each_bound(&mut self, ty: &Type<N>, bounds: &'a [Bound]) -> Option<()> {
        for bound in bounds {
            let &of = self.traits.ids.get(bound.name.as_str())?;
            self.implementation(ty, of, bound.span)?;
            for item in &bound.items {
                let from = self.item_owner(of, &item.name)?;
                let actual = self.project(ty, from, &item.name, item.span)?;
                match &item.rule {
                    ItemRule::Is(wanted) => {
                        let wanted = self.resolve_type(wanted, item.span)?;
                        if actual != wanted {
                            self.type_mismatch(&wanted, &actual, item.span);
                            return None;
                        }
                    }
                    ItemRule::Implements(bounds) => self.check_each_bound(&actual, bounds)?,
                }
            }
        }
        Some(())
    }

    /// The trait that declares the associated type `item` among `of` and what it requires.
    pub(super) fn item_owner(&self, of: usize, item: &str) -> Option<usize> {
        let mut traits = self.required(of).into_iter();
        traits.find(|&id| Need::Type.is_met_by(self.trait_def(id), item))
    }

    /// The associated type `item` that `ty` has from the trait `of`.
    pub(super) fn project(
        &mut self,
        ty: &Type<N>,
        of: usize,
        item: &str,
        span: Span,
    ) -> Option<Type<N>> {
        if let Type::Param(path) = ty {
            for from in self.reached(path, Space::Definition) {
                let owner = self.item_owner(from.of, item);
                let fixed = from.items.iter().find_map(|demand| match &demand.rule {
                    ItemRule::Is(ty) if demand.name == item => Some((ty, demand.span)),
                    _ => None,
                });
                if owner == Some(of)
                    && let Some((fixed, at)) = fixed
                {
                    return self.in_definition(from.this, |this| this.resolve_type(fixed, at));
                }
            }
            return Some(Type::Param(format!("{path}::{item}")));
        }
        let Evidence::Impl(at, bound) = self.implementation(ty, of, span)? else {
            return None;
        };
        let imp = &self.ast.impls[at];
        let supplied = imp.types.iter().find(|t| t.name == item)?;
        let goal = (ty.clone(), of, item.to_string());
        self.prove(goal, span, |this| {
            let name = format!("<{} as {}>", this.type_str(ty), this.trait_def(of).name);
            this.within(&name, bound, Some(at), span, |this| {
                this.resolve_type(&supplied.ty, supplied.span)
            })
        })
    }

    /// Resolves what a header or a trait writes, with `Self` as the parameter path `this`.
    fn in_definition<T>(
        &mut self,
        this: Option<(String, usize)>,
        run: impl FnOnce(&mut Self) -> Option<T>,
    ) -> Option<T> {
        let bound = symbolic(self.definition.params);
        let outer = std::mem::replace(&mut self.bound, bound);
        let this = this.map(|(path, of)| This {
            of: Some(of),
            ty: Type::Param(path),
            is_impl: false,
        });
        let outer_this = std::mem::replace(&mut self.this, this);
        let out = run(self);
        self.bound = outer;
        self.this = outer_this;
        out
    }

    pub(super) fn associated_constant(
        &mut self,
        ty: &Type<N>,
        of: usize,
        item: &str,
        span: Span,
    ) -> Option<NormalForm> {
        if let Type::Param(path) = ty {
            return Some(NormalForm::parameter(&format!("{path}::{item}")));
        }
        let (at, bound) = match self.implementation(ty, of, span)? {
            Evidence::Impl(at, bound) => (at, bound),
            Evidence::Encoding => return self.encoded_size(ty, of, span),
            Evidence::Assumed | Evidence::Equality => return None,
        };
        let imp = &self.ast.impls[at];
        if let (Type::Field(id), true) = (ty, imp.all_fields && item == LITTLE_ENDIAN) {
            let is_little = self.fields[*id].encoding == ByteOrder::Little;
            return Some(u64::from(is_little).into());
        }
        if let (Type::Field(id), true) = (ty, imp.all_fields && item == MODULUS) {
            let name = self.fields[*id].name.clone();
            let decl = self.ast.fields.iter().position(|f| f.name == name)?;
            self.demand(Item::Field(decl));
            if !self.field_ok[*id] {
                self.unsettled = true;
                if self.errors.is_empty() {
                    let message = format!("the modulus of `{name}` depends on itself");
                    self.errors
                        .push(Diagnostic::error(codes::RECURSION, message, span));
                }
                return None;
            }
            return Some(self.fields[*id].modulus().into());
        }
        let supplied = imp.consts.iter().find(|c| c.name == item)?;
        let goal = (ty.clone(), of, item.to_string());
        self.prove(goal, span, |this| {
            let name = format!("<{} as {}>", this.type_str(ty), this.trait_def(of).name);
            this.within(&name, bound, Some(at), span, |this| {
                let form = this.constant_form(&supplied.value, "associated constant")?;
                if let Some(n) = form.number() {
                    this.check_constant(supplied.kind, &n, supplied.value.span())?;
                }
                Some(form)
            })
        })
    }

    fn subject(&mut self, prefix: &str, span: Span) -> Option<Subject<N>> {
        if prefix.matches("::").count() > MAX_NESTING {
            let message = format!("a path has more than {MAX_NESTING} names");
            self.errors
                .push(Diagnostic::error(codes::LIMIT, message, span));
            return None;
        }
        if let Some(&id) = self.traits.ids.get(prefix) {
            return Some(Subject::Trait(id));
        }
        if self.is_type_param(prefix) {
            let ty = self.resolve_type(&ast::Type::Named(prefix.into()), span)?;
            let of_impl = self.this.as_ref().is_some_and(|this| this.is_impl)
                && prefix.split("::").next() == Some(SELF);
            if of_impl && prefix == SELF {
                return Some(Subject::Type(ty));
            }
            let mut traits = Vec::new();
            for from in self.reached(prefix, Space::Written) {
                if !traits.contains(&from.of) {
                    traits.push(from.of);
                }
            }
            return Some(Subject::Bound {
                or_type: of_impl && !matches!(ty, Type::Param(_)),
                ty,
                traits,
            });
        }
        if let Some(&decl) = self.generic_structs.get(prefix) {
            return Some(Subject::Head(decl));
        }
        let ty = ast::Type::scalar(prefix).unwrap_or_else(|| ast::Type::Named(prefix.into()));
        self.resolve_type(&ty, span).map(Subject::Type)
    }

    fn no_item<T>(&mut self, prefix: &str, item: &str, need: Need, span: Span) -> Option<T> {
        let noun = need.noun();
        let message = if self.binding(prefix).is_some() {
            format!("the type parameter `{prefix}` has no item `{item}`")
        } else {
            format!("`{prefix}` has no {noun} `{item}`")
        };
        let error = Diagnostic::error(codes::UNKNOWN_NAME, message, span);
        self.errors.push(if self.is_type_param(prefix) {
            error.with_help(format!(
                "a bound on it must name a trait that declares `{item}`"
            ))
        } else {
            error
        });
        None
    }

    fn only(
        &mut self,
        prefix: &str,
        item: &str,
        need: Need,
        traits: &[usize],
        span: Span,
    ) -> Option<usize> {
        let [first, second, ..] = traits else {
            return traits.first().copied();
        };
        let (first, second) = (&self.trait_def(*first).name, &self.trait_def(*second).name);
        let message = format!("both `{first}` and `{second}` supply `{item}` of `{prefix}`");
        let error = Diagnostic::error(codes::AMBIGUOUS_ITEM, message, span);
        self.errors.push(if need == Need::Function {
            error.with_help(format!("name the trait, as in `{first}::{item}(..)`"))
        } else {
            error
        });
        None
    }

    /// The traits with `item` that code at `span` can use without naming them, on a type of the
    /// module `home`.
    fn known_suppliers(
        &self,
        home: Option<usize>,
        item: &str,
        need: Need,
        span: Span,
    ) -> Vec<usize> {
        let mut known = self.visible_traits(span).to_vec();
        if let Some(of) = self.this.as_ref().and_then(|this| this.of) {
            known.extend(self.required(of));
        }
        for (id, impls) in self.traits.impls.iter().enumerate() {
            let is_there = |&at: &usize| Some(self.module_of(self.ast.impls[at].span)) == home;
            if self.is_exported(id, span) && impls.iter().any(is_there) {
                known.push(id);
            }
        }
        known.sort_unstable();
        known.dedup();
        known.retain(|&id| need.is_met_by(self.trait_def(id), item));
        known
    }

    /// The trait that supplies `item` of a type to code at `span`.
    fn supplier(
        &mut self,
        prefix: &str,
        ty: &Type<N>,
        item: &str,
        need: Need,
        span: Span,
    ) -> Option<usize> {
        let home = self.home(ty);
        let mut candidates = self.known_suppliers(home, item, need, span);
        let declares = candidates.first().copied();
        candidates.retain(|&id| {
            self.fitting(ty, id).is_some()
                || self.is_library_trait(id, EQUAL) && self.has_equality(ty, id)
                || self.is_library_trait(id, CODEC) && self.has_parts_with_codec(ty, id)
        });
        if candidates.is_empty() {
            return match declares {
                Some(of) => self.missing(ty, of, span),
                None => self.no_item(prefix, item, need, span),
            };
        }
        let is_opaque = matches!(ty, Type::Struct(id) if self.is_opaque(*id));
        if candidates.len() > 1 && !is_opaque {
            candidates.retain(|&id| !self.is_library_trait(id, CODEC));
        }
        self.only(prefix, item, need, &candidates, span)
    }

    /// The type and the trait that supply the associated type or constant `name`.
    fn associated(
        &mut self,
        name: &str,
        need: Need,
        span: Span,
    ) -> Option<(Type<N>, usize, &'a str)> {
        let (prefix, item) = name.rsplit_once("::")?;
        let (ty, of) = match self.subject(prefix, span)? {
            Subject::Trait(_) | Subject::Head(_) => {
                let message = format!("`{name}` does not say for which type");
                let error = Diagnostic::error(codes::CANNOT_INFER, message, span);
                self.errors
                    .push(error.with_help("give the type a name with `type NAME = ..;`"));
                return None;
            }
            Subject::Type(ty) => {
                let of = self.supplier(prefix, &ty, item, need, span)?;
                (ty, of)
            }
            Subject::Bound {
                ty,
                mut traits,
                or_type,
            } => {
                traits.retain(|&id| need.is_met_by(self.trait_def(id), item));
                let of = match (traits.is_empty(), or_type) {
                    (true, true) => self.supplier(prefix, &ty, item, need, span)?,
                    (true, false) => return self.no_item(prefix, item, need, span),
                    _ => self.only(prefix, item, need, &traits, span)?,
                };
                (ty, of)
            }
        };
        let def = self.trait_def(of);
        let types = def.types.iter().map(|t| t.name.as_str());
        let consts = def.consts.iter().map(|c| c.name.as_str());
        let item = types.chain(consts).find(|declared| *declared == item)?;
        Some((ty, of, item))
    }

    /// Reports `name` if nothing did, so that no statement is dropped without an error.
    pub(super) fn or_unresolved<T>(&mut self, name: &str, span: Span, out: Option<T>) -> Option<T> {
        if out.is_none() && self.errors.is_empty() {
            let message = format!("cannot resolve `{name}`");
            self.errors
                .push(Diagnostic::error(codes::UNKNOWN_NAME, message, span));
        }
        out
    }

    pub(super) fn member_type(&mut self, name: &TypeName, span: Span) -> Option<Type<N>> {
        let (ty, of, item) = self.associated(name, Need::Type, span)?;
        if let Some(start) = name.start() {
            let declared = self.trait_def(of).types.iter().find(|t| t.name == item);
            self.uses_member(name, Span::new(start, start + 1), declared.map(|t| t.span));
        }
        self.project(&ty, of, item, span)
    }

    pub(super) fn member_constant(
        &mut self,
        name: &str,
        span: Span,
    ) -> Option<(ConstKind, NormalForm)> {
        let (ty, of, item) = self.associated(name, Need::Const, span)?;
        let consts = &self.trait_def(of).consts;
        let declared = consts.iter().find(|c| c.name == item)?;
        let kind = declared.kind;
        self.uses_member(name, span, Some(declared.span));
        let form = self.associated_constant(&ty, of, item, span)?;
        Some((kind, form))
    }

    /// Records that the path `name` at `path` ends with the item of a type or a trait `declared`
    /// there, and the associated types before it.
    fn uses_member(&mut self, name: &str, path: Span, declared: Option<Span>) {
        if self.names.is_none() {
            return;
        }
        let mut found = vec![declared];
        let mut before = name;
        while let Some((shorter, _)) = before.rsplit_once("::")
            && self.is_member(shorter)
        {
            let associated = self.associated(shorter, Need::Type, path);
            found.push(associated.and_then(|(_, of, item)| {
                let declared = self.trait_def(of).types.iter().find(|t| t.name == item);
                declared.map(|t| t.span)
            }));
            before = shorter;
        }
        if let Some(names) = &mut self.names {
            for (after, declared) in (0..).zip(found) {
                if let Some(declared) = declared {
                    names.uses(Site::path_end(path, after), Site::name(declared));
                }
            }
        }
    }

    /// Records the item of a trait that each item of an `impl` supplies, and those that the bounds
    /// name.
    pub(super) fn uses_interfaces(&mut self) {
        if self.names.is_none() {
            return;
        }
        let ast = self.ast;
        let impls = ast.impls.iter();
        let impls = impls.filter_map(|imp| Some((imp, self.trait_def(self.trait_of(imp)?))));
        let mut supplied = Vec::new();
        for (imp, def) in impls {
            for item in &imp.types {
                let of = def.types.iter().find(|of| of.name == item.name);
                supplied.extend(of.map(|of| (item.span, of.span)));
            }
            for item in &imp.consts {
                let of = def.consts.iter().find(|of| of.name == item.name);
                supplied.extend(of.map(|of| (item.span, of.span)));
            }
            for f in &ast.funcs[imp.funcs.clone()] {
                let of = def.funcs.iter().find(|of| of.name == member(f));
                supplied.extend(of.map(|of| (f.span, of.span)));
            }
        }
        for def in &ast.traits {
            self.items_of_bounds(&def.bounds, &mut supplied);
            for ty in &def.types {
                self.items_of_bounds(&ty.bounds, &mut supplied);
            }
        }
        let generics = (ast.structs.iter().map(|s| &s.generics))
            .chain(ast.funcs.iter().map(|f| &f.generics))
            .chain(ast.impls.iter().map(|imp| &imp.generics));
        for param in generics.flat_map(|generics| &generics.params) {
            self.items_of_bounds(&param.bounds, &mut supplied);
        }
        if let Some(names) = &mut self.names {
            for (at, declared) in supplied {
                names.uses(Site::name(at), Site::name(declared));
            }
        }
    }

    fn items_of_bounds(&self, bounds: &[Bound], found: &mut Vec<(Span, Span)>) {
        for bound in bounds {
            for item in &bound.items {
                let of = self.traits.ids.get(bound.name.as_str());
                let of = of.and_then(|&of| self.item_owner(of, &item.name));
                let types = of.iter().flat_map(|&of| &self.trait_def(of).types);
                let declared = types.filter(|ty| ty.name == item.name);
                found.extend(declared.map(|ty| (item.span, ty.span)));
                if let ItemRule::Implements(bounds) = &item.rule {
                    self.items_of_bounds(bounds, found);
                }
            }
        }
    }

    /// The kind of an associated constant, if every trait that could supply it agrees.
    pub(super) fn member_kind(&self, name: &str) -> Option<ConstKind> {
        if !self.is_member(name) || name.matches("::").count() > MAX_NESTING {
            return None;
        }
        let (prefix, item) = name.rsplit_once("::")?;
        let kind = |def: &TraitDef| def.consts.iter().find(|c| c.name == item).map(|c| c.kind);
        let bound = self.reached(prefix, Space::Written).into_iter();
        let mut kinds: Vec<_> = bound.filter_map(|r| kind(self.trait_def(r.of))).collect();
        if kinds.is_empty() {
            kinds.extend(self.ast.traits.iter().filter_map(kind));
        }
        let first = *kinds.first()?;
        kinds.iter().all(|kind| *kind == first).then_some(first)
    }

    /// The module that declares `ty`, unless the language does.
    pub(super) fn home(&self, ty: &Type<N>) -> Option<usize> {
        let span = match ty {
            Type::Struct(id) => self.struct_declaration(*id)?.span,
            Type::Field(id) => {
                let name = &self.fields[*id].name;
                self.ast.fields.iter().find(|f| f.name == *name)?.span
            }
            _ => return None,
        };
        (span.start < span.end).then(|| self.module_of(span))
    }

    fn inherent(
        &mut self,
        wanted: impl Fn(&mut Self, usize) -> Option<Found<N>>,
        item: &str,
        span: Span,
    ) -> Option<Vec<(&'a FuncDef, Found<N>)>> {
        let ast = self.ast;
        let mut out = Vec::new();
        for at in self.traits.inherent.clone() {
            let mut funcs = ast.funcs[ast.impls[at].funcs.clone()].iter();
            if let Some(f) = funcs.find(|f| member(f) == item)
                && let Some(found) = wanted(self, at)
            {
                if !f.public && !self.trusted && self.module_of(f.span) != self.module_of(span) {
                    let error = Diagnostic::error(
                        codes::PRIVATE_ITEM,
                        format!("`{}` is private", f.name),
                        span,
                    );
                    self.errors
                        .push(error.with_note("defined here", Some(f.span)));
                    return None;
                }
                out.push((f, found));
            }
        }
        Some(out)
    }

    fn dispatch(
        &mut self,
        ty: Type<N>,
        of: usize,
        item: &str,
        span: Span,
    ) -> Option<Target<'a, N>> {
        let ast = self.ast;
        Some(match self.implementation(&ty, of, span)? {
            Evidence::Assumed => {
                let at = self
                    .trait_def(of)
                    .funcs
                    .iter()
                    .position(|f| f.name == item)?;
                Target::Abstract(of, at, ty)
            }
            Evidence::Equality => Target::Equality(ty),
            Evidence::Encoding if N::SYMBOLIC => {
                let funcs = &self.trait_def(of).funcs;
                Target::Abstract(of, funcs.iter().position(|f| f.name == item)?, ty)
            }
            Evidence::Encoding => Target::Encoding(ty, Purpose::of_codec(item)?),
            Evidence::Impl(at, bound) => {
                let mut funcs = ast.funcs[ast.impls[at].funcs.clone()].iter();
                let f = funcs.find(|f| member(f) == item)?;
                Target::Function(f, bound.into_iter().map(|b| Some(b.value)).collect())
            }
        })
    }

    /// The type that operands and the expected result give `Self` in a function of a trait.
    fn implied_self(
        &mut self,
        of: usize,
        item: &str,
        args: &[Expr],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
    ) -> Option<Type<N>> {
        let f = self.trait_def(of).funcs.iter().find(|f| f.name == item)?;
        let generics = Generics {
            params: vec![GenericParam {
                name: SELF.to_string(),
                kind: ParamKind::Type,
                bounds: Vec::new(),
                span: f.span,
            }],
            predicates: Vec::new(),
        };
        let mut found = vec![None];
        for (p, a) in f.params.iter().zip(args) {
            if found[0].is_none() {
                let actual = self.shape(a, scope);
                self.match_shape(&generics, &p.ty, &actual, &mut found);
            }
        }
        if let Some(expected) = expected {
            self.match_type(&generics, &f.ret, expected, &mut found);
        }
        match found.pop()? {
            Some(Argument::Type(ty)) => Some(ty),
            _ => None,
        }
    }

    fn target(
        &mut self,
        name: &str,
        args: &[Expr],
        expected: Option<&Type<N>>,
        scope: &Scope<N>,
        span: Span,
    ) -> Option<Target<'a, N>> {
        const NEED: Need = Need::Function;
        let (prefix, item) = name.rsplit_once("::")?;
        match self.subject(prefix, span)? {
            Subject::Trait(of) => {
                if !NEED.is_met_by(self.trait_def(of), item) {
                    return self.no_item(prefix, item, NEED, span);
                }
                let Some(ty) = self.implied_self(of, item, args, expected, scope) else {
                    return self.unnamed_type(name, item, span);
                };
                self.dispatch(ty, of, item, span)
            }
            Subject::Bound {
                ty,
                mut traits,
                or_type,
            } => {
                traits.retain(|&id| NEED.is_met_by(self.trait_def(id), item));
                if traits.is_empty() {
                    return if or_type {
                        self.type_target(prefix, ty, item, span)
                    } else {
                        self.no_item(prefix, item, NEED, span)
                    };
                }
                let of = self.only(prefix, item, NEED, &traits, span)?;
                self.dispatch(ty, of, item, span)
            }
            Subject::Type(ty) => self.type_target(prefix, ty, item, span),
            Subject::Head(decl) => self.head_target(name, decl, (args, expected), scope, span),
        }
    }

    fn unnamed_type<T>(&mut self, name: &str, item: &str, span: Span) -> Option<T> {
        let message = format!("cannot infer the type that `{name}` is called on");
        let error = Diagnostic::error(codes::CANNOT_INFER, message, span);
        self.errors.push(error.with_help(format!(
            "name the type, as in `NAME::{item}(..)` after `type NAME = ..;`"
        )));
        None
    }

    fn type_target(
        &mut self,
        prefix: &str,
        ty: Type<N>,
        item: &str,
        span: Span,
    ) -> Option<Target<'a, N>> {
        let own = self.inherent(|this, at| this.fit(at, &ty), item, span)?;
        if let Some((f, found)) = own.into_iter().next() {
            return Some(Target::Function(f, found));
        }
        if let Type::Field(id) = ty
            && let Some(f) = FieldFn::ASSOCIATED.into_iter().find(|f| f.name() == item)
        {
            return Some(Target::Field(id, f));
        }
        let of = self.supplier(prefix, &ty, item, Need::Function, span)?;
        self.dispatch(ty, of, item, span)
    }

    /// A call on a generic type without its arguments, which the call then has to fix.
    fn head_target(
        &mut self,
        name: &str,
        decl: usize,
        (args, expected): (&[Expr], Option<&Type<N>>),
        scope: &Scope<N>,
        span: Span,
    ) -> Option<Target<'a, N>> {
        let ast = self.ast;
        let head = ast.structs[decl].name.as_str();
        let (prefix, item) = name.rsplit_once("::")?;
        let is_head = |at: usize| match &ast.impls[at].ty {
            ast::Type::Instance(name, _) => name == head,
            ast::Type::Named(alias) => {
                let alias = ast.aliases.iter().find(|a| a.name == *alias);
                alias.is_some_and(|a| matches!(&a.ty, ast::Type::Instance(name, _) if name == head))
            }
            _ => false,
        };
        let open = |at: usize| vec![None; ast.impls[at].generics.params.len()];
        let mut own = self.inherent(|_, at| is_head(at).then(|| open(at)), item, span)?;
        if own.len() > 1 {
            return self.unnamed_type(name, item, span);
        }
        if let Some((f, found)) = own.pop() {
            return Some(Target::Function(f, found));
        }
        let home = Some(self.module_of(ast.structs[decl].span));
        let mut candidates = self.known_suppliers(home, item, Need::Function, span);
        candidates.retain(|&id| self.traits.impls[id].iter().any(|&at| is_head(at)));
        if candidates.is_empty() {
            return self.no_item(prefix, item, Need::Function, span);
        }
        let of = self.only(prefix, item, Need::Function, &candidates, span)?;
        if let Some(ty) = self.implied_self(of, item, args, expected, scope) {
            let is_instance = matches!(ty, Type::Struct(id) if self.is_instance_of(id, decl));
            if !is_instance {
                let message = format!(
                    "`{name}` is called on `{}`, which is no `{head}`",
                    self.type_str(&ty)
                );
                self.errors
                    .push(Diagnostic::error(codes::TYPE_MISMATCH, message, span));
                return None;
            }
            return self.dispatch(ty, of, item, span);
        }
        let mut impls = self.traits.impls[of].iter().filter(|&&at| is_head(at));
        let (Some(&at), None) = (impls.next(), impls.next()) else {
            return self.unnamed_type(name, item, span);
        };
        let mut funcs = ast.funcs[ast.impls[at].funcs.clone()].iter();
        let f = funcs.find(|f| member(f) == item)?;
        Some(Target::Function(f, open(at)))
    }

    pub(super) fn abstract_signature(
        &mut self,
        of: usize,
        at: usize,
        ty: Type<N>,
    ) -> Option<(Signature<N>, ir::Labels)> {
        let f = &self.trait_def(of).funcs[at];
        self.in_trait(of, ty, |this| {
            let errors = this.errors.len();
            let signature = this.resolve_types(&f.params, &f.ret, f.span);
            (this.errors.len() == errors).then_some(signature)
        })
    }

    fn abstract_name(&self, of: usize, at: usize) -> String {
        let def = self.trait_def(of);
        format!("{}::{}", def.name, def.funcs[at].name)
    }

    fn refuse_arguments(&mut self, name: &str, args: &[TypeArg], span: Span) -> Option<()> {
        if args.is_empty() {
            return Some(());
        }
        let error = super::no_arguments(&format!("`{name}`"), args, span);
        self.errors.push(error);
        None
    }

    pub(super) fn member_call(
        &mut self,
        (name, type_args, args): (&str, &[TypeArg], &[Expr]),
        span: Span,
        expected: Option<&Type<N>>,
        flow: ExprFlow<'_, N>,
    ) -> Option<ir::Expr<N>> {
        let ExprFlow { scope, edges } = flow;
        let target = self.or_operand_error(args, scope, |this| {
            this.target(name, args, expected, scope, span)
        })?;
        let declared = match &target {
            Target::Function(f, _) => Some(f.span),
            Target::Abstract(of, at, _) => Some(self.trait_def(*of).funcs[*at].span),
            Target::Field(..) | Target::Equality(_) | Target::Encoding(..) => None,
        };
        self.uses_member(name, span, declared);
        let mut generic = None;
        let (callee, signature) = match target {
            Target::Field(id, f) => {
                self.refuse_arguments(name, type_args, span)?;
                let flow = ExprFlow { scope, edges };
                let builtin = Resolved::Associated(id, Ok(f));
                return self.check_builtin(builtin, args, span, expected.cloned(), flow);
            }
            Target::Equality(ty) => {
                self.refuse_arguments(name, type_args, span)?;
                self.check_arity(name, 2, args.len(), span)?;
                let lhs = self.check_expr(&args[0], Some(ty.clone()), scope, edges)?;
                let rhs = self.check_expr(&args[1], Some(ty.clone()), scope, edges)?;
                return self.equality(&ty, lhs, rhs, span, edges);
            }
            Target::Encoding(ty, purpose) => {
                self.refuse_arguments(name, type_args, span)?;
                let callee = self.supplied_function(&ty, purpose, span)?;
                let signature = self.fn_sigs.get(&*callee)?.clone();
                (callee, signature)
            }
            Target::Abstract(of, at, ty) => {
                self.refuse_arguments(name, type_args, span)?;
                let (signature, _) = self.abstract_signature(of, at, ty)?;
                (Arc::from(self.abstract_name(of, at)), signature)
            }
            Target::Function(f, found) => {
                if !N::SYMBOLIC {
                    let callee = Callee::Declared(f.name.clone());
                    self.traits.reached.push((span, callee));
                }
                if f.generics.is_empty() {
                    self.refuse_arguments(name, type_args, span)?;
                    let signature = self.fn_sigs.get(f.name.as_str())?.clone();
                    (Arc::from(f.name.as_str()), signature)
                } else {
                    self.check_arity(name, f.params.len(), args.len(), span)?;
                    generic = Some(f);
                    let bound = self.or_operand_error(args, scope, |this| {
                        this.call_arguments(f, found, (type_args, args), expected, scope, span)
                    })?;
                    self.function_instance(f, bound, span)?
                }
            }
        };
        self.check_arity(name, signature.params.len(), args.len(), span)?;
        let flow = ExprFlow { scope, edges };
        self.finish_call((callee, generic), signature, args, span, flow)
    }

    pub(super) fn interface_call(
        &mut self,
        (of, item): (usize, &str),
        ty: Type<N>,
        args: Vec<ir::Expr<N>>,
        span: Span,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<ir::Expr<N>> {
        let (name, signature) = match self.dispatch(ty, of, item, span)? {
            Target::Abstract(of, at, ty) => {
                let (signature, _) = self.abstract_signature(of, at, ty)?;
                (Arc::from(self.abstract_name(of, at)), signature)
            }
            Target::Function(f, found) => {
                if !N::SYMBOLIC {
                    let callee = Callee::Declared(f.name.clone());
                    self.traits.reached.push((span, callee));
                }
                if f.generics.is_empty() {
                    let signature = self.fn_sigs.get(f.name.as_str())?.clone();
                    (Arc::from(f.name.as_str()), signature)
                } else {
                    let bound = bindings(&f.generics, found.into_iter().flatten());
                    self.function_instance(f, bound, span)?
                }
            }
            Target::Encoding(ty, purpose) => {
                let callee = self.supplied_function(&ty, purpose, span)?;
                let signature = self.fn_sigs.get(&*callee)?.clone();
                (callee, signature)
            }
            Target::Field(..) | Target::Equality(_) => {
                unreachable!("an operator calls an implementation or a bound")
            }
        };
        edges.push(name.clone());
        Some(ir::Expr::Call {
            name,
            args,
            ret: signature.ret,
            span,
        })
    }

    /// The result type of a call through a type or a trait, from its operands alone.
    pub(super) fn member_result(
        &mut self,
        (name, type_args, args): (&str, &[TypeArg], &[Expr]),
        scope: &Scope<N>,
        span: Span,
    ) -> Option<Type<N>> {
        match self.target(name, args, None, scope, span)? {
            Target::Field(id, f) => self.field_result(id, f, span),
            Target::Equality(_) => Some(Type::Bool),
            Target::Encoding(ty, purpose) => {
                let callee = self.supplied_function(&ty, purpose, span)?;
                Some(self.fn_sigs.get(&*callee)?.ret.clone())
            }
            Target::Abstract(of, at, ty) => {
                (self.abstract_signature(of, at, ty)).map(|(signature, _)| signature.ret)
            }
            Target::Function(f, _) if f.generics.is_empty() => {
                Some(self.fn_sigs.get(f.name.as_str())?.ret.clone())
            }
            Target::Function(f, found) => {
                let bound = self.call_arguments(f, found, (type_args, args), None, scope, span)?;
                self.within(name, bound, f.owner, span, |this| {
                    this.resolve_declared(&f.ret, f.span).map(|(ty, _)| ty)
                })
            }
        }
    }

    /// A function for each one of a trait, for the secrecy check of the definitions. Its result
    /// holds every argument, unless the trait declares it `public`.
    pub(super) fn abstract_functions(&mut self) -> Vec<ir::FuncDef<N>> {
        let mut out = Vec::new();
        for (of, def) in self.ast.traits.iter().enumerate() {
            self.enter_trait(of);
            for (at, f) in def.funcs.iter().enumerate() {
                let this = Type::Param(SELF.to_string());
                let Some((signature, labels)) = self.abstract_signature(of, at, this) else {
                    continue;
                };
                let names = f.params.iter().map(|p| p.name.clone());
                let params: Vec<_> = names.zip(signature.params).collect();
                let elements = (params.iter())
                    .map(|(name, ty)| ir::Expr::Local {
                        name: name.clone(),
                        ty: ty.clone(),
                        span: f.span,
                    })
                    .collect();
                let value = (labels.ret != Some(Label::Public)).then_some(ir::Expr::ArrayLit {
                    elements,
                    elem_ty: Type::Unit,
                    len: 0.into(),
                    span: f.span,
                });
                let body = ir::Stmt::Return {
                    value,
                    span: f.span,
                };
                out.push(ir::FuncDef {
                    name: self.abstract_name(of, at),
                    args_at: None,
                    params,
                    ret: signature.ret,
                    labels,
                    contract: ir::Contract::default(),
                    body: ir::Block {
                        stmts: vec![body],
                        span: f.span,
                    },
                    span: f.span,
                });
            }
        }
        self.definition = Definition::default();
        out
    }

    fn enter_trait(&mut self, of: usize) {
        self.bound.clear();
        self.this = None;
        self.definition = Definition {
            params: &[],
            of: Some(of),
            id: self.trait_def(of).span.start + 1,
        };
    }

    /// Refuses code outside the module of an opaque structure that uses its fields.
    pub(super) fn refuse_opaque(&mut self, ty: &Type<N>, what: &str, span: Span) -> Option<()> {
        let Type::Struct(id) = ty else {
            return Some(());
        };
        let Some(def) = self.struct_declaration(*id).filter(|def| def.opaque) else {
            return Some(());
        };
        if self.trusted || self.module_of(def.span) == self.module_of(span) {
            return Some(());
        }
        let message = format!("only the module of the opaque `{}` can {what}", def.name);
        let error = Diagnostic::error(codes::PRIVATE_ITEM, message, span);
        self.errors
            .push(error.with_note("declared here", Some(def.span)));
        None
    }
}
