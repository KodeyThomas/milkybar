use super::Checker;
use super::generic::{Argument, related};
use super::length::{names_in_type, type_names};
use super::traits::{CODEC, EQUAL, Need, OF_FIELDS, PRIME_FIELD, member};
use crate::ast::{Bound, FuncDef, Generics, ImplDef, ItemRule};
use crate::constant::{NormalForm, Size};
use crate::span::{Diagnostic, Span};
use crate::types::{Label, Type};
use crate::{SELF, codes};

/// Whether `form` is a parameter, which joins `used`, or a number.
fn is_plain(form: &NormalForm, used: &mut Vec<String>) -> bool {
    match form.as_parameter() {
        Some(name) => {
            used.push(name.to_string());
            !name.contains("::")
        }
        None => form.number().is_some(),
    }
}

impl<'a, N: Size> Checker<'a, N> {
    fn item_error(&mut self, code: &'static str, message: String, span: Span, related: Span) {
        let error = Diagnostic::error(code, message, span);
        self.errors
            .push(error.with_note("the trait declares it here", Some(related)));
    }

    /// Checks that the requirements of the traits end and that each `impl` has the items of its
    /// trait. Nothing is looked up before that.
    pub(super) fn check_trait_items(&mut self) {
        let ast = self.ast;
        for def in &ast.traits {
            let types = def.types.iter().map(|t| (&t.name, t.span));
            let consts = def.consts.iter().map(|c| (&c.name, c.span));
            let funcs = def.funcs.iter().map(|f| (&f.name, f.span));
            self.refuse_repeated(types.chain(consts).chain(funcs));
            for f in &def.funcs {
                self.refuse_repeated(f.params.iter().map(|p| (&p.name, p.span)));
            }
        }
        self.check_trait_cycles();
        if !self.errors.is_empty() {
            return;
        }
        let mut errors = Vec::new();
        for (of, def) in ast.traits.iter().enumerate() {
            self.check_header(&def.bounds, &|_| false, &mut errors);
            for (at, ty) in def.types.iter().enumerate() {
                let is_known = |name: &str| {
                    let mut names = name.split("::");
                    names.next() != Some(SELF)
                        || names.next().is_some_and(|item| {
                            def.types[..at].iter().any(|t| t.name == item)
                                || (self.required(of)[1..].iter())
                                    .any(|&id| Need::Type.is_met_by(&ast.traits[id], item))
                        })
                };
                self.check_header(&ty.bounds, &is_known, &mut errors);
            }
        }
        self.errors.append(&mut errors);
        for imp in &ast.impls {
            self.check_items(imp);
        }
    }

    fn refuse_repeated<'n>(&mut self, items: impl Iterator<Item = (&'n String, Span)>) {
        let mut seen = std::collections::HashSet::new();
        for (name, span) in items {
            if !seen.insert(name) {
                let message = format!("`{name}` is declared twice here");
                self.errors
                    .push(Diagnostic::error(codes::DUPLICATE, message, span));
            }
        }
    }

    fn bounded_traits(bounds: &[Bound], out: &mut Vec<String>) {
        for bound in bounds {
            out.push(bound.name.clone());
            for item in &bound.items {
                if let ItemRule::Implements(bounds) = &item.rule {
                    Self::bounded_traits(bounds, out);
                }
            }
        }
    }

    fn check_trait_cycles(&mut self) {
        let traits = &self.ast.traits;
        let next: Vec<Vec<usize>> = (traits.iter())
            .map(|def| {
                let mut names = Vec::new();
                Self::bounded_traits(&def.bounds, &mut names);
                for ty in &def.types {
                    Self::bounded_traits(&ty.bounds, &mut names);
                }
                let ids = names
                    .iter()
                    .filter_map(|name| self.traits.ids.get(name.as_str()));
                ids.copied().collect()
            })
            .collect();
        let mut waiting: Vec<usize> = next.iter().map(Vec::len).collect();
        let mut ready: Vec<usize> = (0..traits.len()).filter(|&id| waiting[id] == 0).collect();
        let mut users = vec![Vec::new(); traits.len()];
        for (id, required) in next.iter().enumerate() {
            for &of in required {
                users[of].push(id);
            }
        }
        while let Some(id) = ready.pop() {
            for &user in &users[id] {
                waiting[user] -= 1;
                if waiting[user] == 0 {
                    ready.push(user);
                }
            }
        }
        if let Some(id) = waiting.iter().position(|&n| n > 0) {
            let message = format!("the trait `{}` requires itself", traits[id].name);
            self.errors.push(
                Diagnostic::error(codes::RECURSION, message, traits[id].span)
                    .with_help("a trait and the bounds of its associated types name other traits"),
            );
        }
    }

    /// Checks that bounds name associated types of their traits, and fix them only to types whose
    /// names `is_known` accepts.
    fn check_header(
        &self,
        bounds: &[Bound],
        is_known: &dyn Fn(&str) -> bool,
        errors: &mut Vec<Diagnostic>,
    ) {
        for bound in bounds {
            let Some(&of) = self.traits.ids.get(bound.name.as_str()) else {
                continue;
            };
            for item in &bound.items {
                if self.item_owner(of, &item.name).is_none() {
                    let message =
                        format!("`{}` has no associated type `{}`", bound.name, item.name);
                    errors.push(Diagnostic::error(codes::UNKNOWN_NAME, message, item.span));
                }
                match &item.rule {
                    ItemRule::Implements(bounds) => self.check_header(bounds, is_known, errors),
                    ItemRule::Is(ty) => {
                        let values = names_in_type(ty).into_iter().map(|(name, _)| name);
                        let mut names = type_names(ty).into_iter().chain(values);
                        let unknown = names.find(|name| !is_known(name));
                        if let Some(name) = unknown {
                            let message = format!("`{name}` is not declared before this bound");
                            errors.push(Diagnostic::error(codes::UNKNOWN_NAME, message, item.span));
                        }
                    }
                }
            }
        }
    }

    /// Checks the bounds of the parameters from `first` on.
    pub(super) fn check_param_bounds(&mut self, generics: &'a Generics, first: usize) {
        let mut errors = Vec::new();
        for (at, param) in generics.params.iter().enumerate().skip(first) {
            let is_known = |name: &str| {
                let name = name.split("::").next().unwrap_or(name);
                generics.position(name).is_none_or(|position| position < at)
            };
            self.check_header(&param.bounds, &is_known, &mut errors);
        }
        self.errors.append(&mut errors);
    }

    fn check_items(&mut self, imp: &'a ImplDef) {
        let funcs = &self.ast.funcs[imp.funcs.clone()];
        let types = imp.types.iter().map(|t| (&t.name, t.span));
        let consts = imp.consts.iter().map(|c| (&c.name, c.span));
        let names: Vec<String> = funcs.iter().map(|f| member(f).to_string()).collect();
        let named = names.iter().zip(funcs).map(|(name, f)| (name, f.span));
        self.refuse_repeated(types.clone().chain(consts.clone()).chain(named.clone()));
        let Some((name, at)) = &imp.of else {
            if let Some((name, span)) = types.chain(consts).next() {
                let message =
                    format!("`{name}` needs a trait; an `impl` without one has functions");
                self.errors
                    .push(Diagnostic::error(codes::IMPL_ITEMS, message, span));
            }
            return;
        };
        let Some(&of) = self.traits.ids.get(name.as_str()) else {
            return;
        };
        let def = self.trait_def(of);
        let supplied = (types.map(|(name, span)| (Need::Type, name, span)))
            .chain(consts.map(|(name, span)| (Need::Const, name, span)))
            .chain(named.map(|(name, span)| (Need::Function, name, span)));
        let supplied: Vec<_> = supplied.collect();
        for (need, item, span) in &supplied {
            if !need.is_met_by(def, item) {
                let message = format!("`{name}` declares no {} `{item}`", need.noun());
                self.errors
                    .push(Diagnostic::error(codes::IMPL_ITEMS, message, *span));
            }
        }
        let declared = (def.types.iter().map(|t| (Need::Type, &t.name, t.span)))
            .chain(def.consts.iter().map(|c| (Need::Const, &c.name, c.span)))
            .chain(def.funcs.iter().map(|f| (Need::Function, &f.name, f.span)));
        for (need, item, span) in declared {
            let is_supplied = supplied.iter().any(|(n, i, _)| *n == need && *i == item);
            if !is_supplied && !(imp.all_fields && OF_FIELDS.contains(&item.as_str())) {
                let noun = need.noun();
                let message = format!("the {noun} `{item}` of `{name}` is missing");
                self.item_error(codes::IMPL_ITEMS, message, *at, span);
            }
        }
        for c in &imp.consts {
            if let Some(d) = def.consts.iter().find(|d| d.name == c.name)
                && d.kind != c.kind
            {
                let message = format!("`{}` has another kind in `{name}`", c.name);
                self.item_error(codes::IMPL_ITEMS, message, c.span, d.span);
            }
        }
    }

    /// Checks each `impl` once, with its parameters unknown.
    pub(super) fn check_impls(&mut self) {
        let ast = self.ast;
        let mut heads = Vec::with_capacity(ast.impls.len());
        for (at, imp) in ast.impls.iter().enumerate() {
            self.define(&imp.generics, None, imp.span, |this| {
                heads.push(this.check_impl_type(at, imp));
            });
        }
        self.check_overlaps(&heads);
        if !self.errors.is_empty() {
            return;
        }
        for (at, imp) in ast
            .impls
            .iter()
            .enumerate()
            .filter(|(_, imp)| !imp.all_fields)
        {
            if let Some(of) = self.trait_of(imp) {
                self.enter(&imp.generics, Some(at), imp.span);
                self.check_impl(at, imp, of);
            }
        }
        self.leave();
    }

    fn impl_type_error(&mut self, message: String, span: Span) {
        self.errors.push(
            Diagnostic::error(codes::IMPL_TYPE, message, span).with_help(
                "an `impl` is for a named or built-in type whose constant arguments are \
                 parameters or numbers",
            ),
        );
    }

    /// The type of an `impl`, if its form and its module are allowed.
    fn check_impl_type(&mut self, at: usize, imp: &'a ImplDef) -> Option<Type<N>> {
        let ty = self.resolve_type(&imp.ty, imp.ty_span)?;
        let of = self.trait_of(imp);
        if imp.all_fields {
            return Some(ty);
        }
        let shown = self.type_str(&ty);
        let is_checked = matches!(&ty, Type::Struct(id) if self.structs[*id].is_checked());
        if is_checked || matches!(ty, Type::Param(_) | Type::Array(..) | Type::Unit) {
            self.impl_type_error(format!("`{shown}` cannot have an `impl`"), imp.ty_span);
            return None;
        }
        let mut used = Vec::new();
        if !self.has_plain_arguments(&ty, &mut used) {
            let message = format!("an argument of `{shown}` is neither a parameter nor a number");
            self.impl_type_error(message, imp.ty_span);
            return None;
        }
        if let Some(p) = imp.generics.params.iter().find(|p| !used.contains(&p.name)) {
            let message = format!("the type `{shown}` does not use the parameter `{}`", p.name);
            self.impl_type_error(message, p.span);
            return None;
        }
        let here = self.module_of(imp.span);
        let owns_trait = of.is_some_and(|of| self.module_of(self.trait_def(of).span) == here);
        if !owns_trait && self.home(&ty) != Some(here) {
            let (message, span) = match &imp.of {
                Some((name, at)) => (
                    format!("this module declares neither `{name}` nor `{shown}`"),
                    *at,
                ),
                None => (
                    format!("this module does not declare `{shown}`"),
                    imp.ty_span,
                ),
            };
            self.errors
                .push(Diagnostic::error(codes::IMPL_OWNER, message, span));
            return None;
        }
        if let Some((name, span)) = &imp.of {
            let of = of?;
            if self.is_library_trait(of, PRIME_FIELD) {
                let message = format!("only the language implements `{name}`, for each `field`");
                self.errors
                    .push(Diagnostic::error(codes::IMPL_OWNER, message, *span));
                return None;
            }
            let is_opaque = matches!(&ty, Type::Struct(id) if self.is_opaque(*id));
            if self.is_library_trait(of, EQUAL) && !is_opaque {
                let message =
                    format!("the language already compares `{shown}`, which is not opaque");
                self.errors
                    .push(Diagnostic::error(codes::IMPL_OVERLAP, message, *span));
                return None;
            }
            if self.is_library_trait(of, CODEC) && !owns_trait && !is_opaque {
                let message =
                    format!("the language already encodes `{shown}`, which is not opaque");
                self.errors
                    .push(Diagnostic::error(codes::IMPL_OVERLAP, message, *span));
                return None;
            }
        } else if let Type::Struct(id) = &ty {
            let variants = self.structs[*id].variants.clone();
            let funcs = &self.ast.funcs[self.ast.impls[at].funcs.clone()];
            for f in funcs {
                if variants.iter().any(|v| v.name == member(f)) {
                    let message = format!("`{shown}` has a variant `{}`", member(f));
                    self.errors
                        .push(Diagnostic::error(codes::DUPLICATE, message, f.span));
                }
            }
        }
        Some(ty)
    }

    /// Whether each argument in `ty` is a parameter, which joins `used`, a number or a type.
    fn has_plain_arguments(&self, ty: &Type<N>, used: &mut Vec<String>) -> bool {
        match ty {
            Type::Param(name) => {
                used.push(name.clone());
                !name.contains("::")
            }
            Type::Wide(int) => is_plain(&int.bits.form(), used),
            Type::Array(elem, n) => {
                is_plain(&n.form(), used) && self.has_plain_arguments(elem, used)
            }
            Type::Struct(id) => match self.instance_parts(*id) {
                Some((_, args)) => args.iter().all(|arg| match arg {
                    Argument::Type(ty) => self.has_plain_arguments(ty, used),
                    Argument::Const(form) => is_plain(form, used),
                }),
                None => (self.width_of(ty)).is_none_or(|width| is_plain(&width.form(), used)),
            },
            _ => true,
        }
    }

    fn check_overlaps(&mut self, heads: &[Option<Type<N>>]) {
        let ast = self.ast;
        for groups in self.traits.impls.clone() {
            for (i, &a) in groups.iter().enumerate() {
                for &b in &groups[..i] {
                    if let Some((x, y)) = heads[a].as_ref().zip(heads[b].as_ref())
                        && self.unify((ast.impls[a].all_fields, x), (ast.impls[b].all_fields, y))
                    {
                        let trait_name = ast.impls[a].of.as_ref().map_or("", |(name, _)| name);
                        let (x, y) = (self.type_str(x), self.type_str(y));
                        let message = format!("`{trait_name}` for `{x}` and for `{y}` overlap");
                        self.overlap(message, ast.impls[a].ty_span, ast.impls[b].ty_span);
                    }
                }
            }
        }
        let inherent = self.traits.inherent.clone();
        for (i, &a) in inherent.iter().enumerate() {
            for &b in &inherent[..i] {
                let Some((x, y)) = heads[a].as_ref().zip(heads[b].as_ref()) else {
                    continue;
                };
                let others = &ast.funcs[ast.impls[b].funcs.clone()];
                for f in &ast.funcs[ast.impls[a].funcs.clone()] {
                    if let Some(g) = others.iter().find(|g| member(g) == member(f))
                        && self.unify((false, x), (false, y))
                    {
                        let message = format!("`{}` is defined twice", f.name);
                        self.overlap(message, f.span, g.span);
                    }
                }
            }
        }
    }

    fn overlap(&mut self, message: String, second: Span, first: Span) {
        self.errors.push(
            Diagnostic::error(codes::IMPL_OVERLAP, message, second)
                .with_note("the other one is here", Some(first))
                .with_help("bounds and `where` do not tell two implementations apart"),
        );
    }

    fn unify(&self, (fields_a, a): (bool, &Type<N>), (fields_b, b): (bool, &Type<N>)) -> bool {
        if fields_a || fields_b {
            return (fields_a || a.is_field()) && (fields_b || b.is_field());
        }
        let (a, b) = (self.term(a, 0), self.term(b, 1));
        let mut known = Vec::new();
        unify(&a, &b, &mut known)
    }

    fn term(&self, ty: &Type<N>, side: usize) -> Term {
        let constant = |form: &NormalForm| match form.as_parameter() {
            Some(name) => Term::Variable(side, name.to_string()),
            None => Term::Node(form.to_string(), Vec::new()),
        };
        if let Some(width) = self.width_of(ty) {
            return Term::Node(crate::STD_BYTES.into(), vec![constant(&width.form())]);
        }
        match ty {
            Type::Param(name) => Term::Variable(side, name.clone()),
            Type::Array(elem, n) => Term::Node(
                "[]".into(),
                vec![self.term(elem, side), constant(&n.form())],
            ),
            Type::Struct(id) => match self.instance_parts(*id) {
                Some((decl, args)) => {
                    let args = args.iter().map(|arg| match arg {
                        Argument::Type(ty) => self.term(ty, side),
                        Argument::Const(form) => constant(form),
                    });
                    Term::Node(self.ast.structs[decl].name.clone(), args.collect())
                }
                None => match self.checked.iter().find(|(_, checked)| checked == id) {
                    Some((inner, _)) => {
                        Term::Node(crate::CHECKED.into(), vec![self.term(inner, side)])
                    }
                    None => Term::Node(self.structs[*id].name.clone(), Vec::new()),
                },
            },
            _ if ty.is_int() => {
                let width = match (ty, ty.int()) {
                    (Type::Wide(int), _) => constant(&int.bits.form()),
                    (_, int) => {
                        let width = int.map_or(0, crate::IntType::width);
                        constant(&u64::from(width).into())
                    }
                };
                let name = if ty.is_signed() {
                    crate::INT
                } else {
                    crate::UINT
                };
                Term::Node(name.into(), vec![width])
            }
            other => Term::Node(self.type_str(other), Vec::new()),
        }
    }

    fn check_impl(&mut self, at: usize, imp: &'a ImplDef, of: usize) {
        let Some(ty) = self.this_type().cloned() else {
            return;
        };
        let def = self.trait_def(of);
        let name = format!("<{} as {}>", self.type_str(&ty), def.name);
        let site = imp.of.as_ref().map_or(imp.span, |(_, at)| *at);
        self.blamed(&name, site, |this| {
            this.in_trait(of, ty.clone(), |this| {
                this.check_each_bound(&ty, &def.bounds)
            })
        });
        for declared in &def.types {
            let Some(item) = imp.types.iter().find(|t| t.name == declared.name) else {
                continue;
            };
            self.blamed(&name, item.span, |this| {
                this.in_trait(of, ty.clone(), |this| {
                    let actual = this.project(&ty, of, &declared.name, item.span)?;
                    this.check_each_bound(&actual, &declared.bounds)
                })
            });
        }
        for c in &imp.consts {
            self.associated_constant(&ty, of, &c.name, c.span);
        }
        for f in &self.ast.funcs[imp.funcs.clone()] {
            if let Some(declared) = def.funcs.iter().position(|d| d.name == member(f)) {
                self.enter(&imp.generics, Some(at), imp.span);
                self.check_method(imp, f, of, declared, &ty);
            }
        }
    }

    /// Moves an error that `run` finds in the trait to `site`.
    fn blamed(&mut self, name: &str, site: Span, run: impl FnOnce(&mut Self) -> Option<()>) {
        let errors = self.errors.len();
        if run(self).is_none() && self.errors.len() > errors {
            let first = self.errors.swap_remove(errors);
            self.errors.truncate(errors);
            self.errors.push(related(first, name, site));
        }
    }

    fn check_method(
        &mut self,
        imp: &ImplDef,
        f: &'a FuncDef,
        of: usize,
        declared: usize,
        ty: &Type<N>,
    ) {
        let def = &self.trait_def(of).funcs[declared];
        let shared = &imp.generics;
        if f.generics.params.len() > shared.params.len()
            || f.generics.predicates.len() > shared.predicates.len()
        {
            let message = format!("`{}` has parameters or a `where` of its own", def.name);
            return self.item_error(codes::IMPL_ITEMS, message, f.span, def.span);
        }
        let errors = self.errors.len();
        let (actual, labels) = self.resolve_signature(f);
        if self.errors.len() > errors {
            return;
        }
        let Some((wanted, wanted_labels)) = self.abstract_signature(of, declared, ty.clone())
        else {
            return;
        };
        if actual.params.len() != wanted.params.len() {
            let message = format!(
                "`{}` has {} parameter(s) and the trait declares {}",
                def.name,
                actual.params.len(),
                wanted.params.len()
            );
            return self.item_error(codes::IMPL_ITEMS, message, f.span, def.span);
        }
        let spans = f.params.iter().map(|p| p.span).chain([f.span]);
        let declared = def.params.iter().map(|p| p.span).chain([def.span]);
        let actual = (actual.params.iter().zip(&labels.params)).chain([(&actual.ret, &labels.ret)]);
        let wanted = (wanted.params.iter().zip(&wanted_labels.params))
            .chain([(&wanted.ret, &wanted_labels.ret)]);
        for ((span, declared), (actual, wanted)) in spans.zip(declared).zip(actual.zip(wanted)) {
            if actual != wanted {
                let shown = |(ty, label): (&Type<N>, &Option<Label>)| {
                    let label = label.map_or_else(String::new, |label| format!("{label} "));
                    format!("{label}{}", self.type_str(ty))
                };
                let message = format!(
                    "`{}` has `{}` where the trait has `{}`",
                    def.name,
                    shown(actual),
                    shown(wanted)
                );
                return self.item_error(codes::IMPL_ITEMS, message, span, declared);
            }
        }
    }
}

/// A type as a tree, to compare two that have parameters of their own.
#[derive(Debug, Clone, PartialEq)]
enum Term {
    Variable(usize, String),
    Node(String, Vec<Self>),
}

fn holds(term: &Term, side: usize, name: &str, known: &[((usize, String), Term)]) -> bool {
    match term {
        Term::Variable(s, n) => {
            (*s == side && n == name)
                || (known.iter().find(|((ks, kn), _)| ks == s && kn == n))
                    .is_some_and(|(_, term)| holds(term, side, name, known))
        }
        Term::Node(_, args) => args.iter().any(|arg| holds(arg, side, name, known)),
    }
}

fn unify(a: &Term, b: &Term, known: &mut Vec<((usize, String), Term)>) -> bool {
    let find = |side: &usize, name: &String, known: &[((usize, String), Term)]| {
        let same = |((s, n), _): &&((usize, String), Term)| s == side && n == name;
        known.iter().find(same).map(|(_, term)| term.clone())
    };
    match (a, b) {
        _ if a == b => true,
        (Term::Variable(side, name), other) | (other, Term::Variable(side, name)) => {
            if let Some(term) = find(side, name, known) {
                return unify(&term, other, known);
            }
            if let Term::Variable(s, n) = other
                && let Some(term) = find(s, n, known)
            {
                return unify(&Term::Variable(*side, name.clone()), &term, known);
            }
            if holds(other, *side, name, known) {
                return matches!(other, Term::Variable(..));
            }
            known.push(((*side, name.clone()), other.clone()));
            true
        }
        (Term::Node(x, xs), Term::Node(y, ys)) => {
            x == y && xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| unify(x, y, known))
        }
    }
}
