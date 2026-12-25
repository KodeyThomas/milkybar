use std::collections::{BTreeSet, HashMap};

use super::{
    Binding, CallEdge, Curve, Function, FunctionId, Item, ItemKind, Loader, Lookup, Names, Scope,
    Wanted, parse,
};
use crate::ast::{
    Bound, Expr, FuncDef, GenericParam, Generics, ImplDef, ItemRule, ModuleScope, ParamKind,
    TraitDef, Type, written,
};
use crate::span::{Diagnostic, Span};
use crate::{SELF, codes};

pub(super) const ALGEBRA: &str = "std/algebra.mb";

/// The library functions that encode and decode an opaque value of a message.
pub const ENCODED: &str = "std/algebra.mb::encoded";
pub const DECODED: &str = "std/algebra.mb::decoded";

/// The type of an implementation for every named field.
const ALL_FIELDS: &str = "field";

impl<R: FnMut(&str) -> super::ModuleText> Loader<R> {
    pub(super) fn declare_traits(
        &mut self,
        path: &str,
        (start, group_line): (usize, Option<Curve>),
        traits: &[TraitDef],
        names: &mut Names,
        aliases: &HashMap<String, Option<usize>>,
    ) {
        let mut visible = BTreeSet::new();
        for module in aliases.values().flatten() {
            let imported = self.modules[*module].traits.values();
            visible.extend(imported.filter(|&&id| self.traits[id].public));
        }
        for def in traits {
            let id = self.traits.len();
            names.traits.insert(def.name.clone(), id);
            visible.insert(id);
            self.traits.push(Item {
                name: def.name.clone(),
                ir_name: self.ir_name(path, &def.name),
                public: def.public,
                kind: ItemKind::Trait,
                span: def.span,
            });
        }
        let at = (self.program.scopes).partition_point(|scope| scope.start < start);
        let scope = ModuleScope {
            start,
            traits: visible.into_iter().collect(),
            group_line,
        };
        self.program.scopes.insert(at, scope);
    }

    pub(super) fn has_variant(&self, ty: &str, variant: &str, scope: &Scope) -> bool {
        let Lookup::Found(id) = self.lookup(ty, scope, |n| &n.types) else {
            return false;
        };
        let target = self.expanded(id).filter(|target| target.exact);
        (target.and_then(|target| self.variants.get(&target.id)))
            .is_some_and(|variants| variants.iter().any(|(name, _)| name == variant))
    }

    /// Links the type or trait that `name` starts with, and leaves the rest to the checker.
    pub(super) fn link_member(
        &mut self,
        name: &mut String,
        scope: &Scope,
        at: Span,
        written: Option<Span>,
    ) -> bool {
        let names_group = || {
            let first = name.split("::").next().unwrap_or(name);
            name.contains("::") && scope.group_types(first).is_some()
        };
        if !scope.names.has_members && !names_group() {
            return false;
        }
        for (end, _) in name.rmatch_indices("::") {
            let (head, rest) = name.split_at(end);
            let mut head = head.to_string();
            if Type::scalar(&head).is_some() {
                return true;
            }
            if let Lookup::Found(id) = self.lookup(&head, scope, |n| &n.types) {
                let is_field = |item: &Item| matches!(item.kind, ItemKind::Field);
                if self.declaration(id).is_some_and(is_field) && is_field_function(rest) {
                    return false;
                }
                self.link_name(&mut head, at, written, scope);
            } else if let Lookup::Found(id) = self.lookup(&head, scope, |n| &n.traits) {
                self.link_item(&mut head, id, |l| &l.traits, at, written, scope);
            } else {
                continue;
            }
            *name = format!("{head}{rest}");
            return true;
        }
        false
    }

    pub(super) fn link_bounds(&mut self, bounds: &mut [Bound], scope: &mut Scope, exported: bool) {
        for bound in bounds {
            let at = bound.span;
            if exported
                && let Some(&id) = scope.names.traits.get(&bound.name)
                && !self.traits[id].public
            {
                let name = &bound.name;
                let error = Diagnostic::error(
                    codes::PRIVATE_IN_PUBLIC,
                    format!("private trait `{name}` in a `pub` signature"),
                    at,
                );
                (self.errors).push(error.with_help(format!("mark `{name}` `pub`")));
            }
            self.link_trait_name(&mut bound.name, at, scope);
            for item in &mut bound.items {
                match &mut item.rule {
                    ItemRule::Is(ty) => self.link_type(ty, item.span, scope, exported),
                    ItemRule::Implements(bounds) => self.link_bounds(bounds, scope, exported),
                }
            }
        }
    }

    fn link_trait_name(&mut self, name: &mut String, at: Span, scope: &Scope) {
        self.wants(name, at, scope, Wanted::Trait);
        self.uses_import(name, at, scope);
        if let Some(id) = self.find(name, scope, |n| &n.traits, "unknown trait", at) {
            self.link_item(name, id, |l| &l.traits, at, Some(at), scope);
        }
    }

    pub(super) fn link_trait(&mut self, mut def: TraitDef, scope: &mut Scope, is_root: bool) {
        let exported = def.public && !is_root;
        scope.type_params = vec![Binding::unwritten(SELF)];
        self.link_bounds(&mut def.bounds, scope, exported);
        for ty in &mut def.types {
            self.link_bounds(&mut ty.bounds, scope, exported);
        }
        for f in &mut def.funcs {
            for p in &mut f.params {
                self.link_type(&mut p.ty, p.span, scope, exported);
            }
            self.link_type(&mut f.ret, f.span, scope, exported);
        }
        scope.leave();
        def.name = self.ir_name(scope.path, &def.name);
        def.library = scope.path == ALGEBRA;
        self.program.traits.push(def);
    }

    pub(super) fn link_impl(&mut self, parsed: parse::Impl, scope: &mut Scope, is_root: bool) {
        let parse::Impl { mut def, funcs, .. } = parsed;
        if scope.path == ALGEBRA && def.ty.is_named(ALL_FIELDS) {
            def.all_fields = true;
            def.generics.params = vec![GenericParam {
                name: ALL_FIELDS.to_string(),
                kind: ParamKind::Type,
                bounds: Vec::new(),
                span: def.ty_span,
            }];
        }
        self.link_generics(&mut def.generics, scope, false);
        self.link_type(&mut def.ty, def.ty_span, scope, false);
        if let Some((name, at)) = &mut def.of {
            self.link_trait_name(name, *at, scope);
        }
        scope.type_params.push(Binding::unwritten(SELF));
        for item in &mut def.types {
            self.link_type(&mut item.ty, item.span, scope, false);
        }
        for item in &mut def.consts {
            self.link_constant(&mut item.value, scope);
        }
        scope.leave();
        let owner = match &def.of {
            Some((name, _)) => format!("<{} as {name}>", written(&def.ty)),
            None => written(&def.ty),
        };
        let first = self.program.funcs.len();
        for f in funcs {
            self.link_method(f, &def, &owner, scope, is_root);
        }
        def.funcs = first..self.program.funcs.len();
        self.program.impls.push(def);
    }

    fn link_method(
        &mut self,
        mut f: FuncDef,
        def: &ImplDef,
        owner: &str,
        scope: &mut Scope,
        is_root: bool,
    ) {
        let exported = def.of.is_none() && f.public && !is_root;
        let Generics { params, predicates } = std::mem::take(&mut f.generics);
        f.generics = def.generics.clone();
        let shared = f.generics.params.len();
        f.generics.params.extend(params);
        self.bind_generics(&f.generics, scope);
        scope.type_params.push(Binding::unwritten(SELF));
        for param in &mut f.generics.params[shared..] {
            self.link_bounds(&mut param.bounds, scope, exported);
        }
        for mut predicate in predicates {
            self.link_constant(&mut predicate.lhs, scope);
            self.link_constant(&mut predicate.rhs, scope);
            f.generics.predicates.push(predicate);
        }
        f.owner = Some(self.program.impls.len());
        let id = FunctionId(self.functions.len());
        let ir_name = format!("{owner}::{}", f.name);
        self.functions.push(Function {
            id,
            module: scope.path.to_string(),
            name: f.name.clone(),
            ir_name: ir_name.clone(),
            public: f.public || def.of.is_some(),
            generic: !f.generics.is_empty(),
            span: f.span,
            rejects: None,
        });
        self.link_function(&mut f, scope, exported);
        f.name = ir_name;
        self.program.funcs.push(f);
    }

    /// The functions that each call through a type or a trait reaches, which joins the calls.
    pub(super) fn resolved_members(
        &mut self,
        members: &[(Span, String)],
    ) -> HashMap<Span, Vec<FunctionId>> {
        let functions = self.functions.iter().map(|f| (f.ir_name.as_str(), f.id));
        let ids: HashMap<&str, FunctionId> = functions.collect();
        let mut found: HashMap<Span, Vec<FunctionId>> = HashMap::new();
        for (at, name) in members {
            if let Some(&id) = ids.get(name.as_str()) {
                let targets = found.entry(*at).or_default();
                if !targets.contains(&id) {
                    targets.push(id);
                }
            }
        }
        for (caller, span) in std::mem::take(&mut self.members) {
            for &target in found.get(&span).into_iter().flatten() {
                match &caller {
                    Some(caller) => self.calls.push(CallEdge {
                        caller: caller.clone(),
                        target,
                        span,
                    }),
                    None => self.other_calls.push((target, span)),
                }
            }
        }
        found
    }
}

/// What the library writes as `content(value)` and `Bytes(array)`, which no other module can.
pub(super) fn converted_bytes(name: &str, args: &mut Vec<Expr>, span: Span) -> Option<Expr> {
    match name {
        "content" if args.len() == 1 => Some(Expr::Field {
            base: Box::new(args.remove(0)),
            field: crate::CONTENT.to_string(),
            span,
        }),
        crate::BYTES if args.len() == 1 => Some(Expr::StructLit {
            name: crate::STD_BYTES.to_string(),
            fields: vec![(crate::CONTENT.to_string(), args.remove(0))],
            span,
        }),
        _ => None,
    }
}

fn is_field_function(rest: &str) -> bool {
    let name = rest.trim_start_matches("::");
    (crate::ir::FieldFn::ASSOCIATED.iter()).any(|f| f.name() == name)
}
