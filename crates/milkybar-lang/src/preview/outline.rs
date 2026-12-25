use std::collections::HashSet;

use super::helper::{Helper, Owner};
use super::parse;
use crate::span::Span;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    Type,
    Constant,
    Trait,
    Impl,
    Test,
    Property,
    Protocol,
    Role,
    Step,
}

/// A declaration of a parsed module. `span` is where its name is written, or the word `test`,
/// and `extent` covers the whole declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Symbol {
    pub kind: SymbolKind,
    pub public: bool,
    pub name: String,
    pub span: Span,
    pub extent: Span,
    /// The roles and then the steps of a protocol, the helpers of a role, or the functions of a
    /// `trait` or an `impl`.
    pub children: Vec<Self>,
}

impl Symbol {
    fn new(kind: SymbolKind, name: &str, span: Span, extent: Span) -> Self {
        Self {
            kind,
            public: false,
            name: name.to_string(),
            span,
            extent,
            children: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedModule {
    pub path: String,
    /// The items in source order.
    pub items: Vec<Symbol>,
}

impl ParsedModule {
    pub(super) fn new(path: &str, module: &parse::Module) -> Self {
        use SymbolKind as Kind;

        let mut names: Vec<(Kind, &str, Span)> = Vec::with_capacity(module.extents.len());
        let mut public = HashSet::new();
        let mut add = |kind, name, span: Span, is_public| {
            names.push((kind, name, span));
            if is_public {
                public.insert(span.start);
            }
        };
        for f in &module.fields {
            add(Kind::Type, f.name.as_str(), f.span, f.public);
        }
        for a in &module.aliases {
            add(Kind::Type, &a.name, a.span, a.public);
        }
        for s in &module.structs {
            add(Kind::Type, &s.name, s.span, s.public);
        }
        for c in &module.consts {
            add(Kind::Constant, &c.name, c.span, c.public);
        }
        for f in &module.funcs {
            add(Kind::Function, &f.name, f.span, f.public);
        }
        for t in &module.traits {
            add(Kind::Trait, &t.name, t.span, t.public);
        }
        for t in &module.templates {
            add(Kind::Role, &t.name, t.span, t.public);
        }
        names.extend((module.impls.iter()).map(|i| (Kind::Impl, i.header.as_str(), i.def.span)));
        names.extend((module.properties.iter()).map(|p| (Kind::Property, p.name.as_str(), p.span)));
        names.extend((module.tests.iter()).map(|t| (Kind::Test, t.name.as_str(), t.span)));
        names.extend((module.protocol.iter()).map(|p| (Kind::Protocol, p.name.as_str(), p.span)));
        names.sort_unstable_by_key(|(_, _, span)| span.start);
        let helpers = |owner: Owner| -> Vec<Symbol> {
            let declared = module.helpers.iter().filter(|helper| helper.owner == owner);
            declared
                .map(
                    |Helper {
                         function: f,
                         extent,
                         ..
                     }| Symbol::new(Kind::Function, &f.name, f.span, *extent),
                )
                .collect()
        };
        let items = (names.into_iter().zip(&module.extents)).map(|((kind, name, span), extent)| {
            let mut item = Symbol::new(kind, name, span, *extent);
            item.public = public.contains(&span.start);
            if let (Kind::Protocol, Some(protocol)) = (kind, &module.protocol) {
                let roles = protocol.roles.iter();
                let steps = protocol.steps.iter();
                item.children = roles
                    .enumerate()
                    .map(|(id, r)| {
                        let mut role = Symbol::new(Kind::Role, &r.name, r.span, r.extent);
                        role.children = helpers(Owner::Role(id));
                        role
                    })
                    .chain(steps.map(|s| Symbol::new(Kind::Step, &s.name, s.span, s.extent)))
                    .collect();
            }
            if let Kind::Role = kind {
                let template = module.templates.iter().position(|t| t.span == span);
                item.children = template.map_or_else(Vec::new, |id| helpers(Owner::Template(id)));
            }
            if let Some(imp) =
                (module.impls.iter()).find(|imp| matches!(kind, Kind::Impl) && imp.def.span == span)
            {
                let funcs = imp.funcs.iter().zip(&imp.extents);
                item.children = funcs
                    .map(|(f, extent)| Symbol::new(Kind::Function, &f.name, f.span, *extent))
                    .collect();
            }
            if let Some(def) =
                (module.traits.iter()).find(|def| matches!(kind, Kind::Trait) && def.span == span)
            {
                item.children = (def.funcs.iter())
                    .map(|f| Symbol::new(Kind::Function, &f.name, f.span, f.span))
                    .collect();
            }
            item
        });
        Self {
            path: path.to_string(),
            items: items.collect(),
        }
    }
}
