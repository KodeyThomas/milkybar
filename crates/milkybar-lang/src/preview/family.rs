use super::{
    Caller, Handler, Loader, Lookup, Members, RoleRef, Scope, SetupItem, Trigger, private,
};
use crate::ast::{Expr, Generics, Stmt, Type};
use crate::codes;
use crate::span::{Diagnostic, Span};

/// The most instances that a profile can allow in one protocol (SPEC H6).
pub const MAX_ROLE_INSTANCES: u64 = 65_536;

/// A role that a module declares for protocols to instantiate. Its items and handlers name a peer
/// by its position in `peers`.
#[derive(Debug, Clone)]
pub(crate) struct Template {
    pub public: bool,
    pub name: String,
    pub span: Span,
    /// The size parameters and what they must satisfy.
    pub generics: Generics,
    pub index: Option<(String, Span)>,
    pub peers: Vec<Peer>,
    pub items: Vec<SetupItem<Stmt, Type, Expr>>,
    pub handlers: Vec<Handler<Stmt, Type, Expr>>,
}

#[derive(Debug, Clone)]
pub(crate) struct Peer {
    pub name: String,
    pub span: Span,
    /// The number of members of a peer that is a family.
    pub size: Option<Expr>,
}

/// `role Name[size] = template<args>(peer = endpoint);`
#[derive(Debug, Clone)]
pub struct Instance {
    pub(crate) role: usize,
    pub(crate) template: String,
    pub(crate) template_span: Span,
    pub(crate) size: Option<Expr>,
    pub(crate) args: Vec<Expr>,
    pub(crate) bindings: Vec<PeerBinding>,
    pub(crate) extent: Span,
}

#[derive(Debug, Clone)]
pub(crate) struct PeerBinding {
    pub peer: String,
    pub span: Span,
    pub to: RoleRef,
    pub members: Members<Expr>,
}

type Item = SetupItem<Stmt, Type, Expr>;

impl Template {
    /// What its handlers can read by name.
    pub(super) fn names(&self) -> Vec<String> {
        let index = self.index.iter().map(|(name, _)| name);
        let items = self.items.iter().filter_map(SetupItem::name);
        index.chain(items).cloned().collect()
    }
}

impl<R: FnMut(&str) -> super::ModuleText> Loader<R> {
    fn keep_value(&mut self, name: &str, at: Span, scope: &Scope) {
        if scope.names.consts.contains_key(name) || scope.roles.iter().any(|role| role == name) {
            let message = format!("`{name}` is already defined");
            (self.errors).push(Diagnostic::error(codes::DUPLICATE, message, at));
        }
    }

    pub(super) fn link_template(&mut self, mut template: Template, scope: &mut Scope) {
        self.link_generics(&mut template.generics, scope, false);
        for size in template.peers.iter_mut().filter_map(|p| p.size.as_mut()) {
            self.link_constant(size, scope);
        }
        scope.roles = template.peers.iter().map(|p| p.name.clone()).collect();
        if let Some((name, at)) = &template.index {
            self.keep_value(name, *at, scope);
            scope.locals.push(name.clone());
        }
        for item in &mut template.items {
            self.link_role_item(item, 0, scope, None);
        }
        let bound = scope.locals.clone();
        for handler in &mut template.handlers {
            scope.locals.clone_from(&bound);
            self.link_handler(handler, scope, None);
        }
        let hoisted = self.hoisted.drain(..);
        let hoisted = hoisted.map(|(_, draw)| SetupItem::Declare(draw));
        template.items.splice(0..0, hoisted);
        scope.leave();
        scope.roles.clear();
        template.name = self.ir_name(scope.path, &template.name);
        self.templates.push(template);
    }

    pub(super) fn link_role_item(
        &mut self,
        item: &mut Item,
        role: usize,
        scope: &mut Scope,
        caller: Option<&Caller>,
    ) {
        match item {
            SetupItem::Declare(declaration) => {
                self.link_declaration(declaration, role, scope, caller);
            }
            SetupItem::Import { name, span, .. } => {
                self.keep_generator(name, *span, scope);
                scope.locals.push(name.clone());
            }
            SetupItem::Copy {
                members,
                name,
                name_span,
                ty,
                ty_span,
                ..
            } => {
                self.keep_generator(name, *name_span, scope);
                self.link_members(members, scope);
                self.link_type(ty, *ty_span, scope, false);
                scope.locals.push(name.clone());
            }
        }
    }

    fn link_members(&mut self, members: &mut Members<Expr>, scope: &mut Scope) {
        if let Members::One(index) = members {
            self.link_constant(index, scope);
        }
    }

    /// Links a handler with the names of its role in `scope`.
    pub(super) fn link_handler(
        &mut self,
        handler: &mut Handler<Stmt, Type, Expr>,
        scope: &mut Scope,
        caller: Option<&Caller>,
    ) {
        scope.in_handler = true;
        if let Trigger::Receive {
            name,
            ty,
            ty_span,
            members,
            sender,
            ..
        } = &mut handler.trigger
        {
            self.link_members(members, scope);
            self.link_type(ty, *ty_span, scope, false);
            scope.locals.push(name.clone());
            if let Some((name, at)) = sender {
                self.keep_value(name, *at, scope);
                scope.locals.push(name.clone());
            }
        }
        for stmt in &mut handler.body {
            self.link_computation(stmt, handler.role, scope, caller);
        }
        scope.in_handler = false;
    }

    /// Finds the template of an instance, or none if it has an error.
    pub(super) fn link_instance(
        &mut self,
        instance: &mut Instance,
        scope: &mut Scope,
    ) -> Option<&Template> {
        for size in instance.size.iter_mut().chain(&mut instance.args) {
            self.link_constant(size, scope);
        }
        for binding in &mut instance.bindings {
            self.link_members(&mut binding.members, scope);
        }
        let (name, at) = (&mut instance.template, instance.template_span);
        let found = self.lookup(name, scope, |names| &names.templates);
        let Lookup::Found(id) = found else {
            if matches!(found, Lookup::Unknown) {
                let message = format!("unknown role template `{name}`");
                (self.errors).push(Diagnostic::error(codes::UNKNOWN_NAME, message, at));
            }
            return None;
        };
        let template = &self.templates[id];
        if name.contains("::") && !template.public {
            let item = name.rsplit("::").next().unwrap_or(name);
            self.errors.push(private(item, template.span, at));
            return None;
        }
        name.clone_from(&template.name);
        Some(template)
    }
}
