use milkybar_source::scan::TokenKind;

use super::Parser;
use super::event::Endpoint;
use crate::ast::{ConstKind, Expr, Generics, ParamKind, Type, TypeArg};
use crate::codes;
use crate::constant;
use crate::preview::family::{Instance, Peer, PeerBinding, Template};
use crate::preview::helper::Owner;
use crate::preview::{Members, Role, RoleRef};
use crate::span::{Diagnostic, Span};

/// An instance whose peers may be declared after it.
pub(super) struct InstanceItem {
    instance: Instance,
    bindings: Vec<(String, Span, Endpoint)>,
}

impl InstanceItem {
    pub(super) fn resolve(mut self, roles: &[Role]) -> Result<Instance, Diagnostic> {
        for (peer, span, to) in self.bindings {
            let role = to.resolve(roles)?;
            self.instance.bindings.push(PeerBinding {
                peer,
                span,
                to: role,
                members: to.members,
            });
        }
        Ok(self.instance)
    }
}

pub(super) fn steps_and_family(role: &Role, step: Span) -> Diagnostic {
    let message = format!(
        "a protocol with steps cannot instantiate a template, as `{}` does",
        role.name
    );
    Diagnostic::error(codes::EFFECT, message, role.extent)
        .with_note("the first step is here", Some(step))
        .with_help(
            "write the exchange as handlers, or write each participant of the steps as its own role",
        )
}

#[derive(Default)]
struct Formals {
    index: Option<(String, Span)>,
    peers: Vec<Peer>,
}

fn duplicate(name: &str, at: Span) -> Diagnostic {
    let message = format!("`{name}` is already a parameter of this role");
    Diagnostic::error(codes::DUPLICATE, message, at)
}

impl Parser<'_> {
    /// Whether the role whose name starts at `at` is declared as an instance of a template.
    pub(super) fn begins_instance(&self, at: usize) -> bool {
        matches!(
            self.tokens.get(at..at + 2),
            Some([name, next]) if matches!(name.kind, TokenKind::Ident(_))
                && matches!(next.kind, TokenKind::Assign | TokenKind::LBracket)
        )
    }

    fn size(&mut self) -> Result<Option<Expr>, Diagnostic> {
        if !self.eat(&TokenKind::LBracket) {
            return Ok(None);
        }
        let size = self.constant_expression()?;
        self.expect(&TokenKind::RBracket, "`]`")?;
        Ok(Some(size))
    }

    fn constant_expression(&mut self) -> Result<Expr, Diagnostic> {
        let e = self.expr()?;
        constant::check_grammar(&e)?;
        Ok(e)
    }

    /// The rest of `role Name[size] = template<args>(peer = endpoint);` after the name.
    pub(super) fn instance(
        &mut self,
        role: usize,
        start: Span,
    ) -> Result<InstanceItem, Diagnostic> {
        let size = self.size()?;
        if *self.kind() == TokenKind::LBrace {
            let message = "a family is declared from a template";
            let error = Diagnostic::error(codes::SYNTAX, message, self.span());
            return Err(error.with_help(
                "declare `role NAME(peer other) { .. }` outside the protocol, and write `= NAME(other = Role);` here",
            ));
        }
        self.expect(&TokenKind::Assign, "`=`")?;
        let at = self.span();
        let ty = self.ty()?;
        let template_span = at.merge(self.previous());
        let (template, args) = match ty {
            Type::Named(name) => (name.to_string(), Vec::new()),
            Type::Instance(name, args) => (name.to_string(), args.into()),
            _ => {
                let message = "expected the name of a role template";
                return Err(Diagnostic::error(codes::SYNTAX, message, template_span));
            }
        };
        let args = (args.into_iter())
            .map(|arg| match arg {
                TypeArg::Const(size) => Ok(size),
                TypeArg::Type(_, at) => {
                    let message = "a role template takes sizes, not types";
                    Err(Diagnostic::error(codes::TYPE_MISMATCH, message, at))
                }
            })
            .collect::<Result<_, _>>()?;
        self.expect(&TokenKind::LParen, "`(` and the peers of the template")?;
        let mut bindings = Vec::new();
        if !self.eat(&TokenKind::RParen) {
            loop {
                let (peer, span) = self.name("the name of a peer")?;
                self.expect(&TokenKind::Assign, "`=`")?;
                bindings.push((peer, span, self.bound_endpoint()?));
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "`)`")?;
        }
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(InstanceItem {
            instance: Instance {
                role,
                template,
                template_span,
                size,
                args,
                bindings: Vec::new(),
                extent: start.merge(self.previous()),
            },
            bindings,
        })
    }

    fn bound_endpoint(&mut self) -> Result<Endpoint, Diagnostic> {
        let endpoint = self.fixed_endpoint()?;
        if endpoint.members != Members::Every {
            return Ok(endpoint);
        }
        let (name, at) = endpoint.role;
        let message = "a peer is bound to one member or to a whole family";
        let error = Diagnostic::error(codes::SYNTAX, message, at);
        Err(error.with_help(format!("write `{name}` for the family")))
    }

    pub(super) fn template(&mut self, public: bool) -> Result<(), Diagnostic> {
        let first = self.pos;
        let (name, span) = self.item_name("a role name")?;
        let params = self.generic_params()?;
        if let Some(param) = (params.iter()).find(|p| p.kind != ParamKind::Const(ConstKind::Usize))
        {
            let message = "a parameter of a role template is a size";
            let error = Diagnostic::error(codes::SYNTAX, message, param.span);
            return Err(error.with_help(format!("write `const {}: usize`", param.name)));
        }
        let Formals { index, peers } = self.formals()?;
        let names = (params.iter().map(|p| (&p.name, p.span)))
            .chain(index.iter().map(|(name, at)| (name, *at)))
            .chain(peers.iter().map(|p| (&p.name, p.span)));
        let names: Vec<_> = names.collect();
        for (at, (name, span)) in names.iter().enumerate() {
            if names[..at].iter().any(|(earlier, _)| earlier == name) {
                return Err(duplicate(name, *span));
            }
        }
        let generics = Generics {
            params,
            predicates: self.predicates()?,
        };
        let known: Vec<Role> = (peers.iter())
            .map(|peer| Role {
                name: peer.name.clone(),
                span: peer.span,
                extent: peer.span,
                size: None,
                index: None,
            })
            .collect();
        let (mut items, mut handlers) = (Vec::new(), Vec::new());
        let (first_helper, id) = (self.module.helpers.len(), self.module.templates.len());
        self.in_protocol = true;
        self.event_driven = true;
        self.role_body(0, &mut items, &mut handlers)?;
        for helper in &mut self.module.helpers[first_helper..] {
            helper.owner = Owner::Template(id);
        }
        self.in_protocol = false;
        self.event_driven = false;
        self.finds_counters(first);
        self.module.templates.push(Template {
            public,
            name,
            span,
            generics,
            index,
            peers,
            items: (items.into_iter())
                .map(|(_, item)| item.resolve(&known))
                .collect::<Result<_, _>>()?,
            handlers: (handlers.into_iter())
                .map(|handler| handler.resolve(&known))
                .collect::<Result<_, _>>()?,
        });
        Ok(())
    }

    fn formals(&mut self) -> Result<Formals, Diagnostic> {
        let mut formals = Formals::default();
        self.expect(&TokenKind::LParen, "`(` and the peers of the role")?;
        if self.eat(&TokenKind::RParen) {
            return Ok(formals);
        }
        loop {
            let at = self.span();
            if self.word("peer") {
                let (name, span) = self.name("the name of a peer")?;
                let size = self.size()?;
                formals.peers.push(Peer { name, span, size });
            } else if self.word("index") {
                let name = self.name("the name of the index")?;
                if formals.index.replace(name).is_some() {
                    let message = "a role has one index";
                    return Err(Diagnostic::error(codes::DUPLICATE, message, at));
                }
            } else {
                return Err(self.syntax("`peer` or `index`"));
            }
            if !self.eat(&TokenKind::Comma) {
                self.expect(&TokenKind::RParen, "`)`")?;
                return Ok(formals);
            }
        }
    }
}

impl Endpoint {
    pub(super) fn resolve(&self, roles: &[Role]) -> Result<RoleRef, Diagnostic> {
        let (name, span) = &self.role;
        match roles.iter().position(|role| role.name == *name) {
            Some(id) => Ok(RoleRef { id, span: *span }),
            None => {
                let message = format!("unknown role `{name}`");
                Err(Diagnostic::error(codes::UNKNOWN_NAME, message, *span))
            }
        }
    }
}
