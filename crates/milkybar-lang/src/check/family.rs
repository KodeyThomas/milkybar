use std::rc::Rc;
use std::sync::Arc;

use super::generic::{Argument, Binding, bindings, related};
use super::setup::{Source as Item, exported};
use super::{Checker, Scope, TypedItem};
use crate::ast::{self, Expr};
use crate::codes;
use crate::constant::Size;
use crate::ir;
use crate::preview::family::PeerBinding;
use crate::preview::{
    Instance, MAX_ROLE_INSTANCES, Members, Protocol, RoleRef, SetupItem, Site, Template,
};
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Type};
use crate::u256::U256;

type Source = Protocol<ast::Stmt, ast::Type, Expr>;

const MEMBER: &str = "index of a member";
const FAMILY: &str = "size of a family";
const PEERS: &str = "size of a peer family";

/// The name of a role or of a peer, and what it stands for in the body of a role.
#[derive(Debug, Clone)]
pub(super) struct Party {
    name: String,
    target: Target,
}

#[derive(Debug, Clone, Copy)]
enum Target {
    One {
        role: usize,
        member: Option<u64>,
    },
    /// Without a size in the definition of a template, whose peers are not bound yet.
    Family {
        role: usize,
        size: Option<u64>,
    },
}

/// A template with the sizes that an instance gives it.
struct Applied<'a, N> {
    template: &'a Template,
    name: String,
    bound: Vec<Binding<'a, N>>,
    site: Span,
}

/// Where the body of a role comes from.
pub(super) struct Origin<'a, N> {
    applied: Option<Applied<'a, N>>,
    parties: Rc<[Party]>,
    size: Option<u64>,
}

impl<'a, N> Origin<'a, N> {
    pub(super) fn size(&self) -> Option<u64> {
        self.size
    }

    pub(super) fn template(&self) -> Option<&'a Template> {
        self.applied.as_ref().map(|applied| applied.template)
    }

    pub(super) fn index(&self) -> Option<&'a str> {
        let (name, _) = self.template()?.index.as_ref()?;
        Some(name)
    }

    /// `error`, at the instance if a template is at fault.
    pub(super) fn relate(&self, error: Diagnostic) -> Diagnostic {
        match &self.applied {
            Some(applied) => related(error, &applied.name, applied.site),
            None => error,
        }
    }
}

fn outside(name: &str, index: impl std::fmt::Display, size: u64, at: Span) -> Diagnostic {
    let message = format!("`{name}[{index}]` is outside the family, which has {size} member(s)");
    Diagnostic::error(codes::OUT_OF_RANGE, message, at)
}

impl<'a, N: Size> Checker<'a, N> {
    /// Finds the size of every role and what the peers of every template are bound to. The steps
    /// are those of SPEC H13, and each needs the ones before.
    pub(super) fn compose(&mut self, protocol: &Source) -> Option<Vec<Origin<'a, N>>> {
        let errors = self.errors.len();
        let mut sizes = vec![None; protocol.roles.len()];
        let mut found = Vec::with_capacity(protocol.instances.len());
        for instance in &protocol.instances {
            sizes[instance.role] = self.family_size(instance);
            found.extend(self.applied(instance));
        }
        if self.errors.len() > errors {
            return None;
        }
        for applied in &found {
            let Applied { name, bound, .. } = applied;
            self.within(name, bound.clone(), None, applied.site, |this| {
                this.check_predicates(&applied.template.generics)
            });
        }
        if self.errors.len() > errors {
            return None;
        }
        let parties: Rc<[Party]> = (protocol.roles.iter().zip(&sizes).enumerate())
            .map(|(role, (declared, &size))| Party {
                name: declared.name.clone(),
                target: match size {
                    None => Target::One { role, member: None },
                    Some(_) => Target::Family { role, size },
                },
            })
            .collect();
        let mut origins: Vec<Origin<N>> = (sizes.iter())
            .map(|&size| Origin {
                applied: None,
                parties: parties.clone(),
                size,
            })
            .collect();
        for (instance, applied) in protocol.instances.iter().zip(found) {
            if let Some(peers) = self.bind_peers(instance, &applied, &parties) {
                let origin = &mut origins[instance.role];
                origin.parties = peers.into();
                origin.applied = Some(applied);
            }
        }
        if self.errors.len() > errors {
            return None;
        }
        let count = |size: &Option<u64>| size.unwrap_or(1);
        let instances = sizes.iter().map(count).fold(0, u64::saturating_add);
        if instances > MAX_ROLE_INSTANCES {
            let message = format!(
                "the protocol has {instances} role instances, but no profile allows more than {MAX_ROLE_INSTANCES}"
            );
            let at = protocol.span;
            (self.errors).push(Diagnostic::error(codes::LIMIT, message, at));
            return None;
        }
        Some(origins)
    }

    fn family_size(&mut self, instance: &Instance) -> Option<u64> {
        let e = instance.size.as_ref()?;
        let size = self.fixed_size(e, FAMILY)?;
        if size == 0 {
            let message = "a family has at least one member";
            (self.errors).push(Diagnostic::error(codes::OUT_OF_RANGE, message, e.span()));
        }
        Some(size)
    }

    /// The value of a constant expression of the protocol.
    fn fixed_size(&mut self, e: &Expr, what: &str) -> Option<u64> {
        let form = self.constant_form(e, what)?;
        self.size(&form.number()?, what, e.span())
    }

    /// The template of an instance and the sizes it is given.
    fn applied(&mut self, instance: &Instance) -> Option<Applied<'a, N>> {
        let templates = self.templates;
        let template = (templates.iter()).find(|t| t.name == instance.template)?;
        let (wanted, given) = (template.generics.params.len(), instance.args.len());
        if wanted != given {
            let message = format!(
                "`{}` expects {wanted} size argument(s), found {given}",
                template.name
            );
            let error = Diagnostic::error(codes::ARITY, message, instance.template_span);
            (self.errors).push(error.with_note("the template", Some(template.span)));
            return None;
        }
        let mut values = Vec::with_capacity(given);
        for arg in &instance.args {
            let size = self.fixed_size(arg, "size argument")?;
            values.push(Argument::Const(size.into()));
        }
        let bound = bindings(&template.generics, values.into_iter());
        Some(Applied {
            template,
            name: if bound.is_empty() {
                template.name.clone()
            } else {
                self.instance_name(&template.name, &bound)
            },
            bound,
            site: instance.extent,
        })
    }

    /// What each peer of `template` is bound to, in the order it declares them.
    fn bind_peers(
        &mut self,
        instance: &Instance,
        applied: &Applied<'a, N>,
        parties: &[Party],
    ) -> Option<Vec<Party>> {
        let template = applied.template;
        let errors = self.errors.len();
        for (at, binding) in instance.bindings.iter().enumerate() {
            let PeerBinding { peer, span, .. } = binding;
            if !template.peers.iter().any(|p| p.name == *peer) {
                let message = format!("`{}` has no peer `{peer}`", template.name);
                let error = Diagnostic::error(codes::UNKNOWN_NAME, message, *span);
                (self.errors).push(error.with_note("the template", Some(template.span)));
            } else if let Some(first) = (instance.bindings[..at].iter()).find(|b| b.peer == *peer) {
                let message = format!("the peer `{peer}` is bound twice");
                let error = Diagnostic::error(codes::DUPLICATE, message, *span);
                (self.errors).push(error.with_note("the first binding", Some(first.span)));
            }
        }
        let mut peers = Vec::with_capacity(template.peers.len());
        for peer in &template.peers {
            let Some(binding) = instance.bindings.iter().find(|b| b.peer == peer.name) else {
                let message = format!("the peer `{}` is not bound", peer.name);
                let error = Diagnostic::error(codes::ARITY, message, instance.extent);
                (self.errors).push(error.with_note("it is declared here", Some(peer.span)));
                continue;
            };
            let to = &parties[binding.to.id];
            let (name, site) = (&to.name, binding.to.span);
            let mut bind = |target| {
                peers.push(Party {
                    name: peer.name.clone(),
                    target,
                });
            };
            let Some(size) = &peer.size else {
                if let Some((role, members)) = self.resolved(to, site, &binding.members) {
                    let member = match members {
                        Members::One(member) => Some(member),
                        Members::Only | Members::Every => None,
                    };
                    bind(Target::One { role, member });
                }
                continue;
            };
            let (
                Target::Family {
                    size: Some(actual), ..
                },
                Members::Only,
            ) = (to.target, &binding.members)
            else {
                self.no_family(&peer.name, name, binding, peer.span);
                continue;
            };
            let wanted = self.within(&applied.name, applied.bound.clone(), None, site, |this| {
                this.fixed_size(size, PEERS)
            });
            if let Some(wanted) = wanted.filter(|wanted| *wanted != actual) {
                let message = format!(
                    "the peer family `{}` has {wanted} member(s), but `{name}` has {actual}",
                    peer.name
                );
                let error = Diagnostic::error(codes::TYPE_MISMATCH, message, site);
                (self.errors).push(error.with_note("its size is declared here", Some(size.span())));
            }
            bind(to.target);
        }
        (self.errors.len() == errors).then_some(peers)
    }

    fn no_family(&mut self, peer: &str, role: &str, binding: &PeerBinding, declared: Span) {
        let message = format!("the peer family `{peer}` needs a whole family, not one role");
        let error = Diagnostic::error(codes::TYPE_MISMATCH, message, binding.to.span)
            .with_note("it is declared here", Some(declared));
        self.errors.push(if binding.members == Members::Only {
            error
        } else {
            error.with_help(format!("write `{role}` for the family"))
        });
    }

    /// The role and members that `members` of a name stand for.
    fn resolved(
        &mut self,
        party: &Party,
        at: Span,
        members: &Members<Expr>,
    ) -> Option<(usize, Members<u64>)> {
        self.refuse_shape(party, at, members.as_ref())?;
        let (role, size) = match party.target {
            Target::One { role, member } => {
                return Some((role, member.map_or(Members::Only, Members::One)));
            }
            Target::Family { role, size } => (role, size),
        };
        let Members::One(index) = members else {
            return Some((role, Members::Every));
        };
        let member = match self.constant_form(index, MEMBER)?.number() {
            Some(number) => self.size(&number, MEMBER, index.span())?,
            None => 0,
        };
        if let Some(size) = size.filter(|size| member >= *size) {
            (self.errors).push(outside(&party.name, member, size, index.span()));
            return None;
        }
        Some((role, Members::One(member)))
    }

    /// Refuses an index on a single role and a family without one.
    fn refuse_shape(
        &mut self,
        Party { name, target }: &Party,
        at: Span,
        members: Members<&Expr>,
    ) -> Option<()> {
        let (message, help) = match (target, members) {
            (Target::One { .. }, Members::Only)
            | (Target::Family { .. }, Members::One(_) | Members::Every) => return Some(()),
            (Target::One { .. }, _) => (
                format!("`{name}` is one instance and has no members"),
                format!("write `{name}`"),
            ),
            (Target::Family { .. }, Members::Only) => (
                format!("`{name}` is a family"),
                format!("write `{name}[0]` for one member or `{name}[*]` for all of them"),
            ),
        };
        let error = Diagnostic::error(codes::TYPE_MISMATCH, message, at);
        self.errors.push(error.with_help(help));
        None
    }

    pub(super) fn receives_from(
        &mut self,
        RoleRef { id, span }: RoleRef,
        members: &Members<Expr>,
    ) -> Option<(RoleRef, Members<u64>)> {
        let parties = self.parties.clone();
        let (id, members) = self.resolved(&parties[id], span, members)?;
        Some((RoleRef { id, span }, members))
    }

    /// The role that a send goes to and the index of its member, which can be known at run time
    /// only.
    pub(super) fn sends_to(
        &mut self,
        RoleRef { id, span: at }: RoleRef,
        members: Members<&Expr>,
        scope: &Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<(usize, Members<ir::Expr<N>>)> {
        let parties = self.parties.clone();
        let party = &parties[id];
        self.refuse_shape(party, at, members)?;
        let (role, size) = match party.target {
            Target::One { role, member } => {
                let index = |member: u64| ir::Expr::Int {
                    value: U256::from_u64(member),
                    ty: Type::U(Bits::B64),
                    span: at,
                };
                return Some((
                    role,
                    member.map_or(Members::Only, |m| Members::One(index(m))),
                ));
            }
            Target::Family { role, size } => (role, size),
        };
        let Members::One(index) = members else {
            return Some((role, Members::Every));
        };
        let index = self.check_expr(index, Some(Type::U(Bits::B64)), scope, edges)?;
        if let Some((size, known)) = size.zip(self.known_integer(&index))
            && known >= size.into()
        {
            (self.errors).push(outside(&party.name, known, size, index.span()));
            return None;
        }
        Some((role, Members::One(index)))
    }

    /// Whether this checks a template before its sizes are given.
    pub(super) fn leaves_sizes_open(&self) -> bool {
        (self.bound.iter()).any(|b| b.form().is_some_and(|form| form.number().is_none()))
    }

    /// Runs with the names of the role that `origin` gives a body.
    pub(super) fn in_role<T>(
        &mut self,
        origin: &Origin<'a, N>,
        run: impl FnOnce(&mut Self) -> T,
    ) -> Option<T> {
        let outer = std::mem::replace(&mut self.parties, origin.parties.clone());
        let out = match &origin.applied {
            Some(Applied {
                name, bound, site, ..
            }) => self.within(name, bound.clone(), None, *site, |this| Some(run(this))),
            None => Some(run(self)),
        };
        self.parties = outer;
        out
    }

    /// Checks every template once for any sizes, bound to peers of the declared shapes.
    pub(super) fn check_templates(&mut self) {
        if !N::SYMBOLIC {
            return;
        }
        for template in self.templates {
            self.define(&template.generics, None, template.span, |this| {
                for size in template.peers.iter().filter_map(|p| p.size.as_ref()) {
                    this.constant_form(size, PEERS);
                }
                this.parties = (template.peers.iter().enumerate())
                    .map(|(role, peer)| Party {
                        name: peer.name.clone(),
                        target: match peer.size {
                            None => Target::One { role, member: None },
                            Some(_) => Target::Family { role, size: None },
                        },
                    })
                    .collect();
                let mut scopes = [Scope::new()];
                let mut edges = Vec::new();
                this.declare_index(template, &mut scopes[0]);
                for item in &template.items {
                    if let SetupItem::Copy { name, .. } = item {
                        scopes[0].imported.insert(name.clone());
                    } else {
                        this.check_setup_item(0, item, &mut scopes, &mut edges);
                    }
                }
                for item in &template.items {
                    if let SetupItem::Copy {
                        name,
                        name_span,
                        ty,
                        ty_span,
                        owner,
                        members,
                        ..
                    } = item
                    {
                        this.receives_from(*owner, members);
                        if let Some((ty, _)) = this.resolve_declared(ty, *ty_span) {
                            this.declare_import(&mut scopes[0], name, ty, *name_span);
                        }
                    }
                }
                for handler in &template.handlers {
                    this.check_handler(handler, 0, scopes[0].clone(), &mut edges);
                }
            });
        }
        self.parties = Rc::default();
    }

    fn declare_index(&mut self, template: &Template, scope: &mut Scope<N>) {
        if let Some((name, at)) = &template.index {
            self.record_type(Site::name(*at), name, &Type::U(Bits::B64));
            self.declare_once(scope, name, Type::U(Bits::B64), *at);
        }
    }

    fn declare_import(&mut self, scope: &mut Scope<N>, name: &str, ty: Type<N>, at: Span) {
        scope.imported.remove(name);
        self.declare_once(scope, name, ty, at);
    }

    /// The items of every role of an event protocol, each with its imports last. All roles run
    /// their own declarations before any import is made (SPEC H11).
    pub(super) fn check_event_setup(
        &mut self,
        protocol: &Source,
        origins: &[Origin<'a, N>],
        scopes: &mut [Scope<N>],
        edges: &mut Vec<Arc<str>>,
    ) -> Vec<(usize, TypedItem<N>)> {
        let items: Vec<Vec<&Item>> = (origins.iter().enumerate())
            .map(|(role, origin)| match origin.template() {
                Some(template) => template.items.iter().collect(),
                None => protocol.role_items(role).collect(),
            })
            .collect();
        let mut checked = Vec::new();
        for (role, (origin, items)) in origins.iter().zip(&items).enumerate() {
            let own = self.in_role(origin, |this| {
                if let Some(template) = origin.template() {
                    this.declare_index(template, &mut scopes[role]);
                }
                let mut own = Vec::with_capacity(items.len());
                for item in items {
                    if let SetupItem::Copy { name, .. } = item {
                        scopes[role].imported.insert(name.clone());
                    } else {
                        own.extend(this.check_setup_item(role, item, scopes, edges));
                    }
                }
                own
            });
            checked.extend(own.into_iter().flatten().map(|item| (role, item)));
        }
        for (role, origin) in origins.iter().enumerate() {
            let imports = self.in_role(origin, |this| {
                (items[role].iter())
                    .filter_map(|item| {
                        this.check_import(protocol, origins, &items, role, item, scopes)
                    })
                    .collect::<Vec<_>>()
            });
            checked.extend(imports.into_iter().flatten().map(|item| (role, item)));
        }
        checked
    }

    fn check_import(
        &mut self,
        protocol: &Source,
        origins: &[Origin<'a, N>],
        items: &[Vec<&Item>],
        role: usize,
        item: &Item,
        scopes: &mut [Scope<N>],
    ) -> Option<TypedItem<N>> {
        let SetupItem::Copy {
            owner,
            members,
            value,
            name,
            name_span,
            ty,
            ty_span,
            extent,
        } = item
        else {
            return None;
        };
        scopes[role].imported.remove(name);
        scopes[role].failed.insert(name.clone());
        let (from, members) = self.receives_from(*owner, members)?;
        let owner_name = &protocol.roles[from.id].name;
        if from.id == role && origins[role].size.is_none() {
            let message = format!("`{owner_name}` cannot import its own binding `{}`", value.0);
            (self.errors).push(Diagnostic::error(codes::EFFECT, message, owner.span));
            return None;
        }
        let source = (items[from.id].iter()).find(|item| item.name() == Some(&value.0));
        let source = source.copied();
        if let Err(error) = exported(source, owner_name, &value.0, value.1, "send its value") {
            self.errors.push(error);
            return None;
        }
        let held = scopes[from.id].lookup(&value.0)?.ty.clone();
        let held = match (members, origins[from.id].size) {
            (Members::Every, Some(size)) => Type::array(held, size.into()),
            _ => held,
        };
        let (ty, _) = self.resolve_declared(ty, *ty_span)?;
        if ty != held {
            let message = format!(
                "expected `{}`, the type of `{}.{}`, found `{}`",
                self.type_str(&held),
                members.of(owner_name),
                value.0,
                self.type_str(&ty)
            );
            let error = Diagnostic::error(codes::TYPE_MISMATCH, message, *ty_span);
            (self.errors).push(self.with_declarations(error, &[&held, &ty]));
            return None;
        }
        scopes[role].failed.remove(name);
        self.declare_import(&mut scopes[role], name, ty.clone(), *name_span);
        Some(SetupItem::Copy {
            owner: from,
            members,
            value: value.clone(),
            name: name.clone(),
            name_span: *name_span,
            ty,
            ty_span: *ty_span,
            extent: *extent,
        })
    }

    pub(super) fn forget_index(origin: &Origin<'a, N>, scope: &mut Scope<N>) {
        if let Some(name) = origin.index()
            && let Some(outermost) = scope.frames.first_mut()
        {
            outermost.remove(name);
        }
    }
}
