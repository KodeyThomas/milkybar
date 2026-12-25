use std::sync::Arc;

use super::{Checker, LocalInfo, Scope, TypedItem};
use crate::constant::Size;
use crate::preview::{BindingKind, Declaration, Protocol, SetupItem, Site, draw_len};
use crate::span::{Diagnostic, Span};
use crate::{ast, codes, draws, ir};

pub(super) type Source = SetupItem<ast::Stmt, ast::Type, ast::Expr>;
type Written = Protocol<ast::Stmt, ast::Type, ast::Expr>;

impl<N: Size> Checker<'_, N> {
    pub(super) fn check_setup(
        &mut self,
        protocol: &Written,
        scopes: &mut [Scope<N>],
        edges: &mut Vec<Arc<str>>,
    ) -> Vec<Vec<(usize, TypedItem<N>)>> {
        let items: Vec<_> = protocol.setup.iter().flatten().collect();
        let mut pending = Vec::new();
        for &(role, item) in &items {
            if let SetupItem::Import {
                owner, name, span, ..
            } = item
                && let Err(error) = importable(protocol, &items, *role, owner.id, name, *span)
            {
                self.errors.push(error);
                scopes[*role].failed.insert(name.clone());
            } else {
                pending.push((*role, item));
            }
        }
        let mut passes = Vec::new();
        while !pending.is_empty() {
            let before = pending.len();
            let mut blocked = vec![false; scopes.len()];
            let mut waiting = Vec::new();
            let mut pass = Vec::new();
            for (role, item) in pending {
                blocked[role] |= match item {
                    SetupItem::Import { owner, name, .. } => {
                        let owner = &scopes[owner.id];
                        owner.lookup(name).is_none() && !owner.failed.contains(name)
                    }
                    SetupItem::Declare(_) | SetupItem::Copy { .. } => false,
                };
                if blocked[role] {
                    waiting.push((role, item));
                } else if let Some(item) = self.check_setup_item(role, item, scopes, edges) {
                    pass.push((role, item));
                }
            }
            if waiting.len() == before {
                if let SetupItem::Import {
                    owner, name, span, ..
                } = waiting[0].1
                {
                    self.errors.push(Diagnostic::error(
                        codes::RECURSION,
                        format!(
                            "circular setup: `{}` declares `{name}` only after an import that waits for this role",
                            protocol.roles[owner.id].name
                        ),
                        *span,
                    ));
                }
                for (role, item) in waiting {
                    scopes[role].failed.extend(item.name().cloned());
                }
                break;
            }
            passes.push(pass);
            pending = waiting;
        }
        passes
    }

    pub(super) fn check_setup_item(
        &mut self,
        role: usize,
        item: &Source,
        scopes: &mut [Scope<N>],
        edges: &mut Vec<Arc<str>>,
    ) -> Option<TypedItem<N>> {
        match item {
            SetupItem::Declare(declaration) => {
                if let Some(name) = item.name().filter(|name| self.binding(name).is_some()) {
                    self.errors.push(Diagnostic::error(
                        codes::DUPLICATE,
                        format!("`{name}` is already a size of this role"),
                        declaration.name_span(),
                    ));
                    return None;
                }
                if declaration.is_persistent()
                    && let Some(name) = item.name()
                {
                    scopes[role].persistent.insert(name.to_string());
                }
                self.check_declaration(declaration, &mut scopes[role], edges)
                    .map(SetupItem::Declare)
            }
            SetupItem::Import {
                owner,
                name,
                span,
                extent,
            } => {
                let Some(info) = scopes[owner.id].lookup(name).cloned() else {
                    scopes[role].failed.insert(name.clone());
                    return None;
                };
                self.declare_once(&mut scopes[role], name, info.ty, *span);
                Some(SetupItem::Import {
                    owner: *owner,
                    name: name.clone(),
                    span: *span,
                    extent: *extent,
                })
            }
            SetupItem::Copy { .. } => None,
        }
    }

    pub(super) fn check_declaration(
        &mut self,
        declaration: &Declaration<ast::Stmt, ast::Type>,
        scope: &mut Scope<N>,
        edges: &mut Vec<Arc<str>>,
    ) -> Option<Declaration<ir::Stmt<N>, ir::Type<N>>> {
        match declaration {
            Declaration::Value {
                kind,
                persistent,
                name_span,
                annotation,
                stmt,
            } => {
                self.annotation = *annotation;
                let stmt = self.check_stmt(stmt, &ir::Type::Unit, scope, edges);
                self.annotation = None;
                let stmt = stmt?;
                Some(Declaration::Value {
                    kind: *kind,
                    persistent: *persistent,
                    name_span: *name_span,
                    annotation: *annotation,
                    stmt,
                })
            }
            Declaration::Draw {
                kind,
                persistent,
                name,
                name_span,
                annotation,
                ty,
                ty_span,
                span,
            } => {
                let drawn = self.resolve_declared(ty, *ty_span);
                let wanted = annotation
                    .as_ref()
                    .map(|(declared, _)| self.resolve_declared(declared, *span));
                let (Some((ty, _)), None | Some(Some(_))) = (drawn, &wanted) else {
                    scope.failed.insert(name.clone());
                    return None;
                };
                if let Some(Some((wanted, _))) = wanted
                    && wanted != ty
                {
                    let error = Diagnostic::error(
                        codes::TYPE_MISMATCH,
                        format!(
                            "expected `{}`, found a draw of `{}`",
                            self.type_str(&wanted),
                            self.type_str(&ty)
                        ),
                        *ty_span,
                    );
                    self.errors
                        .push(self.with_declarations(error, &[&wanted, &ty]));
                }
                self.check_drawn(&ty, *ty_span);
                self.record_type(Site::name(*name_span), name, &ty);
                self.declare_once(scope, name, ty.clone(), *span);
                Some(Declaration::Draw {
                    kind: *kind,
                    persistent: *persistent,
                    name: name.clone(),
                    name_span: *name_span,
                    annotation: (annotation.as_ref()).map(|(_, at)| (ty.clone(), *at)),
                    ty,
                    ty_span: *ty_span,
                    span: *span,
                })
            }
        }
    }

    pub(super) fn check_drawn(&mut self, ty: &ir::Type<N>, span: Span) {
        self.refuse_derived_draw(ty, span);
        if self.is_counter(ty) {
            let message = "a `Counter` cannot be drawn";
            let error = Diagnostic::error(codes::COUNTER_OP, message, span);
            (self.errors).push(error.with_help("start it from a literal, as in `Counter = 0`"));
        } else if ty.has_bytes(&self.structs) {
            self.unbounded(ty, "drawn", span);
        } else if draw_len(ty, &self.structs, &self.fields).is_none() && !self.leaves_sizes_open() {
            let error = Diagnostic::error(
                codes::UNSUPPORTED,
                format!("a draw of type `{}` is not supported", self.type_str(ty)),
                span,
            );
            self.errors.push(error.with_help(
                "draw a `bool`, an integer of at most 512 bits, a value of a `field`, a `Scalar`, 1 to 64 bytes or a distinct type of one of them; draw the components of any other type separately",
            ));
        }
    }

    pub(super) fn check_draw_bounds(&mut self, stmt: &ir::Stmt<N>) {
        if let Err(at) = draws::most(&self.consts, stmt, &|_| 1) {
            let message = "a loop that draws needs constant bounds";
            let error = Diagnostic::error(codes::NOT_CONSTANT, message, at);
            self.errors.push(error.with_help(
                "use literals, constants and lengths of arrays, so that the number of draws is bounded before the run",
            ));
        }
    }

    pub(super) fn unbounded(&mut self, ty: &ir::Type<N>, what: &str, span: Span) {
        let error = Diagnostic::error(
            codes::TYPE_MISMATCH,
            format!(
                "a value of type `{}` has no fixed length and cannot be {what}",
                self.type_str(ty)
            ),
            span,
        );
        self.errors
            .push(error.with_help("copy the bytes into an array `[u8; N]`"));
    }

    pub(super) fn declare_once(
        &mut self,
        scope: &mut Scope<N>,
        name: &str,
        ty: ir::Type<N>,
        span: Span,
    ) {
        let info = LocalInfo {
            ty,
            mutable: false,
            span,
        };
        if self.binding(name).is_some() || !scope.declare(name, info) {
            self.errors.push(Diagnostic::error(
                codes::DUPLICATE,
                format!("`{name}` is already defined in this scope"),
                span,
            ));
        }
    }
}

fn importable(
    protocol: &Written,
    items: &[&(usize, Source)],
    role: usize,
    owner: usize,
    name: &str,
    span: Span,
) -> Result<(), Diagnostic> {
    let from = &protocol.roles[owner].name;
    let refuse = |reason: String| Err(Diagnostic::error(codes::EFFECT, reason, span));
    if owner == role {
        return refuse(format!("`{from}` cannot import its own binding `{name}`"));
    }
    let source = (items.iter())
        .find(|(r, item)| *r == owner && item.name().is_some_and(|bound| bound == name))
        .map(|(_, item)| item);
    exported(source, from, name, span, "send its value in a step")
}

/// Refuses an import of what `source` binds as `name`, unless that is a `public` setup binding.
pub(super) fn exported(
    source: Option<&Source>,
    from: &str,
    name: &str,
    span: Span,
    instead: &str,
) -> Result<(), Diagnostic> {
    let refuse = |reason: String| Err(Diagnostic::error(codes::EFFECT, reason, span));
    match source {
        None => Err(Diagnostic::error(
            codes::UNKNOWN_NAME,
            format!("role `{from}` does not declare `{name}`"),
            span,
        )
        .with_help("`knows` imports a binding from the body of the other role")),
        Some(SetupItem::Import { .. } | SetupItem::Copy { .. }) => refuse(format!(
            "`{from}` imports `{name}` itself; import it from the role that declares it"
        )),
        Some(SetupItem::Declare(declaration)) if declaration.is_persistent() => {
            Err(Diagnostic::error(
                codes::BAD_STATE,
                format!("`{name}` is a persistent field of `{from}`, which can change"),
                span,
            )
            .with_help(instead.to_string()))
        }
        Some(SetupItem::Declare(
            Declaration::Value { kind, .. } | Declaration::Draw { kind, .. },
        )) if *kind != BindingKind::Public => {
            refuse(format!("`{name}` is not a `public` binding of `{from}`"))
        }
        Some(_) => Ok(()),
    }
}
