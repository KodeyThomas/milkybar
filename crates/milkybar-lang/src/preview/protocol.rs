use super::{Declaration, Goal, GroupLine, HashLine, PrimitiveLine, Psk, SetupItem, Threat};
use crate::ir;
use crate::span::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub span: Span,
    pub extent: Span,
}

/// A use of a role's name: the index of the role and where the name is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleRef {
    pub id: usize,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Local<S = ir::Stmt, T = ir::Type> {
    Declare(Declaration<S, T>),
    Compute(S),
}

#[derive(Debug, Clone)]
pub struct Block<S = ir::Stmt, T = ir::Type> {
    pub role: RoleRef,
    pub body: Vec<Local<S, T>>,
    pub extent: Span,
}

#[derive(Debug, Clone)]
pub struct Send {
    pub reveal: bool,
    pub from: RoleRef,
    pub to: RoleRef,
    pub name: String,
    pub span: Span,
    pub extent: Span,
}

#[derive(Debug, Clone)]
pub enum Action<S = ir::Stmt, T = ir::Type> {
    Block(Block<S, T>),
    Send(Send),
}

#[derive(Debug, Clone)]
pub struct Step<S = ir::Stmt, T = ir::Type> {
    pub name: String,
    pub span: Span,
    pub actions: Vec<Action<S, T>>,
    pub extent: Span,
}

/// What makes a handler run. A payload is matched by the type it is declared with.
#[derive(Debug, Clone)]
pub enum Trigger<T = ir::Type> {
    Receive {
        name: String,
        name_span: Span,
        ty: T,
        ty_span: Span,
        from: RoleRef,
    },
    Timeout,
}

#[derive(Debug, Clone)]
pub struct Handler<S = ir::Stmt, T = ir::Type> {
    pub role: usize,
    pub trigger: Trigger<T>,
    pub body: Vec<S>,
    /// From `on` to the `{` of the body.
    pub span: Span,
    pub extent: Span,
}

/// Without a role, the assertions are over the final values of every role.
#[derive(Debug, Clone)]
pub struct Verify<S> {
    pub role: Option<RoleRef>,
    pub asserts: Vec<S>,
    pub extent: Span,
}

/// `span` is where a name is written, and `extent` covers the whole construct.
#[derive(Debug, Clone)]
pub struct Protocol<S = ir::Stmt, T = ir::Type> {
    pub name: String,
    pub span: Span,
    pub groups: Vec<GroupLine>,
    pub hashes: Vec<HashLine>,
    pub primitives: Vec<PrimitiveLine>,
    pub psks: Vec<Psk<T>>,
    pub roles: Vec<Role>,
    /// The role items in the order they run, with a new pass where a role waited for another.
    pub setup: Vec<Vec<(usize, SetupItem<S, T>)>>,
    pub steps: Vec<Step<S, T>>,
    /// The handlers of an event protocol, by role and then in source order. A protocol with steps
    /// has none.
    pub handlers: Vec<Handler<S, T>>,
    pub verifies: Vec<Verify<S>>,
    pub threat: Option<Threat>,
    pub goals: Vec<Goal<S>>,
    pub extent: Span,
}

impl<S, T> Protocol<S, T> {
    /// The items in the body of `role`, in source order.
    pub fn role_items(&self, role: usize) -> impl Iterator<Item = &SetupItem<S, T>> {
        let items = self.setup.iter().flatten();
        items.filter_map(move |(owner, item)| (*owner == role).then_some(item))
    }

    pub(super) fn declares(&self, name: &str) -> bool {
        self.roles.iter().any(|role| role.name == name)
            || self.steps.iter().any(|step| step.name == name)
    }
}
