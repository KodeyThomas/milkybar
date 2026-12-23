use std::fmt::Display;

use super::{
    Declaration, Goal, GroupLine, HashLine, Instance, PrimitiveLine, Psk, SetupItem, Threat,
};
use crate::ir;
use crate::span::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub span: Span,
    pub extent: Span,
    /// The number of members of a family, or none for a single role.
    pub size: Option<u64>,
    /// The name its handlers give to the position of a member, if its template declares one.
    pub index: Option<String>,
}

/// The instances of a role that an endpoint names. `I` is the index of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Members<I = u64> {
    /// The one instance of a role that is no family.
    Only,
    One(I),
    Every,
}

impl<I> Members<I> {
    pub fn as_ref(&self) -> Members<&I> {
        match self {
            Self::Only => Members::Only,
            Self::One(index) => Members::One(index),
            Self::Every => Members::Every,
        }
    }

    pub fn map<J>(self, index: impl FnOnce(I) -> J) -> Members<J> {
        match self {
            Self::Only => Members::Only,
            Self::One(member) => Members::One(index(member)),
            Self::Every => Members::Every,
        }
    }
}

impl<I: Display> Members<I> {
    /// The endpoint that names these members of `role`.
    pub fn of(&self, role: &str) -> String {
        match self {
            Self::Only => role.to_string(),
            Self::One(index) => format!("{role}[{index}]"),
            Self::Every => format!("{role}[*]"),
        }
    }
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
pub enum Trigger<T = ir::Type, I = u64> {
    Receive {
        name: String,
        name_span: Span,
        ty: T,
        ty_span: Span,
        from: RoleRef,
        members: Members<I>,
        /// What the handler calls the index of the member that the envelope names as its source.
        sender: Option<(String, Span)>,
    },
    Timeout,
}

#[derive(Debug, Clone)]
pub struct Handler<S = ir::Stmt, T = ir::Type, I = u64> {
    pub role: usize,
    pub trigger: Trigger<T, I>,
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

/// Items of roles in the order they run, each with its role.
pub type SetupPass<S = ir::Stmt, T = ir::Type, I = u64> = Vec<(usize, SetupItem<S, T, I>)>;

/// `span` is where a name is written, and `extent` covers the whole construct.
#[derive(Debug, Clone)]
pub struct Protocol<S = ir::Stmt, T = ir::Type, I = u64> {
    pub name: String,
    pub span: Span,
    pub groups: Vec<GroupLine>,
    pub hashes: Vec<HashLine>,
    pub primitives: Vec<PrimitiveLine>,
    pub psks: Vec<Psk<T>>,
    pub roles: Vec<Role>,
    /// The roles that a template defines. Checking puts what it declares into `setup` and
    /// `handlers`, so a checked protocol has none.
    pub instances: Vec<Instance>,
    /// The role items in the order they run, with a new pass where a role waited for another.
    pub setup: Vec<SetupPass<S, T, I>>,
    pub steps: Vec<Step<S, T>>,
    /// Whether its roles have handlers instead of steps.
    pub event_driven: bool,
    /// The handlers of an event protocol, by role and then in source order.
    pub handlers: Vec<Handler<S, T, I>>,
    pub verifies: Vec<Verify<S>>,
    pub threat: Option<Threat>,
    pub goals: Vec<Goal<S>>,
    pub extent: Span,
}

impl<S, T, I> Protocol<S, T, I> {
    /// The items in the body of `role`, in source order.
    pub fn role_items(&self, role: usize) -> impl Iterator<Item = &SetupItem<S, T, I>> {
        let items = self.setup.iter().flatten();
        items.filter_map(move |(owner, item)| (*owner == role).then_some(item))
    }

    pub(super) fn declares(&self, name: &str) -> bool {
        self.roles.iter().any(|role| role.name == name)
            || self.steps.iter().any(|step| step.name == name)
    }
}
