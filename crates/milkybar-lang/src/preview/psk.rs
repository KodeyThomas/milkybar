use super::{RoleRef, group::Name};
use crate::ir;
use crate::span::Span;

/// `psk NAME: TYPE shared R1, R2;`, one secret value of several roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Psk<T = ir::Type> {
    pub name: Name,
    pub ty: T,
    pub ty_span: Span,
    pub holders: Vec<RoleRef>,
    pub extent: Span,
}
