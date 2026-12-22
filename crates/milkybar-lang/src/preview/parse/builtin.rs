use super::Parser;
use crate::codes;
use crate::ir::Builtin;
use crate::span::{Diagnostic, Span};

pub(super) fn redefined(name: &str, at: Span) -> Diagnostic {
    Diagnostic::error(
        codes::BUILTIN_REDEFINED,
        format!("`{name}` is a built-in and cannot be redefined"),
        at,
    )
}

pub(super) fn redefinition(name: &str, at: Span) -> Option<Diagnostic> {
    Builtin::is_item(name).then(|| redefined(name, at))
}

impl Parser<'_> {
    pub(super) fn redefines_builtin(&mut self, name: &str, at: Span) -> bool {
        let error = redefinition(name, at);
        let redefines = error.is_some();
        self.module.redefined.extend(error);
        redefines
    }
}
