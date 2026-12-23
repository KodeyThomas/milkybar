use std::sync::Arc;

use super::{Loader, Scope};
use crate::ir::{FuncDef, Program, Stmt};
use crate::span::{Diagnostic, Span};
use crate::{BE_BYTES, codes};

pub(super) const NAME: &str = "Counter";
pub(crate) const BYTES: &str = "be_bytes";
pub(super) const MODULE: &str = "std/counter.mb";

pub const TYPE: &str = "std/counter.mb::Counter";
pub const NEXT: &str = "std/counter.mb::next";
pub const TO_BYTES: &str = "std/counter.mb::be_bytes";
pub(super) const ITEM: &str = "std/counter.mb::item";

const SITED: &str = "$next_";

/// Whether `function` is the increment of a `Counter` at one place of a protocol.
pub fn is_increment(function: &str) -> bool {
    function.starts_with(SITED)
}

pub(super) fn sited(at: Span) -> Arc<str> {
    format!("{SITED}{}_{}", at.start, at.end).into()
}

/// The increment whose rejection is reported at `at`.
pub(super) fn increment(program: &Program, at: Span) -> FuncDef {
    let library = program.function(NEXT);
    let mut function = library.expect("the module of `Counter` is loaded").clone();
    function.name = sited(at).to_string();
    for stmt in &mut function.body.stmts {
        if let Stmt::Assert { span, .. } = stmt {
            *span = at;
        }
    }
    function
}

impl<R: FnMut(&str) -> super::ModuleText> Loader<R> {
    pub(super) fn link_be_bytes(&mut self, name: &mut String, scope: &Scope, at: Span) -> bool {
        if name != BYTES || scope.names.functions.contains_key(name) {
            return false;
        }
        if scope.roles.is_empty() && scope.counter.is_none() {
            let message = format!("only a protocol can call `{BYTES}`");
            let error = Diagnostic::error(codes::EFFECT, message, at);
            let help = "call it in a role and pass the `Bytes<8>` on";
            self.errors.push(error.with_help(help));
        }
        *name = BE_BYTES.to_string();
        true
    }
}
