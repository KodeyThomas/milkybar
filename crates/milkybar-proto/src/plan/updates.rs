use std::collections::{BTreeMap, BTreeSet};

use milkybar_lang::draws::iterations;
use milkybar_lang::ir::{self, Block, Stmt};
use milkybar_lang::preview::{Declaration, Protocol, SetupItem};
use milkybar_lang::{Diagnostic, Span, codes};

use super::walk::root;
use super::{Action, Lifetime, Sequence};

/// Where each persistent field can have been set so far.
type Updated<'a> = BTreeMap<&'a str, Span>;

struct Entry<'a> {
    program: &'a ir::Program,
    /// The persistent fields of its role.
    fields: BTreeSet<&'a str>,
}

/// Refuses an entry that can set one persistent field twice.
pub(super) fn check(program: &ir::Program, sequence: &Sequence<Stmt>) -> Result<(), Diagnostic> {
    for transition in &sequence.transitions {
        let fields = (sequence.bindings.iter())
            .filter(|b| b.role == transition.role && b.lifetime == Lifetime::Persistent)
            .map(|b| b.name.as_str())
            .collect();
        let entry = Entry { program, fields };
        let mut updated = Updated::new();
        for action in &transition.body {
            if let Action::Compute(id) = *action {
                entry.statement(&sequence.computations[id], &mut Vec::new(), &mut updated)?;
            }
        }
    }
    Ok(())
}

/// Refuses a handler that can set one persistent field twice.
pub(super) fn check_handlers(program: &ir::Program, protocol: &Protocol) -> Result<(), Diagnostic> {
    for handler in &protocol.handlers {
        let persistent = |item| match item {
            &SetupItem::Declare(
                Declaration::Value {
                    persistent: true,
                    stmt: Stmt::Let { ref name, .. },
                    ..
                }
                | Declaration::Draw {
                    persistent: true,
                    ref name,
                    ..
                },
            ) => Some(name.as_str()),
            _ => None,
        };
        let fields = (protocol.role_items(handler.role))
            .filter_map(persistent)
            .collect();
        let entry = Entry { program, fields };
        let (mut locals, mut updated) = (Vec::new(), Updated::new());
        for stmt in &handler.body {
            entry.statement(stmt, &mut locals, &mut updated)?;
        }
    }
    Ok(())
}

impl<'a> Entry<'a> {
    fn repeated(name: &str, at: Span, first: Option<Span>) -> Diagnostic {
        let message = format!("one entry of this role can set `{name}` more than once");
        let error = Diagnostic::error(codes::BAD_SET, message, at);
        let error = if first.is_some() {
            error.with_note("the first `set`", first)
        } else {
            error.with_note("a loop repeats it", None)
        };
        error.with_help("compute the value in a `let mut` binding and `set` the field once")
    }

    fn statement<'s>(
        &self,
        stmt: &'s Stmt,
        locals: &mut Vec<&'s str>,
        updated: &mut Updated<'a>,
    ) -> Result<(), Diagnostic> {
        match stmt {
            Stmt::Let { name, .. } => locals.push(name),
            Stmt::Assign { place, span, .. } if !locals.contains(&root(place)) => {
                if let Some(&field) = self.fields.get(root(place))
                    && let Some(first) = updated.insert(field, *span)
                {
                    return Err(Self::repeated(field, *span, Some(first)));
                }
            }
            Stmt::Block(block) => self.block(block, locals, updated)?,
            Stmt::If { then, els, .. } => {
                let mut other = updated.clone();
                self.block(then, locals, updated)?;
                if let Some(els) = els {
                    let outer = locals.len();
                    self.statement(els, locals, &mut other)?;
                    locals.truncate(outer);
                }
                for (field, at) in other {
                    updated.entry(field).or_insert(at);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                ..
            } => {
                let before = updated.clone();
                locals.push(var);
                self.block(body, locals, updated)?;
                locals.pop();
                let once = iterations(&self.program.consts, start, end).is_some_and(|n| n <= 1);
                let mut added = updated.iter().filter(|(id, _)| !before.contains_key(*id));
                if let Some((&field, &at)) = added.next().filter(|_| !once) {
                    return Err(Self::repeated(field, at, None));
                }
            }
            Stmt::Assign { .. } | Stmt::Call(_) | Stmt::Assert { .. } | Stmt::Return { .. } => {}
        }
        Ok(())
    }

    fn block<'s>(
        &self,
        block: &'s Block,
        locals: &mut Vec<&'s str>,
        updated: &mut Updated<'a>,
    ) -> Result<(), Diagnostic> {
        let outer = locals.len();
        for stmt in &block.stmts {
            self.statement(stmt, locals, updated)?;
        }
        locals.truncate(outer);
        Ok(())
    }
}
