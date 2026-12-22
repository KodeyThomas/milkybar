use std::collections::{BTreeMap, BTreeSet};

use milkybar_lang::draws::iterations;
use milkybar_lang::ir::{self, Block, Stmt};
use milkybar_lang::preview::{Declaration, Protocol, SetupItem, helper};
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

/// Refuses an entry or a role helper that can set one persistent field twice.
pub(super) fn check(program: &ir::Program, sequence: &Sequence<Stmt>) -> Result<(), Diagnostic> {
    for transition in &sequence.transitions {
        let fields = (sequence.bindings.iter())
            .filter(|b| b.role == transition.role && b.lifetime == Lifetime::Persistent)
            .map(|b| b.name.as_str())
            .collect();
        let computed = transition.body.iter().filter_map(|action| match action {
            Action::Compute(id) => Some(&sequence.computations[*id]),
            _ => None,
        });
        Entry { program, fields }.check(computed)?;
    }
    check_helpers(program)
}

/// Refuses a handler or a role helper that can set one persistent field twice.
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
        Entry { program, fields }.check(&handler.body)?;
    }
    check_helpers(program)
}

fn check_helpers(program: &ir::Program) -> Result<(), Diagnostic> {
    for function in &program.funcs {
        let fields = helper::changed_fields(function);
        let body = &function.body.stmts[fields.len()..];
        let fields = fields.into_iter().collect();
        Entry { program, fields }.check(body)?;
    }
    Ok(())
}

fn repeated(name: &str, at: Span, first: Option<Span>) -> Diagnostic {
    let message = format!("one entry of this role can set `{name}` more than once");
    let error = Diagnostic::error(codes::BAD_SET, message, at);
    let error = if first.is_some() {
        error.with_note("the first update", first)
    } else {
        error.with_note("a loop repeats it", None)
    };
    error.with_help("compute the value in a `let mut` binding and change the field once")
}

impl<'a> Entry<'a> {
    fn check<'s>(&self, body: impl IntoIterator<Item = &'s Stmt>) -> Result<(), Diagnostic> {
        let (mut locals, mut updated) = (Vec::new(), Updated::new());
        for stmt in body {
            if self.statement(stmt, &mut locals, &mut updated)? {
                break;
            }
        }
        Ok(())
    }

    /// Follows `stmt`, and tells whether every path through it returns.
    fn statement<'s>(
        &self,
        stmt: &'s Stmt,
        locals: &mut Vec<&'s str>,
        updated: &mut Updated<'a>,
    ) -> Result<bool, Diagnostic> {
        match stmt {
            Stmt::Let { name, .. } => locals.push(name),
            Stmt::Assign { place, span, .. } if !locals.contains(&root(place)) => {
                if let Some(&field) = self.fields.get(root(place))
                    && let Some(first) = updated.insert(field, *span)
                {
                    return Err(repeated(field, *span, Some(first)));
                }
            }
            Stmt::Block(block) => return self.block(block, locals, updated),
            Stmt::If { then, els, .. } => {
                let mut other = updated.clone();
                let then_returns = self.block(then, locals, updated)?;
                let mut other_returns = false;
                if let Some(els) = els {
                    let outer = locals.len();
                    other_returns = self.statement(els, locals, &mut other)?;
                    locals.truncate(outer);
                }
                if then_returns {
                    *updated = other;
                } else if !other_returns {
                    for (field, at) in other {
                        updated.entry(field).or_insert(at);
                    }
                }
                return Ok(then_returns && other_returns);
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
                let returns = self.block(body, locals, updated)?;
                locals.pop();
                let once =
                    returns || iterations(&self.program.consts, start, end).is_some_and(|n| n <= 1);
                let mut added = updated.iter().filter(|(id, _)| !before.contains_key(*id));
                if let Some((&field, &at)) = added.next().filter(|_| !once) {
                    return Err(repeated(field, at, None));
                }
            }
            Stmt::Return { .. } => return Ok(true),
            Stmt::Assign { .. } | Stmt::Call(_) | Stmt::Assert { .. } => {}
        }
        Ok(false)
    }

    fn block<'s>(
        &self,
        block: &'s Block,
        locals: &mut Vec<&'s str>,
        updated: &mut Updated<'a>,
    ) -> Result<bool, Diagnostic> {
        let outer = locals.len();
        let mut returns = false;
        for stmt in &block.stmts {
            if self.statement(stmt, locals, updated)? {
                returns = true;
                break;
            }
        }
        locals.truncate(outer);
        Ok(returns)
    }
}
