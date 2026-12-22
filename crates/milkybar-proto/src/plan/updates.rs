use std::collections::BTreeMap;

use milkybar_lang::draws::iterations;
use milkybar_lang::ir::{self, Block, Stmt};
use milkybar_lang::preview::helper;
use milkybar_lang::{Diagnostic, Span, codes};

use super::walk::root;
use super::{Action, Lifetime, Sequence};

/// Where each persistent field can have been set so far.
type Updated<'s> = BTreeMap<&'s str, Span>;

struct Paths<'a, F> {
    program: &'a ir::Program,
    is_field: F,
}

/// Refuses an entry or a role helper that can set one persistent field twice.
pub(super) fn check(program: &ir::Program, sequence: &Sequence<Stmt>) -> Result<(), Diagnostic> {
    for transition in &sequence.transitions {
        let is_field = |name: &str| {
            let binding = sequence.binding(transition.role, name);
            binding.is_some_and(|id| sequence.bindings[id].lifetime == Lifetime::Persistent)
        };
        let paths = Paths { program, is_field };
        let mut updated = Updated::new();
        for action in &transition.body {
            if let Action::Compute(id) = *action {
                let stmt = &sequence.computations[id];
                paths.statement(stmt, &mut Vec::new(), &mut updated)?;
            }
        }
    }
    for function in &program.funcs {
        let fields = helper::changed_fields(function);
        let is_field = |name: &str| fields.contains(&name);
        let paths = Paths { program, is_field };
        let mut updated = Updated::new();
        for stmt in &function.body.stmts[fields.len()..] {
            if paths.statement(stmt, &mut Vec::new(), &mut updated)? {
                break;
            }
        }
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

impl<F: Fn(&str) -> bool> Paths<'_, F> {
    /// Follows `stmt`, and tells whether every path through it returns.
    fn statement<'s>(
        &self,
        stmt: &'s Stmt,
        locals: &mut Vec<&'s str>,
        updated: &mut Updated<'s>,
    ) -> Result<bool, Diagnostic> {
        match stmt {
            Stmt::Let { name, .. } => locals.push(name),
            Stmt::Assign { place, span, .. } => {
                let name = root(place);
                if !locals.contains(&name)
                    && (self.is_field)(name)
                    && let Some(first) = updated.insert(name, *span)
                {
                    return Err(repeated(name, *span, Some(first)));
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
                    for (name, at) in other {
                        updated.entry(name).or_insert(at);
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
                let mut added = updated
                    .iter()
                    .filter(|(name, _)| !before.contains_key(*name));
                if let Some((name, &at)) = added.next().filter(|_| !once) {
                    return Err(repeated(name, at, None));
                }
            }
            Stmt::Return { .. } => return Ok(true),
            Stmt::Call(_) | Stmt::Assert { .. } => {}
        }
        Ok(false)
    }

    fn block<'s>(
        &self,
        block: &'s Block,
        locals: &mut Vec<&'s str>,
        updated: &mut Updated<'s>,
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
