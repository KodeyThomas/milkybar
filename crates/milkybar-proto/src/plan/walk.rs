use milkybar_lang::ir::{Block, Expr, Place, Stmt};
use milkybar_lang::{Diagnostic, Type};

use super::{invalid, walk};

#[derive(Clone, Copy)]
pub(super) struct Local<'s> {
    pub name: &'s str,
    pub ty: &'s Type,
    pub mutable: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Part<'a> {
    Expr(&'a Expr),
    Stmt(&'a Stmt),
}

type Visit<'v> = &'v mut dyn FnMut(Part<'_>, &[Local<'_>]) -> Result<(), Diagnostic>;

pub(super) fn local<'l, 's>(locals: &'l [Local<'s>], name: &str) -> Option<&'l Local<'s>> {
    locals.iter().rev().find(|local| local.name == name)
}

pub(super) fn root(place: &Place) -> &str {
    match place {
        Place::Local { name } => name,
        Place::Index { base, .. } | Place::Field { base, .. } => root(base),
    }
}

pub(super) fn walk_stmt<'s>(
    stmt: &'s Stmt,
    locals: &mut Vec<Local<'s>>,
    visit: Visit<'_>,
) -> Result<(), Diagnostic> {
    match stmt {
        Stmt::Let { value, .. } | Stmt::Call(value) | Stmt::Assert { cond: value, .. } => {
            walk_expr(value, locals, visit)?;
        }
        Stmt::Assign { place, value, .. } => {
            walk_place(place, locals, visit)?;
            walk_expr(value, locals, visit)?;
        }
        Stmt::If { cond, .. } => walk_expr(cond, locals, visit)?,
        Stmt::For { start, end, .. } => {
            walk_expr(start, locals, visit)?;
            walk_expr(end, locals, visit)?;
        }
        Stmt::Block(_) => {}
        Stmt::Return { span, .. } => return invalid("a role computation cannot return", *span),
    }
    visit(Part::Stmt(stmt), locals)?;
    match stmt {
        Stmt::Let {
            name, ty, mutable, ..
        } => locals.push(Local {
            name,
            ty,
            mutable: *mutable,
        }),
        Stmt::Block(block) => walk_block(block, locals, visit)?,
        Stmt::If { then, els, .. } => {
            walk_block(then, locals, visit)?;
            if let Some(els) = els {
                let outer = locals.len();
                walk_stmt(els, locals, visit)?;
                locals.truncate(outer);
            }
        }
        Stmt::For { var, ty, body, .. } => {
            locals.push(Local {
                name: var,
                ty,
                mutable: false,
            });
            walk_block(body, locals, visit)?;
            locals.pop();
        }
        Stmt::Assign { .. } | Stmt::Call(_) | Stmt::Assert { .. } | Stmt::Return { .. } => {}
    }
    Ok(())
}

fn walk_block<'s>(
    block: &'s Block,
    locals: &mut Vec<Local<'s>>,
    visit: Visit<'_>,
) -> Result<(), Diagnostic> {
    let outer = locals.len();
    for stmt in &block.stmts {
        walk_stmt(stmt, locals, visit)?;
    }
    locals.truncate(outer);
    Ok(())
}

fn walk_place(place: &Place, locals: &[Local<'_>], visit: Visit<'_>) -> Result<(), Diagnostic> {
    match place {
        Place::Local { .. } => Ok(()),
        Place::Index { base, index } => {
            walk_place(base, locals, visit)?;
            walk_expr(index, locals, visit)
        }
        Place::Field { base, .. } => walk_place(base, locals, visit),
    }
}

fn walk_expr(e: &Expr, locals: &[Local<'_>], visit: Visit<'_>) -> Result<(), Diagnostic> {
    walk(e, &mut |e| visit(Part::Expr(e), locals))
}
