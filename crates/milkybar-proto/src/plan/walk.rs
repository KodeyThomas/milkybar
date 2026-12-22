use milkybar_lang::ir::{Block, Expr, Place, Stmt};
use milkybar_lang::{Diagnostic, Type};

use super::invalid;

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

fn walk_place<'s>(
    place: &'s Place,
    locals: &mut Vec<Local<'s>>,
    visit: Visit<'_>,
) -> Result<(), Diagnostic> {
    match place {
        Place::Local { .. } => Ok(()),
        Place::Index { base, index } => {
            walk_place(base, locals, visit)?;
            walk_expr(index, locals, visit)
        }
        Place::Field { base, .. } => walk_place(base, locals, visit),
    }
}

pub(super) fn walk_expr<'s>(
    e: &'s Expr,
    locals: &mut Vec<Local<'s>>,
    visit: Visit<'_>,
) -> Result<(), Diagnostic> {
    operands(e, &mut |operand, bound| {
        let outer = locals.len();
        locals.extend(bound.iter().map(|(name, ty)| Local {
            name,
            ty,
            mutable: false,
        }));
        walk_expr(operand, locals, visit)?;
        locals.truncate(outer);
        Ok(())
    })?;
    visit(Part::Expr(e), locals)
}

pub(super) type Bound = [(String, Type)];

pub(super) fn operands<'s>(
    e: &'s Expr,
    visit: &mut dyn FnMut(&'s Expr, &'s Bound) -> Result<(), Diagnostic>,
) -> Result<(), Diagnostic> {
    match e {
        Expr::Bool { .. }
        | Expr::Int { .. }
        | Expr::Wide { .. }
        | Expr::Bytes { .. }
        | Expr::Local { .. }
        | Expr::Const { .. } => Ok(()),
        Expr::Unary { operand: e, .. }
        | Expr::Cast { value: e, .. }
        | Expr::Field { base: e, .. }
        | Expr::Len { target: e, .. }
        | Expr::ArrayRepeat { element: e, .. } => visit(e, &[]),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            visit(lhs, &[])?;
            visit(rhs, &[])
        }
        Expr::Slice { target, lo, hi, .. } => {
            [target, lo, hi].into_iter().try_for_each(|e| visit(e, &[]))
        }
        Expr::Call { args: values, .. }
        | Expr::Builtin { args: values, .. }
        | Expr::ArrayLit {
            elements: values, ..
        } => values.iter().try_for_each(|e| visit(e, &[])),
        Expr::StructLit { fields, .. } => {
            (fields.iter()).try_for_each(|(_, _, value)| visit(value, &[]))
        }
        Expr::Match { subject, arms, .. } => {
            visit(subject, &[])?;
            (arms.iter()).try_for_each(|arm| visit(&arm.value, &arm.bindings))
        }
        Expr::Unit { .. } | Expr::Declassify { .. } => {
            invalid("this expression is outside the Preview subset", e.span())
        }
    }
}

pub(super) fn operands_mut(e: &mut Expr) -> Vec<(&mut Expr, &Bound)> {
    let operands: Vec<&mut Expr> = match e {
        Expr::Unary { operand: e, .. }
        | Expr::Cast { value: e, .. }
        | Expr::Field { base: e, .. }
        | Expr::Len { target: e, .. }
        | Expr::ArrayRepeat { element: e, .. }
        | Expr::Declassify { value: e, .. } => vec![e],
        Expr::Binary { lhs, rhs, .. }
        | Expr::Index {
            base: lhs,
            index: rhs,
            ..
        } => vec![lhs, rhs],
        Expr::Slice { target, lo, hi, .. } => vec![target, lo, hi],
        Expr::Call { args: values, .. }
        | Expr::Builtin { args: values, .. }
        | Expr::ArrayLit {
            elements: values, ..
        } => values.iter_mut().collect(),
        Expr::StructLit { fields, .. } => fields.iter_mut().map(|(.., value)| value).collect(),
        Expr::Match { subject, arms, .. } => {
            let arms = arms.iter_mut().map(|arm| (&mut arm.value, &*arm.bindings));
            return std::iter::once((&mut **subject, &[][..]))
                .chain(arms)
                .collect();
        }
        Expr::Bool { .. }
        | Expr::Int { .. }
        | Expr::Wide { .. }
        | Expr::Bytes { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. }
        | Expr::Const { .. } => Vec::new(),
    };
    operands.into_iter().map(|e| (e, &[][..])).collect()
}
