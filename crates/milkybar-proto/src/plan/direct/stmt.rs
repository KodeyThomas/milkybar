use milkybar_lang::ast::{Block, Place, Stmt};
use milkybar_lang::{Diagnostic, Span, ir};

use super::{At, nested, on_state};
use crate::emit::CHECKED;
use crate::plan::{invalid, repr};

pub(super) fn computation(
    stmt: &ir::Stmt,
    program: &ir::Program,
    released: bool,
) -> Result<Stmt, Diagnostic> {
    match stmt {
        ir::Stmt::Let {
            name, value, span, ..
        } => {
            let at = At(*span);
            Ok(at.set(at.var_place(name), on_state(value, program, &[])?))
        }
        ir::Stmt::Assert { cond, span } if released => Ok(Stmt::Assert {
            cond: At(*span).declassify(on_state(cond, program, &[])?, CHECKED),
            span: *span,
        }),
        _ => statement(stmt, program, &mut Vec::new()),
    }
}

fn statement<'s>(
    stmt: &'s ir::Stmt,
    program: &ir::Program,
    locals: &mut Vec<&'s str>,
) -> Result<Stmt, Diagnostic> {
    Ok(match stmt {
        ir::Stmt::Let {
            name,
            mutable,
            ty,
            value,
            span,
            ..
        } => {
            let value = on_state(value, program, locals)?;
            locals.push(name);
            Stmt::Let {
                name: nested(name),
                mutable: *mutable,
                ty: Some(repr(program, ty, *span)?.ty()),
                value,
                span: *span,
            }
        }
        ir::Stmt::Assign { place, value, span } => Stmt::Assign {
            place: assigned(place, program, locals, *span)?,
            value: on_state(value, program, locals)?,
            span: *span,
        },
        ir::Stmt::Call(e) => Stmt::Expr(on_state(e, program, locals)?),
        ir::Stmt::Block(body) => Stmt::Block(block(body, program, locals)?),
        ir::Stmt::If {
            cond,
            then,
            els,
            span,
        } => Stmt::If {
            cond: on_state(cond, program, locals)?,
            then: block(then, program, locals)?,
            els: match els {
                Some(els) => Some(Box::new(statement(els, program, locals)?)),
                None => None,
            },
            span: *span,
        },
        ir::Stmt::For {
            var,
            start,
            end,
            body,
            span,
            ..
        } => {
            let (start, end) = (
                on_state(start, program, locals)?,
                on_state(end, program, locals)?,
            );
            locals.push(var);
            let body = block(body, program, locals)?;
            locals.pop();
            Stmt::For {
                var: nested(var),
                start,
                end,
                body,
                span: *span,
            }
        }
        ir::Stmt::Assert { cond, span } => Stmt::Assert {
            cond: on_state(cond, program, locals)?,
            span: *span,
        },
        ir::Stmt::Return { span, .. } => return invalid("a role computation cannot return", *span),
    })
}

fn block<'s>(
    block: &'s ir::Block,
    program: &ir::Program,
    locals: &mut Vec<&'s str>,
) -> Result<Block, Diagnostic> {
    let outer = locals.len();
    let stmts = (block.stmts.iter())
        .map(|stmt| statement(stmt, program, locals))
        .collect::<Result<_, _>>()?;
    locals.truncate(outer);
    Ok(Block {
        stmts,
        span: block.span,
    })
}

fn assigned(
    place: &ir::Place,
    program: &ir::Program,
    locals: &[&str],
    span: Span,
) -> Result<Place, Diagnostic> {
    Ok(match place {
        ir::Place::Local { name } if locals.contains(&name.as_str()) => Place::Local {
            name: nested(name),
            span,
        },
        ir::Place::Local { name } => At(span).var_place(name),
        ir::Place::Index { base, index } => Place::Index {
            base: Box::new(assigned(base, program, locals, span)?),
            index: on_state(index, program, locals)?,
            span,
        },
        ir::Place::Field {
            base, field_name, ..
        } => Place::Field {
            base: Box::new(assigned(base, program, locals, span)?),
            field: field_name.clone(),
            span,
        },
    })
}
