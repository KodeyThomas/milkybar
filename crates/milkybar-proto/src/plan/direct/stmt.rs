use milkybar_lang::ast::{Block, Place, Stmt, Type};
use milkybar_lang::{Diagnostic, Span, ir};

use super::{At, nested, on_state};
use crate::emit::CHECKED;
use crate::plan::{Held, invalid};

pub(super) struct Lowering<'a> {
    pub program: &'a ir::Program,
    pub secret_checks: &'a [Span],
}

impl Lowering<'_> {
    pub(super) fn computation(&self, stmt: &ir::Stmt) -> Result<Stmt, Diagnostic> {
        match stmt {
            ir::Stmt::Let {
                name, value, span, ..
            } => {
                let at = At(*span);
                Ok(at.set(at.var_place(name), on_state(value, self.program, &[])?))
            }
            _ => self.statement(stmt, &mut Vec::new()),
        }
    }

    fn statement<'s>(
        &self,
        stmt: &'s ir::Stmt,
        locals: &mut Vec<&'s str>,
    ) -> Result<Stmt, Diagnostic> {
        let program = self.program;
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
                    ty: Some(match Held::of(program, ty, *span)? {
                        Held::Fixed(repr) => repr.ty(),
                        Held::Buffer => Type::Bytes,
                    }),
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
            ir::Stmt::Block(body) => Stmt::Block(self.block(body, locals)?),
            ir::Stmt::If {
                cond,
                then,
                els,
                span,
            } => Stmt::If {
                cond: on_state(cond, program, locals)?,
                then: self.block(then, locals)?,
                els: match els {
                    Some(els) => Some(Box::new(self.statement(els, locals)?)),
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
                let start = on_state(start, program, locals)?;
                let end = on_state(end, program, locals)?;
                locals.push(var);
                let body = self.block(body, locals)?;
                locals.pop();
                Stmt::For {
                    var: nested(var),
                    start,
                    end,
                    body,
                    span: *span,
                }
            }
            ir::Stmt::Assert { cond, span, .. } => {
                let mut cond = on_state(cond, program, locals)?;
                if self.secret_checks.contains(span) {
                    cond = At(*span).declassify(cond, CHECKED);
                }
                Stmt::Assert { cond, span: *span }
            }
            ir::Stmt::Return { span, .. } => {
                return invalid("a role computation cannot return", *span);
            }
        })
    }

    fn block<'s>(
        &self,
        block: &'s ir::Block,
        locals: &mut Vec<&'s str>,
    ) -> Result<Block, Diagnostic> {
        let outer = locals.len();
        let stmts = (block.stmts.iter())
            .map(|stmt| self.statement(stmt, locals))
            .collect::<Result<_, _>>()?;
        locals.truncate(outer);
        Ok(Block {
            stmts,
            span: block.span,
        })
    }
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
