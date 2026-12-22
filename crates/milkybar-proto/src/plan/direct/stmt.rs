use milkybar_lang::ast::{Block, Place, Stmt, Type};
use milkybar_lang::{Diagnostic, Span, ir};

use super::{At, label_reason, nested, on_state, take};
use crate::Origin;
use crate::emit::CHECKED;
use crate::plan::{Flow, Held, draws, invalid, repr};

pub(super) struct Lowering<'a> {
    pub program: &'a ir::Program,
    pub flow: &'a Flow,
}

impl Lowering<'_> {
    pub(super) fn computation(&self, stmt: &ir::Stmt) -> Result<Stmt, Diagnostic> {
        match stmt {
            ir::Stmt::Let {
                name, value, span, ..
            } => {
                let at = At(*span);
                Ok(at.set(at.var_place(name), on_state(value, self, &[])?))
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
                let value = on_state(value, self, locals)?;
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
                set: false,
                place: assigned(place, self, locals, *span)?,
                value: on_state(value, self, locals)?,
                span: *span,
            },
            ir::Stmt::Call(e) => Stmt::Expr(on_state(e, self, locals)?),
            ir::Stmt::Block(body) => Stmt::Block(self.block(body, locals)?),
            ir::Stmt::If {
                cond,
                then,
                els,
                span,
            } => Stmt::If {
                cond: on_state(cond, self, locals)?,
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
                let start = on_state(start, self, locals)?;
                let end = on_state(end, self, locals)?;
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
                let mut cond = on_state(cond, self, locals)?;
                if self.flow.secret_checks.contains(span) {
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
        let mut stmts = Vec::with_capacity(block.stmts.len());
        for stmt in &block.stmts {
            match stmt {
                ir::Stmt::Let {
                    name,
                    ty,
                    value,
                    span,
                    ..
                } if draws::drawn(value).is_some() => {
                    let (at, repr) = (At(*span), repr(self.program, ty, *span)?);
                    stmts.push(Stmt::Let {
                        name: nested(name),
                        mutable: true,
                        ty: Some(repr.ty()),
                        value: repr.zero(at),
                        span: *span,
                    });
                    let to = Place::Local {
                        name: nested(name),
                        span: *span,
                    };
                    take(at, &repr, Some(&label_reason(Origin::Let)), to, &mut stmts);
                    locals.push(name);
                }
                _ => stmts.push(self.statement(stmt, locals)?),
            }
        }
        locals.truncate(outer);
        Ok(Block {
            stmts,
            span: block.span,
        })
    }
}

fn assigned(
    place: &ir::Place,
    lowering: &Lowering,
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
            base: Box::new(assigned(base, lowering, locals, span)?),
            index: on_state(index, lowering, locals)?,
            span,
        },
        ir::Place::Field {
            base, field_name, ..
        } => Place::Field {
            base: Box::new(assigned(base, lowering, locals, span)?),
            field: field_name.clone(),
            span,
        },
    })
}
