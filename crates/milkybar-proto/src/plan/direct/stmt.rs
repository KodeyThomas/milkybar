use milkybar_lang::ast::{BinOp, Block, Place, Stmt, Type};
use milkybar_lang::{Bits, Diagnostic, Label, Span, events, ir};

use super::repr::{Offset, Target};
use super::{At, Repr, generated, label_reason, nested, on_state, take};
use crate::Origin;
use crate::emit::CHECKED;
use crate::events::ROUTE_LEN;
use crate::plan::{Flow, Held, draws, invalid, repr};

pub(super) const USED: &str = "used";
const VALUE: &str = "value";

pub(super) struct Lowering<'a> {
    pub program: &'a ir::Program,
    pub flow: &'a Flow,
    /// Where the sends of a handler go. A draw of a handler is secret.
    pub outbox: Option<Outbox<'a>>,
}

#[derive(Clone, Copy)]
pub(super) struct Outbox<'a> {
    pub path: &'a [&'a str],
    pub routes: &'a [Destination],
}

/// A role and a type that a handler sends to it.
#[derive(PartialEq)]
pub(super) struct Destination {
    pub role: usize,
    pub ty: ir::Type,
    pub repr: Repr,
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
        if let Some((outbox, (value, to))) = self.outbox.zip(events::sent(stmt)) {
            return self.send(outbox, value, to, At(stmt.span()), locals);
        }
        Ok(match stmt {
            ir::Stmt::Let {
                name,
                mutable,
                ty,
                label,
                value,
                span,
            } => {
                let value = on_state(value, self, locals)?;
                locals.push(name);
                let ty = match Held::of(program, ty, *span)? {
                    Held::Fixed(repr) => repr.ty(),
                    Held::Buffer => Type::Bytes,
                };
                Stmt::Let {
                    name: nested(name),
                    mutable: *mutable,
                    ty: Some(labelled(*label, ty)),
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

    /// Appends the value to the outbox, after the index of its route.
    fn send(
        &self,
        Outbox { path, routes }: Outbox,
        value: &ir::Expr,
        to: usize,
        at: At,
        locals: &[&str],
    ) -> Result<Stmt, Diagnostic> {
        let ty = ir::expr_type(value);
        let Some(route) = (routes.iter()).position(|r| r.role == to && r.ty == ty) else {
            return invalid("a send has no route", at.0);
        };
        let repr = &routes[route].repr;
        let mut stmts = vec![Stmt::Let {
            name: generated(VALUE),
            mutable: false,
            ty: Some(repr.ty()),
            value: on_state(value, self, locals)?,
            span: value.span(),
        }];
        let target = Target::Wire { path, reason: None };
        let start = Offset::at(USED);
        let route = at.int(route, Bits::B32);
        Repr::Uint(Bits::B32).encode(at, route, target, &start, &mut stmts);
        let sent = At(value.span());
        repr.encode(
            sent,
            sent.path(&[VALUE]),
            target,
            &start.after(ROUTE_LEN),
            &mut stmts,
        );
        let len = at.int(ROUTE_LEN + repr.encoding().len(), Bits::B64);
        let used = at.binary(BinOp::Add, at.path(&[USED]), len);
        stmts.push(at.set(at.place(&[USED]), used));
        Ok(at.block(stmts))
    }

    fn block<'s>(
        &self,
        block: &'s ir::Block,
        locals: &mut Vec<&'s str>,
    ) -> Result<Block, Diagnostic> {
        let outer = locals.len();
        let stmts = self.statements(&block.stmts, locals)?;
        locals.truncate(outer);
        Ok(Block {
            stmts,
            span: block.span,
        })
    }

    pub(super) fn statements<'s>(
        &self,
        body: &'s [ir::Stmt],
        locals: &mut Vec<&'s str>,
    ) -> Result<Vec<Stmt>, Diagnostic> {
        let reason = label_reason(Origin::Let);
        let reason = self.outbox.is_none().then_some(reason.as_str());
        let mut stmts = Vec::with_capacity(body.len());
        for stmt in body {
            match stmt {
                ir::Stmt::Let {
                    name,
                    ty,
                    label,
                    value,
                    span,
                    ..
                } if draws::drawn(value).is_some() => {
                    let (at, repr) = (At(*span), repr(self.program, ty, *span)?);
                    stmts.push(Stmt::Let {
                        name: nested(name),
                        mutable: true,
                        ty: Some(labelled(*label, repr.ty())),
                        value: repr.zero(at),
                        span: *span,
                    });
                    let to = Place::Local {
                        name: nested(name),
                        span: *span,
                    };
                    take(at, &repr, reason, to, &mut stmts);
                    locals.push(name);
                }
                _ => stmts.push(self.statement(stmt, locals)?),
            }
        }
        Ok(stmts)
    }
}

fn labelled(label: Option<Label>, ty: Type) -> Type {
    match label {
        Some(label) => Type::Qualified(label, Box::new(ty)),
        None => ty,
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
