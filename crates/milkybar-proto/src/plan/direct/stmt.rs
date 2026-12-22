use milkybar_lang::ast::{BinOp, Block, Expr, Place, Stmt, Type};
use milkybar_lang::events::{self, Sent};
use milkybar_lang::preview::Members;
use milkybar_lang::{Bits, Diagnostic, Label, Span, ir};

use super::repr::{Offset, Target};
use super::{At, Repr, generated, label_reason, nested, on_state, take};
use crate::Origin;
use crate::emit::CHECKED;
use crate::events::{INDEX_LEN, ROUTE_LEN};
use crate::plan::{Flow, Held, Types, draws, invalid, repr};

pub(super) const USED: &str = "used";
const VALUE: &str = "value";
const MEMBER: &str = "member";
const ELEMENTS: &str = "elements";
const ELEMENT: &str = "element";
/// The index of the instance that runs the entry.
pub(super) const OWN: &str = "own";

pub(super) struct Lowering<'a> {
    pub types: Types<'a>,
    pub flow: &'a Flow,
    /// Where the sends of a handler go. A draw of a handler is secret.
    pub outbox: Option<Outbox<'a>>,
}

#[derive(Clone, Copy)]
pub(super) struct Outbox<'a> {
    pub path: &'a [&'a str],
    pub routes: &'a [Destination],
    /// The role that sends.
    pub role: usize,
    /// The size of each family.
    pub sizes: &'a [Option<u64>],
}

/// Members of a role and a type that a handler sends to them.
#[derive(PartialEq)]
pub(super) struct Destination {
    pub role: usize,
    pub members: Members<Option<u64>>,
    pub ty: ir::Type,
    pub repr: Repr,
}

impl Destination {
    /// The members that `sent` goes to. A constant index is part of the route.
    pub(super) fn members_of(sent: &Sent) -> Members<Option<u64>> {
        match sent.members {
            Members::Only => Members::Only,
            Members::Every => Members::Every,
            Members::One(ir::Expr::Int { value, .. }) => Members::One(Some(value.as_u64())),
            Members::One(_) => Members::One(None),
        }
    }

    pub(super) fn is_of(&self, sent: &Sent) -> bool {
        self.role == sent.role
            && self.members == Self::members_of(sent)
            && self.ty == ir::expr_type(sent.value)
    }

    /// The bytes of a message to it in the outbox.
    pub(super) fn record_len(&self) -> usize {
        let index = if self.members == Members::One(None) {
            INDEX_LEN
        } else {
            0
        };
        ROUTE_LEN + index + self.repr.encoding().len()
    }
}

impl Lowering<'_> {
    pub(super) fn computation(&self, stmt: &ir::Stmt, locals: &[&str]) -> Result<Stmt, Diagnostic> {
        match stmt {
            ir::Stmt::Let {
                name, value, span, ..
            } => {
                let at = At(*span);
                Ok(at.set(at.var_place(name), on_state(value, self, locals)?))
            }
            _ => self.statement(stmt, &mut locals.to_vec()),
        }
    }

    fn statement<'s>(
        &self,
        stmt: &'s ir::Stmt,
        locals: &mut Vec<&'s str>,
    ) -> Result<Stmt, Diagnostic> {
        if let Some((outbox, sent)) = self.outbox.zip(events::sent(stmt)) {
            return self.send(outbox, &sent, At(stmt.span()), locals);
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
                let ty = self.local_type(ty, *span)?;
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

    /// The type of a local, which a handler does not store and which can therefore be `Checked`.
    fn local_type(&self, ty: &ir::Type, span: Span) -> Result<Type, Diagnostic> {
        if let ir::Type::Struct(id) = ty
            && let Some(def) = self.types.program.structs.get(*id)
            && self.outbox.is_some()
            && def.is_checked()
            && let Some(value) = def.field("v")
        {
            let value = repr(self.types, &def.fields[value].1, span)?;
            return Ok(Type::Checked(Box::new(value.ty())));
        }
        Ok(match Held::of(self.types, ty, span)? {
            Held::Fixed(repr) => repr.ty(),
            Held::Buffer => Type::Bytes,
        })
    }

    /// Appends the value to the outbox, after the index of its route and that of a member that the
    /// entry computes. It traps if there is no such member or if that is the sender itself.
    fn send(
        &self,
        outbox: Outbox,
        sent: &Sent,
        at: At,
        locals: &[&str],
    ) -> Result<Stmt, Diagnostic> {
        let Outbox { path, routes, .. } = outbox;
        let Some(route) = routes.iter().position(|r| r.is_of(sent)) else {
            return invalid("a send has no route", at.0);
        };
        let destination = &routes[route];
        let repr = &destination.repr;
        let bind = |name, ty, value: &ir::Expr| {
            Ok(Stmt::Let {
                name: generated(name),
                mutable: false,
                ty: Some(ty),
                value: on_state(value, self, locals)?,
                span: value.span(),
            })
        };
        let mut stmts = vec![bind(VALUE, repr.ty(), sent.value)?];
        let target = Target::Wire { path, reason: None };
        let word = Repr::Uint(Bits::B64);
        if let Members::One(member) = sent.members {
            let public = Type::Qualified(Label::Public, Box::new(word.ty()));
            stmts.push(bind(MEMBER, public, member)?);
            let at = At(member.span());
            let index = || at.path(&[MEMBER]);
            if let Some(size) = outbox.sizes[sent.role] {
                let size = at.int(size as usize, Bits::B64);
                stmts.push(trap_if(at, at.binary(BinOp::Ge, index(), size)));
            }
            if sent.role == outbox.role {
                stmts.push(trap_if(at, at.binary(BinOp::Eq, index(), at.path(&[OWN]))));
            }
        }
        let start = Offset::at(USED);
        let number = at.int(route, Bits::B32);
        Repr::Uint(Bits::B32).encode(at, number, target, &start, &mut stmts);
        let mut value_at = ROUTE_LEN;
        if let (Members::One(None), Members::One(member)) = (destination.members, sent.members) {
            let at = At(member.span());
            let index = at.path(&[MEMBER]);
            word.encode(at, index, target, &start.after(value_at), &mut stmts);
            value_at += INDEX_LEN;
        }
        let sent = At(sent.value.span());
        let value = sent.path(&[VALUE]);
        repr.encode(sent, value, target, &start.after(value_at), &mut stmts);
        let len = at.int(destination.record_len(), Bits::B64);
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
                    let (at, repr) = (At(*span), repr(self.types, ty, *span)?);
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

/// Reads outside an array of one element if `cond` holds.
fn trap_if(at: At, cond: Expr) -> Stmt {
    let index = at.cast(cond, Type::U(Bits::B64));
    at.block(vec![
        at.declare(ELEMENTS, at.zeros(1)),
        at.declare(ELEMENT, at.index(ELEMENTS, index)),
    ])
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
