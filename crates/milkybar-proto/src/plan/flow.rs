use std::borrow::Cow;
use std::ops::{BitOr, BitOrAssign};

use milkybar_lang::ast::{BinOp, UnOp};
use milkybar_lang::ir::{self, Block, Builtin, Expr, FieldFn, Place, Stmt, expr_type};
use milkybar_lang::preview::group;
use milkybar_lang::secrecy::{Reached, Unreleased};
use milkybar_lang::{Diagnostic, Span, Type, codes};

use super::walk::{Bound, Part, local, operands, operands_mut, root, walk_expr};
use super::{Action, Global, Repr, Sequence, invalid, repr};
use crate::{Label, Origin};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Taint {
    drawn: bool,
    secret: bool,
}

impl Taint {
    const CLEAN: Self = Self {
        drawn: false,
        secret: false,
    };
    const DRAWN: Self = Self {
        drawn: true,
        secret: false,
    };
    const SECRET: Self = Self {
        drawn: false,
        secret: true,
    };
    const ANY: Self = Self {
        drawn: true,
        secret: true,
    };

    fn is_clean(self) -> bool {
        self == Self::CLEAN
    }

    fn raise(&mut self, by: Self) -> bool {
        let before = *self;
        *self |= by;
        *self != before
    }

    fn source(self) -> &'static str {
        if self.secret { "a secret" } else { "a draw" }
    }
}

impl BitOr for Taint {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self {
            drawn: self.drawn | other.drawn,
            secret: self.secret | other.secret,
        }
    }
}

impl BitOrAssign for Taint {
    fn bitor_assign(&mut self, other: Self) {
        *self = *self | other;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flow {
    pub labels: Vec<Label>,
    /// The assertions over a secret, nested ones included.
    pub secret_checks: Vec<Span>,
    pub released: Vec<Span>,
}

#[derive(Clone, Copy)]
enum Variable {
    Local(usize),
    Arm(Taint),
    Binding(usize),
}

#[derive(Default)]
struct Locals<'s> {
    visible: Vec<(&'s str, usize, &'s Type)>,
    arms: Vec<(String, Taint)>,
    declared: usize,
    taint: Vec<Taint>,
    in_loop: bool,
}

impl<'s> Locals<'s> {
    fn restart(&mut self) {
        self.visible.clear();
        self.declared = 0;
    }

    fn arm(&self, name: &str) -> Option<Taint> {
        let arm = self.arms.iter().rev().find(|(bound, _)| bound == name);
        arm.map(|&(_, taint)| taint)
    }

    fn bind(&mut self, names: &Bound, taint: Taint) -> usize {
        let outer = self.arms.len();
        (self.arms).extend(names.iter().map(|(name, _)| (name.clone(), taint)));
        outer
    }

    fn find(&self, name: &str) -> Option<(usize, &'s Type)> {
        (self.visible.iter().rev())
            .find(|(visible, ..)| *visible == name)
            .map(|&(_, id, ty)| (id, ty))
    }

    fn buffer(&self, place: &Place) -> Option<usize> {
        match place {
            Place::Local { name } => self.find(name),
            Place::Index { .. } | Place::Field { .. } => None,
        }
        .filter(|(_, ty)| **ty == Type::Bytes)
        .map(|(id, _)| id)
    }
}

struct Tracker<'a> {
    sequence: &'a Sequence<Stmt>,
    global: Option<&'a Global<Stmt>>,
    declared: &'a Unreleased<'a>,
    program: &'a ir::Program,
    reprs: &'a [Repr],
    origins: &'a [Origin],
    secret: Vec<bool>,
    taint: Vec<Taint>,
    carried: Vec<Taint>,
    stopped: Option<(Taint, Span)>,
    secret_checks: Vec<Span>,
    released: Vec<Span>,
    scalar: Option<Type>,
    uniform: Vec<bool>,
    asserting: bool,
    changed: bool,
    relabelled: bool,
}

pub(super) fn track(
    program: &ir::Program,
    sequence: &Sequence<Stmt>,
    global: Option<&Global<Stmt>>,
    reprs: &[Repr],
    origins: &[Origin],
) -> Result<Flow, Vec<Diagnostic>> {
    let declared = Unreleased::new(program);
    let scalar = group::item("Scalar");
    let scalar = program.fields.iter().position(|f| f.name == scalar);
    let mut secret: Vec<_> = (origins.iter())
        .map(|origin| matches!(origin, Origin::Secret | Origin::Nonce))
        .collect();
    loop {
        let mut tracker = Tracker {
            sequence,
            global,
            declared: &declared,
            program,
            reprs,
            origins,
            secret,
            taint: vec![Taint::CLEAN; sequence.bindings.len()],
            carried: vec![Taint::ANY; sequence.messages.len()],
            stopped: None,
            secret_checks: Vec::new(),
            released: Vec::new(),
            scalar: scalar.map(Type::Field),
            uniform: vec![false; sequence.bindings.len()],
            asserting: false,
            changed: false,
            relabelled: false,
        };
        let refused = tracker.follow();
        if tracker.relabelled {
            secret = tracker.secret;
        } else if refused.is_empty() {
            return Ok(tracker.finish());
        } else {
            return Err(refused);
        }
    }
}

impl Tracker<'_> {
    fn follow(&mut self) -> Vec<Diagnostic> {
        let (sequence, global) = (self.sequence, self.global);
        let mut refused = Vec::new();
        for t in &sequence.transitions {
            for &id in &t.receives {
                self.taint[sequence.messages[id].target] = self.carried[id];
            }
            for &id in &t.draws {
                let binding = sequence.draws[id];
                self.taint[binding] = self.labelled(binding, Taint::DRAWN);
                self.uniform[binding] = true;
            }
            for action in &t.body {
                let followed = match *action {
                    Action::Compute(id) => self.compute(t.role, id),
                    Action::Send(id) => self.send(id),
                };
                refused.extend(followed.err());
            }
            for action in &t.body {
                if let Action::Send(id) = *action {
                    refused.extend(self.publish(id).err());
                }
            }
        }
        for stmt in global.iter().flat_map(|global| &global.asserts) {
            let checked = self.statement(None, stmt, Taint::CLEAN, &mut Locals::default());
            refused.extend(checked.err());
        }
        refused
    }

    fn finish(self) -> Flow {
        let labels = (self.origins.iter().zip(&self.taint))
            .map(|(&origin, &taint)| Label {
                origin,
                secret: taint.secret,
            })
            .collect();
        Flow {
            labels,
            secret_checks: self.secret_checks,
            released: self.released,
        }
    }

    fn labelled(&self, binding: usize, value: Taint) -> Taint {
        match self.origins[binding] {
            Origin::Secret | Origin::Nonce => Taint::SECRET,
            _ if self.secret[binding] => value | Taint::SECRET,
            _ => value,
        }
    }

    fn variable(
        &self,
        reader: Option<usize>,
        name: &str,
        locals: &Locals<'_>,
        span: Span,
    ) -> Result<Variable, Diagnostic> {
        if let Some(taint) = locals.arm(name) {
            return Ok(Variable::Arm(taint));
        }
        if let Some((id, _)) = locals.find(name) {
            return Ok(Variable::Local(id));
        }
        self.sequence.resolve(reader, name).map_or_else(
            || invalid(format!("`{name}` is not bound by this role"), span),
            |binding| Ok(Variable::Binding(binding)),
        )
    }

    fn read(
        &self,
        reader: Option<usize>,
        value: &Expr,
        locals: &Locals<'_>,
    ) -> Result<Taint, Diagnostic> {
        let mut taint = Taint::CLEAN;
        self.free(reader, value, locals, &mut |_, held| taint |= held)?;
        let Reached { value, control } = self.reached(reader, value, locals)?;
        taint.secret |= value || control;
        Ok(taint)
    }

    fn free(
        &self,
        reader: Option<usize>,
        value: &Expr,
        locals: &Locals<'_>,
        visit: &mut dyn FnMut(&str, Taint),
    ) -> Result<(), Diagnostic> {
        walk_expr(value, &mut Vec::new(), &mut |part, bound| {
            if let Part::Expr(Expr::Local { name, span, .. }) = part
                && local(bound, name).is_none()
            {
                visit(name, self.held(reader, name, locals, *span)?);
            }
            Ok(())
        })
    }

    fn held(
        &self,
        reader: Option<usize>,
        name: &str,
        locals: &Locals<'_>,
        span: Span,
    ) -> Result<Taint, Diagnostic> {
        Ok(match self.variable(reader, name, locals, span)? {
            Variable::Local(id) => locals.taint[id],
            Variable::Arm(taint) => taint,
            Variable::Binding(id) => self.taint[id],
        })
    }

    fn reached(
        &self,
        reader: Option<usize>,
        value: &Expr,
        locals: &Locals<'_>,
    ) -> Result<Reached, Diagnostic> {
        let mut secret = Vec::new();
        self.free(reader, value, locals, &mut |name, held| {
            if held.secret {
                secret.push(name.to_string());
            }
        })?;
        Ok(self.declared.reach(value, secret))
    }

    fn is_scalar(&self, ty: &Type) -> bool {
        self.scalar.as_ref() == Some(ty)
    }

    fn is_inverse(&self, e: &Expr) -> bool {
        matches!(e, Expr::Builtin { builtin: Builtin::Field(_, FieldFn::Inv), ty, .. } if self.is_scalar(ty))
    }

    fn is_uniform(&self, reader: Option<usize>, e: &Expr, locals: &Locals<'_>) -> bool {
        match e {
            Expr::Local { name, ty, span } if self.is_scalar(ty) => {
                match self.variable(reader, name, locals, *span) {
                    Ok(Variable::Binding(id)) => self.uniform[id],
                    Ok(Variable::Local(_) | Variable::Arm(_)) | Err(_) => false,
                }
            }
            Expr::Unary {
                op: UnOp::Neg,
                operand,
                ..
            } => self.is_uniform(reader, operand, locals),
            Expr::Builtin { args, .. } if self.is_inverse(e) => {
                self.is_uniform(reader, &args[0], locals)
            }
            _ => false,
        }
    }

    fn release(&mut self, at: Span) {
        if !self.released.contains(&at) {
            self.released.push(at);
        }
    }

    fn settle(
        &mut self,
        reader: Option<usize>,
        e: &mut Expr,
        locals: &mut Locals<'_>,
    ) -> Result<(), Diagnostic> {
        let inverts = self.is_inverse(e);
        let argument = match e {
            Expr::Builtin { args, .. } if inverts => &args[0],
            _ => match group::generator_scalar(e) {
                Some(k) => k,
                None => {
                    let matches = matches!(e, Expr::Match { .. });
                    let mut matched = None;
                    for (operand, names) in operands_mut(e) {
                        let outer = locals.bind(names, matched.unwrap_or(Taint::ANY));
                        self.settle(reader, operand, locals)?;
                        locals.arms.truncate(outer);
                        if matches && matched.is_none() {
                            matched = Some(self.read(reader, operand, locals)?);
                        }
                    }
                    return Ok(());
                }
            },
        };
        let uniform = self.is_uniform(reader, argument, locals);
        let at = e.span();
        let (Expr::Builtin { args, .. } | Expr::Call { args, .. }) = e else {
            return invalid("this expression is not a call", at);
        };
        self.settle(reader, &mut args[0], locals)?;
        if inverts {
            let taint = self.read(reader, &args[0], locals)?;
            if taint.secret {
                self.release(at);
            }
            if !uniform {
                self.stop(taint, at);
            }
            *e = args.swap_remove(0);
            return Ok(());
        }
        let taint = self.evaluate_settled(reader, &args[0], locals)?;
        if taint.secret && !uniform {
            return if self.asserting {
                Ok(())
            } else {
                Err(unchecked(
                    "the product of a generator with a secret that is not a draw",
                    at,
                ))
            };
        }
        if taint.secret {
            self.release(at);
        }
        *e = args.swap_remove(1);
        Ok(())
    }

    fn evaluate(
        &mut self,
        reader: Option<usize>,
        value: &Expr,
        locals: &mut Locals<'_>,
    ) -> Result<Taint, Diagnostic> {
        let mut value = Cow::Borrowed(value);
        if self.scalar.is_some() {
            self.settle(reader, value.to_mut(), locals)?;
        }
        self.evaluate_settled(reader, &value, locals)
    }

    fn evaluate_settled(
        &mut self,
        reader: Option<usize>,
        value: &Expr,
        locals: &mut Locals<'_>,
    ) -> Result<Taint, Diagnostic> {
        let taint = self.read(reader, value, locals)?;
        if taint.is_clean() {
            return Ok(taint);
        }
        self.causes(reader, value, locals)?;
        if self.reached(reader, value, locals)?.control {
            self.stop(Taint::SECRET, value.span());
        }
        Ok(taint)
    }

    fn causes(
        &mut self,
        reader: Option<usize>,
        e: &Expr,
        locals: &mut Locals<'_>,
    ) -> Result<(), Diagnostic> {
        let matched = match e {
            Expr::Match { subject, .. } => self.read(reader, subject, locals)?,
            _ => Taint::CLEAN,
        };
        operands(e, &mut |operand, names| {
            let outer = locals.bind(names, matched);
            self.causes(reader, operand, locals)?;
            locals.arms.truncate(outer);
            Ok(())
        })?;
        let (cause, at) = match e {
            Expr::Binary {
                op: BinOp::And | BinOp::Or,
                lhs,
                ..
            } => (&**lhs, e.span()),
            Expr::Match { subject, .. } => (&**subject, subject.span()),
            Expr::Index { base, index, .. } if matches!(expr_type(base), Type::Array(..)) => {
                (&**index, e.span())
            }
            _ if can_trap(e) => (e, e.span()),
            _ => return Ok(()),
        };
        let drawn = self.read(reader, cause, locals)?.drawn;
        let secret = !matches!(e, Expr::Call { .. }) && self.reached(reader, cause, locals)?.value;
        self.stop(Taint { drawn, secret }, at);
        Ok(())
    }

    fn stop(&mut self, taint: Taint, at: Span) {
        if !taint.is_clean() {
            let (before, first) = self.stopped.unwrap_or((taint, at));
            self.stopped = Some((before | taint, first));
        }
    }

    fn compute(&mut self, role: usize, id: usize) -> Result<(), Diagnostic> {
        let sequence = self.sequence;
        let stmt = &sequence.computations[id];
        let mut locals = Locals::default();
        if let Stmt::Let {
            name,
            mutable,
            value,
            span,
            ..
        } = stmt
        {
            let Some(binding) = sequence.binding(role, name) else {
                return invalid(format!("`{name}` has no binding"), *span);
            };
            let taint = self.evaluate(Some(role), value, &mut locals)?;
            self.may_hold(binding, taint, value.span())?;
            self.taint[binding] = self.labelled(binding, taint);
            self.uniform[binding] = !mutable && self.is_uniform(Some(role), value, &locals);
            return Ok(());
        }
        loop {
            self.changed = false;
            locals.restart();
            self.statement(Some(role), stmt, Taint::CLEAN, &mut locals)?;
            if !(locals.in_loop && self.changed) {
                return Ok(());
            }
        }
    }

    fn may_hold(&self, binding: usize, taint: Taint, value: Span) -> Result<(), Diagnostic> {
        if self.origins[binding] == Origin::Public && taint.secret {
            let name = &self.sequence.bindings[binding].name;
            return Err(Diagnostic::error(
                codes::SECRET_TO_PUBLIC,
                format!("`{name}` is `public` but its value depends on a secret"),
                value,
            ));
        }
        Ok(())
    }

    fn statement<'s>(
        &mut self,
        reader: Option<usize>,
        stmt: &'s Stmt,
        path: Taint,
        locals: &mut Locals<'s>,
    ) -> Result<(), Diagnostic> {
        match stmt {
            Stmt::Let {
                name, ty, value, ..
            } => {
                let taint = self.evaluate(reader, value, locals)?;
                self.declare(name, ty, taint, locals);
            }
            Stmt::Assign { place, value, span } => {
                let mut taint = path | self.evaluate(reader, value, locals)?;
                let name = self.place(reader, place, locals, &mut taint)?;
                match self.variable(reader, name, locals, *span)? {
                    Variable::Local(id) => self.changed |= locals.taint[id].raise(taint),
                    Variable::Arm(_) => {
                        return invalid(format!("`{name}` is not mutable"), *span);
                    }
                    Variable::Binding(id) => {
                        self.may_hold(id, taint, value.span())?;
                        if self.taint[id].raise(taint) {
                            self.changed = true;
                            if taint.secret && !self.secret[id] {
                                self.secret[id] = true;
                                self.relabelled = true;
                            }
                        }
                    }
                }
            }
            Stmt::Call(e) => {
                self.evaluate(reader, e, locals)?;
            }
            Stmt::Assert { cond, span, .. } => {
                self.asserting = true;
                let taint = self.evaluate(reader, cond, locals);
                self.asserting = false;
                let taint = taint?;
                self.stop(taint, *span);
                if taint.secret && !self.secret_checks.contains(span) {
                    self.secret_checks.push(*span);
                }
            }
            Stmt::Block(block) => self.block(reader, block, path, locals)?,
            Stmt::If {
                cond, then, els, ..
            } => {
                let taint = self.evaluate(reader, cond, locals)?;
                self.stop(taint, cond.span());
                let path = path | taint;
                self.block(reader, then, path, locals)?;
                if let Some(els) = els {
                    let outer = locals.visible.len();
                    self.statement(reader, els, path, locals)?;
                    locals.visible.truncate(outer);
                }
            }
            Stmt::For {
                var,
                ty,
                start,
                end,
                body,
                span,
                ..
            } => {
                let start = self.evaluate(reader, start, locals)?;
                let end = self.evaluate(reader, end, locals)?;
                let bounds = start | end;
                self.stop(bounds, *span);
                let path = path | bounds;
                locals.in_loop = true;
                let outer = locals.visible.len();
                self.declare(var, ty, path, locals);
                self.block(reader, body, path, locals)?;
                locals.visible.truncate(outer);
            }
            Stmt::Return { span, .. } => {
                return invalid("a role computation cannot return", *span);
            }
        }
        Ok(())
    }

    fn block<'s>(
        &mut self,
        reader: Option<usize>,
        block: &'s Block,
        path: Taint,
        locals: &mut Locals<'s>,
    ) -> Result<(), Diagnostic> {
        let outer = locals.visible.len();
        for stmt in &block.stmts {
            self.statement(reader, stmt, path, locals)?;
        }
        locals.visible.truncate(outer);
        Ok(())
    }

    fn declare<'s>(&mut self, name: &'s str, ty: &'s Type, taint: Taint, locals: &mut Locals<'s>) {
        let id = locals.declared;
        locals.declared += 1;
        if id == locals.taint.len() {
            locals.taint.push(Taint::CLEAN);
        }
        self.changed |= locals.taint[id].raise(taint);
        locals.visible.push((name, id, ty));
    }

    fn place<'p>(
        &mut self,
        reader: Option<usize>,
        place: &'p Place,
        locals: &mut Locals<'_>,
        taint: &mut Taint,
    ) -> Result<&'p str, Diagnostic> {
        match place {
            Place::Local { name } => Ok(name),
            Place::Index { base, index } => {
                let chosen = self.evaluate(reader, index, locals)?;
                *taint |= chosen;
                if let Some(id) = locals.buffer(base) {
                    self.stop(chosen | locals.taint[id], index.span());
                } else if self.has_length(reader, base, locals, index.span())? {
                    let held = self.held(reader, root(base), locals, index.span())?;
                    self.stop(chosen | held, index.span());
                } else if !matches!(index, Expr::Int { .. }) {
                    self.stop(chosen, index.span());
                }
                self.place(reader, base, locals, taint)
            }
            Place::Field { base, .. } => self.place(reader, base, locals, taint),
        }
    }

    fn has_length(
        &self,
        reader: Option<usize>,
        place: &Place,
        locals: &Locals<'_>,
        span: Span,
    ) -> Result<bool, Diagnostic> {
        if let Some((_, ty)) = locals.find(root(place)) {
            return Ok(*ty != Type::Bytes
                && repr(self.program, ty, span).map_or(true, |repr| repr.has_length_at(place)));
        }
        Ok(match self.variable(reader, root(place), locals, span)? {
            Variable::Binding(id) => self.reprs[id].has_length_at(place),
            Variable::Local(_) | Variable::Arm(_) => false,
        })
    }

    fn send(&mut self, id: usize) -> Result<(), Diagnostic> {
        let message = &self.sequence.messages[id];
        let source = &self.sequence.bindings[message.source];
        let taint = self.taint[message.source];
        self.carried[id] = taint;
        let name = &source.name;
        if message.step.is_none() {
            return if self.origins[message.source] == Origin::Public {
                Ok(())
            } else {
                invalid(
                    format!("`{name}` is imported but not `public`"),
                    message.span,
                )
            };
        }
        if taint.is_clean() {
            return Ok(());
        }
        let reason = format!("sending `{name}`, which depends on {},", taint.source());
        Err(unchecked(&reason, message.span)
            .with_note(format!("`{name}` is bound here"), Some(source.span)))
    }

    fn publish(&self, id: usize) -> Result<(), Diagnostic> {
        let message = &self.sequence.messages[id];
        let Some((taint, at)) = self.stopped else {
            return Ok(());
        };
        if message.step.is_none() || !self.carried[id].is_clean() {
            return Ok(());
        }
        let name = &self.sequence.bindings[message.source].name;
        let reason = format!(
            "sending `{name}`, which a check, a branch or a possible trap that depends on {} can \
             prevent,",
            taint.source()
        );
        Err(unchecked(&reason, message.span).with_note("the run can stop here", Some(at)))
    }
}

fn can_trap(e: &Expr) -> bool {
    match e {
        Expr::Unary { ty, .. } => ty.is_signed(),
        Expr::Binary { op, ty, .. } if ty.is_field() => *op == BinOp::Div,
        Expr::Binary { op, .. } => !matches!(
            op,
            BinOp::Eq
                | BinOp::Ne
                | BinOp::Lt
                | BinOp::Le
                | BinOp::Gt
                | BinOp::Ge
                | BinOp::And
                | BinOp::Or
                | BinOp::BitAnd
                | BinOp::BitOr
                | BinOp::BitXor
                | BinOp::WrapAdd
                | BinOp::WrapSub
                | BinOp::WrapMul
        ),
        Expr::Index { base, index, .. } => {
            !matches!(expr_type(base), Type::Array(..)) || !matches!(**index, Expr::Int { .. })
        }
        Expr::Builtin {
            builtin: Builtin::Field(_, function),
            ..
        } => *function == FieldFn::Inv,
        Expr::Builtin {
            builtin: Builtin::Select | Builtin::Reinterpret | Builtin::Int(_),
            ..
        } => false,
        Expr::Call { name, .. } if group::member(name).is_some() => false,
        Expr::Call { .. } | Expr::Cast { .. } | Expr::Slice { .. } => true,
        _ => false,
    }
}

fn unchecked(what: &str, at: Span) -> Diagnostic {
    Diagnostic::error(
        codes::UNSUPPORTED,
        format!("{what} is not supported: the secrecy of messages is not checked yet"),
        at,
    )
}
