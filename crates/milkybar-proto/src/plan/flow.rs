use milkybar_lang::ast::BinOp;
use milkybar_lang::ir::{self, Block, Builtin, Expr, FieldFn, Place, Stmt, expr_type};
use milkybar_lang::secrecy::{Reached, Unreleased};
use milkybar_lang::{Diagnostic, Span, Type, codes};

use super::{Action, Sequence, invalid, walk};
use crate::{Label, Origin};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Taint {
    Clean,
    Drawn,
    Secret,
}

impl Taint {
    fn source(self) -> &'static str {
        match self {
            Self::Clean => "public data",
            Self::Drawn => "a draw",
            Self::Secret => "a secret",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flow {
    pub labels: Vec<Label>,
    /// The assertions over a secret, nested ones included.
    pub secret_checks: Vec<Span>,
}

#[derive(Clone, Copy)]
enum Variable {
    Local(usize),
    Binding(usize),
}

#[derive(Default)]
struct Locals<'s> {
    visible: Vec<(&'s str, usize)>,
    declared: usize,
    taint: Vec<Taint>,
    in_loop: bool,
}

impl<'s> Locals<'s> {
    fn restart(&mut self) {
        self.visible.clear();
        self.declared = 0;
    }

    fn find(&self, name: &str) -> Option<usize> {
        (self.visible.iter().rev())
            .find(|(visible, _)| *visible == name)
            .map(|&(_, id)| id)
    }
}

struct Tracker<'a> {
    sequence: &'a Sequence<Stmt>,
    declared: &'a Unreleased<'a>,
    origins: &'a [Origin],
    secret: Vec<bool>,
    taint: Vec<Taint>,
    carried: Vec<Taint>,
    decided: Vec<Taint>,
    secret_checks: Vec<Span>,
    changed: bool,
    relabelled: bool,
}

pub(super) fn track(
    program: &ir::Program,
    sequence: &Sequence<Stmt>,
    origins: &[Origin],
) -> Result<Flow, Vec<Diagnostic>> {
    let declared = Unreleased::new(program);
    let mut secret: Vec<_> = (origins.iter())
        .map(|origin| matches!(origin, Origin::Secret | Origin::Nonce))
        .collect();
    loop {
        let mut tracker = Tracker {
            sequence,
            declared: &declared,
            origins,
            secret,
            taint: vec![Taint::Clean; sequence.bindings.len()],
            carried: vec![Taint::Secret; sequence.messages.len()],
            decided: vec![Taint::Clean; sequence.roles.len()],
            secret_checks: Vec::new(),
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
        let sequence = self.sequence;
        let mut refused = Vec::new();
        for t in &sequence.transitions {
            for &id in &t.receives {
                self.taint[sequence.messages[id].target] = self.carried[id];
            }
            for &id in &t.draws {
                let binding = sequence.draws[id];
                self.taint[binding] = self.labelled(binding, Taint::Drawn);
            }
            for action in &t.body {
                let followed = match *action {
                    Action::Compute(id) => self.compute(t.role, id),
                    Action::Send(id) => self.send(t.role, id),
                };
                refused.extend(followed.err());
            }
        }
        refused
    }

    fn finish(self) -> Flow {
        let labels = (self.origins.iter().zip(&self.taint))
            .map(|(&origin, &taint)| Label {
                origin,
                secret: taint == Taint::Secret,
            })
            .collect();
        Flow {
            labels,
            secret_checks: self.secret_checks,
        }
    }

    fn labelled(&self, binding: usize, value: Taint) -> Taint {
        if self.secret[binding] {
            Taint::Secret
        } else {
            value
        }
    }

    fn variable(
        &self,
        role: usize,
        name: &str,
        locals: &Locals<'_>,
        span: Span,
    ) -> Result<Variable, Diagnostic> {
        if let Some(id) = locals.find(name) {
            return Ok(Variable::Local(id));
        }
        self.sequence.binding(role, name).map_or_else(
            || invalid(format!("`{name}` is not bound by this role"), span),
            |binding| Ok(Variable::Binding(binding)),
        )
    }

    fn read(&self, role: usize, value: &Expr, locals: &Locals<'_>) -> Result<Taint, Diagnostic> {
        let mut taint = Taint::Clean;
        walk(value, &mut |e| {
            if let Expr::Local { name, span, .. } = e {
                taint = taint.max(self.held(role, name, locals, *span)?);
            }
            Ok(())
        })?;
        let Reached { value, control } = self.reached(role, value, locals)?;
        Ok(if value || control {
            Taint::Secret
        } else {
            taint
        })
    }

    fn held(
        &self,
        role: usize,
        name: &str,
        locals: &Locals<'_>,
        span: Span,
    ) -> Result<Taint, Diagnostic> {
        Ok(match self.variable(role, name, locals, span)? {
            Variable::Local(id) => locals.taint[id],
            Variable::Binding(id) => self.taint[id],
        })
    }

    fn reached(
        &self,
        role: usize,
        value: &Expr,
        locals: &Locals<'_>,
    ) -> Result<Reached, Diagnostic> {
        let mut secret = Vec::new();
        walk(value, &mut |e| {
            if let Expr::Local { name, span, .. } = e
                && self.held(role, name, locals, *span)? == Taint::Secret
            {
                secret.push(name.clone());
            }
            Ok(())
        })?;
        Ok(self.declared.reach(value, secret))
    }

    fn reads_draw(
        &self,
        role: usize,
        value: &Expr,
        locals: &Locals<'_>,
    ) -> Result<bool, Diagnostic> {
        let mut found = false;
        walk(value, &mut |e| {
            found |= matches!(e, Expr::Local { .. }) && self.read(role, e, locals)? == Taint::Drawn;
            Ok(())
        })?;
        Ok(found)
    }

    fn evaluate(
        &mut self,
        role: usize,
        value: &Expr,
        path: Taint,
        locals: &Locals<'_>,
    ) -> Result<Taint, Diagnostic> {
        let mut decided = Taint::Clean;
        walk(value, &mut |e| {
            if can_trap(e) {
                decided = decided.max(path);
                let cause = match e {
                    Expr::Index { base, index, .. }
                        if matches!(expr_type(base), Type::Array(..)) =>
                    {
                        index
                    }
                    _ => e,
                };
                if self.reads_draw(role, cause, locals)? {
                    decided = decided.max(Taint::Drawn);
                }
            }
            if let Expr::Binary {
                op: BinOp::And | BinOp::Or,
                lhs,
                rhs,
                ..
            } = e
                && contains_trap(rhs)?
            {
                decided = decided.max(self.read(role, lhs, locals)?);
            }
            Ok(())
        })?;
        if self.reached(role, value, locals)?.control {
            decided = Taint::Secret;
        }
        self.decide(role, decided);
        self.read(role, value, locals)
    }

    fn decide(&mut self, role: usize, taint: Taint) {
        self.decided[role] = self.decided[role].max(taint);
    }

    fn compute(&mut self, role: usize, id: usize) -> Result<(), Diagnostic> {
        let sequence = self.sequence;
        let stmt = &sequence.computations[id];
        let mut locals = Locals::default();
        if let Stmt::Let {
            name, value, span, ..
        } = stmt
        {
            let Some(binding) = sequence.binding(role, name) else {
                return invalid(format!("`{name}` has no binding"), *span);
            };
            let taint = self.evaluate(role, value, Taint::Clean, &locals)?;
            self.may_hold(binding, taint, value.span())?;
            self.taint[binding] = self.labelled(binding, taint);
            return Ok(());
        }
        loop {
            self.changed = false;
            locals.restart();
            self.statement(role, stmt, Taint::Clean, &mut locals)?;
            if !(locals.in_loop && self.changed) {
                return Ok(());
            }
        }
    }

    fn may_hold(&self, binding: usize, taint: Taint, value: Span) -> Result<(), Diagnostic> {
        if self.origins[binding] == Origin::Public && taint == Taint::Secret {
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
        role: usize,
        stmt: &'s Stmt,
        path: Taint,
        locals: &mut Locals<'s>,
    ) -> Result<(), Diagnostic> {
        match stmt {
            Stmt::Let { name, value, .. } => {
                let taint = self.evaluate(role, value, path, locals)?;
                self.declare(name, taint, locals);
            }
            Stmt::Assign { place, value, span } => {
                let mut taint = path.max(self.evaluate(role, value, path, locals)?);
                let name = self.place(role, place, path, locals, &mut taint)?;
                match self.variable(role, name, locals, *span)? {
                    Variable::Local(id) => self.changed |= raise(&mut locals.taint[id], taint),
                    Variable::Binding(id) => {
                        self.may_hold(id, taint, value.span())?;
                        if raise(&mut self.taint[id], taint) {
                            self.changed = true;
                            if taint == Taint::Secret {
                                self.secret[id] = true;
                                self.relabelled = true;
                            }
                        }
                    }
                }
            }
            Stmt::Call(e) => {
                self.evaluate(role, e, path, locals)?;
            }
            Stmt::Assert { cond, span } => {
                let taint = self.evaluate(role, cond, path, locals)?;
                self.decide(role, path.max(taint));
                if taint == Taint::Secret && !self.secret_checks.contains(span) {
                    self.secret_checks.push(*span);
                }
            }
            Stmt::Block(block) => self.block(role, block, path, locals)?,
            Stmt::If {
                cond, then, els, ..
            } => {
                let path = path.max(self.evaluate(role, cond, path, locals)?);
                self.block(role, then, path, locals)?;
                if let Some(els) = els {
                    let outer = locals.visible.len();
                    self.statement(role, els, path, locals)?;
                    locals.visible.truncate(outer);
                }
            }
            Stmt::For {
                var,
                start,
                end,
                body,
                ..
            } => {
                let start = self.evaluate(role, start, path, locals)?;
                let end = self.evaluate(role, end, path, locals)?;
                let path = path.max(start).max(end);
                self.decide(role, path);
                locals.in_loop = true;
                let outer = locals.visible.len();
                self.declare(var, path, locals);
                self.block(role, body, path, locals)?;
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
        role: usize,
        block: &'s Block,
        path: Taint,
        locals: &mut Locals<'s>,
    ) -> Result<(), Diagnostic> {
        let outer = locals.visible.len();
        for stmt in &block.stmts {
            self.statement(role, stmt, path, locals)?;
        }
        locals.visible.truncate(outer);
        Ok(())
    }

    fn declare<'s>(&mut self, name: &'s str, taint: Taint, locals: &mut Locals<'s>) {
        let id = locals.declared;
        locals.declared += 1;
        if id == locals.taint.len() {
            locals.taint.push(Taint::Clean);
        }
        self.changed |= raise(&mut locals.taint[id], taint);
        locals.visible.push((name, id));
    }

    fn place<'p>(
        &mut self,
        role: usize,
        place: &'p Place,
        path: Taint,
        locals: &Locals<'_>,
        taint: &mut Taint,
    ) -> Result<&'p str, Diagnostic> {
        match place {
            Place::Local { name } => Ok(name),
            Place::Index { base, index } => {
                let chosen = self.evaluate(role, index, path, locals)?;
                *taint = (*taint).max(chosen);
                if !matches!(index, Expr::Int { .. }) {
                    self.decide(role, path.max(chosen));
                }
                self.place(role, base, path, locals, taint)
            }
            Place::Field { base, .. } => self.place(role, base, path, locals, taint),
        }
    }

    fn send(&mut self, role: usize, id: usize) -> Result<(), Diagnostic> {
        let message = &self.sequence.messages[id];
        let source = &self.sequence.bindings[message.source];
        let taint = self.taint[message.source];
        self.carried[id] = taint;
        if message.step.is_none() {
            return if self.origins[message.source] == Origin::Public {
                Ok(())
            } else {
                invalid(
                    format!("`{}` is imported but not `public`", source.name),
                    message.span,
                )
            };
        }
        let name = &source.name;
        let reason = match (taint, self.decided[role]) {
            (Taint::Clean, Taint::Clean) => return Ok(()),
            (Taint::Clean, decided) => format!(
                "sending `{name}` after an assertion or a possible trap that depends on {}",
                decided.source()
            ),
            (taint, _) => format!("sending `{name}`, which depends on {},", taint.source()),
        };
        Err(unchecked(&reason, message.span)
            .with_note(format!("`{name}` is bound here"), Some(source.span)))
    }
}

fn raise(taint: &mut Taint, to: Taint) -> bool {
    let raised = to > *taint;
    if raised {
        *taint = to;
    }
    raised
}

fn contains_trap(value: &Expr) -> Result<bool, Diagnostic> {
    let mut found = false;
    walk(value, &mut |e| {
        found |= can_trap(e);
        Ok(())
    })?;
    Ok(found)
}

fn can_trap(e: &Expr) -> bool {
    match e {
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
        Expr::Index { index, .. } => !matches!(**index, Expr::Int { .. }),
        Expr::Builtin {
            builtin: Builtin::Field(_, function),
            ..
        } => *function == FieldFn::Inv,
        Expr::Builtin {
            builtin: Builtin::Select | Builtin::Int(_),
            ..
        } => false,
        Expr::Call { .. } | Expr::Cast { .. } => true,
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
