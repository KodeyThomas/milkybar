use milkybar_core::ast::{
    Expr, ExprKind, GoalDecl, Ident, LocalStmt, Protocol, RoleItem, StepItem, ThreatDecl,
};
use milkybar_core::span::{Diagnostic, Span};

use super::sequence::{Builder, Phase};
use super::{Lifetime, Message, Sequence};
use crate::generate::reject;

type Res<T> = Result<T, Diagnostic>;

#[derive(Debug)]
pub struct Legacy<'p> {
    pub sequence: Sequence<Span>,
    pub global: Option<Global>,
    pub goals: &'p [GoalDecl],
    pub threat: Option<&'p ThreatDecl>,
}

#[derive(Debug, Default)]
pub struct Global {
    pub reads: Vec<usize>,
    pub asserts: Vec<Span>,
}

pub fn translate(proto: &Protocol) -> Res<Legacy<'_>> {
    let declaration = (proto.prims.iter().map(|d| d.span))
        .chain(proto.psks.iter().map(|d| d.span))
        .chain(proto.hashes.iter().map(|d| d.span))
        .next();
    if let Some(span) = declaration {
        return reject("a declared primitive has no protocol plan yet", span);
    }
    let roles = proto.roles.iter().map(|r| r.name.name.clone()).collect();
    let mut translator = Translator {
        proto,
        builder: Builder::new(roles),
    };
    translator.setup()?;
    translator.steps()?;
    let global = translator.verify()?;
    Ok(Legacy {
        sequence: translator.builder.finish(),
        global,
        goals: &proto.goals,
        threat: proto.threat.as_ref(),
    })
}

enum Use<'e> {
    Local(&'e str),
    Qualified(&'e Ident, &'e Ident),
    Draw,
}

fn visit<'e>(e: &'e Expr, on: &mut impl FnMut(Use<'e>, Span) -> Res<()>) -> Res<()> {
    match &e.kind {
        ExprKind::Ident(name) => on(Use::Local(name), e.span),
        ExprKind::Qualified { role, var } => on(Use::Qualified(role, var), e.span),
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => visit(expr, on),
        ExprKind::Binary { left, right, .. } => {
            visit(left, on)?;
            visit(right, on)
        }
        ExprKind::Call { callee, .. } if callee.name == "random" => on(Use::Draw, e.span),
        ExprKind::Call { args, .. } => args.iter().try_for_each(|a| visit(a, on)),
        ExprKind::Int(_) | ExprKind::String(_) | ExprKind::Bytes(_) | ExprKind::Bool(_) => Ok(()),
    }
}

fn at(span: Span) -> milkybar_lang::Span {
    milkybar_lang::Span::new(span.start, span.end)
}

struct Translator<'p> {
    proto: &'p Protocol,
    builder: Builder<'p, Span>,
}

impl<'p> Translator<'p> {
    fn role(&self, id: &Ident) -> Res<usize> {
        match (self.builder.sequence.roles.iter()).position(|r| *r == id.name) {
            Some(role) => Ok(role),
            None => reject(format!("unknown role `{}`", id.name), id.span),
        }
    }

    fn generator(&self, name: &str) -> bool {
        self.proto.groups.iter().any(|g| g.generator.name == name)
    }

    fn ready(&self, role: usize, item: &RoleItem) -> Res<bool> {
        let mut ready = true;
        match item {
            RoleItem::Knows(k) => {
                let owner = self.role(&k.owner)?;
                ready = self.builder.sequence.binding(owner, &k.var.name).is_some();
            }
            RoleItem::Binding(b) => {
                let mut draws = false;
                visit(&b.value, &mut |used, _| {
                    match used {
                        Use::Local(name) => {
                            ready &= self.builder.sequence.binding(role, name).is_some()
                                || self.generator(name);
                        }
                        Use::Draw => draws = true,
                        Use::Qualified(..) => {}
                    }
                    Ok(())
                })?;
                if draws && !ready {
                    return reject("a draw waits for another role's value", b.span);
                }
            }
        }
        Ok(ready)
    }

    fn setup(&mut self) -> Res<()> {
        let mut pending: Vec<(usize, &RoleItem)> = (self.proto.roles.iter().enumerate())
            .flat_map(|(role, r)| r.items.iter().map(move |item| (role, item)))
            .collect();
        while let Some(&(_, first)) = pending.first() {
            let before = pending.len();
            let mut blocked = vec![false; self.proto.roles.len()];
            let mut waiting = Vec::new();
            self.builder.begin(Phase::Setup);
            for (role, item) in pending {
                if blocked[role] || !self.ready(role, item)? {
                    blocked[role] = true;
                    waiting.push((role, item));
                    continue;
                }
                match item {
                    RoleItem::Knows(k) => self.import(role, &k.owner, &k.var, k.span)?,
                    RoleItem::Binding(b) => {
                        let lifetime = if b.state {
                            Lifetime::Persistent
                        } else {
                            Lifetime::Setup
                        };
                        self.assign(role, Some((&b.name, lifetime)), &b.value, b.span)?;
                    }
                }
            }
            if waiting.len() == before {
                let span = match first {
                    RoleItem::Knows(k) => k.span,
                    RoleItem::Binding(b) => b.span,
                };
                return reject("circular or unresolved role-level dependency", span);
            }
            pending = waiting;
        }
        Ok(())
    }

    fn import(&mut self, role: usize, owner: &Ident, var: &Ident, span: Span) -> Res<()> {
        let from = self.role(owner)?;
        let sequence = &self.builder.sequence;
        let bound = sequence.binding(from, &var.name).and_then(|source| {
            let sender = (sequence.transitions.iter()).position(|t| t.writes.contains(&source))?;
            Some((source, sender))
        });
        let Some((source, sender)) = bound.filter(|_| from != role) else {
            return reject("a role cannot import this variable", span);
        };
        let receiver = self.builder.entry(role, at(span));
        let target = (self.builder).bind(receiver, &var.name, Lifetime::Setup, at(span));
        let message = Message {
            source,
            target,
            step: None,
            reveal: false,
            span: at(span),
        };
        self.builder.deliver(message, sender, receiver);
        Ok(())
    }

    fn assign(
        &mut self,
        role: usize,
        target: Option<(&Ident, Lifetime)>,
        value: &Expr,
        span: Span,
    ) -> Res<()> {
        let entry = self.builder.entry(role, at(span));
        let mut draws = 0;
        visit(value, &mut |used, span| {
            match used {
                Use::Local(name) => {
                    if let Some(binding) = self.builder.sequence.binding(role, name) {
                        self.builder.read(entry, binding);
                    } else if !self.generator(name) {
                        return reject(format!("`{name}` is not bound here"), span);
                    }
                }
                Use::Draw if target.is_none() => {
                    return reject("`random` is only supported in a binding", span);
                }
                Use::Draw => draws += 1,
                Use::Qualified(..) => {
                    return reject(
                        "a qualified name is only supported in a global `verify`",
                        span,
                    );
                }
            }
            Ok(())
        })?;
        if let Some((name, lifetime)) = target {
            let binding = self.builder.bind(entry, &name.name, lifetime, at(span));
            for _ in 0..draws {
                self.builder.draw(entry, binding);
            }
        }
        self.builder.compute(entry, span);
        Ok(())
    }

    fn steps(&mut self) -> Res<()> {
        for step in &self.proto.steps {
            self.builder.begin(Phase::Step(&step.name.name));
            for item in &step.items {
                match item {
                    StepItem::RoleBlock(block) => {
                        let role = self.role(&block.role)?;
                        self.builder.entry(role, at(block.span));
                        for stmt in &block.stmts {
                            self.statement(role, stmt)?;
                        }
                    }
                    StepItem::Send(send) => {
                        let (from, to) = (self.role(&send.from)?, self.role(&send.to)?);
                        if from == to {
                            return reject("a role cannot send to itself", send.span);
                        }
                        for var in &send.vars {
                            let Some(source) = self.builder.sequence.binding(from, &var.name)
                            else {
                                let reason = format!("`{}` is not bound at send time", var.name);
                                return reject(reason, var.span);
                            };
                            self.builder.send(source, to, send.is_reveal, at(var.span));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn statement(&mut self, role: usize, stmt: &LocalStmt) -> Res<()> {
        match stmt {
            LocalStmt::Binding(b) => {
                self.assign(role, Some((&b.name, Lifetime::Session)), &b.value, b.span)
            }
            LocalStmt::Assert(a) => self.assign(role, None, &a.expr, a.span),
            LocalStmt::Set(set) => {
                let Some(binding) = self.builder.sequence.binding(role, &set.name.name) else {
                    return reject(
                        format!("`set {}` names no binding", set.name.name),
                        set.span,
                    );
                };
                self.assign(role, None, &set.value, set.span)?;
                let entry = self.builder.entry(role, at(set.span));
                self.builder.write(entry, binding);
                Ok(())
            }
        }
    }

    fn verify(&mut self) -> Res<Option<Global>> {
        self.builder.begin(Phase::Verify);
        let mut global: Option<Global> = None;
        for verify in &self.proto.verifies {
            if let Some(role) = &verify.role {
                let role = self.role(role)?;
                self.builder.entry(role, at(verify.span));
                for a in &verify.asserts {
                    self.assign(role, None, &a.expr, a.span)?;
                }
                continue;
            }
            for a in &verify.asserts {
                let block = global.get_or_insert_default();
                visit(&a.expr, &mut |used, span| {
                    let binding = match used {
                        Use::Qualified(role, var) => {
                            (self.builder.sequence).binding(self.role(role)?, &var.name)
                        }
                        Use::Local(name) if self.generator(name) => return Ok(()),
                        Use::Local(_) | Use::Draw => None,
                    };
                    let Some(binding) = binding else {
                        return reject("this name is not bound in a global `verify`", span);
                    };
                    if !block.reads.contains(&binding) {
                        block.reads.push(binding);
                    }
                    Ok(())
                })?;
                block.asserts.push(a.span);
            }
        }
        Ok(global)
    }
}
