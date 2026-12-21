mod direct;
mod dump;
pub mod legacy;
mod sequence;

use milkybar_lang::ir::{self, BinOp, Expr, Stmt, UnOp, expr_type};
use milkybar_lang::preview::{self, Checked, Protocol};
use milkybar_lang::{Diagnostic, SourceMap, Span, Type, U256, codes};

use crate::{EntryKind, Ty};
pub use direct::{Direct, Repr, Site};
pub use sequence::{Action, Binding, Lifetime, Message, Sequence, Transition};
use sequence::{Builder, Phase};

#[derive(Debug, Clone)]
pub struct Plan {
    pub sequence: Sequence<Stmt>,
    pub types: Vec<Ty>,
    pub reprs: Vec<Repr>,
}

#[derive(Debug)]
pub struct Program {
    sources: SourceMap,
    checked: Checked,
    plan: Option<Plan>,
}

#[derive(Debug)]
pub struct Rejected {
    pub sources: SourceMap,
    pub diagnostics: Vec<Diagnostic>,
}

pub fn compile(
    root: &str,
    source: impl FnMut(&str) -> Option<String>,
) -> Result<Program, Rejected> {
    let loaded = preview::check(root, source);
    match loaded.checked {
        Ok(checked) => Program::new(root, loaded.sources, checked),
        Err(diagnostics) => Err(Rejected {
            sources: loaded.sources,
            diagnostics,
        }),
    }
}

impl Program {
    pub fn new(root: &str, sources: SourceMap, checked: Checked) -> Result<Self, Rejected> {
        let plan = checked.protocol.as_ref().map(Plan::new).transpose();
        let plan = plan.and_then(|plan| {
            if let Some(plan) = &plan {
                plan.validate(root, &checked)?;
            }
            Ok(plan)
        });
        match plan {
            Ok(plan) => Ok(Self {
                sources,
                checked,
                plan,
            }),
            Err(error) => Err(Rejected {
                sources,
                diagnostics: vec![error],
            }),
        }
    }

    pub fn sources(&self) -> &SourceMap {
        &self.sources
    }

    pub fn checked(&self) -> &Checked {
        &self.checked
    }

    pub fn plan(&self) -> Option<&Plan> {
        self.plan.as_ref()
    }

    pub fn direct(&self) -> Result<Option<Direct<'_>>, Vec<Diagnostic>> {
        (self.plan.as_ref())
            .map(|plan| Direct::new(plan, &self.checked, &self.sources))
            .transpose()
    }
}

fn invalid<T>(reason: impl std::fmt::Display, span: Span) -> Result<T, Diagnostic> {
    Err(Diagnostic::error(
        codes::UNSUPPORTED,
        format!("no protocol plan: {reason}"),
        span,
    ))
}

fn repr(ty: &Type, span: Span) -> Result<Repr, Diagnostic> {
    Repr::of(ty).map_or_else(
        || invalid(format!("type `{ty}` has no message layout"), span),
        Ok,
    )
}

fn walk(
    e: &Expr,
    visit: &mut impl FnMut(&Expr) -> Result<(), Diagnostic>,
) -> Result<(), Diagnostic> {
    match e {
        Expr::Bool { .. } | Expr::Int { .. } | Expr::Local { .. } => {}
        Expr::Unary { operand: e, .. } | Expr::Cast { value: e, .. } => walk(e, visit)?,
        Expr::Binary { lhs, rhs, .. } => {
            walk(lhs, visit)?;
            walk(rhs, visit)?;
        }
        Expr::Call { args, .. } => {
            for arg in args {
                walk(arg, visit)?;
            }
        }
        _ => return invalid("this expression is outside the Preview subset", e.span()),
    }
    visit(e)
}

impl Plan {
    fn new(protocol: &Protocol) -> Result<Self, Diagnostic> {
        let roles = protocol.roles.iter().map(|r| r.name.clone()).collect();
        let mut builder = Builder::new(roles);
        let mut reprs = Vec::new();
        for step in &protocol.steps {
            builder.begin(Phase::Step(&step.name));
            for action in &step.actions {
                match action {
                    preview::Action::Local { role, stmt } => {
                        compute(&mut builder, &mut reprs, *role, stmt)?;
                    }
                    preview::Action::Send {
                        from,
                        to,
                        name,
                        span,
                    } => {
                        let Some(source) = builder.sequence.binding(*from, name) else {
                            return invalid(format!("`{name}` is not bound by its sender"), *span);
                        };
                        builder.send(source, *to, false, *span);
                        reprs.push(reprs[source].clone());
                    }
                }
            }
        }
        builder.begin(Phase::Verify);
        for verify in &protocol.verifies {
            for stmt in &verify.asserts {
                compute(&mut builder, &mut reprs, verify.role, stmt)?;
            }
        }
        Ok(Self {
            sequence: builder.finish(),
            types: reprs.iter().map(Repr::storage).collect(),
            reprs,
        })
    }

    pub fn validate(&self, root: &str, checked: &Checked) -> Result<(), Diagnostic> {
        let s = &self.sequence;
        let mut check = Check {
            plan: self,
            root,
            checked,
            bound: vec![false; s.bindings.len()],
            sent: vec![false; s.messages.len()],
            received: vec![false; s.messages.len()],
            computed: vec![false; s.computations.len()],
        };
        let start = Span::new(0, 0);
        if [self.types.len(), self.reprs.len()] != [s.bindings.len(); 2] || !s.draws.is_empty() {
            return invalid("the layout does not match the bindings", start);
        }
        let mut last = vec![None; s.roles.len()];
        for (id, transition) in s.transitions.iter().enumerate() {
            let Some(last) = last.get_mut(transition.role) else {
                return invalid("a transition has no owner", transition.span);
            };
            if transition.after != last.replace(id) {
                return invalid(
                    "a transition skips its role's previous one",
                    transition.span,
                );
            }
            check.transition(transition)?;
        }
        let complete = |seen: &[bool]| seen.iter().all(|&s| s);
        if [&check.bound, &check.sent, &check.received, &check.computed]
            .iter()
            .all(|seen| complete(seen))
        {
            Ok(())
        } else {
            invalid("an action of the protocol is missing", start)
        }
    }
}

fn compute(
    builder: &mut Builder<Stmt>,
    reprs: &mut Vec<Repr>,
    role: usize,
    stmt: &Stmt,
) -> Result<(), Diagnostic> {
    let span = stmt.span();
    let value = match stmt {
        Stmt::Let { value, .. } => value,
        Stmt::Assert { cond, .. } => cond,
        _ => return invalid("this statement is outside the Preview subset", span),
    };
    let entry = builder.entry(role, span);
    walk(value, &mut |e| {
        if let Expr::Local { name, span, .. } = e {
            let Some(binding) = builder.sequence.binding(role, name) else {
                return invalid(format!("`{name}` is not bound by this role"), *span);
            };
            builder.read(entry, binding);
        }
        Ok(())
    })?;
    if let Stmt::Let { name, ty, .. } = stmt {
        reprs.push(repr(ty, span)?);
        builder.bind(entry, name, Lifetime::Session, span);
    }
    builder.compute(entry, stmt.clone());
    Ok(())
}

struct Check<'a> {
    plan: &'a Plan,
    root: &'a str,
    checked: &'a Checked,
    bound: Vec<bool>,
    sent: Vec<bool>,
    received: Vec<bool>,
    computed: Vec<bool>,
}

fn once(seen: &mut [bool], id: usize, what: &str, span: Span) -> Result<(), Diagnostic> {
    match seen.get_mut(id) {
        Some(seen) if !*seen => {
            *seen = true;
            Ok(())
        }
        Some(_) => invalid(format!("{what} {id} occurs twice"), span),
        None => invalid(format!("{what} {id} does not exist"), span),
    }
}

impl Check<'_> {
    fn transition(&mut self, t: &Transition) -> Result<(), Diagnostic> {
        let s = &self.plan.sequence;
        let mut reads = Vec::new();
        let mut writes = Vec::new();
        for &id in &t.receives {
            once(&mut self.received, id, "delivery of message", t.span)?;
            if !self.sent[id] {
                return invalid(format!("message {id} is received before its send"), t.span);
            }
            self.write(t, s.messages[id].target, &mut writes)?;
        }
        for action in &t.body {
            match *action {
                Action::Compute(id) => {
                    once(&mut self.computed, id, "computation", t.span)?;
                    self.compute(t, &s.computations[id], &mut reads, &mut writes)?;
                }
                Action::Send(id) => {
                    once(&mut self.sent, id, "send of message", t.span)?;
                    let message = &s.messages[id];
                    self.read(t, message.source, message.span, &mut reads, &writes)?;
                    let (source, target) = (message.source, message.target);
                    if self.plan.types.get(target) != self.plan.types.get(source)
                        || self.plan.reprs.get(target) != self.plan.reprs.get(source)
                    {
                        return invalid("a message changes type in transit", message.span);
                    }
                }
            }
        }
        if t.kind == EntryKind::Verify && !(writes.is_empty() && t.receives.is_empty()) {
            return invalid("verification changes role state", t.span);
        }
        if !t.draws.is_empty() || reads != t.reads || writes != t.writes {
            return invalid("a transition uses state it does not declare", t.span);
        }
        Ok(())
    }

    fn read(
        &self,
        t: &Transition,
        id: usize,
        span: Span,
        reads: &mut Vec<usize>,
        writes: &[usize],
    ) -> Result<(), Diagnostic> {
        match self.plan.sequence.bindings.get(id) {
            Some(b) if b.role != t.role => {
                return invalid(format!("`{}` belongs to another role", b.name), span);
            }
            Some(b) if !self.bound[id] => {
                return invalid(format!("`{}` is read before it is bound", b.name), span);
            }
            Some(_) => {}
            None => return invalid(format!("binding {id} does not exist"), span),
        }
        if !reads.contains(&id) && !writes.contains(&id) {
            reads.push(id);
        }
        Ok(())
    }

    fn write(
        &mut self,
        t: &Transition,
        id: usize,
        writes: &mut Vec<usize>,
    ) -> Result<(), Diagnostic> {
        once(&mut self.bound, id, "initialisation of binding", t.span)?;
        let binding = &self.plan.sequence.bindings[id];
        if binding.role != t.role {
            return invalid(
                format!("`{}` belongs to another role", binding.name),
                t.span,
            );
        }
        writes.push(id);
        Ok(())
    }

    fn compute(
        &mut self,
        t: &Transition,
        stmt: &Stmt,
        reads: &mut Vec<usize>,
        writes: &mut Vec<usize>,
    ) -> Result<(), Diagnostic> {
        let span = stmt.span();
        let value = match stmt {
            Stmt::Let {
                mutable: false,
                label: None,
                value,
                ..
            } => value,
            Stmt::Assert { cond, .. } => cond,
            _ => return invalid("this statement is outside the Preview subset", span),
        };
        walk(value, &mut |e| self.expression(t, e, reads, writes))?;
        let result = repr(&expr_type(value), value.span())?;
        if let Stmt::Let { name, ty, .. } = stmt {
            let Some(binding) = self.plan.sequence.binding(t.role, name) else {
                return invalid(format!("`{name}` has no binding"), span);
            };
            if repr(ty, span)? != result
                || self.plan.reprs[binding] != result
                || self.plan.types[binding] != result.storage()
            {
                return invalid(format!("`{name}` changes type"), span);
            }
            self.write(t, binding, writes)?;
        }
        Ok(())
    }

    fn expression(
        &self,
        t: &Transition,
        e: &Expr,
        reads: &mut Vec<usize>,
        writes: &[usize],
    ) -> Result<(), Diagnostic> {
        let typed = match e {
            Expr::Int { value, ty, .. } => {
                (ty.int_bits()).is_some_and(|bits| *value <= U256::mask(bits))
            }
            Expr::Local { name, ty, span } => {
                let Some(binding) = self.plan.sequence.binding(t.role, name) else {
                    return invalid(format!("`{name}` is not bound by this role"), *span);
                };
                self.read(t, binding, *span, reads, writes)?;
                repr(ty, *span)? == self.plan.reprs[binding]
            }
            Expr::Unary {
                op, operand, ty, ..
            } => {
                expr_type(operand) == *ty
                    && match op {
                        UnOp::Not => *ty == Type::Bool,
                        UnOp::BitNot => ty.is_int(),
                        UnOp::Neg => false,
                    }
            }
            Expr::Binary {
                op, lhs, rhs, ty, ..
            } => {
                let (l, r) = (expr_type(lhs), expr_type(rhs));
                match op {
                    BinOp::And | BinOp::Or => [&l, &r, ty] == [&Type::Bool; 3],
                    BinOp::Eq | BinOp::Ne => l == r && *ty == Type::Bool,
                    BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                        l == r && l.is_int() && *ty == Type::Bool
                    }
                    BinOp::Shl | BinOp::Shr => l.is_int() && r.is_int() && *ty == l,
                    _ => l == r && l.is_int() && *ty == l,
                }
            }
            Expr::Cast { value, ty, .. } => {
                let from = expr_type(value);
                (from.is_int() || from == Type::Bool) && ty.is_int()
            }
            Expr::Call {
                name,
                args,
                ret,
                span,
            } => {
                let function = self.callee(name, *span)?;
                let params = function.params.iter().map(|(_, ty)| ty);
                args.len() == function.params.len()
                    && args.iter().zip(params).all(|(a, ty)| expr_type(a) == *ty)
                    && *ret == function.ret
            }
            _ => true,
        };
        if typed {
            Ok(())
        } else {
            invalid("an expression is not well typed", e.span())
        }
    }

    fn callee(&self, name: &str, span: Span) -> Result<&ir::FuncDef, Diagnostic> {
        let program = &self.checked.program;
        let Some(id) = program.funcs.iter().position(|f| f.name == name) else {
            return invalid(format!("function `{name}` does not exist"), span);
        };
        let function = &self.checked.functions[id];
        if !function.public && function.module != self.root {
            return invalid(format!("function `{name}` is private"), span);
        }
        Ok(&program.funcs[id])
    }
}
