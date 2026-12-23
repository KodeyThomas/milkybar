use milkybar_lang::ir::{Expr, Stmt, expr_type};
use milkybar_lang::preview::{
    Action, BindingKind, Declaration, Local, Protocol, SetupItem, SetupPass,
};
use milkybar_lang::visit::expr_children;
use milkybar_lang::{Span, Type};

use super::Held;
use crate::plan::walk::operands_mut;

/// The computations of a protocol, with a binding of its own for each one that only the engine
/// input makes, under the name that it has there.
#[derive(Default)]
pub(super) struct Expansion {
    /// The inlined calls of the current item and the names of their results.
    calls: Vec<(*const Expr, String)>,
    /// What the current item computes.
    stmts: Vec<Stmt>,
    setup: Vec<SetupPass>,
    bodies: Vec<Vec<Local>>,
    binds: bool,
}

impl Expansion {
    pub fn calls(&self) -> usize {
        self.calls.len()
    }

    pub fn call(&mut self, outer: usize, call: &Expr, result: &str) {
        self.calls.truncate(outer);
        self.calls.push((std::ptr::from_ref(call), result.into()));
    }

    pub fn bind(
        &mut self,
        name: &str,
        ty: &Type,
        value: &Expr,
        locals: &[(String, Held<'_>)],
        span: Span,
    ) {
        self.binds = true;
        self.stmts.push(Stmt::Let {
            name: name.into(),
            mutable: false,
            ty: ty.clone(),
            label: None,
            value: self.expanded(value, locals),
            span,
        });
    }

    pub fn compute(&mut self, stmt: &Stmt, locals: &[(String, Held<'_>)]) {
        let mut expanded = stmt.clone();
        if let (
            Stmt::Let { value, .. } | Stmt::Assign { value, .. } | Stmt::Assert { cond: value, .. },
            Stmt::Let { value: copy, .. }
            | Stmt::Assign { value: copy, .. }
            | Stmt::Assert { cond: copy, .. },
        ) = (stmt, &mut expanded)
        {
            self.expand(value, copy, locals);
        }
        self.stmts.push(expanded);
    }

    pub fn item(&mut self, role: usize, item: &SetupItem, pass: &mut SetupPass) {
        let item = match item {
            SetupItem::Declare(declaration) => SetupItem::Declare(self.declaration(declaration)),
            SetupItem::Import { .. } | SetupItem::Copy { .. } => item.clone(),
        };
        pass.extend(self.stmts.drain(..).map(|stmt| {
            let declaration = Declaration::Value {
                kind: BindingKind::Let,
                persistent: false,
                name_span: stmt.span(),
                annotation: None,
                stmt,
            };
            (role, SetupItem::Declare(declaration))
        }));
        pass.push((role, item));
        self.calls.clear();
    }

    pub fn pass(&mut self, pass: SetupPass) {
        self.setup.push(pass);
    }

    pub fn local(&mut self, local: &Local, body: &mut Vec<Local>) {
        let declared = match local {
            Local::Declare(declaration) => Some(self.declaration(declaration)),
            Local::Compute(_) => None,
        };
        body.extend(self.stmts.drain(..).map(Local::Compute));
        body.extend(declared.map(Local::Declare));
        self.calls.clear();
    }

    pub fn body(&mut self, body: Vec<Local>) {
        self.bodies.push(body);
    }

    /// The protocol with these computations, or none if it has all of these bindings itself.
    pub fn protocol(self, protocol: &Protocol) -> Option<Protocol> {
        if !self.binds {
            return None;
        }
        let mut expanded = protocol.clone();
        expanded.setup = self.setup;
        let actions = expanded.steps.iter_mut().flat_map(|step| &mut step.actions);
        let blocks = actions.filter_map(|action| match action {
            Action::Block(block) => Some(block),
            Action::Send(_) => None,
        });
        for (block, body) in blocks.zip(self.bodies) {
            block.body = body;
        }
        Some(expanded)
    }

    fn declaration(&self, declaration: &Declaration) -> Declaration {
        let mut expanded = declaration.clone();
        if let (
            Declaration::Value {
                stmt: Stmt::Let { value, .. },
                ..
            },
            Declaration::Value {
                stmt: Stmt::Let { value: copy, .. },
                ..
            },
        ) = (declaration, &mut expanded)
        {
            self.expand(value, copy, &[]);
        }
        expanded
    }

    fn expanded(&self, e: &Expr, locals: &[(String, Held<'_>)]) -> Expr {
        let mut copy = e.clone();
        self.expand(e, &mut copy, locals);
        copy
    }

    /// Reads in `copy`, a copy of `e`, the results of the calls and the names of the locals.
    fn expand(&self, e: &Expr, copy: &mut Expr, locals: &[(String, Held<'_>)]) {
        let call = self.calls.iter().find(|(call, _)| std::ptr::eq(*call, e));
        if let Some((_, result)) = call {
            *copy = Expr::Local {
                name: result.clone(),
                ty: expr_type(e),
                span: e.span(),
            };
        } else if let Expr::Local { name, .. } = copy {
            let local = locals.iter().rev().find(|(local, _)| local == name);
            if let Some((_, Held::Fixed { name: bound, .. })) = local {
                name.clone_from(bound);
            }
        } else {
            for (operand, (copy, _)) in expr_children(e).into_iter().zip(operands_mut(copy)) {
                self.expand(operand, copy, locals);
            }
        }
    }
}
