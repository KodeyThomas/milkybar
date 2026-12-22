use std::collections::{HashMap, HashSet};
use std::mem;

use crate::RESULT;
use crate::check::block_returns;
use crate::ir::{Blame, Block, Clause, Contract, Expr, FuncDef, Place, Program, Stmt, Type};
use crate::span::Span;

const MARK: char = '@';

/// Turns every contract of `program` into assertions, so that running it evaluates them.
///
/// The functions keep their positions and names. New ones follow them.
pub fn enforce(mut program: Program) -> Program {
    let guarded: Vec<usize> = (program.funcs.iter().enumerate())
        .filter(|(_, f)| !f.contract.requires.is_empty())
        .map(|(id, _)| id)
        .collect();
    let mut calls = Calls {
        guarded: (guarded.iter())
            .map(|&id| (program.funcs[id].name.clone(), id))
            .collect(),
        ids: HashMap::new(),
        made: Vec::new(),
    };
    for f in &mut program.funcs {
        let Contract { requires, ensures } = &mut f.contract;
        for clause in requires.iter_mut().chain(ensures) {
            calls.redirect(&mut clause.cond);
        }
        each_in_block(&mut f.body, &mut |e| calls.redirect_one(e));
    }
    for test in &mut program.tests {
        each_in_block(&mut test.body, &mut |e| calls.redirect_one(e));
    }
    for f in &mut program.funcs {
        let ensures = mem::take(&mut f.contract.ensures);
        if !ensures.is_empty() {
            check_returns(f, ensures);
        }
    }
    let mut added: Vec<_> = (calls.made.iter().enumerate())
        .map(|(call, &(id, at))| {
            let f = &program.funcs[id];
            guard(f, format!("{}{MARK}{call}", f.name), Some(at))
        })
        .collect();
    for id in guarded {
        let f = &mut program.funcs[id];
        let host = guard(f, f.name.clone(), None);
        let mut inner = mem::replace(f, host);
        inner.name = inner_name(&inner.name);
        inner.contract = Contract::default();
        added.push(inner);
    }
    program.funcs.append(&mut added);
    program
}

/// The name in the source of a function that `enforce` made or kept.
pub fn source_name(name: &str) -> &str {
    let item = name.rfind("::").map_or(0, |at| at + 2);
    (name[item..].find(MARK)).map_or(name, |at| &name[..item + at])
}

fn inner_name(name: &str) -> String {
    format!("{name}{MARK}body")
}

struct Calls {
    guarded: HashMap<String, usize>,
    ids: HashMap<(usize, Span), usize>,
    made: Vec<(usize, Span)>,
}

impl Calls {
    fn redirect(&mut self, e: &mut Expr) {
        each(e, &mut |e| self.redirect_one(e));
    }

    fn redirect_one(&mut self, e: &mut Expr) {
        let Expr::Call { name, span, .. } = e else {
            return;
        };
        let Some(&callee) = self.guarded.get(&**name) else {
            return;
        };
        let made = &mut self.made;
        let call = *self.ids.entry((callee, *span)).or_insert_with(|| {
            made.push((callee, *span));
            made.len() - 1
        });
        *name = format!("{name}{MARK}{call}").into();
    }
}

fn assertions(clauses: &[Clause], blame: Blame) -> impl Iterator<Item = Stmt> {
    clauses.iter().map(move |clause| Stmt::Assert {
        cond: clause.cond.clone(),
        blame: Some(blame),
        span: clause.span,
    })
}

fn guard(f: &FuncDef, name: String, call: Option<Span>) -> FuncDef {
    let span = call.unwrap_or(f.span);
    let args = (f.params.iter())
        .map(|(name, ty)| Expr::Local {
            name: name.clone(),
            ty: ty.clone(),
            span,
        })
        .collect();
    let inner = Expr::Call {
        name: inner_name(&f.name).into(),
        args,
        ret: f.ret.clone(),
        span,
    };
    let mut stmts: Vec<_> = assertions(&f.contract.requires, Blame::Call(call)).collect();
    stmts.push(if f.ret.is_unit() {
        Stmt::Call(inner)
    } else {
        Stmt::Return {
            value: Some(inner),
            span,
        }
    });
    FuncDef {
        name,
        args_at: f.args_at,
        params: f.params.clone(),
        ret: f.ret.clone(),
        labels: f.labels.clone(),
        contract: Contract::default(),
        body: Block {
            stmts,
            span: f.body.span,
        },
        span: f.span,
    }
}

fn check_returns(f: &mut FuncDef, mut ensures: Vec<Clause>) {
    let mut declared = HashSet::new();
    declared_in(&f.body, &mut declared);
    let hidden: Vec<_> = (f.params.iter())
        .filter(|(name, _)| declared.contains(name.as_str()))
        .cloned()
        .collect();
    let mut kept = HashSet::new();
    let renamed = |name: &str| name == RESULT || hidden.iter().any(|(param, _)| param == name);
    for clause in &mut ensures {
        each(&mut clause.cond, &mut |e| match e {
            Expr::Local { name, .. } if renamed(name) => {
                kept.insert(name.clone());
                name.push(MARK);
            }
            Expr::Match { arms, .. } => {
                for (name, _) in arms.iter_mut().flat_map(|arm| &mut arm.bindings) {
                    if renamed(name) {
                        name.push(MARK);
                    }
                }
            }
            _ => {}
        });
    }
    let returns = Returns {
        ensures: &ensures,
        ret: &f.ret,
    };
    returns.block(&mut f.body);
    if f.ret.is_unit() && !block_returns(&f.body) {
        let end = f.body.span.end;
        let brace = Span::new(end - 1, end);
        (f.body.stmts).extend(assertions(&ensures, Blame::Return(brace)));
    }
    let arguments = (hidden.into_iter())
        .filter(|(name, _)| kept.contains(name))
        .map(|(name, ty)| Stmt::Let {
            name: format!("{name}{MARK}"),
            mutable: false,
            ty: ty.clone(),
            label: None,
            value: Expr::Local {
                name,
                ty,
                span: f.span,
            },
            span: f.span,
        });
    f.body.stmts.splice(0..0, arguments);
}

fn declared_in<'b>(block: &'b Block, names: &mut HashSet<&'b str>) {
    fn statement<'b>(stmt: &'b Stmt, names: &mut HashSet<&'b str>) {
        match stmt {
            Stmt::Let { name, .. } => {
                names.insert(name);
            }
            Stmt::Block(body) => declared_in(body, names),
            Stmt::If { then, els, .. } => {
                declared_in(then, names);
                if let Some(els) = els {
                    statement(els, names);
                }
            }
            Stmt::For { var, body, .. } => {
                names.insert(var);
                declared_in(body, names);
            }
            Stmt::Assign { .. } | Stmt::Call(_) | Stmt::Return { .. } | Stmt::Assert { .. } => {}
        }
    }
    for stmt in &block.stmts {
        statement(stmt, names);
    }
}

struct Returns<'a> {
    ensures: &'a [Clause],
    ret: &'a Type,
}

impl Returns<'_> {
    fn block(&self, block: &mut Block) {
        for stmt in &mut block.stmts {
            self.statement(stmt);
        }
    }

    fn statement(&self, stmt: &mut Stmt) {
        match stmt {
            Stmt::Return { value, span } => {
                let checked = self.checked(value.take(), *span);
                *stmt = Stmt::Block(checked);
            }
            Stmt::Block(body) | Stmt::For { body, .. } => self.block(body),
            Stmt::If { then, els, .. } => {
                self.block(then);
                if let Some(els) = els {
                    self.statement(els);
                }
            }
            Stmt::Let { .. } | Stmt::Assign { .. } | Stmt::Call(_) | Stmt::Assert { .. } => {}
        }
    }

    fn checked(&self, value: Option<Expr>, span: Span) -> Block {
        let name = format!("{RESULT}{MARK}");
        let mut stmts = Vec::with_capacity(self.ensures.len() + 2);
        let mut returned = None;
        match value {
            Some(call @ Expr::Call { .. }) if self.ret.is_unit() => stmts.push(Stmt::Call(call)),
            Some(value) => {
                returned = Some(Expr::Local {
                    name: name.clone(),
                    ty: self.ret.clone(),
                    span,
                });
                stmts.push(Stmt::Let {
                    name,
                    mutable: false,
                    ty: self.ret.clone(),
                    label: None,
                    value,
                    span,
                });
            }
            None => {}
        }
        stmts.extend(assertions(self.ensures, Blame::Return(span)));
        stmts.push(Stmt::Return {
            value: returned,
            span,
        });
        Block { stmts, span }
    }
}

pub(crate) type Visit<'v> = &'v mut dyn FnMut(&mut Expr);

pub(crate) fn each_in_block(block: &mut Block, visit: Visit) {
    for stmt in &mut block.stmts {
        each_in_statement(stmt, visit);
    }
}

fn each_in_statement(stmt: &mut Stmt, visit: Visit) {
    match stmt {
        Stmt::Let { value: e, .. } | Stmt::Call(e) | Stmt::Assert { cond: e, .. } => {
            each(e, visit);
        }
        Stmt::Assign { place, value, .. } => {
            each_in_place(place, visit);
            each(value, visit);
        }
        Stmt::Block(body) => each_in_block(body, visit),
        Stmt::If {
            cond, then, els, ..
        } => {
            each(cond, visit);
            each_in_block(then, visit);
            if let Some(els) = els {
                each_in_statement(els, visit);
            }
        }
        Stmt::For {
            start, end, body, ..
        } => {
            each(start, visit);
            each(end, visit);
            each_in_block(body, visit);
        }
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                each(value, visit);
            }
        }
    }
}

fn each_in_place(place: &mut Place, visit: Visit) {
    match place {
        Place::Local { .. } => {}
        Place::Index { base, index } => {
            each_in_place(base, visit);
            each(index, visit);
        }
        Place::Field { base, .. } => each_in_place(base, visit),
    }
}

fn each(e: &mut Expr, visit: Visit) {
    match e {
        Expr::Int { .. }
        | Expr::Wide { .. }
        | Expr::Bool { .. }
        | Expr::Bytes { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. }
        | Expr::Const { .. } => {}
        Expr::Unary { operand: part, .. }
        | Expr::Field { base: part, .. }
        | Expr::Len { target: part, .. }
        | Expr::Cast { value: part, .. }
        | Expr::ArrayRepeat { element: part, .. }
        | Expr::Declassify { value: part, .. } => each(part, visit),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            each(lhs, visit);
            each(rhs, visit);
        }
        Expr::Slice { target, lo, hi, .. } => {
            for part in [target, lo, hi] {
                each(part, visit);
            }
        }
        Expr::Call { args: parts, .. }
        | Expr::Builtin { args: parts, .. }
        | Expr::ArrayLit {
            elements: parts, ..
        } => {
            for part in parts {
                each(part, visit);
            }
        }
        Expr::StructLit { fields, .. } => {
            for (_, _, value) in fields {
                each(value, visit);
            }
        }
        Expr::Match { subject, arms, .. } => {
            each(subject, visit);
            for arm in arms {
                each(&mut arm.value, visit);
            }
        }
    }
    visit(e);
}
