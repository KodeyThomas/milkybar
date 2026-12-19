//! Lowering-time resolution of `if target_isa() == K` (or `!=`, either side,
//! under `!`): the taken branch replaces the `if`, the other is dropped, and
//! once a taken branch always returns, the statements after it are dropped
//! too. Validation and emission then never see the dead code, so a function
//! that dispatches on the ISA lowers to exactly the bytecode of its live arm.
//! Any other condition is left alone.

use milkybar_lang::TARGET_ISA;
use milkybar_lang::ir::{self, BinOp, Expr, Stmt, UnOp};
use milkybar_vm::Isa;

/// `program` with every ISA test resolved for `isa`, or `None` if it has none.
pub(crate) fn resolve(program: &ir::Program, isa: Isa) -> Option<ir::Program> {
    let isa = u64::from(isa.version());
    let bodies = program.funcs.iter().map(|f| &f.body);
    let mut bodies = bodies.chain(program.tests.iter().map(|t| &t.body));
    if !bodies.any(|b| b.stmts.iter().any(|s| tests_isa(s, isa))) {
        return None;
    }
    let mut out = program.clone();
    for body in out.funcs.iter_mut().map(|f| &mut f.body) {
        block(body, isa);
    }
    for body in out.tests.iter_mut().map(|t| &mut t.body) {
        block(body, isa);
    }
    Some(out)
}

fn tests_isa(s: &Stmt, isa: u64) -> bool {
    match s {
        Stmt::Block(b) | Stmt::For { body: b, .. } => b.stmts.iter().any(|s| tests_isa(s, isa)),
        Stmt::If {
            cond, then, els, ..
        } => {
            test(cond, isa).is_some()
                || then.stmts.iter().any(|s| tests_isa(s, isa))
                || els.as_deref().is_some_and(|e| tests_isa(e, isa))
        }
        _ => false,
    }
}

fn block(b: &mut ir::Block, isa: u64) {
    let mut stmts = Vec::with_capacity(b.stmts.len());
    for mut s in std::mem::take(&mut b.stmts) {
        let taken = match &mut s {
            Stmt::If {
                cond, then, els, ..
            } => test(cond, isa).map(|taken| match taken {
                true => Some(Stmt::Block(std::mem::replace(then, empty(then.span)))),
                false => els.take().map(|e| *e),
            }),
            _ => None,
        };
        let folded = taken.is_some();
        let Some(mut live) = taken.unwrap_or(Some(s)) else {
            continue;
        };
        stmt(&mut live, isa);
        // Only a resolved branch cuts what follows; other code is left as written.
        let stop = folded && diverges(&live);
        stmts.push(live);
        if stop {
            break;
        }
    }
    b.stmts = stmts;
}

fn stmt(s: &mut Stmt, isa: u64) {
    match s {
        Stmt::Block(b) | Stmt::For { body: b, .. } => block(b, isa),
        Stmt::If { then, els, .. } => {
            block(then, isa);
            if let Some(e) = els {
                stmt(e, isa);
            }
        }
        _ => {}
    }
}

fn empty(span: milkybar_lang::Span) -> ir::Block {
    ir::Block {
        stmts: Vec::new(),
        span,
    }
}

/// Whether control never falls out of `s`, as emission's flow analysis sees it.
fn diverges(s: &Stmt) -> bool {
    match s {
        Stmt::Return { .. } => true,
        Stmt::Block(b) => b.stmts.iter().any(diverges),
        Stmt::If {
            then, els: Some(e), ..
        } => then.stmts.iter().any(diverges) && diverges(e),
        _ => false,
    }
}

/// The value of an ISA test: `target_isa()` compared with an integer literal.
fn test(e: &Expr, isa: u64) -> Option<bool> {
    let is_isa = |e: &Expr| matches!(e, Expr::Call { name, args, .. } if name == TARGET_ISA && args.is_empty());
    let literal = |e: &Expr| match e {
        Expr::Int { value, .. } => value.to_u64(),
        _ => None,
    };
    match e {
        Expr::Declassify { value, .. } => test(value, isa),
        Expr::Unary {
            op: UnOp::Not,
            operand,
            ..
        } => test(operand, isa).map(|b| !b),
        Expr::Binary {
            op: op @ (BinOp::Eq | BinOp::Ne),
            lhs,
            rhs,
            ..
        } => {
            let k = match (is_isa(lhs), is_isa(rhs)) {
                (true, false) => literal(rhs)?,
                (false, true) => literal(lhs)?,
                _ => return None,
            };
            Some((k == isa) == (*op == BinOp::Eq))
        }
        _ => None,
    }
}
