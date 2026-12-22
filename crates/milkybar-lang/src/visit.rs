use crate::ir::{Block, Expr, Place, Stmt};

pub fn visit_block(block: &Block, visit: &mut impl FnMut(&Expr)) {
    for stmt in &block.stmts {
        visit_stmt(stmt, visit);
    }
}

pub fn visit_stmt(stmt: &Stmt, visit: &mut impl FnMut(&Expr)) {
    match stmt {
        Stmt::Let { value, .. } | Stmt::Call(value) | Stmt::Assert { cond: value, .. } => {
            visit_expr(value, visit);
        }
        Stmt::Assign { place, value, .. } => {
            visit_place(place, visit);
            visit_expr(value, visit);
        }
        Stmt::Block(block) => visit_block(block, visit),
        Stmt::If {
            cond, then, els, ..
        } => {
            visit_expr(cond, visit);
            visit_block(then, visit);
            if let Some(els) = els {
                visit_stmt(els, visit);
            }
        }
        Stmt::For {
            start, end, body, ..
        } => {
            visit_expr(start, visit);
            visit_expr(end, visit);
            visit_block(body, visit);
        }
        Stmt::Return { value, .. } => {
            if let Some(value) = value {
                visit_expr(value, visit);
            }
        }
    }
}

fn visit_place(place: &Place, visit: &mut impl FnMut(&Expr)) {
    match place {
        Place::Local { .. } => {}
        Place::Index { base, index } => {
            visit_place(base, visit);
            visit_expr(index, visit);
        }
        Place::Field { base, .. } => visit_place(base, visit),
    }
}

pub fn visit_expr(e: &Expr, visit: &mut impl FnMut(&Expr)) {
    visit(e);
    for child in expr_children(e) {
        visit_expr(child, visit);
    }
}

pub fn expr_children(expr: &Expr) -> Vec<&Expr> {
    match expr {
        Expr::Int { .. }
        | Expr::Wide { .. }
        | Expr::Bool { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. }
        | Expr::Bytes { .. }
        | Expr::Const { .. } => Vec::new(),
        Expr::Unary { operand: e, .. }
        | Expr::Field { base: e, .. }
        | Expr::Len { target: e, .. }
        | Expr::Cast { value: e, .. }
        | Expr::Declassify { value: e, .. }
        | Expr::ArrayRepeat { element: e, .. } => vec![e],
        Expr::Binary { lhs, rhs, .. } => vec![lhs, rhs],
        Expr::Index { base, index, .. } => vec![base, index],
        Expr::Slice { target, lo, hi, .. } => vec![target, lo, hi],
        Expr::Call { args, .. } | Expr::Builtin { args, .. } => args.iter().collect(),
        Expr::ArrayLit { elements, .. } => elements.iter().collect(),
        Expr::StructLit { fields, .. } => fields.iter().map(|(_, _, e)| e).collect(),
        Expr::Match { subject, arms, .. } => std::iter::once(&**subject)
            .chain(arms.iter().map(|arm| &arm.value))
            .collect(),
    }
}
