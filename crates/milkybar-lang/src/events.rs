use crate::ast;
use crate::ir::{Expr, Stmt};
use crate::span::Span;

/// The binding of a handler that holds what `now()` reads.
pub const NOW: &str = "$now";
pub(crate) const SEND: &str = "$send";
pub(crate) const SET: &str = "$set";

pub(crate) fn send(value: ast::Expr, to: (String, Span), span: Span) -> ast::Stmt {
    statement(SEND, [value, name(to)], span)
}

pub(crate) fn set(field: (String, Span), value: ast::Expr, span: Span) -> ast::Stmt {
    statement(SET, [name(field), value], span)
}

fn name((name, span): (String, Span)) -> ast::Expr {
    ast::Expr::Local { name, span }
}

fn statement(name: &str, args: [ast::Expr; 2], span: Span) -> ast::Stmt {
    ast::Stmt::Expr(ast::Expr::Call {
        name: name.to_string(),
        type_args: Vec::new(),
        args: args.into(),
        span,
    })
}

/// The value that a statement of a handler sends and the role it sends it to.
pub fn sent<N>(stmt: &Stmt<N>) -> Option<(&Expr<N>, usize)> {
    match stmt {
        Stmt::Call(Expr::Call { name, args, .. }) if **name == *SEND => match &args[..] {
            [value, Expr::Int { value: to, .. }] => Some((value, to.as_u64() as usize)),
            _ => None,
        },
        _ => None,
    }
}

/// What the statements of a handler send, and the roles they send it to, in source order.
pub fn sends<N>(stmts: &[Stmt<N>]) -> Vec<(&Expr<N>, usize)> {
    let mut found = Vec::new();
    collect(stmts, &mut found);
    found
}

fn collect<'s, N>(stmts: &'s [Stmt<N>], found: &mut Vec<(&'s Expr<N>, usize)>) {
    for stmt in stmts {
        match stmt {
            Stmt::Block(block) | Stmt::For { body: block, .. } => collect(&block.stmts, found),
            Stmt::If { then, els, .. } => {
                collect(&then.stmts, found);
                if let Some(els) = els {
                    collect(std::slice::from_ref(els), found);
                }
            }
            _ => found.extend(sent(stmt)),
        }
    }
}
