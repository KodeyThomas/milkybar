use crate::ast;
use crate::ir::{Expr, Stmt};
use crate::preview::Members;
use crate::span::Span;

/// The binding of a handler that holds what `now()` reads.
pub const NOW: &str = "$now";
pub(crate) const SEND: &str = "$send";
pub(crate) const SEND_TO_EVERY: &str = "$send_to_every";

pub(crate) fn is_send(name: &str) -> bool {
    [SEND, SEND_TO_EVERY].contains(&name)
}

pub(crate) fn send(
    value: ast::Expr,
    (name, at): (String, Span),
    members: Members<ast::Expr>,
    span: Span,
) -> ast::Stmt {
    let function = match members {
        Members::Every => SEND_TO_EVERY,
        Members::Only | Members::One(_) => SEND,
    };
    let mut args = vec![value, ast::Expr::Local { name, span: at }];
    if let Members::One(index) = members {
        args.push(index);
    }
    ast::Stmt::Expr(ast::Expr::Call {
        name: function.to_string(),
        type_args: Vec::new(),
        args,
        span,
    })
}

/// What a statement of a handler sends, the role it sends it to and the members of that role.
#[derive(Debug)]
pub struct Sent<'s, N = u64> {
    pub value: &'s Expr<N>,
    pub role: usize,
    pub members: Members<&'s Expr<N>>,
}

pub fn sent<N>(stmt: &Stmt<N>) -> Option<Sent<'_, N>> {
    let Stmt::Call(Expr::Call { name, args, .. }) = stmt else {
        return None;
    };
    let [value, Expr::Int { value: role, .. }, index @ ..] = &args[..] else {
        return None;
    };
    let members = match (&**name, index) {
        (SEND_TO_EVERY, []) => Members::Every,
        (SEND, []) => Members::Only,
        (SEND, [index]) => Members::One(index),
        _ => return None,
    };
    Some(Sent {
        value,
        role: role.as_u64() as usize,
        members,
    })
}

/// What the statements of a handler send, in source order.
pub fn sends<N>(stmts: &[Stmt<N>]) -> Vec<Sent<'_, N>> {
    let mut found = Vec::new();
    collect(stmts, &mut found);
    found
}

fn collect<'s, N>(stmts: &'s [Stmt<N>], found: &mut Vec<Sent<'s, N>>) {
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
