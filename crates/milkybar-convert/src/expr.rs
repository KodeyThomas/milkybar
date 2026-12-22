use milkybar_core::ast::{BinaryOp, Expr, ExprKind, Ident, UnaryOp};
use milkybar_core::span::Span;

use crate::{Res, name, refuse, ty};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Comparison,
    Sum,
    Product,
    Prefix,
    Postfix,
}

fn binary_level(op: BinaryOp) -> Level {
    match op {
        BinaryOp::Mul => Level::Product,
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Concat => Level::Sum,
        BinaryOp::Eq
        | BinaryOp::Neq
        | BinaryOp::Lt
        | BinaryOp::Le
        | BinaryOp::Gt
        | BinaryOp::Ge => Level::Comparison,
    }
}

fn level(e: &Expr) -> Level {
    match &e.kind {
        ExprKind::Binary { op, .. } => binary_level(*op),
        ExprKind::Unary { .. } => Level::Prefix,
        ExprKind::Ident(_)
        | ExprKind::Qualified { .. }
        | ExprKind::Int(_)
        | ExprKind::String(_)
        | ExprKind::Bytes(_)
        | ExprKind::Bool(_)
        | ExprKind::Slice { .. }
        | ExprKind::Call { .. } => Level::Postfix,
    }
}

pub fn is_bare(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Int(_) => true,
        ExprKind::Unary { expr, .. } => is_bare(expr),
        ExprKind::Binary { op, left, right } => {
            binary_level(*op) != Level::Comparison && is_bare(left) && is_bare(right)
        }
        ExprKind::Ident(_)
        | ExprKind::Qualified { .. }
        | ExprKind::String(_)
        | ExprKind::Bytes(_)
        | ExprKind::Bool(_)
        | ExprKind::Slice { .. }
        | ExprKind::Call { .. } => false,
    }
}

fn operand(e: &Expr, parenthesised: bool) -> Res<String> {
    let text = expression(e)?;
    Ok(if parenthesised {
        format!("({text})")
    } else {
        text
    })
}

fn string(value: &str, span: Span) -> Res<String> {
    if value.chars().any(char::is_control) {
        return refuse("a string with a control character", span);
    }
    let escaped = value.replace('\\', r"\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

fn bytes(value: &[u8]) -> String {
    let plain = |b: &u8| matches!(b, b' '..=b'~') && !matches!(b, b'"' | b'\\');
    let text: String = if value.iter().all(plain) {
        value.iter().copied().map(char::from).collect()
    } else {
        value.iter().map(|b| format!("\\x{b:02x}")).collect()
    };
    format!("b\"{text}\"")
}

fn call(callee: &Ident, args: &[Expr]) -> Res<String> {
    if callee.name == "random"
        && let [arg] = args
        && let ExprKind::Ident(drawn) = &arg.kind
    {
        return Ok(format!("random({})", ty(drawn, arg.span)?));
    }
    let args: Vec<String> = args.iter().map(expression).collect::<Res<_>>()?;
    Ok(format!("{}({})", name(callee)?, args.join(", ")))
}

/// The unified text of a legacy expression.
pub fn expression(e: &Expr) -> Res<String> {
    Ok(match &e.kind {
        ExprKind::Ident(text) => {
            if text.contains('<') {
                return refuse("a type used as a value", e.span);
            }
            crate::word(text, e.span)?.into()
        }
        ExprKind::Qualified { role, var } => format!("{}.{}", name(role)?, name(var)?),
        ExprKind::Int(value) => value.to_string(),
        ExprKind::String(value) => string(value, e.span)?,
        ExprKind::Bytes(value) => bytes(value),
        ExprKind::Bool(value) => value.to_string(),
        ExprKind::Slice { expr, start, end } => {
            let base = operand(expr, level(expr) < Level::Postfix)?;
            format!("{base}[{start}..{end}]")
        }
        ExprKind::Unary {
            op: UnaryOp::Neg,
            expr,
        } => format!("-{}", operand(expr, level(expr) < Level::Prefix)?),
        ExprKind::Binary { op, left, right } => {
            let own = binary_level(*op);
            let compares = own == Level::Comparison;
            if compares && is_bare(left) && is_bare(right) {
                return refuse("a comparison between integer literals", e.span);
            }
            let first = level(left) < own || (compares && level(left) == own);
            let second = level(right) <= own;
            let (left, right) = (operand(left, first)?, operand(right, second)?);
            format!("{left} {} {right}", op.symbol())
        }
        ExprKind::Call { callee, args } => call(callee, args)?,
    })
}
