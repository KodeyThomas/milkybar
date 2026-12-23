use milkybar_source::scan::{BinOp, Expr, ExprKind, UnOp, parse_expression};

const COMPARISON: u8 = 0;
const SUM: u8 = 1;
const PRODUCT: u8 = 2;
const PREFIX: u8 = 3;
const POSTFIX: u8 = 4;

fn grouped((level, text): (u8, String), needs: bool) -> (u8, String) {
    if needs {
        (POSTFIX, format!("({text})"))
    } else {
        (level, text)
    }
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

fn hex(digits: &str) -> Option<String> {
    let byte = |at| u8::from_str_radix(digits.get(at..at + 2)?, 16).ok();
    let value: Option<Vec<u8>> = (0..digits.len()).step_by(2).map(byte).collect();
    Some(bytes(&value?))
}

fn listed(items: &[Expr]) -> Option<String> {
    let items: Option<Vec<_>> = items.iter().map(|e| Some(shown(e)?.1)).collect();
    Some(items?.join(", "))
}

/// The text of an expression that a protocol can hold, with how tightly it binds.
fn shown(e: &Expr) -> Option<(u8, String)> {
    Some(match &e.kind {
        ExprKind::Int { digits, .. } => (POSTFIX, digits.clone()),
        ExprKind::Hex { digits } => (POSTFIX, hex(digits)?),
        ExprKind::Bytes(value) => (POSTFIX, bytes(value)),
        ExprKind::Str(value) => {
            let escaped = value.replace('\\', r"\\").replace('"', "\\\"");
            (POSTFIX, format!("\"{escaped}\""))
        }
        ExprKind::Bool(value) => (POSTFIX, value.to_string()),
        ExprKind::Name(name) => (POSTFIX, name.clone()),
        ExprKind::Field { base, field } => (POSTFIX, format!("{}.{field}", shown(base)?.1)),
        ExprKind::Slice {
            base,
            lo: Some(lo),
            hi: Some(hi),
        } => {
            let base = shown(base)?;
            let needs = base.0 < POSTFIX;
            let (lo, hi) = (shown(lo)?.1, shown(hi)?.1);
            (POSTFIX, format!("{}[{lo}..{hi}]", grouped(base, needs).1))
        }
        ExprKind::Call {
            name,
            type_args,
            args,
        } if type_args.is_empty() => (POSTFIX, format!("{name}({})", listed(args)?)),
        ExprKind::Unary {
            op: UnOp::Neg,
            operand,
        } => {
            let operand = shown(operand)?;
            let needs = operand.0 < PREFIX;
            (PREFIX, format!("-{}", grouped(operand, needs).1))
        }
        ExprKind::Binary { op, left, right } => {
            let own = match op {
                BinOp::Mul => PRODUCT,
                BinOp::Add | BinOp::Sub | BinOp::Concat => SUM,
                BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => COMPARISON,
                _ => return None,
            };
            let (left, right) = (shown(left)?, shown(right)?);
            let first = left.0 < own || (own == COMPARISON && left.0 == own);
            let second = right.0 <= own;
            let (left, right) = (grouped(left, first).1, grouped(right, second).1);
            (own, format!("{left} {} {right}", op.symbol()))
        }
        _ => return None,
    })
}

/// An expression without the parentheses that it does not need, and any other text word by word.
pub fn plain(text: &str) -> String {
    let parsed = parse_expression(text).ok();
    (parsed.as_ref().and_then(shown)).map_or_else(
        || text.split_whitespace().collect::<Vec<_>>().join(" "),
        |(_, text)| text,
    )
}
