use milkybar_core::ast::{Expr, ExprKind, UnaryOp};
use milkybar_core::lexer::lex;
use milkybar_core::parser::parse_raw;
use milkybar_core::span::Diagnostic;

const KEPT: &str = include_str!("kept/expressions.txt");
const PREFIX: &str = "protocol P { fn f(a: Scalar) -> Scalar { ";
const SUFFIX: &str = " } }";

fn read(src: &str) -> Result<Expr, Vec<Diagnostic>> {
    let tokens = lex(&format!("{PREFIX}{src}{SUFFIX}"))?;
    let protocol = parse_raw(&tokens).map_err(|error| vec![error])?;
    Ok(protocol.fns[0].body.clone())
}

/// The form in which `shared_expressions.rs` of `milkybar-lang` compares expressions.
fn show(expr: &Expr) -> String {
    match &expr.kind {
        ExprKind::Ident(name) => format!("name:{name}"),
        ExprKind::Qualified { role, var } => format!("field:{}.{}", role.name, var.name),
        ExprKind::Int(value) => format!("int:10:{value}"),
        ExprKind::String(value) => format!("str:{value:?}"),
        ExprKind::Bytes(value) => format!("bytes:{value:?}"),
        ExprKind::Bool(value) => format!("bool:{value}"),
        ExprKind::Slice { expr, start, end } => {
            format!("slice:{}[int:10:{start}..int:10:{end}]", show(expr))
        }
        ExprKind::Unary { op, expr } => {
            let symbol = match op {
                UnaryOp::Neg => "-",
            };
            format!("({symbol} {})", show(expr))
        }
        ExprKind::Binary { op, left, right } => {
            format!("({} {} {})", op.symbol(), show(left), show(right))
        }
        ExprKind::Call { callee, args } => {
            let args: Vec<_> = args.iter().map(show).collect();
            format!("call:{}({})", callee.name, args.join(", "))
        }
    }
}

#[test]
fn every_kept_expression_is_the_one_of_the_legacy_parser() {
    let at = |offset: usize| offset - PREFIX.len();
    for line in KEPT.lines() {
        let (src, kept) = line.split_once(" => ").expect("a reading");
        let live = match read(src) {
            Ok(expr) => {
                let (start, end) = (at(expr.span.start), at(expr.span.end));
                format!("{} at {start}:{end}", show(&expr))
            }
            Err(errors) => {
                let starts = errors.iter().map(|e| at(e.span.start).to_string());
                format!("error at {}", starts.collect::<Vec<_>>().join(" "))
            }
        };
        assert_eq!(kept, live, "{src}");
    }
}
