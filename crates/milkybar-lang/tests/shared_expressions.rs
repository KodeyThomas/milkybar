use std::ops::Range;

use milkybar_lang::ast::{BinOp, Expr, Length, Type, TypeArg, UnOp};
use milkybar_lang::lexer::lex as lang_lex;
use milkybar_lang::parser::parse as lang_parse;
use milkybar_lang::{codes, preview};
use milkybar_source::scan::{
    BinOp as ScanBinOp, ExprKind as ScanExprKind, TypeArg as ScanTypeArg, UnOp as ScanUnOp,
};

const LANG_PREFIX: &str = "fn f(a: u64, b: u64) -> u64 { return ";
const LANG_SUFFIX: &str = "; }";
const CORE: &str = include_str!("../../milkybar-core/tests/kept/expressions.txt");

fn lang_expr(src: &str) -> Result<Expr, Vec<milkybar_lang::Diagnostic>> {
    let program = lang_parse(&lang_lex(&format!("{LANG_PREFIX}{src}{LANG_SUFFIX}")).unwrap())?;
    let mut funcs = program.funcs.into_iter();
    let Some(milkybar_lang::ast::Stmt::Return {
        value: Some(expr), ..
    }) = funcs
        .next()
        .expect("expected one function")
        .body
        .stmts
        .into_iter()
        .next()
    else {
        panic!("expected a single return statement");
    };
    Ok(expr)
}

/// What the parser of `milkybar-core` read, with its bytes in `src`, or where each error starts.
fn core_expr(src: &str) -> Result<(&'static str, Range<usize>), Vec<usize>> {
    let mut lines = CORE.lines();
    let kept = lines.find_map(|line| line.strip_prefix(src)?.strip_prefix(" => "));
    let (shown, at) = (kept.and_then(|kept| kept.rsplit_once(" at ")))
        .unwrap_or_else(|| panic!("no kept reading of `{src}`"));
    let offset = |at: &str| at.parse::<usize>().expect("an offset");
    if shown == "error" {
        return Err(at.split(' ').map(offset).collect());
    }
    let (start, end) = at.split_once(':').expect("a span");
    Ok((shown, offset(start)..offset(end)))
}

fn shared_expr(
    src: &str,
) -> Result<milkybar_source::scan::Expr, milkybar_source::scan::ScanDiagnostic> {
    milkybar_source::scan::parse_expression(src)
}

fn lang_show(expr: &Expr) -> String {
    match expr {
        Expr::Int { value, ty, .. } => {
            let suffix = ty.map_or_else(String::new, |int| format!(":{int}"));
            format!("int:10:{value}{suffix}")
        }
        Expr::Bool { value, .. } => format!("bool:{value}"),
        Expr::Bytes { value, .. } => format!("bytes:{value:?}"),
        Expr::Unit { .. } => "unit".to_string(),
        Expr::Local { name, .. } => format!("name:{name}"),
        Expr::Unary { op, operand, .. } => {
            let symbol = match op {
                UnOp::Not => "!",
                UnOp::BitNot => "~",
                UnOp::Neg => "-",
            };
            format!("({symbol} {})", lang_show(operand))
        }
        Expr::Binary { op, lhs, rhs, .. } => {
            format!(
                "({} {} {})",
                lang_binop(*op),
                lang_show(lhs),
                lang_show(rhs)
            )
        }
        Expr::Call {
            name,
            type_args,
            args,
            ..
        } => {
            let type_args = type_args.iter().map(|arg| match arg {
                TypeArg::Type(_, at) => {
                    let start = LANG_PREFIX.len();
                    format!("type:{}..{}", at.start - start, at.end - start)
                }
                TypeArg::Const(e) => lang_show(e),
            });
            shown_call(name, type_args.collect(), args.iter().map(lang_show))
        }
        Expr::Field { base, field, .. } => match base.as_ref() {
            Expr::Local { name, .. } => format!("field:{name}.{field}"),
            _ => format!("field:{}.{}", lang_show(base), field),
        },
        Expr::Index { base, index, .. } => {
            format!("index:{}[{}]", lang_show(base), lang_show(index))
        }
        Expr::Len { target, .. } => format!("call:len({})", lang_show(target)),
        Expr::Cast { value, ty, .. } => format!("cast:{}({})", lang_type(ty), lang_show(value)),
        Expr::StructLit { name, fields, .. } => {
            let fields: Vec<_> = fields
                .iter()
                .map(|(field, value)| format!("{field}: {}", lang_show(value)))
                .collect();
            format!("struct:{name}{{{}}}", fields.join(", "))
        }
        Expr::ArrayLit { elements, .. } => {
            let elements: Vec<_> = elements.iter().map(lang_show).collect();
            format!("array:[{}]", elements.join(", "))
        }
        Expr::ArrayRepeat { element, count, .. } => {
            format!("repeat:[{}; {}]", lang_show(element), lang_length(count))
        }
        Expr::Slice { target, lo, hi, .. } => {
            format!(
                "slice:{}[{}..{}]",
                lang_show(target),
                lang_show(lo),
                lang_show(hi)
            )
        }
        Expr::Declassify { .. } => "declassify".to_string(),
        Expr::Variant { .. } => "variant".to_string(),
        Expr::Match { .. } => "match".to_string(),
    }
}

fn lang_binop(op: BinOp) -> &'static str {
    match op {
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::WrapAdd => "+%",
        BinOp::WrapSub => "-%",
        BinOp::WrapMul => "*%",
        BinOp::Div => "/",
        BinOp::Rem => "%",
        BinOp::Shl => "<<",
        BinOp::Shr => ">>",
        BinOp::BitAnd => "&",
        BinOp::BitOr => "|",
        BinOp::BitXor => "^",
        BinOp::And => "&&",
        BinOp::Or => "||",
        BinOp::Eq => "==",
        BinOp::Ne => "!=",
        BinOp::Lt => "<",
        BinOp::Le => "<=",
        BinOp::Gt => ">",
        BinOp::Ge => ">=",
    }
}

fn lang_length(length: &Length) -> String {
    match length {
        Length::Literal(n) => n.to_string(),
        Length::Expr(e) => lang_show(e),
    }
}

fn lang_type(ty: &Type) -> String {
    match ty {
        Type::U(bits) => bits.name().to_string(),
        Type::Array(elem, count) => format!("[{}; {}]", lang_type(elem), lang_length(count)),
        Type::Named(name) => name.clone(),
        other => format!("{other:?}"),
    }
}

fn core_show(src: &str) -> &'static str {
    let read = core_expr(src).unwrap_or_else(|starts| panic!("{src}: errors at {starts:?}"));
    read.0
}

fn scan_show(expr: &milkybar_source::scan::Expr) -> String {
    match &expr.kind {
        ScanExprKind::Int {
            digits,
            radix,
            suffix,
        } => {
            let suffix = suffix.as_deref().map_or(String::new(), |s| format!(":{s}"));
            format!("int:{radix}:{digits}{suffix}")
        }
        ScanExprKind::Hex { digits } => format!("hex:{digits}"),
        ScanExprKind::Bytes(value) => format!("bytes:{value:?}"),
        ScanExprKind::Str(value) => format!("str:{value:?}"),
        ScanExprKind::Bool(value) => format!("bool:{value}"),
        ScanExprKind::Unit => "unit".to_string(),
        ScanExprKind::Name(name) => format!("name:{name}"),
        ScanExprKind::Unary { op, operand } => {
            let symbol = match op {
                ScanUnOp::Not => "!",
                ScanUnOp::BitNot => "~",
                ScanUnOp::Neg => "-",
            };
            format!("({symbol} {})", scan_show(operand))
        }
        ScanExprKind::Binary { op, left, right } => {
            format!(
                "({} {} {})",
                scan_symbol(*op),
                scan_show(left),
                scan_show(right)
            )
        }
        ScanExprKind::Cast { value, ty } => format!("cast:{ty}({})", scan_show(value)),
        ScanExprKind::Call {
            name,
            type_args,
            args,
        } => {
            let type_args = type_args.iter().map(|arg| match arg {
                ScanTypeArg::Type(at) => format!("type:{}..{}", at.start, at.end),
                ScanTypeArg::Const(e) => scan_show(e),
            });
            shown_call(name, type_args.collect(), args.iter().map(scan_show))
        }
        ScanExprKind::Field { base, field } => match &base.kind {
            ScanExprKind::Name(name) => format!("field:{name}.{field}"),
            _ => format!("field:{}.{}", scan_show(base), field),
        },
        ScanExprKind::Index { base, index } => {
            format!("index:{}[{}]", scan_show(base), scan_show(index))
        }
        ScanExprKind::Slice { base, lo, hi } => {
            let lo = lo.as_deref().map_or_else(String::new, scan_show);
            let hi = hi.as_deref().map_or_else(String::new, scan_show);
            format!("slice:{}[{lo}..{hi}]", scan_show(base))
        }
        ScanExprKind::ArrayLit { elements } => {
            let elements: Vec<_> = elements.iter().map(scan_show).collect();
            format!("array:[{}]", elements.join(", "))
        }
        ScanExprKind::ArrayRepeat { element, count } => {
            format!("repeat:[{}; {}]", scan_show(element), scan_show(count))
        }
        ScanExprKind::StructLit { name, fields } => {
            let fields: Vec<_> = fields
                .iter()
                .map(|(field, value)| format!("{field}: {}", scan_show(value)))
                .collect();
            format!("struct:{name}{{{}}}", fields.join(", "))
        }
        ScanExprKind::Match { .. } => "match".to_string(),
    }
}

fn shown_call(name: &str, type_args: Vec<String>, args: impl Iterator<Item = String>) -> String {
    let type_args = match &type_args[..] {
        [] => String::new(),
        args => format!("::<{}>", args.join(", ")),
    };
    let args: Vec<_> = args.collect();
    format!("call:{name}{type_args}({})", args.join(", "))
}

fn scan_symbol(op: ScanBinOp) -> &'static str {
    op.symbol()
}

#[test]
fn agrees_on_the_shared_subset() {
    for src in [
        "1 + 2 * 3",
        "a * b + c",
        "a - b - c",
        "a == b",
        "a < b + 1",
        "f(1, 2)",
        "len(a)",
        "a[0..2]",
        "-a",
        "(a + b) * c",
        r#"b"\x41""#,
        "42",
        "x",
        "a + -b",
        "a.b",
    ] {
        let shared = scan_show(&shared_expr(src).unwrap_or_else(|d| panic!("{src}: {d:?}")));
        assert_eq!(
            lang_show(&lang_expr(src).unwrap_or_else(|e| panic!("{src}: {e:?}"))),
            shared,
            "{src}"
        );
        assert_eq!(core_show(src), shared, "{src}");
    }
}

#[test]
fn hex_literal_meaning_diverges_but_span_agrees() {
    assert_eq!(scan_show(&shared_expr("0x01").unwrap()), "hex:01");
    assert_eq!(lang_show(&lang_expr("0x01").unwrap()), "int:10:1");
    assert_eq!(core_expr("0x01"), Ok(("bytes:[1]", 0..4)));

    let lang = lang_lex("0x01").unwrap();
    assert_eq!(lang[0].span, milkybar_lang::Span::new(0, 4));

    assert!(core_expr("0x100").is_err());
    assert_eq!(lang_show(&lang_expr("0x100").unwrap()), "int:10:256");
}

#[test]
fn comparison_and_equality_levels_diverge_in_core() {
    let expected = "(== int:10:1 (< int:10:2 int:10:3))";
    assert_eq!(lang_show(&lang_expr("1 == 2 < 3").unwrap()), expected);
    assert_eq!(scan_show(&shared_expr("1 == 2 < 3").unwrap()), expected);
    assert_eq!(
        core_show("1 == 2 < 3"),
        "(< (== int:10:1 int:10:2) int:10:3)"
    );
}

#[test]
fn lang_only_operators_agree_with_shared_and_core_rejects_them() {
    for (src, expected) in [
        ("a && b", "(&& name:a name:b)"),
        ("a | b", "(| name:a name:b)"),
        ("a << 2", "(<< name:a int:10:2)"),
        ("1 +% 2", "(+% int:10:1 int:10:2)"),
        ("x as u64", "cast:u64(name:x)"),
        ("x as u64 < b", "(< cast:u64(name:x) name:b)"),
        ("a % b", "(% name:a name:b)"),
        ("a[0]", "index:name:a[int:10:0]"),
        (
            "f::<3, N + 1>(a) > b",
            "(> call:f::<int:10:3, (+ name:N int:10:1)>(name:a) name:b)",
        ),
        (
            "a::f::<(N - 1) * 2>()",
            "call:a::f::<(* (- name:N int:10:1) int:10:2)>()",
        ),
        (
            "f::<T, [u8; N + 1], a::P<Q<3>, T>>(a) > b",
            "(> call:f::<name:T, type:7..18, type:20..33>(name:a) name:b)",
        ),
        (
            "f::<P<Q<u8>>, (), 2>()",
            "call:f::<type:4..12, type:14..16, int:10:2>()",
        ),
        ("f::<P<[Q<u8>; 2]>>(a)", "call:f::<type:4..17>(name:a)"),
    ] {
        let shared = shared_expr(src).unwrap_or_else(|d| panic!("{src}: {d:?}"));
        assert_eq!(scan_show(&shared), expected, "{src}");
        let lang = lang_expr(src).unwrap_or_else(|e| panic!("{src}: {e:?}"));
        assert_eq!(lang_show(&lang), expected, "{src}");
        assert!(
            core_expr(src).is_err(),
            "{src} should not parse as a protocol expression"
        );
    }
}

#[test]
fn core_only_forms_agree_with_shared_and_lang_rejects_them() {
    for src in ["a ++ b", "a.b(1)"] {
        assert_eq!(
            core_show(src),
            scan_show(&shared_expr(src).unwrap_or_else(|d| panic!("{src}: {d:?}"))),
            "{src}"
        );
        assert!(
            lang_expr(src).is_err(),
            "{src} should not parse as an implementation expression"
        );
    }
}

#[test]
fn decimal_overflow_diverges() {
    assert!(core_expr("18446744073709551616").is_err());
    assert_eq!(
        lang_show(&lang_expr("18446744073709551616").unwrap()),
        "int:10:18446744073709551616"
    );
    assert_eq!(
        scan_show(&shared_expr("18446744073709551616").unwrap()),
        "int:10:18446744073709551616"
    );
}

#[test]
fn first_error_span_agrees_and_recovery_shape_is_preserved() {
    for src in ["1 +", "(1", "a ["] {
        let shared = shared_expr(src).unwrap_err();
        let lang = lang_expr(src).unwrap_err();
        assert!(!lang.is_empty(), "{src}");
        assert_eq!(
            lang[0].span.start - LANG_PREFIX.len(),
            shared.span.start,
            "{src}"
        );
        assert_eq!(core_expr(src), Err(vec![shared.span.start + 1]), "{src}");
    }
}

#[test]
fn a_malformed_expression_is_a_unified_error_where_the_scanner_stops() {
    for src in ["1 +", "(1", "a [", "a.b(1) ++"] {
        let source = format!("{LANG_PREFIX}{src}{LANG_SUFFIX}");
        let errors = preview::check("m.mb", |_| Some(source.clone())).checked;
        let errors = errors.expect_err(src);
        let shared = shared_expr(src).unwrap_err();
        assert_eq!((errors.len(), errors[0].code), (1, codes::SYNTAX), "{src}");
        let at = errors[0].span.start - LANG_PREFIX.len();
        assert_eq!(at, shared.span.start, "{src}");
    }
}
