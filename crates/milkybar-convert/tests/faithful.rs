use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use milkybar_convert::{convert, expression, print};
use milkybar_core::ast::{
    BinaryOp, Expr, ExprKind, GoalKind, Ident, LocalStmt, Protocol, RoleItem, StepItem, UnaryOp,
};
use milkybar_core::expand::expand;
use milkybar_core::span::{Diagnostic, Span};
use milkybar_core::token::{Token, TokenKind};
use milkybar_core::{analyzer, lexer, parser};
use milkybar_source::scan;

const LEGACY_ROOTS: usize = 177;

const MORE: [(&str, &str); 2] = [
    ("every construct", include_str!("every_construct.mb")),
    (
        "an unknown G",
        "protocol P { role A { let X = 2 * G; let y: Scalar = 1; } }",
    ),
];

fn read(source: &str) -> Option<Protocol> {
    let tokens = lexer::lex(source).ok()?;
    parser::parse_raw(&tokens).ok()
}

fn files(dir: PathBuf) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut pending = vec![dir.clone()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(next).into_iter().flatten() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "mb") {
                let relative = path.strip_prefix(&dir).unwrap().display().to_string();
                found.push((relative, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    found
}

fn roots() -> Vec<(String, String, Protocol)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut sources: BTreeMap<_, _> = files(root.join("examples")).into_iter().collect();
    sources.extend(files(root.join("crates/milkybar-cli/tests/conversion")));
    let mut found = Vec::new();
    for (path, source) in sources {
        match read(&source) {
            Some(protocol) => found.push((path, source, protocol)),
            None => assert!(
                path.starts_with("lang/") || path.starts_with("unified/"),
                "{path} is not a legacy root, and its old text is not kept"
            ),
        }
    }
    assert_eq!(found.len(), LEGACY_ROOTS);
    for (name, source) in MORE {
        found.push((name.into(), source.into(), read(source).unwrap()));
    }
    found
}

fn closing(tokens: &[Token], open: usize) -> usize {
    let mut depth = 0;
    for (at, token) in tokens.iter().enumerate().skip(open) {
        match token.kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace if depth == 1 => return at,
            TokenKind::RBrace => depth -= 1,
            _ => {}
        }
    }
    panic!("no closing brace");
}

fn is(token: &Token, text: &str) -> bool {
    matches!(&token.kind, TokenKind::Ident(name) if name == text)
}

fn reread(printed: &str) -> Protocol {
    let mut tokens = lexer::lex(printed).unwrap();
    for token in &mut tokens {
        if is(token, "bool") {
            token.kind = TokenKind::Ident("Bool".into());
        }
    }
    while let Some(at) = (tokens.windows(4)).position(|w| {
        let width = [&w[1].kind, &w[2].kind, &w[3].kind];
        is(&w[0], "Bytes") && width == [&TokenKind::Lt, &TokenKind::Int(32), &TokenKind::Gt]
    }) {
        tokens.drain(at + 1..at + 4);
    }
    let mut helpers = Vec::new();
    while tokens[0].kind == TokenKind::Fn {
        let open = tokens.iter().position(|t| t.kind == TokenKind::LBrace);
        let mut helper: Vec<Token> = tokens.drain(..=closing(&tokens, open.unwrap())).collect();
        let result = helper.iter().position(|t| is(t, "return")).unwrap();
        helper.remove(result);
        assert_eq!(helper.remove(helper.len() - 2).kind, TokenKind::Semi);
        helpers.extend(helper);
    }
    assert_eq!(tokens[2].kind, TokenKind::LBrace);
    tokens.splice(3..3, helpers);
    parser::parse_raw(&tokens).unwrap_or_else(|d| panic!("{}: {printed}", d.message))
}

fn without_spans(protocol: &Protocol) -> String {
    let text = format!("{protocol:#?}");
    let mut kept = String::new();
    let mut lines = text.lines();
    let mut spans = 0;
    while let Some(line) = lines.next() {
        if line.ends_with("Span {") {
            spans += 1;
            for end in ["start: ", "end: "] {
                assert!(lines.next().unwrap().trim_start().starts_with(end));
            }
            assert!(lines.next().unwrap().trim_start().starts_with('}'));
        } else {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    assert!(spans > 0);
    kept
}

fn is_number(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Int(_) => true,
        ExprKind::Unary { expr, .. } => is_number(expr),
        ExprKind::Binary {
            op: BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul,
            left,
            right,
        } => is_number(left) && is_number(right),
        _ => false,
    }
}

fn annotate(ty: &mut Option<Ident>, value: &Expr) {
    if ty.is_none() && is_number(value) {
        *ty = Some(Ident {
            name: "Scalar".into(),
            span: Span::new(0, 0),
        });
    }
}

fn with_allowed_differences(mut original: Protocol, converted: &Protocol) -> Protocol {
    let adds_group = original.groups.is_empty()
        && original.group_spec.is_none()
        && !(converted.groups.is_empty() && converted.group_spec.is_none());
    if adds_group {
        assert!(!original.groupless());
        original.groups.clone_from(&converted.groups);
        original.group_spec.clone_from(&converted.group_spec);
    }
    for f in &mut original.fns {
        for l in &mut f.lets {
            annotate(&mut l.ty, &l.value);
        }
    }
    for item in original.roles.iter_mut().flat_map(|r| &mut r.items) {
        if let RoleItem::Binding(b) = item {
            annotate(&mut b.ty, &b.value);
        }
    }
    for step in &mut original.steps {
        let items = std::mem::take(&mut step.items);
        for mut item in items {
            match &mut item {
                StepItem::Send(send) => {
                    for var in std::mem::take(&mut send.vars) {
                        let mut single = send.clone();
                        single.vars.push(var);
                        step.items.push(StepItem::Send(single));
                    }
                    continue;
                }
                StepItem::RoleBlock(block) => {
                    for stmt in &mut block.stmts {
                        if let LocalStmt::Binding(b) = stmt {
                            annotate(&mut b.ty, &b.value);
                        }
                    }
                }
            }
            step.items.push(item);
        }
    }
    original
}

fn findings(protocol: Protocol) -> Vec<(&'static str, bool, String)> {
    let found: Vec<Diagnostic> = match expand(protocol) {
        Ok(expanded) => analyzer::analyze(&expanded),
        Err(errors) => errors,
    };
    (found.into_iter())
        .map(|d| {
            let error = d.severity == milkybar_core::span::Severity::Error;
            (d.code, error, d.message)
        })
        .collect()
}

#[test]
fn a_converted_root_reads_back_as_the_same_protocol() {
    let mut grouped = 0;
    for (path, source, original) in roots() {
        let printed = convert(&source).unwrap_or_else(|e| panic!("{path}: {e:?}"));
        let converted = reread(&printed);
        grouped += usize::from(original.group_span().is_none() && converted.group_span().is_some());
        let expected = with_allowed_differences(original.clone(), &converted);
        assert_eq!(
            without_spans(&converted),
            without_spans(&expected),
            "{path}: {printed}"
        );
        assert_eq!(
            without_spans(&reread(&print(&original).unwrap())),
            without_spans(&converted),
            "{path}"
        );
        let profile = |p: &Protocol| p.group_profile().map_err(|d| d.code);
        assert_eq!(profile(&converted), profile(&original), "{path}");
        assert_eq!(findings(converted), findings(original), "{path}");
    }
    assert!(grouped > 0);
}

#[test]
fn a_converted_root_keeps_every_comment() {
    let comments = |text: &str| {
        let mut lines: Vec<String> = (text.lines())
            .filter_map(|l| Some(l[l.find("//")?..].trim_end().to_string()))
            .collect();
        lines.sort();
        lines
    };
    for (path, source, original) in roots() {
        assert_eq!(
            comments(&convert(&source).unwrap()),
            comments(&source),
            "{path}"
        );
        assert!(comments(&print(&original).unwrap()).is_empty(), "{path}");
    }
}

fn expressions(protocol: &Protocol) -> Vec<&Expr> {
    let mut found = Vec::new();
    for f in &protocol.fns {
        found.extend(f.lets.iter().map(|l| &l.value));
        found.push(&f.body);
    }
    for item in protocol.roles.iter().flat_map(|r| &r.items) {
        if let RoleItem::Binding(b) = item {
            found.push(&b.value);
        }
    }
    for item in protocol.steps.iter().flat_map(|s| &s.items) {
        if let StepItem::RoleBlock(block) = item {
            found.extend(block.stmts.iter().map(|stmt| match stmt {
                LocalStmt::Binding(b) => &b.value,
                LocalStmt::Assert(a) => &a.expr,
                LocalStmt::Set(s) => &s.value,
            }));
        }
    }
    let asserts = protocol.verifies.iter().flat_map(|v| &v.asserts);
    found.extend(asserts.map(|a| &a.expr));
    for goal in &protocol.goals {
        if let GoalKind::Never { expr } = &goal.kind {
            found.push(expr);
        }
    }
    found
}

fn same_operator(legacy: BinaryOp, unified: scan::BinOp) -> bool {
    let expected = match legacy {
        BinaryOp::Add => scan::BinOp::Add,
        BinaryOp::Sub => scan::BinOp::Sub,
        BinaryOp::Mul => scan::BinOp::Mul,
        BinaryOp::Concat => scan::BinOp::Concat,
        BinaryOp::Eq => scan::BinOp::Eq,
        BinaryOp::Neq => scan::BinOp::Ne,
        BinaryOp::Lt => scan::BinOp::Lt,
        BinaryOp::Le => scan::BinOp::Le,
        BinaryOp::Gt => scan::BinOp::Gt,
        BinaryOp::Ge => scan::BinOp::Ge,
    };
    unified == expected
}

fn same(legacy: &Expr, unified: &scan::Expr) -> bool {
    use scan::ExprKind as Unified;
    let number = |e: &Option<Box<scan::Expr>>, wanted: u64| {
        matches!(e.as_deref(), Some(scan::Expr { kind: Unified::Int { digits, radix: 10, suffix: None }, .. })
            if *digits == wanted.to_string())
    };
    match (&legacy.kind, &unified.kind) {
        (ExprKind::Ident(a), Unified::Name(b)) => a == b,
        (ExprKind::Qualified { role, var }, Unified::Field { base, field }) => {
            matches!(&base.kind, Unified::Name(name) if *name == role.name) && var.name == *field
        }
        (
            ExprKind::Int(a),
            Unified::Int {
                digits,
                radix: 10,
                suffix: None,
            },
        ) => a.to_string() == *digits,
        (ExprKind::String(a), Unified::Str(b)) => a == b,
        (ExprKind::Bytes(a), Unified::Bytes(b)) => a == b,
        (ExprKind::Bool(a), Unified::Bool(b)) => a == b,
        (ExprKind::Slice { expr, start, end }, Unified::Slice { base, lo, hi }) => {
            same(expr, base) && number(lo, *start) && number(hi, *end)
        }
        (
            ExprKind::Unary {
                op: UnaryOp::Neg,
                expr,
            },
            Unified::Unary {
                op: scan::UnOp::Neg,
                operand,
            },
        ) => same(expr, operand),
        (
            ExprKind::Binary { op, left, right },
            Unified::Binary {
                op: unified_op,
                left: l,
                right: r,
            },
        ) => same_operator(*op, *unified_op) && same(left, l) && same(right, r),
        (
            ExprKind::Call { callee, args },
            Unified::Call {
                name,
                const_args,
                args: found,
            },
        ) => {
            callee.name == *name
                && const_args.is_empty()
                && args.len() == found.len()
                && args.iter().zip(found).all(|(a, b)| same(a, b))
        }
        _ => false,
    }
}

fn drawn(e: &Expr) -> Option<&str> {
    let ExprKind::Call { callee, args } = &e.kind else {
        return None;
    };
    match &args[..] {
        [
            Expr {
                kind: ExprKind::Ident(ty),
                ..
            },
        ] if callee.name == "random" => Some(ty),
        _ => None,
    }
}

fn reads_the_same(e: &Expr) -> bool {
    let printed = expression(e).unwrap();
    if let Some(ty) = drawn(e) {
        let written = if ty == "Bytes" { "Bytes<32>" } else { ty };
        return printed == format!("random({written})");
    }
    let read = scan::parse_expression(&printed);
    same(
        e,
        &read.unwrap_or_else(|d| panic!("{printed}: {}", d.message)),
    )
}

#[test]
fn the_unified_expression_parser_reads_back_every_expression() {
    let mut count = 0;
    for (path, _, original) in roots() {
        for e in expressions(&original) {
            count += 1;
            assert!(reads_the_same(e), "{path}: {}", expression(e).unwrap());
        }
    }
    assert!(count > 1000, "{count}");
}

fn leaf(kind: ExprKind) -> Expr {
    Expr {
        kind,
        span: Span::new(0, 0),
    }
}

fn combinations(depth: usize) -> Vec<Expr> {
    let name = |text: &str| leaf(ExprKind::Ident(text.into()));
    if depth == 0 {
        return vec![name("a"), leaf(ExprKind::Int(7))];
    }
    let smaller = combinations(depth - 1);
    let mut found = smaller.clone();
    for operand in &smaller {
        found.push(leaf(ExprKind::Unary {
            op: UnaryOp::Neg,
            expr: Box::new(operand.clone()),
        }));
        found.push(leaf(ExprKind::Slice {
            expr: Box::new(operand.clone()),
            start: 0,
            end: 2,
        }));
        for op in [
            BinaryOp::Add,
            BinaryOp::Sub,
            BinaryOp::Mul,
            BinaryOp::Concat,
            BinaryOp::Eq,
            BinaryOp::Lt,
        ] {
            for (left, right) in [(operand.clone(), name("b")), (name("b"), operand.clone())] {
                found.push(leaf(ExprKind::Binary {
                    op,
                    left: Box::new(left),
                    right: Box::new(right),
                }));
            }
        }
    }
    found
}

#[test]
fn nested_operators_keep_their_structure_in_both_grammars() {
    let mut count = 0;
    for e in combinations(3) {
        let Ok(printed) = expression(&e) else {
            continue;
        };
        count += 1;
        assert!(reads_the_same(&e), "{printed}: {e:?}");
        let source = format!("protocol P {{ role A {{ let x = {printed}; }} }}");
        let protocol = read(&source).unwrap_or_else(|| panic!("{printed}"));
        let RoleItem::Binding(b) = &protocol.roles[0].items[0] else {
            panic!("{printed}")
        };
        assert_eq!(expression(&b.value).unwrap(), printed);
        let read = scan::parse_expression(&printed).unwrap();
        assert!(same(&b.value, &read), "{printed}");
    }
    assert!(count > 1000, "{count}");
}
