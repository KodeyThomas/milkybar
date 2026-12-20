//! `Bytes<N>` (WS20 part b, M1): literals, `++`, constant slices and widths in the lexer,
//! parser, analyzer and runtime, and the attack engine's refusal (UNKNOWN) until `bytes/1`.

use milkybar_core::analyzer::analyze;
use milkybar_core::ast::{BinaryOp, ExprKind, LocalStmt, StepItem};
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::lexer::lex;
use milkybar_core::parser::parse_str;
use milkybar_core::runtime::{OsRng, RunOptions, run};
use milkybar_core::span::{Diagnostic, Severity};
use milkybar_core::term::Value;
use milkybar_core::token::TokenKind;

/// A one-role protocol whose step block is `body`.
fn proto(body: &str) -> String {
    format!(
        "protocol P {{ group G = Ristretto255; role A {{ secret s = random(Bytes); }} role B {{}} \
         step go {{ A {{ {body} }} }} }}"
    )
}

fn errors(src: &str) -> Vec<Diagnostic> {
    match parse_str(src) {
        Ok(p) => analyze(&p)
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .collect(),
        Err(d) => d,
    }
}

fn codes(src: &str) -> Vec<&'static str> {
    errors(src).iter().map(|d| d.code.unwrap_or("-")).collect()
}

#[test]
fn lexes_byte_literals_and_operators() {
    let kinds: Vec<TokenKind> = lex(r#"b"a\x00\"" 0x00ff [ ] < > ++ +"#)
        .unwrap()
        .into_iter()
        .map(|t| t.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            TokenKind::Bytes(vec![b'a', 0, b'"']),
            TokenKind::Bytes(vec![0, 0xff]),
            TokenKind::LBracket,
            TokenKind::RBracket,
            TokenKind::Lt,
            TokenKind::Gt,
            TokenKind::PlusPlus,
            TokenKind::Plus,
            TokenKind::Eof,
        ]
    );
    for bad in [
        r#"b"""#,
        "0x",
        "0xabc",
        "0xzz",
        r#"b"\q""#,
        r#"b"\x0g""#,
        r#"b"\x+1""#,
    ] {
        let d = lex(bad).unwrap_err();
        assert_eq!(d[0].code, Some("M0220"), "{bad}");
    }
}

#[test]
fn parses_widths_slices_and_concat() {
    let p = parse_str(&proto(
        "let n: Bytes<16> = random(Bytes<16>); let k: Bytes<32> = s; let c = n ++ n[0..8] ++ 0x01;",
    ))
    .unwrap();
    let StepItem::RoleBlock(rb) = &p.steps[0].items[0] else {
        panic!("a role block");
    };
    let binding = |i: usize| match &rb.stmts[i] {
        LocalStmt::Binding(b) => b,
        LocalStmt::Assert(_) => panic!("a binding"),
    };
    assert_eq!(binding(0).ty.as_ref().unwrap().name, "Bytes<16>");
    assert!(matches!(&binding(0).value.kind, ExprKind::Call { args, .. }
        if matches!(&args[0].kind, ExprKind::Ident(t) if t == "Bytes<16>")));
    // `Bytes<32>` is `Bytes`, its permanent alias.
    assert_eq!(binding(1).ty.as_ref().unwrap().name, "Bytes");
    // `++` is left-associative at the additive level; a slice binds tighter.
    let ExprKind::Binary {
        op: BinaryOp::Concat,
        left,
        right,
    } = &binding(2).value.kind
    else {
        panic!("a concatenation");
    };
    assert!(matches!(right.kind, ExprKind::Bytes(ref b) if b == &[1]));
    assert!(
        matches!(&left.kind, ExprKind::Binary { op: BinaryOp::Concat, right, .. }
        if matches!(right.kind, ExprKind::Slice { start: 0, end: 8, .. }))
    );
}

#[test]
fn widths_are_distinct_types() {
    assert!(
        errors(&proto(
            "let n = random(Bytes<16>); let m: Bytes<48> = n ++ s; let ok = m[16..48] == s;"
        ))
        .is_empty()
    );
    let cases = [
        ("let n = random(Bytes<16>); let t = n == s;", "M0222"),
        ("let n: Bytes<16> = s;", "M0222"),
        ("let n = s ++ 3;", "M0222"),
        ("let n = s[0..33];", "M0223"),
        ("let n = s[4..4];", "M0223"),
        ("let n = random(Bytes<0>);", "M0221"),
        ("let n: Bytes<65537> = s;", "M0221"),
        ("let n = random(Bytes<65>);", "M0224"),
        ("let n = random(Bytes<1>); let w = n ++ n;", "-"),
    ];
    for (body, code) in cases {
        let got = codes(&proto(body));
        match code {
            "-" => assert!(got.is_empty(), "{body}: {got:?}"),
            _ => assert_eq!(got, [code], "{body}"),
        }
    }
    // 65536 bytes is the widest string: eleven doublings of 32.
    let doublings: String = (1..=11)
        .map(|i| format!("let w{i} = w{} ++ w{};", i - 1, i - 1))
        .collect();
    let wide = format!("let w0 = s; {doublings} let full: Bytes<65536> = w11;");
    assert!(
        errors(&proto(&wide)).is_empty(),
        "{:?}",
        errors(&proto(&wide))
    );
    assert_eq!(
        codes(&proto(&format!("{wide} let x = w11 ++ 0x00;"))),
        ["M0222"]
    );
}

#[test]
fn a_slice_of_a_secret_is_secret() {
    let src = "protocol P { group G = Ristretto255; role A { secret s = random(Bytes); } role B {} \
               step go { A { let h = s[0..16]; } A -> B: h; } }";
    let errs = errors(src);
    assert!(
        errs.iter().any(|d| d.message.contains("cannot be sent")),
        "{errs:?}"
    );
}

#[test]
fn runtime_concatenates_and_slices() {
    let src = "protocol P { group G = Ristretto255; role A { let x = random(Bytes<4>); } role B {} \
               step go { A { let y = b\"ab\" ++ x ++ 0xff; let z = y[2..6]; } A -> B: y; } \
               verify B { assert y[0..2] == b\"ab\"; assert y[6..7] == 0xff; } }";
    let p = parse_str(src).unwrap();
    assert!(errors(src).is_empty(), "{:?}", errors(src));
    let report = run(&p, &RunOptions::default(), &mut OsRng).unwrap();
    assert!(report.all_passed());
    let a = &report.roles["A"];
    let (Value::Bytes(x), Value::Bytes(y), Value::Bytes(z)) = (&a["x"], &a["y"], &a["z"]) else {
        panic!("byte strings");
    };
    assert_eq!((x.len(), y.len()), (4, 7));
    assert_eq!(y, &[b"ab".as_slice(), x, &[0xff]].concat());
    assert_eq!(z, x);
    assert_eq!(a["y"].ty(), "Bytes<7>");
}

#[test]
fn attack_is_unknown_until_the_bytes_theory() {
    let src = "protocol P { group G = Ristretto255; role A { secret s = random(Bytes<16>); } \
               role B {} step go { A { let h = hash(\"h\", s); } A -> B: h; } goal secrecy A.s; }";
    let report = attack(
        &parse_str(src).unwrap(),
        &AttackOptions::default(),
        &mut OsRng,
    )
    .unwrap();
    assert!(matches!(&report.results[0].verdict,
        Verdict::Unknown(why) if why.contains("bytes/1")));
}
