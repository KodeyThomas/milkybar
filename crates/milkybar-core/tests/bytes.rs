//! `Bytes<N>` (WS20 part b, M1 and M2): literals, `++`, constant slices and widths in the
//! lexer, parser, analyzer and runtime; slot widths on delivery; and the attack engine's
//! `bytes/1` theory, with the cases it leaves UNKNOWN.

use milkybar_core::analyzer::{Ty, analyze, wire_types};
use milkybar_core::ast::{BinaryOp, ExprKind, LocalStmt, StepItem};
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::lexer::lex;
use milkybar_core::parser::parse_str;
use milkybar_core::runtime::{OsRng, Replay, RunOptions, replay, run};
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

fn verdicts(src: &str) -> Vec<Verdict> {
    let report = attack(
        &parse_str(src).unwrap(),
        &AttackOptions::default(),
        &mut OsRng,
    )
    .unwrap();
    report.results.into_iter().map(|r| r.verdict).collect()
}

#[test]
fn attack_decides_secrecy_over_byte_ranges() {
    // Half of a 16-byte secret is revealed: the other half and the whole stay
    // secret, the revealed half does not.
    let src = "protocol P { role A { secret s = random(Bytes<16>); } role B {} \
               step go { A { secret lo = s[0..8]; secret hi = s[8..16]; let h = hash(\"h\", s); } \
               reveal A -> B: lo, h; } goal secrecy A.s; goal secrecy A.hi; goal secrecy A.lo; }";
    let v = verdicts(src);
    assert!(matches!(&v[0], Verdict::Holds(_)), "{:?}", v[0]);
    assert!(matches!(&v[1], Verdict::Holds(_)), "{:?}", v[1]);
    assert!(matches!(&v[2], Verdict::Attack { .. }), "{:?}", v[2]);
}

#[test]
fn byte_strings_and_primitives_are_not_analysed_together() {
    let src = "protocol P { mac M = hmac_sha256; role A { secret k = random(Bytes); } role B {} \
               step go { A { let t = M.mac(k, b\"x\" ++ 0x01); } A -> B: t; } goal secrecy A.k; }";
    assert!(matches!(&verdicts(src)[0],
        Verdict::Unknown(why) if why.starts_with("not analysed") && why.contains("primitive")));
}

#[test]
fn a_receiver_that_builds_byte_strings_keeps_secrecy_unknown() {
    // B slices what it receives; a delivery built from known parts could
    // line bytes up differently, and the menu does not build one.
    let sliced = "protocol P { role A { secret s = random(Bytes); } role B {} \
                  step go { A { let n = random(Bytes<16>); let m = n ++ n; } A -> B: m; \
                  B { let k = hash(\"k\", m[0..16]); } } goal secrecy A.s; }";
    // B reveals its secret on a literal command the honest A never sends:
    // the menu never delivers the literal, so a miss is no evidence.
    let literal = "protocol P { role A {} role B { secret s = random(Bytes); } \
                   step go { A { let cmd = b\"keep\"; } A -> B: cmd; \
                   B { assert cmd == b\"leak\"; } reveal B -> A: s; } goal secrecy B.s; }";
    for src in [sliced, literal] {
        assert!(
            matches!(&verdicts(src)[0],
            Verdict::Unknown(why) if why.contains("receives a byte string and builds")),
            "{:?}",
            verdicts(src)
        );
    }
}

#[test]
fn wire_types_follow_the_send_order() {
    let src = "protocol P { group G = Ristretto255; role A { secret a = random(Scalar); } role B {} \
               step go { A { let n = random(Bytes<16>); let p = a * G; } A -> B: n, p; \
               A { let t = b\"tag\"; } A -> B: t; } }";
    let types = wire_types(&parse_str(src).unwrap());
    assert_eq!(
        types,
        [Some(Ty::Bytes(16)), Some(Ty::Point), Some(Ty::Bytes(3))]
    );
}

#[test]
fn a_delivery_of_another_width_aborts_its_receiver() {
    let src = "protocol P { role A {} role B {} step go { A { let n = random(Bytes<16>); } \
               A -> B: n; B { let m = n ++ 0x00; } } }";
    let p = parse_str(src).unwrap();
    let plan = |v: Vec<u8>| Replay {
        sessions: 1,
        draws: vec![("A.n#0".into(), Value::Bytes(vec![7; 16]))],
        deliveries: [(0, Some(Value::Bytes(v)))].into(),
    };
    let report = replay(&p, &plan(vec![1; 16])).unwrap();
    assert_eq!(
        report.sessions[0]["B"]["m"],
        Value::Bytes([vec![1; 16], vec![0]].concat())
    );
    for n in [15, 32] {
        let report = replay(&p, &plan(vec![1; n])).unwrap();
        assert_eq!(
            report.wire[0].delivered, None,
            "{n} bytes on a 16-byte slot"
        );
        assert!(!report.sessions[0]["B"].contains_key("m"), "B stops");
    }
    assert_eq!(
        Value::Bytes(vec![0; 3]).transmit(Some(3)),
        Some(Value::Bytes(vec![0; 3]))
    );
    assert_eq!(Value::Bytes(vec![0; 3]).transmit(Some(4)), None);
}
