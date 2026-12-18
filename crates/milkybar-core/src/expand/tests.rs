use super::*;
use crate::analyzer;
use crate::attack::{self, AttackOptions, Verdict};
use crate::lexer;
use crate::parser::{parse, parse_str};
use crate::runtime::{self, OsRng, RunOptions};
use crate::span::Severity;

fn count_callee_in_expr(expr: &Expr, name: &str) -> usize {
    match &expr.kind {
        ExprKind::Call { callee, args } => {
            let here = usize::from(callee.name == name);
            here + args
                .iter()
                .map(|a| count_callee_in_expr(a, name))
                .sum::<usize>()
        }
        ExprKind::Unary { expr, .. } => count_callee_in_expr(expr, name),
        ExprKind::Binary { left, right, .. } => {
            count_callee_in_expr(left, name) + count_callee_in_expr(right, name)
        }
        _ => 0,
    }
}

fn count_callee_in_proto(proto: &Protocol, name: &str) -> usize {
    let mut n = 0;
    for r in &proto.roles {
        for item in &r.items {
            if let RoleItem::Binding(b) = item {
                n += count_callee_in_expr(&b.value, name);
            }
        }
    }
    for s in &proto.steps {
        for item in &s.items {
            if let StepItem::RoleBlock(rb) = item {
                for stmt in &rb.stmts {
                    match stmt {
                        LocalStmt::Binding(b) => n += count_callee_in_expr(&b.value, name),
                        LocalStmt::Assert(a) => n += count_callee_in_expr(&a.expr, name),
                    }
                }
            }
        }
    }
    for v in &proto.verifies {
        for a in &v.asserts {
            n += count_callee_in_expr(&a.expr, name);
        }
    }
    for g in &proto.goals {
        if let GoalKind::Never { expr } = &g.kind {
            n += count_callee_in_expr(expr, name);
        }
    }
    n
}

#[test]
fn expands_basic_fn_with_lets_nested_calls_and_clears_fns() {
    let src = r#"
        protocol Basic {
            fn two_g() -> Point { G + G }
            fn pubkey(x: Scalar) -> Point { x * G }
            fn shifted(x: Scalar) -> Point {
                let p = pubkey(x);
                let q: Point = two_g();
                p + q
            }
            group G = Ristretto255;

            role Alice {
                secret x = random(Scalar);
                public P = shifted(x);
            }
            verify Alice {
                assert P == (x + 2) * G;
            }
        }
    "#;
    let proto = parse_str(src).expect("should parse and expand");
    assert!(proto.fns.is_empty());
    assert_eq!(count_callee_in_proto(&proto, "shifted"), 0);
    assert_eq!(count_callee_in_proto(&proto, "pubkey"), 0);
    assert_eq!(count_callee_in_proto(&proto, "two_g"), 0);

    let diags = analyzer::analyze(&proto);
    assert!(diags.is_empty(), "{diags:?}");

    let report = runtime::run(&proto, &RunOptions::default(), &mut OsRng).expect("run");
    assert!(report.all_passed());
}

#[test]
fn parser_parse_entrypoint_also_expands() {
    let src = r#"
        protocol ViaParse {
            group G = Ristretto255;
            fn id(x: Scalar) -> Scalar { x }
            role A { public y = id(7); }
        }
    "#;
    let tokens = lexer::lex(src).expect("lex");
    let proto = parse(&tokens).expect("parse");
    assert!(proto.fns.is_empty());
    assert_eq!(count_callee_in_proto(&proto, "id"), 0);
}

#[test]
fn call_by_value_evaluates_argument_once_and_blocks_oracle_duplication() {
    let src = r#"
        protocol ZeroTrick {
            group G = Ristretto255;
            fn zero(c: Scalar) -> Scalar { c - c }

            role Prover {
                secret x = random(Scalar);
                public X = x * G;
            }
            role Verifier {
                knows Prover.X;
            }
            step prove {
                Prover {
                    nonce k = random(Scalar);
                    let R = k * G;
                    let s = k + zero(hash_scalar("t", X, R)) * x;
                }
                Prover -> Verifier: R, s;
            }
            verify Verifier {
                assert s * G == R;
            }
            goal soundness Verifier accepts => knows Prover.x;
        }
    "#;
    let proto = parse_str(src).expect("parse and expand");
    assert_eq!(count_callee_in_proto(&proto, "hash_scalar"), 1);
    assert_eq!(count_callee_in_proto(&proto, "zero"), 0);

    let diags = analyzer::analyze(&proto);
    assert!(
        diags.iter().all(|d| d.severity != Severity::Error),
        "{diags:?}"
    );

    let run_rep = runtime::run(&proto, &RunOptions::default(), &mut OsRng).expect("run");
    assert!(run_rep.all_passed());

    let atk = attack::attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert_eq!(atk.results.len(), 1);
    assert!(
        matches!(atk.results[0].verdict, Verdict::Attack { .. }),
        "{:?}",
        atk.results[0].verdict
    );
}

#[test]
fn hygiene_prevents_caller_collision_and_capture() {
    let src = r#"
        protocol Hygiene {
            group G = Ristretto255;
            fn compute(x: Scalar) -> Scalar {
                let t = x + 10;
                t * 2
            }
            role A {
                public x = 5;
                public t = 99;
                public r = compute(3);
            }
            verify A {
                assert x == 5;
                assert t == 99;
                assert r == 26;
            }
        }
    "#;
    let proto = parse_str(src).expect("expand");
    assert!(analyzer::analyze(&proto).is_empty());
    let rep = runtime::run(&proto, &RunOptions::default(), &mut OsRng).expect("run");
    assert!(rep.all_passed());

    let bad_capture = r#"
        protocol BadCapture {
            fn steal(y: Scalar) -> Scalar { x + y }
            role A { secret x = random(Scalar); let r = steal(1); }
        }
    "#;
    let errs = parse_str(bad_capture).unwrap_err();
    assert!(
        errs.iter()
            .any(|d| d.message.contains("free identifier `x`")),
        "{errs:?}"
    );
}

#[test]
fn unused_parameter_is_still_evaluated_and_type_checked() {
    let src = r#"
        protocol UnusedParam {
            group G = Ristretto255;
            fn keep_first(a: Scalar, b: Point) -> Scalar { a }
            role A {
                let y = keep_first(1, 2);
            }
        }
    "#;
    let proto = parse_str(src).expect("expands");
    let diags = analyzer::analyze(&proto);
    assert!(
        diags
            .iter()
            .any(|d| d.severity == Severity::Error && d.message.contains("Point")),
        "{diags:?}"
    );
    let run_err = runtime::run(&proto, &RunOptions::default(), &mut OsRng).unwrap_err();
    assert!(run_err.message.contains("Point"), "{run_err:?}");
}

#[test]
fn rejects_recursion_direct_and_mutual() {
    let direct = r#"
        protocol DirectRec {
            fn f(x: Scalar) -> Scalar { f(x) }
            role A { public a = f(1); }
        }
    "#;
    let errs = parse_str(direct).unwrap_err();
    assert!(
        errs.iter()
            .any(|d| d.message.contains("cycle") && d.message.contains("f -> f")),
        "{errs:?}"
    );

    let mutual = r#"
        protocol MutualRec {
            fn a(x: Scalar) -> Scalar { b(x) }
            fn b(x: Scalar) -> Scalar { a(x) }
            role A { public v = a(1); }
        }
    "#;
    let errs = parse_str(mutual).unwrap_err();
    assert!(errs.iter().any(|d| d.message.contains("cycle")), "{errs:?}");
}

#[test]
fn rejects_forbidden_body_constructs() {
    let cases = [
        (
            "protocol P { fn f(x: Scalar) -> Scalar { random(Scalar) } role A {} }",
            "`random` is not allowed",
        ),
        (
            "protocol P { fn f(x: Scalar) -> Scalar { hash_scalar(\"t\", x) } role A {} }",
            "`hash_scalar` is not allowed",
        ),
        (
            "protocol P { fn f(x: Scalar) -> Scalar { secret y = x; y } role A {} }",
            "only `let` is allowed",
        ),
        (
            "protocol P { fn f(x: Scalar) -> Scalar { nonce y = x; y } role A {} }",
            "only `let` is allowed",
        ),
        (
            "protocol P { fn f(x: Scalar) -> Scalar { public y = x; y } role A {} }",
            "only `let` is allowed",
        ),
        (
            "protocol P { fn f(x: Scalar) -> Scalar { reveal A -> B: x; x } role A {} }",
            "`reveal` is not allowed",
        ),
        (
            "protocol P { fn f(x: Scalar) -> Scalar { assert x == x; x } role A {} }",
            "`assert` is not allowed",
        ),
        (
            "protocol P { fn f(x: Scalar) -> Scalar { A.x } role A { secret x = random(Scalar); } }",
            "qualified `Role.var`",
        ),
        (
            "protocol P { fn f(x: Scalar) -> Scalar { inv(0) } role A {} }",
            "inv(0)",
        ),
        (
            "protocol P { fn bad(x: Scalar) -> Scalar { true } role A {} }",
            "declared return type `Scalar`",
        ),
    ];

    for (src, needle) in cases {
        let errs = parse_str(src).unwrap_err();
        assert!(
            errs.iter().any(|d| d.message.contains(needle)),
            "{src} {needle} {errs:?}"
        );
    }
}

#[test]
fn rejects_random_in_fn_arg_and_hash_scalar_in_assert_fn_arg() {
    let rand_in_arg = r#"
        protocol P {
            fn id(x: Scalar) -> Scalar { x }
            role A { secret x = id(random(Scalar)); }
        }
    "#;
    let errs = parse_str(rand_in_arg).unwrap_err();
    assert!(
        errs.iter().any(|d| d.message.contains("random")),
        "{errs:?}"
    );

    let rand_in_assert_arg = r#"
        protocol P {
            fn eq(a: Scalar, b: Scalar) -> Bool { a == b }
            role A {}
            step s { A { assert eq(random(Scalar), 0); } }
        }
    "#;
    let errs = parse_str(rand_in_assert_arg).unwrap_err();
    assert!(errs.iter().any(|d| d.message.contains("random")));

    let hs_in_assert_arg = r#"
        protocol P {
            fn eq(a: Scalar, b: Scalar) -> Bool { a == b }
            role A { public x = 1; }
            step s { A { assert eq(hash_scalar("t", x), 0); } }
        }
    "#;
    let errs = parse_str(hs_in_assert_arg).unwrap_err();
    assert!(
        errs.iter().any(|d| d.message.contains("hash_scalar")),
        "{errs:?}"
    );
}

#[test]
fn rejects_fn_in_verify_and_goal_never() {
    let in_verify = r#"
        protocol P {
            fn eq(a: Scalar, b: Scalar) -> Bool { a == b }
            role A { public x = 1; }
            verify A { assert eq(x, 1); }
        }
    "#;
    let errs = parse_str(in_verify).unwrap_err();
    assert!(
        errs.iter().any(|d| d.message.contains("`verify`")),
        "{errs:?}"
    );

    let in_never = r#"
        protocol P {
            fn eq(a: Scalar, b: Scalar) -> Bool { a == b }
            role A { public x = 1; }
            goal never { eq(A.x, 1) };
        }
    "#;
    let errs = parse_str(in_never).unwrap_err();
    assert!(
        errs.iter().any(|d| d.message.contains("`goal never`")),
        "{errs:?}"
    );
    assert!(
        errs.iter().any(|d| d
            .help
            .as_deref()
            .is_some_and(|help| help.contains("step block"))),
        "{errs:?}"
    );
}

#[test]
fn enforces_node_and_depth_expansion_bounds() {
    let mut src = String::from("protocol Blowup {\n    fn f0(x: Scalar) -> Scalar { x + x }\n");
    for i in 1..=20 {
        src.push_str(&format!(
            "    fn f{i}(x: Scalar) -> Scalar {{ f{prev}(x) + f{prev}(x) }}\n",
            prev = i - 1
        ));
    }
    src.push_str("    role A { public y = f20(1); }\n}\n");
    let errs = parse_str(&src).unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].message.contains("exceeded limit"), "{:?}", errs[0]);

    let mut deep = String::from("protocol Deep {\n    fn d0(x: Scalar) -> Scalar { x }\n");
    for i in 1..=35 {
        deep.push_str(&format!(
            "    fn d{i}(x: Scalar) -> Scalar {{ d{prev}(x) }}\n",
            prev = i - 1
        ));
    }
    deep.push_str("    role A { public y = d35(1); }\n}\n");
    let errs = parse_str(&deep).unwrap_err();
    assert!(
        errs.iter().any(|d| d.message.contains("nesting depth")),
        "{errs:?}"
    );
}

#[test]
fn rejects_fn_shadowing_and_name_collisions() {
    let shadow_binding = r#"
        protocol P {
            fn f(x: Scalar) -> Scalar { x }
            role A { public f = 1; }
        }
    "#;
    let errs = parse_str(shadow_binding).unwrap_err();
    assert!(errs.iter().any(|d| d.message.contains("shadows `fn f`")));

    let collide_gen = r#"
        protocol P {
            group G = Ristretto255;
            fn G(x: Scalar) -> Scalar { x }
            role A {}
        }
    "#;
    let errs = parse_str(collide_gen).unwrap_err();
    assert!(errs.iter().any(|d| d.message.contains("group generator")));

    let shadow_local = r#"
        protocol P {
            fn f(x: Scalar) -> Scalar {
                let x = 1;
                x
            }
            role A {}
        }
    "#;
    let errs = parse_str(shadow_local).unwrap_err();
    assert!(errs.iter().any(|d| d.message.contains("shadows")));
}

#[test]
fn labels_no_secret_laundering_and_nonce_hygiene_preserved() {
    let launder = r#"
        protocol Launder {
            fn id(x: Scalar) -> Scalar { x }
            role A {
                secret s = random(Scalar);
                public p = id(s);
            }
        }
    "#;
    let proto = parse_str(launder).expect("expands");
    let diags = analyzer::analyze(&proto);
    assert!(
        diags
            .iter()
            .any(|d| d.severity == Severity::Error && d.message.contains("public")),
        "{diags:?}"
    );

    let double_nonce = r#"
        protocol DoubleNonce {
            fn bad_mask(n: Scalar, s: Scalar) -> Scalar { n + n + s }
            role A { secret x = random(Scalar); }
            role B {}
            step s1 {
                A {
                    nonce k = random(Scalar);
                    let y = bad_mask(k, x);
                }
                A -> B: y;
            }
        }
    "#;
    let proto = parse_str(double_nonce).expect("expands");
    let diags = analyzer::analyze(&proto);
    assert!(
        diags.iter().any(|d| d.severity == Severity::Error),
        "{diags:?}"
    );

    let hash_through_fn = r#"
        protocol HashThroughFn {
            fn commit_hidden(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
            role A { secret choice = random(Scalar); nonce r = random(Scalar); }
            role B {}
            step s1 {
                A { let c = commit_hidden(choice, r); }
                A -> B: c;
            }
        }
    "#;
    let proto = parse_str(hash_through_fn).expect("expands");
    let diags = analyzer::analyze(&proto);
    assert!(diags.is_empty(), "{diags:?}");

    let low_entropy = r#"
        protocol LowEnt {
            group G = Ristretto255;
            fn pubkey(s: Scalar) -> Point { s * G }
            role A {
                secret x = 42;
                public X = pubkey(x);
            }
        }
    "#;
    let proto = parse_str(low_entropy).expect("expands");
    let diags = analyzer::analyze(&proto);
    assert!(
        diags
            .iter()
            .any(|d| d.severity == Severity::Warning && d.message.contains("A-2")),
        "{diags:?}"
    );
}

#[test]
fn schnorr_with_fn_holds_in_attack_engine() {
    let src = r#"
        protocol SchnorrFnGoals {
            group G = Ristretto255;
            fn pubkey(s: Scalar) -> Point { s * G }
            fn resp(k: Scalar, c: Scalar, x: Scalar) -> Scalar {
                let cx = c * x;
                k + cx
            }

            role Prover {
                secret x = random(Scalar);
                public X = pubkey(x);
            }
            role Verifier { knows Prover.X; }

            step commit {
                Prover { nonce k = random(Scalar); let R = pubkey(k); }
                Prover -> Verifier: R;
            }
            step challenge {
                Verifier { let c = random(Scalar); }
                Verifier -> Prover: c;
            }
            step respond {
                Prover { let s = resp(k, c, x); }
                Prover -> Verifier: s;
            }
            verify Verifier {
                assert s * G == R + c * X;
            }
            threat { sessions Prover = 2, Verifier = 2; network active; }
            goal secrecy Prover.x;
            goal soundness Verifier accepts => knows Prover.x;
        }
    "#;
    let proto = parse_str(src).expect("expand");
    assert!(analyzer::analyze(&proto).is_empty());
    let rep = attack::attack(&proto, &AttackOptions::default(), &mut OsRng).expect("attack");
    assert_eq!(rep.results.len(), 2);
    assert!(matches!(rep.results[0].verdict, Verdict::Holds(_)));
    assert!(matches!(rep.results[1].verdict, Verdict::Unknown(_)));
}

fn diag_multiset(src: &str) -> Vec<(u8, String)> {
    let proto = parse_str(src).unwrap_or_else(|e| panic!("{e:?}"));
    let mut out: Vec<_> = analyzer::analyze(&proto)
        .into_iter()
        .map(|d| {
            (
                match d.severity {
                    Severity::Error => 0,
                    Severity::Warning => 1,
                },
                d.message,
            )
        })
        .collect();
    out.sort();
    out
}

fn assert_macro_matches_hand(macro_src: &str, hand_src: &str) -> Vec<(u8, String)> {
    let macro_diags = diag_multiset(macro_src);
    let hand_diags = diag_multiset(hand_src);
    assert_eq!(macro_diags, hand_diags);
    macro_diags
}

#[test]
fn nonce_through_fn_into_hash_rejected_as_nonce_reuse_like_hand_expansion() {
    let linear_macro = r#"
        protocol NonceReuseViaFn {
            group G = Ristretto255;
            fn id(x: Scalar) -> Scalar { x }
            role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); let sig = k1 + x; }
                Alice -> Bob: sig;
            }
            step s2 {
                Alice { let c = hash("t", id(k1), dummy, blind); }
                Alice -> Bob: c;
            }
        }
    "#;
    let linear_hand = r#"
        protocol NonceReuseViaFn {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); let sig = k1 + x; }
                Alice -> Bob: sig;
            }
            step s2 {
                Alice { let c = hash("t", k1, dummy, blind); }
                Alice -> Bob: c;
            }
        }
    "#;
    let diags = assert_macro_matches_hand(linear_macro, linear_hand);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert!(
        diags[0].1.contains("k1") && diags[0].1.contains("already linearly consumed"),
        "{diags:?}"
    );

    let blinded_macro = r#"
        protocol HashThenLinear {
            group G = Ristretto255;
            fn id(x: Scalar) -> Scalar { x }
            role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); let c = hash("t", id(k1), dummy, blind); }
                Alice -> Bob: c;
            }
            step s2 {
                Alice { let sig = k1 + x; }
                Alice -> Bob: sig;
            }
        }
    "#;
    let blinded_hand = r#"
        protocol HashThenLinear {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); let c = hash("t", k1, dummy, blind); }
                Alice -> Bob: c;
            }
            step s2 {
                Alice { let sig = k1 + x; }
                Alice -> Bob: sig;
            }
        }
    "#;
    let diags = assert_macro_matches_hand(blinded_macro, blinded_hand);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert!(
        diags[0].1.contains("k1") && diags[0].1.contains("already hash-blinded"),
        "{diags:?}"
    );

    let commit_reuse_macro = r#"
        protocol HashFnThenLinear {
            group G = Ristretto255;
            fn commit_msg(m: Scalar, r: Scalar) -> Bytes { hash("t", m, r) }
            role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); let c = commit_msg(dummy, k1); }
                Alice -> Bob: c;
            }
            step s2 {
                Alice { let sig = k1 + x; }
                Alice -> Bob: sig;
            }
        }
    "#;
    let commit_reuse_hand = r#"
        protocol HashFnThenLinear {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); let c = hash("t", dummy, k1); }
                Alice -> Bob: c;
            }
            step s2 {
                Alice { let sig = k1 + x; }
                Alice -> Bob: sig;
            }
        }
    "#;
    let diags = assert_macro_matches_hand(commit_reuse_macro, commit_reuse_hand);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert!(
        diags[0].1.contains("k1") && diags[0].1.contains("already hash-blinded"),
        "{diags:?}"
    );

    let revealed_macro = r#"
        protocol RevealedThenHash {
            group G = Ristretto255;
            fn id(x: Scalar) -> Scalar { x }
            role Alice { secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); }
                reveal Alice -> Bob: k1;
            }
            step s2 {
                Alice { let c = hash("t", id(k1), dummy, blind); }
                Alice -> Bob: c;
            }
        }
    "#;
    let revealed_hand = r#"
        protocol RevealedThenHash {
            group G = Ristretto255;
            role Alice { secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); }
                reveal Alice -> Bob: k1;
            }
            step s2 {
                Alice { let c = hash("t", k1, dummy, blind); }
                Alice -> Bob: c;
            }
        }
    "#;
    let diags = assert_macro_matches_hand(revealed_macro, revealed_hand);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert!(
        diags[0].1.contains("k1") && diags[0].1.contains("already been revealed"),
        "{diags:?}"
    );

    let double_macro = r#"
        protocol TwoHashesAndReveal {
            group G = Ristretto255;
            fn id(x: Scalar) -> Scalar { x }
            role Alice { secret s1 = random(Scalar); secret s2 = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); }
                Alice { let c1 = hash("t", id(k1), s1, blind); }
                Alice -> Bob: c1;
            }
            step s2 {
                Alice { let c2 = hash("t", s2, k1); }
                Alice -> Bob: c2;
            }
            step s3 {
                reveal Alice -> Bob: s2, k1;
            }
        }
    "#;
    let double_hand = r#"
        protocol TwoHashesAndReveal {
            group G = Ristretto255;
            role Alice { secret s1 = random(Scalar); secret s2 = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); nonce blind = random(Scalar); }
                Alice { let c1 = hash("t", k1, s1, blind); }
                Alice -> Bob: c1;
            }
            step s2 {
                Alice { let c2 = hash("t", s2, k1); }
                Alice -> Bob: c2;
            }
            step s3 {
                reveal Alice -> Bob: s2, k1;
            }
        }
    "#;
    let diags = assert_macro_matches_hand(double_macro, double_hand);
    assert_eq!(diags.len(), 2, "{diags:?}");
    assert!(
        diags.iter().any(|(sev, msg)| *sev == 0
            && msg.contains("already hash-blinded in a different commitment"))
    );
    assert!(
        diags
            .iter()
            .any(|(sev, msg)| *sev == 1 && msg.contains("never revealed"))
    );

    let local_alias = r#"
        protocol NonceViaFnLocalAlias {
            group G = Ristretto255;
            fn commit_hidden(m: Scalar, r: Scalar) -> Bytes {
                let rr = r;
                hash("t", m, rr)
            }
            role Alice { secret x = random(Scalar); secret dummy = random(Scalar); }
            role Bob {}
            step s1 {
                Alice { nonce k1 = random(Scalar); let sig = k1 + x; }
                Alice -> Bob: sig;
            }
            step s2 {
                Alice { let c = commit_hidden(dummy, k1); }
                Alice -> Bob: c;
            }
        }
    "#;
    let diags = diag_multiset(local_alias);
    assert!(
        diags.iter().any(|(sev, msg)| *sev == 0
            && msg.contains("k1")
            && msg.contains("already linearly consumed")),
        "{diags:?}"
    );
}

#[test]
fn inv_zero_through_fn_param_rejected_like_hand_expansion() {
    let zero_macro = r#"
        protocol InvZeroViaFn {
            fn my_inv(x: Scalar) -> Scalar { inv(x) }
            role Alice { let y = my_inv(0); }
        }
    "#;
    let zero_hand = r#"
        protocol InvZeroViaFn {
            role Alice { let y = inv(0); }
        }
    "#;
    let diags = assert_macro_matches_hand(zero_macro, zero_hand);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert!(diags[0].1.contains("inv(0) is not allowed"));

    let neg_macro = r#"
        protocol InvNegZeroViaFn {
            fn my_inv(x: Scalar) -> Scalar { inv(-x) }
            role Alice { let y = my_inv(0); }
        }
    "#;
    let neg_hand = r#"
        protocol InvNegZeroViaFn {
            role Alice { let y = inv(-0); }
        }
    "#;
    let diags = assert_macro_matches_hand(neg_macro, neg_hand);
    assert_eq!(diags.len(), 1, "{diags:?}");
    assert!(diags[0].1.contains("inv(0) is not allowed"));

    let user_alias = r#"
        protocol InvUserAlias {
            role Alice { let z = 0; let y = inv(z); }
        }
    "#;
    let diags = diag_multiset(user_alias);
    assert!(
        diags.iter().all(|(_, msg)| !msg.contains("inv(0)")),
        "{diags:?}"
    );
}

#[test]
fn fn_calls_inside_assert_match_hand_expansion_diagnostics() {
    let macro_src = r#"
        protocol AssertDlogFn {
            group G = Ristretto255;
            fn pubkey(s: Scalar) -> Point { s * G }
            fn eq_points(a: Point, b: Point) -> Bool { a == b }
            role Alice { secret x = 42; let P = 42 * G; }
            step s1 {
                Alice {
                    assert pubkey(x) == P;
                    assert eq_points(pubkey(x), P);
                }
            }
        }
    "#;
    let hand_src = r#"
        protocol AssertDlogFn {
            group G = Ristretto255;
            role Alice { secret x = 42; let P = 42 * G; }
            step s1 {
                Alice {
                    assert x * G == P;
                    assert (x * G) == P;
                }
            }
        }
    "#;
    let diags = assert_macro_matches_hand(macro_src, hand_src);
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn hash_committed_secret_roots_match_hand_expansion() {
    let tweak_macro = r#"
        protocol CommitSecretViaFn {
            fn tweak(m: Scalar) -> Scalar { m + 1 }
            role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
            role Bob {}
            step commit { Alice { let c = hash("c", tweak(choice), r); } Alice -> Bob: c; }
            step open { reveal Alice -> Bob: choice, r; }
        }
    "#;
    let tweak_hand = r#"
        protocol CommitSecretViaFn {
            role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
            role Bob {}
            step commit { Alice { let c = hash("c", choice + 1, r); } Alice -> Bob: c; }
            step open { reveal Alice -> Bob: choice, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(tweak_macro, tweak_hand);
    assert!(diags.is_empty(), "{diags:?}");

    let unrevealed_macro = r#"
        protocol CommitUnrevealedViaFn {
            fn tweak(m: Scalar) -> Scalar { m + 1 }
            role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
            role Bob {}
            step commit { Alice { let c = hash("c", tweak(choice), r); } Alice -> Bob: c; }
            step open { reveal Alice -> Bob: r; }
        }
    "#;
    let unrevealed_hand = r#"
        protocol CommitUnrevealedViaFn {
            role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
            role Bob {}
            step commit { Alice { let c = hash("c", choice + 1, r); } Alice -> Bob: c; }
            step open { reveal Alice -> Bob: r; }
        }
    "#;
    let diags = assert_macro_matches_hand(unrevealed_macro, unrevealed_hand);
    assert!(
        diags
            .iter()
            .any(|(sev, msg)| *sev == 1 && msg.contains("never revealed")),
        "{diags:?}"
    );

    let gen_macro = r#"
        protocol HashDlogGenFn {
            group G = Ristretto255;
            fn gen() -> Point { G }
            role Alice { secret x = random(Scalar); secret choice = random(Scalar); nonce r = random(Scalar); }
            role Bob {}
            step commit { Alice { let c = hash("c", x * gen(), choice, r); } Alice -> Bob: c; }
            step open { reveal Alice -> Bob: choice, r; }
        }
    "#;
    let gen_hand = r#"
        protocol HashDlogGenFn {
            group G = Ristretto255;
            role Alice { secret x = random(Scalar); secret choice = random(Scalar); nonce r = random(Scalar); }
            role Bob {}
            step commit { Alice { let c = hash("c", x * G, choice, r); } Alice -> Bob: c; }
            step open { reveal Alice -> Bob: choice, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(gen_macro, gen_hand);
    assert!(diags.is_empty(), "{diags:?}");

    let blind_macro = r#"
        protocol NonceThroughFnIntoHash {
            fn commit_hidden(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
            role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
            role Bob {}
            step publish { Alice { let c = commit_hidden(choice, r); } Alice -> Bob: c; }
        }
    "#;
    let blind_hand = r#"
        protocol NonceThroughFnIntoHash {
            role Alice { secret choice = random(Scalar); nonce r = random(Scalar); }
            role Bob {}
            step publish { Alice { let c = hash("c", choice, r); } Alice -> Bob: c; }
        }
    "#;
    let diags = assert_macro_matches_hand(blind_macro, blind_hand);
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn named_macro_results_match_hand_expansion_in_commit_tracking() {
    let reveal_x_macro = r#"
        protocol NamedMacroRevealX {
            fn tweak(m: Scalar) -> Scalar { m + 1 }
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = tweak(x); let cm = hash("c", y, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: x, r; }
        }
    "#;
    let reveal_x_hand = r#"
        protocol NamedMacroRevealX {
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = x + 1; let cm = hash("c", y, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: x, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(reveal_x_macro, reveal_x_hand);
    assert_eq!(
        diags.iter().filter(|(sev, _)| *sev == 1).count(),
        1,
        "{diags:?}"
    );

    let reveal_y_macro = r#"
        protocol NamedMacroRevealY {
            fn tweak(m: Scalar) -> Scalar { m + 1 }
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = tweak(x); let cm = hash("c", y, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: y, r; }
        }
    "#;
    let reveal_y_hand = r#"
        protocol NamedMacroRevealY {
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = x + 1; let cm = hash("c", y, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: y, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(reveal_y_macro, reveal_y_hand);
    assert!(diags.is_empty(), "{diags:?}");

    let combine_reveal_z_macro = r#"
        protocol NamedCombineRevealZ {
            fn combine(a: Scalar, b: Scalar) -> Scalar { a + b }
            role A { secret x = random(Scalar); secret v = 7; }
            role B {}
            step c {
                A { nonce r = random(Scalar); let z = combine(x, v); let cm = hash("c", z, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: z, r; }
        }
    "#;
    let combine_reveal_z_hand = r#"
        protocol NamedCombineRevealZ {
            role A { secret x = random(Scalar); secret v = 7; }
            role B {}
            step c {
                A { nonce r = random(Scalar); let z = x + v; let cm = hash("c", z, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: z, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(combine_reveal_z_macro, combine_reveal_z_hand);
    assert!(diags.is_empty(), "{diags:?}");

    let combine_reveal_inputs_macro = r#"
        protocol NamedCombineRevealInputs {
            fn combine(a: Scalar, b: Scalar) -> Scalar { a + b }
            role A { secret x = random(Scalar); secret v = 7; }
            role B {}
            step c {
                A { nonce r = random(Scalar); let z = combine(x, v); let cm = hash("c", z, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: x, v, r; }
        }
    "#;
    let combine_reveal_inputs_hand = r#"
        protocol NamedCombineRevealInputs {
            role A { secret x = random(Scalar); secret v = 7; }
            role B {}
            step c {
                A { nonce r = random(Scalar); let z = x + v; let cm = hash("c", z, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: x, v, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(combine_reveal_inputs_macro, combine_reveal_inputs_hand);
    assert_eq!(
        diags.iter().filter(|(sev, _)| *sev == 1).count(),
        1,
        "{diags:?}"
    );

    let alias_reveal_y_macro = r#"
        protocol NamedMacroUserAlias {
            fn tweak(m: Scalar) -> Scalar { m + 1 }
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = tweak(x); let y2 = y; let cm = hash("c", y2, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: y, r; }
        }
    "#;
    let alias_reveal_y_hand = r#"
        protocol NamedMacroUserAlias {
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = x + 1; let y2 = y; let cm = hash("c", y2, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: y, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(alias_reveal_y_macro, alias_reveal_y_hand);
    assert!(diags.is_empty(), "{diags:?}");

    let commit_named_arg_reveal_y_macro = r#"
        protocol NamedArgCommitRevealY {
            fn tweak(m: Scalar) -> Scalar { m + 1 }
            fn commit_msg(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = tweak(x); let cm = commit_msg(y, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: y, r; }
        }
    "#;
    let commit_named_arg_reveal_y_hand = r#"
        protocol NamedArgCommitRevealY {
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = x + 1; let cm = hash("c", y, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: y, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(
        commit_named_arg_reveal_y_macro,
        commit_named_arg_reveal_y_hand,
    );
    assert!(diags.is_empty(), "{diags:?}");

    let commit_named_arg_reveal_x_macro = r#"
        protocol NamedArgCommitRevealX {
            fn tweak(m: Scalar) -> Scalar { m + 1 }
            fn commit_msg(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = tweak(x); let cm = commit_msg(y, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: x, r; }
        }
    "#;
    let commit_named_arg_reveal_x_hand = r#"
        protocol NamedArgCommitRevealX {
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let y = x + 1; let cm = hash("c", y, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: x, r; }
        }
    "#;
    let diags = assert_macro_matches_hand(
        commit_named_arg_reveal_x_macro,
        commit_named_arg_reveal_x_hand,
    );
    assert_eq!(
        diags.iter().filter(|(sev, _)| *sev == 1).count(),
        1,
        "{diags:?}"
    );

    let commit_inline_reveal_x_macro = r#"
        protocol InlineArgCommitRevealX {
            fn tweak(m: Scalar) -> Scalar { m + 1 }
            fn commit_msg(m: Scalar, r: Scalar) -> Bytes { hash("c", m, r) }
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let cm = commit_msg(tweak(x), r); }
                A -> B: cm;
            }
            step o { reveal A -> B: x, r; }
        }
    "#;
    let commit_inline_reveal_x_hand = r#"
        protocol InlineArgCommitRevealX {
            role A { secret x = random(Scalar); }
            role B {}
            step c {
                A { nonce r = random(Scalar); let cm = hash("c", x + 1, r); }
                A -> B: cm;
            }
            step o { reveal A -> B: x, r; }
        }
    "#;
    let diags =
        assert_macro_matches_hand(commit_inline_reveal_x_macro, commit_inline_reveal_x_hand);
    assert!(diags.is_empty(), "{diags:?}");
}

#[test]
fn type_mismatch_does_not_cascade_into_fn_body() {
    let src = include_str!("../../../../examples/bad_fn_type_mismatch.mb");
    let proto = parse_str(src).expect("bad_fn_type_mismatch.mb should expand");
    let diags = analyzer::analyze(&proto);
    let errors: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .collect();
    assert_eq!(errors.len(), 1, "{diags:?}");
    assert!(
        errors[0]
            .message
            .contains("conflicts with the inferred type")
    );
    assert!(
        !diags.iter().any(|d| d.message.contains("`*` is valid")),
        "{diags:?}"
    );
}

#[test]
fn examples_fn_macro_and_bad_fn_match_expectations() {
    let good = include_str!("../../../../examples/fn_macro.mb");
    let proto = parse_str(good).expect("fn_macro.mb should parse and expand");
    let diags = analyzer::analyze(&proto);
    assert!(diags.is_empty(), "{diags:?}");
    let run_rep = runtime::run(&proto, &RunOptions::default(), &mut OsRng).expect("run");
    assert!(run_rep.all_passed());

    for (name, src) in [
        (
            "bad_fn_recursion.mb",
            include_str!("../../../../examples/bad_fn_recursion.mb"),
        ),
        (
            "bad_fn_random.mb",
            include_str!("../../../../examples/bad_fn_random.mb"),
        ),
        (
            "bad_fn_hash_scalar.mb",
            include_str!("../../../../examples/bad_fn_hash_scalar.mb"),
        ),
        (
            "bad_fn_arity.mb",
            include_str!("../../../../examples/bad_fn_arity.mb"),
        ),
        (
            "bad_fn_capture.mb",
            include_str!("../../../../examples/bad_fn_capture.mb"),
        ),
    ] {
        assert!(parse_str(src).is_err(), "{name}");
    }

    for (name, src, expected_warnings) in [
        (
            "fn_macro_assert_dlog.mb",
            include_str!("../../../../examples/fn_macro_assert_dlog.mb"),
            0,
        ),
        (
            "fn_macro_hash_secret_tweak.mb",
            include_str!("../../../../examples/fn_macro_hash_secret_tweak.mb"),
            0,
        ),
        (
            "fn_macro_hash_dlog_gen.mb",
            include_str!("../../../../examples/fn_macro_hash_dlog_gen.mb"),
            0,
        ),
        (
            "fn_macro_nonce_hash_blind.mb",
            include_str!("../../../../examples/fn_macro_nonce_hash_blind.mb"),
            0,
        ),
        (
            "fn_macro_named_result_reveal.mb",
            include_str!("../../../../examples/fn_macro_named_result_reveal.mb"),
            0,
        ),
        (
            "fn_macro_commit_named_arg.mb",
            include_str!("../../../../examples/fn_macro_commit_named_arg.mb"),
            0,
        ),
        (
            "fn_macro_combine_alias.mb",
            include_str!("../../../../examples/fn_macro_combine_alias.mb"),
            0,
        ),
        (
            "fn_macro_named_result_unrevealed.mb",
            include_str!("../../../../examples/fn_macro_named_result_unrevealed.mb"),
            1,
        ),
    ] {
        let proto = parse_str(src).unwrap_or_else(|e| panic!("{name} {e:?}"));
        let diags = analyzer::analyze(&proto);
        let errors: Vec<_> = diags
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty(), "{name} {errors:?}");
        let warnings = diags
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count();
        assert_eq!(warnings, expected_warnings, "{name} {diags:?}");
        let run_rep = runtime::run(&proto, &RunOptions::default(), &mut OsRng)
            .unwrap_or_else(|e| panic!("{name} {e:?}"));
        assert!(run_rep.all_passed(), "{name}");
    }

    for (name, src) in [
        (
            "bad_fn_type_mismatch.mb",
            include_str!("../../../../examples/bad_fn_type_mismatch.mb"),
        ),
        (
            "bad_fn_nonce_reuse.mb",
            include_str!("../../../../examples/bad_fn_nonce_reuse.mb"),
        ),
        (
            "bad_fn_nonce_hash_linear.mb",
            include_str!("../../../../examples/bad_fn_nonce_hash_linear.mb"),
        ),
        (
            "bad_fn_nonce_hash_blinded.mb",
            include_str!("../../../../examples/bad_fn_nonce_hash_blinded.mb"),
        ),
        (
            "bad_fn_nonce_hash_revealed.mb",
            include_str!("../../../../examples/bad_fn_nonce_hash_revealed.mb"),
        ),
        (
            "bad_fn_nonce_hash_double.mb",
            include_str!("../../../../examples/bad_fn_nonce_hash_double.mb"),
        ),
        (
            "bad_fn_inv_zero_param.mb",
            include_str!("../../../../examples/bad_fn_inv_zero_param.mb"),
        ),
    ] {
        let p = parse_str(src).unwrap_or_else(|e| panic!("{name} {e:?}"));
        let diags = analyzer::analyze(&p);
        assert!(
            diags.iter().any(|d| d.severity == Severity::Error),
            "{name} {diags:?}"
        );
    }
}
