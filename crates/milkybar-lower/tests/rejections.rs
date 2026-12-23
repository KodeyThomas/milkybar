mod common;

use common::compile_ok;
use milkybar_lang::ir::{Expr, Program, Stmt};
use milkybar_lang::{Type, codes, preview};
use milkybar_lower::{LowerError, LowerErrorKind, lower_program};
use milkybar_vm::Profile;

fn profile() -> Profile {
    Profile::researcher(1_000_000)
}

fn reject(source: &str, entry: &str) -> Vec<LowerError> {
    refused(&compile_ok(source), entry)
}

fn reject_legacy(source: &str, entry: &str) -> Vec<LowerError> {
    let program = milkybar_lang::compile(source).unwrap_or_else(|d| panic!("{d:?}"));
    refused(&program, entry)
}

fn refused(program: &Program, entry: &str) -> Vec<LowerError> {
    match lower_program(program, entry, &profile()) {
        Ok(lowered) => panic!("expected a rejection, got {lowered:?}"),
        Err(errors) => errors,
    }
}

fn has_type(errors: &[LowerError], what: &str) -> bool {
    errors.iter().any(|error| {
        matches!(
            &error.kind,
            LowerErrorKind::UnsupportedType { what: found, .. } if *found == what
        )
    })
}

fn has_expression(errors: &[LowerError], what: &str) -> bool {
    errors.iter().any(|error| {
        matches!(
            &error.kind,
            LowerErrorKind::UnsupportedExpression(found) if *found == what
        )
    })
}

#[test]
fn array_local_literal_and_index_are_supported() {
    let program = compile_ok("fn f() -> u8 { let a = [1u8, 2u8]; return a[0]; }");
    lower_program(&program, "f", &profile()).expect("local scalar arrays are in the slice");
}

#[test]
fn array_of_bytes_local_is_rejected() {
    let source = "fn f() -> u64 { let a = [b\"ab\", b\"cd\"]; return len(a); }";
    let typed = source.replace("let a", "let a: [bytes; 2]");
    for errors in [reject_legacy(source, "f"), reject(&typed, "f")] {
        assert!(has_type(&errors, "local type"));
        assert!(has_expression(
            &errors,
            "aggregate value in scalar position"
        ));
    }
}

#[test]
fn layout_overflow_is_rejected_without_panicking() {
    let errors = reject(
        "fn f() -> u64 { let a = [0u8; 18446744073709551615]; return len(a); }",
        "f",
    );
    assert!(
        errors
            .iter()
            .any(|error| { matches!(error.kind, LowerErrorKind::LayoutTooLarge { .. }) })
    );
}

#[test]
fn aggregates_containing_bytes_are_rejected() {
    let source = "struct B { len: u64, data: bytes }
fn g(b: B) -> u64 { return b.len; }
fn h(bs: [bytes; 2]) -> u64 { return len(bs); }
fn f() -> u64 { return g(B { len: 1u64, data: b\"a\" }) + h([b\"x\", b\"y\"]); }";
    let errors = reject(source, "f");
    let parameter = |pred: fn(&Type) -> bool| {
        errors.iter().any(|error| {
            matches!(&error.kind, LowerErrorKind::UnsupportedType { what: "parameter type", ty } if pred(ty))
        })
    };
    assert!(parameter(|ty| matches!(ty, Type::Struct(_))), "{errors:?}");
    assert!(
        parameter(|ty| matches!(ty, Type::Array(elem, 2) if **elem == Type::Bytes)),
        "{errors:?}"
    );
    assert!(has_type(&errors, "struct type"), "{errors:?}");
}

#[test]
fn bytes_result_without_a_capacity_is_rejected() {
    let source = "fn f() -> bytes { return b\"abc\"[0..1]; }";
    let typed = "fn f() -> bytes { let s: bytes = b\"abc\"; return s[0..1]; }";
    for errors in [reject_legacy(source, "f"), reject(typed, "f")] {
        assert!(
            errors
                .iter()
                .any(|error| matches!(error.kind, LowerErrorKind::MissingEntryCapacity(_))),
            "{errors:?}"
        );
    }
}

#[test]
fn a_unit_value_is_refused_before_lowering() {
    for source in [
        "fn f() { return (); }",
        "fn f() { let x = (); return; }",
        "fn f() -> () { return; }",
    ] {
        let checked = preview::check("m.mb", |_| Some(source.to_string())).checked;
        let errors = checked.unwrap_err();
        assert_eq!((errors.len(), errors[0].code), (1, codes::UNSUPPORTED));
    }
}

#[test]
fn unit_expression_is_rejected() {
    let mut program = compile_ok("fn f() { return; }");
    let Stmt::Return { value, span } = &mut program.funcs[0].body.stmts[0] else {
        panic!("a return");
    };
    *value = Some(Expr::Unit { span: *span });
    let legacy = "fn f() -> () { return (); }";
    for errors in [reject_legacy(legacy, "f"), refused(&program, "f")] {
        assert!(has_expression(&errors, "unit literal"));
    }
}

#[test]
fn unit_local_is_rejected() {
    let errors = reject("fn g() { return; }\nfn f() { let x = g(); return; }", "f");
    assert!(has_type(&errors, "local type"));
}

#[test]
fn missing_entry_is_rejected() {
    let program = compile_ok("fn f() -> u64 { return 1u64; }");
    let errors = match lower_program(&program, "nope", &profile()) {
        Ok(lowered) => panic!("expected a rejection, got {lowered:?}"),
        Err(errors) => errors,
    };
    assert!(matches!(
        &errors[0].kind,
        LowerErrorKind::UnknownEntry(name) if name == "nope"
    ));
    assert_eq!(errors[0].source_span(), None);
    assert_eq!(errors[0].to_string(), "entry function `nope` not found");
}

#[test]
fn unreachable_function_and_test_block_are_ignored() {
    let source = r#"
struct S { x: u8 }
fn bad(a: [u8; 2]) -> u8 { return a[0]; }
fn good(a: u8) -> u8 { return a + 1u8; }
test "aggregate test" {
    let s = S { x: 1u8 };
    assert(s.x == 1u8);
}
"#;
    let program = compile_ok(source);
    let lowered = lower_program(&program, "good", &profile()).expect("good is in the slice");
    let source_functions: Vec<&str> = lowered
        .functions
        .iter()
        .filter(|func| !func.is_wrapper)
        .map(|func| func.name.as_str())
        .collect();
    assert_eq!(source_functions, ["good"]);
    assert!(lowered.functions.last().expect("wrapper").is_wrapper);
    assert!(lowered.function("bad").is_none());
}

#[test]
fn unit_call_in_operand_position_is_rejected_before_emission() {
    let source = "fn g() { return; }\nfn f() -> bool { return g() == g(); }";
    let program = compile_ok(source);
    let errors = match lower_program(&program, "f", &profile()) {
        Ok(lowered) => panic!("expected a rejection, got {lowered:?}"),
        Err(errors) => errors,
    };
    assert_eq!(
        errors.len(),
        2,
        "both operand-position calls must be diagnosed: {errors:?}"
    );
    let expr_start = source.find("g() == g()").expect("the equality expression");
    let expr_end = expr_start + "g() == g()".len();
    for error in &errors {
        assert!(matches!(
            error.kind,
            LowerErrorKind::UnsupportedExpression("unit-valued call in operand position")
        ));
        assert!(error.span.end > error.span.start, "span must not be empty");
        assert!(
            error.span.start >= expr_start && error.span.end <= expr_end,
            "diagnostic span {:?} must be inside the equality expression",
            error.span
        );
        assert!(
            !matches!(error.kind, LowerErrorKind::Verification(_)),
            "the rejection must happen before emission"
        );
    }
    let starts: Vec<usize> = errors.iter().map(|error| error.span.start).collect();
    assert_eq!(starts, [expr_start, expr_start + "g() == ".len()]);
}

#[test]
fn a_profile_below_the_generated_stack_fails_verification() {
    let program = compile_ok("fn f(a: u64) -> u64 { return a + 1u64; }");
    let base = Profile::researcher(1_000_000);
    let tiny = Profile::custom(&base, Some(1), None, None, None, false)
        .expect("a one-word stack is a valid custom profile");
    let errors = match lower_program(&program, "f", &tiny) {
        Ok(lowered) => panic!("expected verification to fail, got {lowered:?}"),
        Err(errors) => errors,
    };
    assert!(
        errors
            .iter()
            .any(|error| { matches!(error.kind, LowerErrorKind::Verification(_)) })
    );
}
