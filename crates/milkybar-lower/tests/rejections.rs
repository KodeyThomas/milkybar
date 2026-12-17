//! Explicit rejection tests for constructs outside the scalar slice.

use milkybar_lang::ir::Program;
use milkybar_lang::{Type, compile};
use milkybar_lower::{
    EntryShape, LowerError, LowerErrorKind, lower_program, lower_program_with_shape,
};
use milkybar_vm::Profile;

fn profile() -> Profile {
    Profile::researcher(1_000_000)
}

fn compile_ok(source: &str) -> Program {
    match compile(source) {
        Ok(program) => program,
        Err(diagnostics) => {
            let rendered: Vec<String> = diagnostics
                .iter()
                .map(|diagnostic| diagnostic.render("<test>", source))
                .collect();
            panic!("test source did not compile:\n{}", rendered.join("\n"));
        }
    }
}

fn reject(source: &str, entry: &str) -> Vec<LowerError> {
    let program = compile_ok(source);
    match lower_program(&program, entry, &profile()) {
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
fn array_parameter_is_rejected() {
    let source = "fn g(a: [[u8; 2]; 2]) -> u8 { return 1u8; }
fn f() -> u8 { return g([[1u8, 2u8], [3u8, 4u8]]); }";
    let errors = reject(source, "f");
    assert!(has_type(&errors, "parameter type"));
    assert!(errors.iter().any(|error| {
        matches!(
            &error.kind,
            LowerErrorKind::UnsupportedType {
                what: "parameter type",
                ty: Type::Array(..)
            }
        )
    }));
    assert!(
        !has_expression(&errors, "array or bytes index"),
        "indexing a supported array is no longer itself a rejection: {errors:?}"
    );
    let g_start = source.find("fn g").expect("callee");
    let g_end = source
        .find(
            "
fn f",
        )
        .expect("callee end");
    assert!(errors.iter().any(|error| {
        error.span.start >= g_start
            && error.span.end <= g_end
            && matches!(
                error.kind,
                LowerErrorKind::UnsupportedType {
                    what: "parameter type",
                    ..
                }
            )
    }));
}
#[test]
fn array_local_literal_and_index_are_supported() {
    let program = compile_ok("fn f() -> u8 { let a = [1u8, 2u8]; return a[0]; }");
    lower_program(&program, "f", &profile()).expect("local scalar arrays are in the slice");
}

#[test]
fn nested_array_local_is_rejected() {
    let errors = reject(
        "fn f() -> u8 { let a = [[1u8, 2u8], [3u8, 4u8]]; return a[0][0]; }",
        "f",
    );
    assert!(has_type(&errors, "local type"));
    assert!(has_expression(
        &errors,
        "aggregate value in scalar position"
    ));
    assert!(has_expression(&errors, "array or bytes index"));
}

#[test]
fn array_of_bytes_local_is_rejected() {
    let errors = reject(
        "fn f() -> u64 { let a = [b\"ab\", b\"cd\"]; return len(a); }",
        "f",
    );
    assert!(has_type(&errors, "local type"));
    assert!(has_expression(
        &errors,
        "aggregate value in scalar position"
    ));
    assert!(has_expression(&errors, "len"));
}

#[test]
fn array_of_structs_local_is_rejected() {
    let errors = reject(
        "struct S { x: u8 }\nfn f() -> u64 { let a = [S { x: 1u8 }]; return len(a); }",
        "f",
    );
    assert!(has_type(&errors, "local type"));
    assert!(has_expression(
        &errors,
        "aggregate value in scalar position"
    ));
    assert!(has_expression(&errors, "len"));
}

#[test]
fn array_return_type_is_rejected() {
    let source = "fn g() -> [[u8; 2]; 2] { return [[1u8, 2u8], [3u8, 4u8]]; }
fn f() -> u8 { let a = g(); return a[0][0]; }";
    let errors = reject(source, "f");
    assert!(has_type(&errors, "return type"));
    let g_start = source.find("fn g").expect("callee");
    let g_end = source
        .find(
            "
fn f",
        )
        .expect("callee end");
    assert!(errors.iter().any(|error| {
        error.span.start >= g_start
            && error.span.end <= g_end
            && matches!(
                error.kind,
                LowerErrorKind::UnsupportedType {
                    what: "return type",
                    ..
                }
            )
    }));
}
#[test]
fn aggregate_equality_is_rejected() {
    let source = "fn f() -> bool { let a = [1u8, 2u8]; let b = [1u8, 2u8]; return a == b; }";
    let errors = reject(source, "f");
    assert_eq!(
        errors.len(),
        2,
        "both aggregate operands must be diagnosed: {errors:?}"
    );
    for error in &errors {
        assert!(matches!(
            &error.kind,
            LowerErrorKind::UnsupportedType {
                what: "local type",
                ..
            }
        ));
        assert!(
            !matches!(error.kind, LowerErrorKind::Verification(_)),
            "the rejection must happen before emission"
        );
    }
    let start = source.find("a == b").expect("the equality expression");
    for error in &errors {
        assert!(
            error.span.start >= start && error.span.end <= start + "a == b".len(),
            "diagnostic span {:?} must be inside the equality expression",
            error.span
        );
    }
}

#[test]
fn array_constant_is_rejected() {
    let errors = reject(
        "const A: [[u8; 2]; 2] = [[1u8, 2u8], [3u8, 4u8]];\nfn f() -> u8 { let x = A; return 1u8; }",
        "f",
    );
    assert!(has_type(&errors, "local type"));
}

#[test]
fn nested_index_assignment_is_rejected() {
    let errors = reject(
        "fn f() -> u8 { let mut a = [[1u8, 2u8], [3u8, 4u8]]; a[0][0] = 5u8; return a[1][1]; }",
        "f",
    );
    assert!(errors.iter().any(|error| {
        matches!(
            &error.kind,
            LowerErrorKind::UnsupportedPlace("indexed base")
        )
    }));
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
fn struct_parameter_and_field_are_rejected() {
    let errors = reject("struct S { x: u8 }\nfn f(s: S) -> u8 { return s.x; }", "f");
    assert!(has_type(&errors, "parameter type"));
    assert!(has_expression(&errors, "field access"));
    assert!(errors.iter().any(|error| {
        matches!(
            &error.kind,
            LowerErrorKind::UnsupportedType {
                what: "parameter type",
                ty: Type::Struct(_)
            }
        )
    }));
}

#[test]
fn bytes_and_len_are_rejected() {
    let source = "fn f() -> bool { let a = b\"a\"; let b = b\"b\"; return a == b; }";
    let errors = reject(source, "f");
    assert!(has_type(&errors, "local type"));
    assert!(
        errors.len() >= 2,
        "both bytes operands rejected: {errors:?}"
    );
    let eq_start = source.find("a == b").expect("equality expression");
    for error in &errors {
        assert!(
            error.span.start >= eq_start && error.span.end <= eq_start + "a == b".len(),
            "bytes equality diagnostic {:?} must be inside the equality expression",
            error.span
        );
    }
}

#[test]
fn bytes_return_and_slice_are_rejected() {
    let program = compile_ok("fn f() -> bytes { return b\"abc\"[0..1]; }");
    let shape = EntryShape::new().with_bytes_result(1);
    let errors = match lower_program_with_shape(&program, "f", &profile(), &shape) {
        Ok(lowered) => panic!("expected a rejection, got {lowered:?}"),
        Err(errors) => errors,
    };
    assert!(has_expression(&errors, "bytes slice"));
    assert!(
        !has_type(&errors, "return type"),
        "bytes entry results are supported with a shape capacity: {errors:?}"
    );
    let default_errors = reject("fn f() -> bytes { return b\"abc\"[0..1]; }", "f");
    assert!(
        default_errors
            .iter()
            .any(|error| matches!(error.kind, LowerErrorKind::MissingEntryCapacity(_)))
    );
    assert!(has_expression(&default_errors, "bytes slice"));
}

#[test]
fn unit_expression_is_rejected() {
    let errors = reject("fn f() -> () { return (); }", "f");
    assert!(has_expression(&errors, "unit literal"));
}

#[test]
fn unit_local_is_rejected() {
    let errors = reject(
        "fn g() -> () { return; }\nfn f() -> () { let x = g(); return; }",
        "f",
    );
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
    let source = "fn g() -> () { return; }\nfn f() -> bool { return g() == g(); }";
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
