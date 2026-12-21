mod common;

use common::compile_ok;
use milkybar_lang::InterpOptions;
use milkybar_lower::{
    CompiledTestOutcome, DifferentialVerdict, InterpTestOutcome, TEST_DRIVER_PREFIX,
    TRAP_DIVISION_BY_ZERO, TRAP_INDEX_OUT_OF_BOUNDS, lower_test_drivers, run_tests_differential,
};
use milkybar_vm::Profile;

fn profile() -> Profile {
    Profile::default_profile()
}

#[test]
fn passing_tests_lower_to_zero_argument_drivers_and_agree() {
    let source = r#"
        fn double(x: u64) -> u64 {
            return x * 2u64;
        }
        test "arithmetic" {
            let a = double(21u64);
            assert(a == 42u64);
        }
        test "loop" {
            let mut sum = 0u64;
            for i in 0..10u64 {
                sum = sum + i;
            }
            assert(sum == 45u64);
        }
    "#;
    let program = compile_ok(source);
    let drivers = lower_test_drivers(&program, &profile());
    assert_eq!(drivers.len(), 2);
    for driver in &drivers {
        let lowered = driver.driver.as_ref().expect("supported test lowers");
        assert_eq!(lowered.manifest.nargs, 0);
        assert!(
            lowered
                .functions
                .iter()
                .any(|f| f.name.starts_with(TEST_DRIVER_PREFIX))
        );
        let outcome = lowered
            .artifact
            .execute(lowered.entry, &[], &profile())
            .expect("driver executes");
        assert!(
            matches!(outcome, milkybar_vm::Outcome::Success { output, .. } if output.is_empty())
        );
    }

    let report = run_tests_differential(&program, &profile(), &InterpOptions::default());
    assert_eq!(report.profile_record, profile().record());
    assert_eq!(report.tests.len(), 2);
    assert_eq!(report.agree_count(), 2);
    assert_eq!(report.disagree_count(), 0);
    assert_eq!(report.passed_count(), 2);
    for run in &report.tests {
        assert!(matches!(run.verdict, DifferentialVerdict::Agree));
        assert!(matches!(run.compiled, CompiledTestOutcome::Return));
        assert!(matches!(
            run.interpreter,
            Some(InterpTestOutcome::Ok { .. })
        ));
        assert!(run.gas_used > 0);
    }
}

#[test]
fn failing_assert_rejects_in_both_and_reports_the_same_site() {
    let source = r#"
        test "fails" {
            let x = 1u64;
            assert(x == 2u64);
        }
    "#;
    let program = compile_ok(source);
    let report = run_tests_differential(&program, &profile(), &InterpOptions::default());
    let run = &report.tests[0];
    assert!(matches!(run.verdict, DifferentialVerdict::Agree));
    assert_eq!(report.passed_count(), 0);
    let Some(InterpTestOutcome::Reject { span, .. }) = &run.interpreter else {
        panic!("expected interpreter Reject, got {:?}", run.interpreter);
    };
    match &run.compiled {
        CompiledTestOutcome::Reject { tag: Some(tag), .. } => {
            assert_eq!(
                tag.span, *span,
                "rejection tags must resolve to the same assert span"
            );
        }
        other => panic!("expected tagged REVERT, got {other:?}"),
    }
}

#[test]
fn index_and_division_traps_are_unknown_in_both() {
    let index = "let a: [u64; 2] = [1u64, 2u64]; let i = 5u64; assert(a[i] == 0u64);";
    let division = "let z = 0u64; assert(7u64 % z == 0u64);";
    for (body, reason) in [
        (index, TRAP_INDEX_OUT_OF_BOUNDS),
        (division, TRAP_DIVISION_BY_ZERO),
    ] {
        let program = compile_ok(&format!("test \"traps\" {{ {body} }}"));
        let report = run_tests_differential(&program, &profile(), &InterpOptions::default());
        let run = &report.tests[0];
        assert!(
            matches!(run.verdict, DifferentialVerdict::Agree),
            "{:?}",
            run.verdict
        );
        assert_eq!(report.passed_count(), 0);
        assert!(matches!(
            run.interpreter,
            Some(InterpTestOutcome::Trap { .. })
        ));
        match &run.compiled {
            CompiledTestOutcome::Trap { kind, span, .. } => {
                assert_eq!(*kind, milkybar_vm::TrapKind::User(reason));
                assert!(span.is_some(), "the trap has a source-map span");
            }
            other => panic!("expected a trap, got {other:?}"),
        }
    }
}

#[test]
fn exhaustion_agrees_only_when_both_sides_exhaust() {
    let source = r#"
        test "work" {
            let mut sum = 0u64;
            for i in 0..100u64 {
                sum = sum + i;
            }
            assert(sum == 4950u64);
        }
    "#;
    let program = compile_ok(source);
    let tight_interp = InterpOptions {
        fuel: 5,
        ..InterpOptions::default()
    };
    let tight_vm =
        Profile::custom(&profile(), None, None, None, Some(5), false).expect("custom profile");
    let report = run_tests_differential(&program, &tight_vm, &tight_interp);
    let run = &report.tests[0];
    assert!(matches!(
        run.interpreter,
        Some(InterpTestOutcome::OutOfGas { .. })
    ));
    assert!(matches!(run.compiled, CompiledTestOutcome::OutOfGas));
    assert!(matches!(run.verdict, DifferentialVerdict::Agree));
    assert_eq!(report.passed_count(), 0);

    let report = run_tests_differential(&program, &profile(), &tight_interp);
    let run = &report.tests[0];
    assert!(matches!(run.compiled, CompiledTestOutcome::Return));
    assert!(matches!(run.verdict, DifferentialVerdict::Disagree { .. }));
    assert_eq!(report.passed_count(), 0);
}

#[test]
fn unsupported_test_is_a_lowering_error_not_a_pass() {
    let source = r#"
        struct Msg { body: bytes }
        test "a struct with a bytes field is outside the slice" {
            let m = Msg { body: b"abc" };
            assert(len(m.body) == 3u64);
        }
    "#;
    let program = compile_ok(source);
    let drivers = lower_test_drivers(&program, &profile());
    assert!(drivers[0].driver.is_err());
    let report = run_tests_differential(&program, &profile(), &InterpOptions::default());
    let run = &report.tests[0];
    assert!(matches!(
        run.interpreter,
        Some(InterpTestOutcome::Ok { .. })
    ));
    match &run.compiled {
        CompiledTestOutcome::LowerRejected { errors } => assert!(!errors.is_empty()),
        other => panic!("expected LowerRejected, got {other:?}"),
    }
    assert!(matches!(run.verdict, DifferentialVerdict::Disagree { .. }));
    assert_eq!(run.gas_used, 0);
    assert_eq!(report.passed_count(), 0);
}

#[test]
fn each_driver_contains_only_its_own_reachable_functions() {
    let source = r#"
        fn alpha() -> u64 { return 1u64; }
        fn beta() -> u64 { return 2u64; }
        test "a" { assert(alpha() == 1u64); }
        test "b" { assert(beta() == 2u64); }
    "#;
    let program = compile_ok(source);
    let drivers = lower_test_drivers(&program, &profile());
    let names = |index: usize| -> Vec<String> {
        drivers[index]
            .driver
            .as_ref()
            .expect("lowers")
            .functions
            .iter()
            .map(|f| f.name.clone())
            .collect()
    };
    let a = names(0);
    let b = names(1);
    assert!(a.iter().any(|n| n == "alpha"));
    assert!(!a.iter().any(|n| n == "beta"));
    assert!(b.iter().any(|n| n == "beta"));
    assert!(!b.iter().any(|n| n == "alpha"));
}

#[test]
fn drivers_keep_source_order_and_stay_isolated() {
    let source = r#"
        struct Msg { body: bytes }
        fn one() -> u64 { return 1u64; }
        test "passes" { assert(one() == 1u64); }
        test "unsupported" { let m = Msg { body: b"a" }; assert(len(m.body) == 1u64); }
        test "rejects" { assert(one() == 2u64); }
        test "dead isa branch" {
            if target_isa() == 1u16 {
                let m = Msg { body: b"a" };
                assert(len(m.body) == 0u64);
            }
            assert(one() == 1u64);
        }
    "#;
    let program = compile_ok(source);
    let drivers = lower_test_drivers(&program, &profile());
    let order: Vec<(usize, &str)> = drivers.iter().map(|d| (d.index, d.name.as_str())).collect();
    assert_eq!(
        order,
        [
            (0, "passes"),
            (1, "unsupported"),
            (2, "rejects"),
            (3, "dead isa branch")
        ]
    );
    assert!(drivers[1].driver.is_err());
    for (index, returns) in [(0, true), (2, false), (3, true)] {
        let lowered = drivers[index].driver.as_ref().expect("lowers");
        let own: Vec<&str> = lowered
            .functions
            .iter()
            .filter(|f| f.name.starts_with(TEST_DRIVER_PREFIX))
            .map(|f| f.name.as_str())
            .collect();
        assert_eq!(own, [format!("{TEST_DRIVER_PREFIX}{index}>")]);
        let outcome = lowered
            .artifact
            .execute(lowered.entry, &[], &profile())
            .expect("driver executes");
        assert_eq!(
            matches!(outcome, milkybar_vm::Outcome::Success { .. }),
            returns,
            "{outcome:?}"
        );
    }
    assert!(
        lower_test_drivers(&compile_ok("fn f() -> u64 { return 1u64; }"), &profile()).is_empty()
    );
}

#[test]
fn flat_keccak_example_test_drivers_agree() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/lang/keccak_flat.mb");
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let program = compile_ok(&source);
    let report = run_tests_differential(&program, &profile(), &InterpOptions::default());
    assert_eq!(report.tests.len(), 2);
    assert_eq!(report.agree_count(), 2);
    assert_eq!(report.passed_count(), 2);
    for run in &report.tests {
        assert!(matches!(run.compiled, CompiledTestOutcome::Return));
        assert!(matches!(run.verdict, DifferentialVerdict::Agree));
    }
}
