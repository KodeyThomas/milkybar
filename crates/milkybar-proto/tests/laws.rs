mod common;

use common::session::program;
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, TrapKind, codes, preview, secrecy};
use milkybar_lower::{DifferentialVerdict, InterpTestOutcome, run_tests_differential};
use milkybar_vm::Profile;

#[test]
fn the_tests_of_the_module_agree_on_the_interpreter_and_the_vm() {
    let checked = preview::check("std/testing/laws.mb", std_file).checked;
    let module = checked.expect("the module").program;
    assert_eq!(secrecy::check(&module), []);
    let profile = Profile::default_profile();
    let report = run_tests_differential(&module, &profile, &InterpOptions::default());
    assert_eq!(report.tests.len(), 4);
    for test in report.tests {
        assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
        let passed = matches!(test.interpreter, Some(InterpTestOutcome::Ok { .. }));
        assert!(passed, "{test:?}");
    }
}

#[test]
fn e10_a_law_takes_a_secret_unless_it_joins_two_conditions() {
    let findings = |parameters: &str, result: &str, call: &str| {
        let source = format!(
            "import \"std/algebra.mb\" as algebra;
import \"std/groups/ristretto255.mb\" as ristretto;
import \"std/testing/laws.mb\" as laws;
field F = 5u256;
type P = ristretto::Point;
type S = ristretto::Scalar;
fn f({parameters}) -> {result} {{ return laws::{call}; }}"
        );
        let whole = program(&source);
        let found = secrecy::check(&whole.checked().program);
        found.iter().map(|d| d.code).collect::<Vec<_>>()
    };
    for (parameters, call) in [
        ("a: secret F", "equal_is_reflexive(a)"),
        ("a: secret F, b: secret F", "equal_is_symmetric(a, b)"),
        ("a: secret F, b: secret F", "add_is_commutative(a, b)"),
        (
            "a: secret F, b: secret F, c: secret F",
            "add_is_associative(a, b, c)",
        ),
        ("a: secret F, b: secret F", "mul_is_commutative(a, b)"),
        (
            "a: secret F, b: secret F, c: secret F",
            "mul_is_associative(a, b, c)",
        ),
        (
            "k: secret S, x: secret P, y: secret P",
            "scale_distributes(k, x, y)",
        ),
        (
            "j: secret S, k: secret S, x: secret P",
            "scale_adds(j, k, x)",
        ),
        (
            "j: secret S, k: secret S, x: secret P",
            "scale_is_associative(j, k, x)",
        ),
        ("x: secret P", "scale_by_one_is_neutral(x)"),
        ("x: secret P", "order_cancels(x)"),
        ("a: secret P, b: secret P", "equal_matches_encoding(a, b)"),
    ] {
        assert_eq!(findings(parameters, "bool", call), [""; 0], "{call}");
        let published = findings(parameters, "public bool", call);
        assert_eq!(published, [codes::SECRET_TO_PUBLIC], "{call}");
    }
    for (parameters, call) in [
        ("a: secret F", "equal_is_transitive(a, 1, 2)"),
        ("a: secret F", "equal_is_transitive(1, a, 2)"),
        ("a: secret F", "equal_is_transitive(1, 2, a)"),
        ("a: secret F", "zero_is_neutral(a)"),
        ("a: secret F", "neg_is_inverse(a)"),
        ("a: secret F", "one_is_neutral(a)"),
        ("a: secret F", "mul_distributes(a, 1, 2)"),
        ("a: secret F", "mul_distributes(1, a, 2)"),
        ("a: secret F", "mul_distributes(1, 2, a)"),
        ("a: secret F", "zero_absorbs(a)"),
        ("a: secret F", "inverse_is_exact(a)"),
        ("a: secret F", "only_zero_has_no_inverse(a)"),
        ("a: secret F", "encoding_returns(a)"),
        ("wire: secret [u8; 1]", "decoding_is_canonical::<F>(wire)"),
    ] {
        let found = findings(parameters, "bool", call);
        assert!(!found.is_empty(), "{call}");
        assert!(
            found.iter().all(|code| *code == codes::SECRET_IN_CALLEE),
            "{call}: {found:?}"
        );
    }
}

#[test]
fn a_law_of_checked_integers_traps_on_overflow_and_refuses_a_secret() {
    let source = "import \"std/testing/laws.mb\" as laws;
fn add(a: secret u8) -> bool { return laws::add_is_commutative(a, 1); }
test \"fits\" { assert laws::add_is_commutative(254u8, 1); }
test \"overflows\" { assert laws::add_is_commutative(255u8, 1); }";
    let whole = program(source);
    let checked = &whole.checked().program;
    let found = secrecy::check(checked);
    assert!(!found.is_empty());
    assert!(found.iter().all(|d| d.code == codes::SECRET_IN_CALLEE));
    let profile = Profile::default_profile();
    let report = run_tests_differential(checked, &profile, &InterpOptions::default());
    for test in &report.tests {
        assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
    }
    let [fits, overflows] = &report.tests[..] else {
        panic!("{report:?}");
    };
    assert!(matches!(
        fits.interpreter,
        Some(InterpTestOutcome::Ok { .. })
    ));
    assert!(matches!(
        overflows.interpreter,
        Some(InterpTestOutcome::Trap {
            kind: TrapKind::ArithmeticOverflow,
            ..
        })
    ));
}
