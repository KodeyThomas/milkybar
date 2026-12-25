mod common;

use std::fmt::Write;

use common::events::program;
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, codes, preview, secrecy};
use milkybar_lower::{DifferentialVerdict, TestDifferentialReport, run_tests_differential};
use milkybar_vm::Profile;

const HEAD: &str = "import \"std/bytes.mb\" as wire;
import \"std/protocol/envelope.mb\" as envelope;
import \"std/protocol/transcript.mb\" as transcript;
";

fn agreeing(program: &milkybar_lang::ir::Program) -> TestDifferentialReport {
    let options = InterpOptions {
        mem_bytes: 1 << 30,
        ..InterpOptions::default()
    };
    let report = |profile| run_tests_differential(program, &profile, &options);
    let reports = [
        report(Profile::researcher(1 << 30)),
        report(Profile::default_profile()),
    ];
    for report in &reports {
        assert!(!report.tests.is_empty());
        for test in &report.tests {
            assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
        }
        assert_eq!(report.passed_count(), report.tests.len(), "{report:?}");
    }
    let [_, on_the_default_profile] = reports;
    on_the_default_profile
}

#[test]
fn the_tests_of_the_protocol_modules_agree_on_both_engines() {
    for name in ["envelope", "transcript"] {
        let module = preview::check(&format!("std/protocol/{name}.mb"), std_file).checked;
        let module = module.unwrap_or_else(|errors| panic!("{name}: {errors:?}"));
        assert_eq!(secrecy::check(&module.program), [], "{name}");
        agreeing(&module.program);
    }
}

fn literal(bytes: &[u8]) -> String {
    let mut out = String::from("b\"");
    for byte in bytes {
        write!(out, "\\x{byte:02x}").unwrap();
    }
    out + "\""
}

fn framed(parts: &[&[u8]]) -> Vec<u8> {
    (parts.iter())
        .flat_map(|part| [&u32::try_from(part.len()).unwrap().to_be_bytes(), *part].concat())
        .collect()
}

#[test]
fn a_transcript_has_the_bytes_of_an_encoder_in_rust() {
    let session: Vec<u8> = (0..32).map(|i| 255 - i).collect();
    let long: Vec<u8> = (0..=255).chain(0..44).collect();
    let (sequence, sender) = (0x0102_0304_0506_0708u64, u64::MAX);
    let statement = framed(&[
        b"label",
        &long,
        b"",
        &session,
        &sequence.to_be_bytes(),
        &sender.to_be_bytes(),
    ]);
    let source = format!(
        "{HEAD}test \"statement\" {{
    let session: [u8; 32] = {};
    let header = envelope::Header {{ session: session, sequence: {sequence}, sender: {sender} }};
    let parts = transcript::add(transcript::add(transcript::begin(b\"label\"), {}), b\"\");
    assert(envelope::add_header(parts, header) == {});
}}",
        literal(&session),
        literal(&long),
        literal(&statement),
    );
    agreeing(&program(&source).checked().program);
}

fn findings(function: &str) -> Vec<&'static str> {
    let program = program(&format!("{HEAD}{function}"));
    let mut found: Vec<_> = (secrecy::check(&program.checked().program).iter())
        .map(|d| d.code)
        .collect();
    found.dedup();
    found
}

#[test]
fn e10_a_transcript_takes_a_secret_and_keeps_its_label() {
    for (parameters, call) in [
        ("x: secret bytes", "transcript::begin(x)"),
        ("x: secret bytes", "transcript::add(x, b\"a\")"),
        ("x: secret bytes", "transcript::add(b\"a\", x)"),
        ("x: secret bytes", "transcript::add_array(x, [1, 2])"),
        ("x: secret [u8; 40]", "transcript::add_array(b\"a\", x)"),
        ("x: secret bytes", "transcript::add_integer(x, 7u16)"),
        ("x: secret u128", "transcript::add_integer(b\"a\", x)"),
        (
            "x: secret bytes, h: envelope::Header",
            "envelope::add_header(x, h)",
        ),
        (
            "x: secret envelope::Header",
            "envelope::add_header(b\"a\", x)",
        ),
    ] {
        let function = |ty: &str| format!("fn f({parameters}) -> {ty} {{ return {call}; }}");
        assert_eq!(findings(&function("bytes")), [""; 0], "{call}");
        assert_eq!(
            findings(&function("public bytes")),
            [codes::SECRET_TO_PUBLIC],
            "{call}"
        );
    }
}

#[test]
fn e10_a_check_refuses_a_secret() {
    let public = "h: envelope::Header, s: [u8; 32], n: u64, o: Option<u64>";
    for (secret, call) in [
        ("x: secret envelope::Header", "envelope::check(x, s, n, o)"),
        ("x: secret [u8; 32]", "envelope::check(h, x, n, o)"),
        ("x: secret u64", "envelope::check(h, s, x, o)"),
        ("x: secret Option<u64>", "envelope::check(h, s, n, x)"),
    ] {
        let function = format!(
            "fn f({public}, {secret}) -> Result<u64, envelope::Refusal> {{ return {call}; }}"
        );
        assert_eq!(findings(&function), [codes::SECRET_IN_CALLEE], "{call}");
    }
}

fn gas(setup: &str, call: &str) -> u64 {
    let source = format!(
        "{HEAD}test \"without\" {{ {setup} assert true; }}
test \"with\" {{ {setup} let result = {call}; assert true; }}"
    );
    let tests = agreeing(&program(&source).checked().program).tests;
    tests[1].gas_used - tests[0].gas_used
}

#[test]
fn the_library_page_has_the_gas_of_each_protocol_helper() {
    let page = include_str!("../../../lib/lang/README.md").replace(',', "");
    let bytes = "let b = wire::from_array([7u8; SIZE]);";
    let empty = "let t: bytes = b\"\";";
    let array = &format!("{empty} let a = [7u8; SIZE];");
    let part = &format!("{empty} {bytes}");
    let number = &format!("{empty} let x: UInt<8 * SIZE> = 7;");
    let header = "let h = envelope::Header { session: [1; 32], sequence: 0, sender: 2 };";
    let mut rows = Vec::new();
    for (setup, function, arguments, [small, large]) in [
        (bytes, "transcript::begin", "(b)", [1, 480]),
        (part, "transcript::add", "(t, b)", [1, 480]),
        (array, "transcript::add_array", "(t, a)", [1, 480]),
        (number, "transcript::add_integer", "(t, x)", [1, 32]),
    ] {
        let of = |size: u64| {
            let sized = |text: &str| text.replace("SIZE", &size.to_string());
            format!(
                "{} ({size})",
                gas(&sized(setup), &sized(&format!("{function}{arguments}")))
            )
        };
        rows.push(format!("| `{function}` | {} | {} |", of(small), of(large)));
    }
    let whole = format!("{empty} {header}");
    let check = "envelope::check(h, [1; 32], 2, Option::None)";
    let add = "envelope::add_header(t, h)";
    rows.push(format!("| `envelope::check` | {} | |", gas(&whole, check)));
    rows.push(format!(
        "| `envelope::add_header` | {} | |",
        gas(&whole, add)
    ));
    let missing: Vec<_> = rows.iter().filter(|row| !page.contains(*row)).collect();
    assert!(missing.is_empty(), "{missing:#?}");
}
