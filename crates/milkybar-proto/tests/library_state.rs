mod common;

use std::collections::BTreeSet;
use std::fmt::Write;

use common::session::{load, program, text};
use milkybar_host::SplitMix64;
use milkybar_lang::{InterpOptions, codes, secrecy};
use milkybar_lower::run_tests_differential;
use milkybar_vm::Profile;
use rand_core::RngCore;

const HEAD: &str = "import \"std/result.mb\" as result;
import \"std/state/counter.mb\" as counter;
import \"std/state/quota.mb\" as quota;
import \"std/state/window.mb\" as window;
";

const ANSWERS: &str = "fn code(error: window::ReplayError) -> u8 {
    return match error { window::ReplayError::Repeated => 1, window::ReplayError::TooOld => 2 };
}
fn answers<const W: usize, const N: usize>(values: [u64; N]) -> [u8; N] {
    let mut seen: window::Window<W> = window::empty();
    let mut codes = [0u8; N];
    for i in 0..N {
        let moved = window::accept(seen, values[i]);
        codes[i] = match moved { Result::Ok(next) => 0, Result::Err(error) => code(error) };
        seen = result::unwrap_or(moved, seen);
    }
    return codes;
}
";

fn gas(tests: &str) -> Vec<u64> {
    let whole = program(&format!("{HEAD}{tests}"));
    let options = InterpOptions {
        fuel: 1 << 32,
        mem_bytes: 1 << 30,
        ..InterpOptions::default()
    };
    let report = run_tests_differential(
        &whole.checked().program,
        &Profile::default_profile(),
        &options,
    );
    assert_eq!(report.passed_count(), report.tests.len(), "{report:?}");
    report.tests.iter().map(|test| test.gas_used).collect()
}

fn below(rng: &mut SplitMix64, n: u64) -> u64 {
    rng.next_u64() % n
}

fn sequence(rng: &mut SplitMix64, width: u64) -> Vec<u64> {
    let start = [0, below(rng, 1 << 40), u64::MAX - 2 * width][below(rng, 3) as usize];
    let mut highest = start;
    let near = |rng: &mut SplitMix64, highest: u64| match below(rng, 8) {
        0 => highest.saturating_add(width - 1 + below(rng, 3)),
        1 => highest.saturating_add(below(rng, 4 * width)),
        2 | 3 => highest.saturating_add(below(rng, 4)),
        4 => highest.saturating_sub(width - 1 + below(rng, 3)),
        5 => below(rng, u64::MAX) >> below(rng, 64),
        _ => highest.saturating_sub(below(rng, width + 2)),
    };
    let mut values = vec![start];
    for _ in 1..40 {
        let value = near(rng, highest);
        values.push(value);
        if value < highest.saturating_add(8 * width) {
            highest = highest.max(value);
        }
    }
    values
}

fn expected(values: &[u64], width: u64) -> Vec<u8> {
    let mut taken = BTreeSet::new();
    let answer = |&value: &u64| {
        let highest = taken.last().copied().unwrap_or(0);
        if u128::from(value) + u128::from(width) <= u128::from(highest) {
            2
        } else {
            u8::from(!taken.insert(value))
        }
    };
    values.iter().map(answer).collect()
}

#[test]
fn a_window_agrees_with_a_set_of_every_accepted_number() {
    let mut rng = SplitMix64(0x7769_6e64_6f77);
    let mut found = [0; 3];
    for width in [8, 64, 256, 1024] {
        let mut tests = ANSWERS.to_string();
        for i in 0..50 {
            let values = sequence(&mut rng, width);
            let codes = expected(&values, width);
            codes.iter().for_each(|&code| found[usize::from(code)] += 1);
            let values: Vec<_> = values.iter().map(|value| format!("{value}u64")).collect();
            writeln!(
                tests,
                "test \"{i}\" {{ assert answers::<{width}, 40>([{}]) == {codes:?}; }}",
                values.join(", ")
            )
            .unwrap();
        }
        gas(&tests);
    }
    assert!(found.iter().all(|&count| count > 500), "{found:?}");
}

#[test]
fn e10_the_state_helpers_take_only_public_values() {
    let sinks = |result: &str, call: &str| {
        let source = format!(
            "{HEAD}fn f(x: u8, s: secret u8, v: u64, k: secret u64, w: window::Window<8>,
    t: secret window::Window<8>) {{ let r: public {result} = {call}; }}"
        );
        let whole = load(&source).unwrap_or_else(|errors| panic!("{call}: {errors:?}"));
        (secrecy::check(&whole.checked().program).iter())
            .map(|found| (found.code, text(&source, found.span).to_string()))
            .collect::<Vec<_>>()
    };
    let option = "Option<u8>";
    let window = "Result<window::Window<8>, window::ReplayError>";
    for (result, call) in [
        (option, "counter::next(x)"),
        (option, "counter::accept(x, x)"),
        (option, "quota::take(x, x, x)"),
        (window, "window::accept(w, v)"),
    ] {
        assert_eq!(sinks(result, call), [], "{call}");
    }
    for (result, call) in [
        (option, "counter::next(s)"),
        (option, "counter::accept(s, x)"),
        (option, "counter::accept(x, s)"),
        (option, "quota::take(s, x, x)"),
        (option, "quota::take(x, s, x)"),
        (option, "quota::take(x, x, s)"),
        (window, "window::accept(t, v)"),
        (window, "window::accept(w, k)"),
    ] {
        let found = sinks(result, call);
        let refused = (codes::SECRET_IN_CALLEE, call.to_string());
        assert!(found.contains(&refused), "{call}: {found:?}");
    }
}

#[test]
fn the_library_page_has_the_gas_of_each_state_helper() {
    let page = include_str!("../../../lib/lang/README.md").replace(',', "");
    let number = "let last: UInt<N> = 7;";
    let empty = "let seen: window::Window<N> = window::empty();";
    let full = "let start: window::Window<N> = window::empty();
        let seen = result::unwrap_or(window::accept(start, 9000), start);";
    let mut missing = Vec::new();
    for (function, case, setup, call, sizes) in [
        ("counter::next", "", number, "counter::next(last)", [8, 512]),
        (
            "counter::accept",
            "",
            number,
            "counter::accept(last, 9)",
            [8, 512],
        ),
        (
            "quota::take",
            "",
            number,
            "quota::take(last, 2, 9)",
            [8, 512],
        ),
        (
            "window::accept",
            ", newest",
            empty,
            "window::accept(seen, 9000)",
            [64, 4096],
        ),
        (
            "window::accept",
            ", inside",
            full,
            "window::accept(seen, 8990)",
            [64, 4096],
        ),
        (
            "window::accept",
            ", too old",
            full,
            "window::accept(seen, 9)",
            [64, 4096],
        ),
    ] {
        let of = |size: u64| {
            let tests = format!(
                "test \"without\" {{ {setup} assert true; }}
test \"with\" {{ {setup} let result = {call}; assert true; }}"
            );
            let ran = gas(&tests.replace('N', &size.to_string()));
            ran[1] - ran[0]
        };
        let [small, large] = sizes.map(of);
        let row = format!("| `{function}`{case} | {small} | {large} |").replace(',', "");
        if !page.contains(&row) {
            missing.push(row);
        }
    }
    assert!(missing.is_empty(), "{missing:#?}");
}
