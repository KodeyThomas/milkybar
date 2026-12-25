mod common;

use std::fmt::Write;

use common::session::{load, program};
use milkybar_lang::module::std_file;
use milkybar_lang::{InterpOptions, codes, preview, secrecy};
use milkybar_lower::{
    CompiledTestOutcome, DifferentialVerdict, InterpTestOutcome, run_tests_differential,
};
use milkybar_vm::Profile;
use sha2::{Digest, Sha256};

const RELEASE_LOG: &str = include_str!("../../../examples/unified/release_log.mb");

const HEAD: &str = "import \"std/bytes.mb\" as wire;
import \"std/collections/vec.mb\" as vec;
import \"std/merkle.mb\" as merkle;
";

type Hash = [u8; 32];

fn all_pass(program: &milkybar_lang::ir::Program, options: &InterpOptions) {
    let report = run_tests_differential(program, &Profile::default_profile(), options);
    assert!(!report.tests.is_empty());
    for test in &report.tests {
        assert_eq!(test.verdict, DifferentialVerdict::Agree, "{test:?}");
        assert!(
            matches!(test.interpreter, Some(InterpTestOutcome::Ok { .. })),
            "{test:?}"
        );
    }
}

fn passes(tests: &str) {
    let options = InterpOptions {
        fuel: u64::MAX,
        mem_bytes: u64::MAX,
        ..InterpOptions::default()
    };
    let whole = program(&format!("{HEAD}{tests}"));
    all_pass(&whole.checked().program, &options);
}

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().into()
}

fn leaf(entry: &[u8]) -> Hash {
    sha256(&[&[0], entry])
}

fn node(left: &Hash, right: &Hash) -> Hash {
    sha256(&[&[1], left, right])
}

fn split(size: u64) -> u64 {
    1 << (size - 1).ilog2()
}

fn root(entries: &[Vec<u8>]) -> Hash {
    match entries {
        [] => sha256(&[]),
        [entry] => leaf(entry),
        _ => {
            let (left, right) = entries.split_at(split(entries.len() as u64) as usize);
            node(&root(left), &root(right))
        }
    }
}

fn path(index: usize, entries: &[Vec<u8>]) -> Vec<Hash> {
    if entries.len() == 1 {
        return Vec::new();
    }
    let k = split(entries.len() as u64) as usize;
    let (left, right) = entries.split_at(k);
    let (mut proof, sibling) = if index < k {
        (path(index, left), root(right))
    } else {
        (path(index - k, right), root(left))
    };
    proof.push(sibling);
    proof
}

fn root_from(own: Hash, index: u64, size: u64, next: &mut u8) -> (Hash, Vec<Hash>) {
    if size == 1 {
        return (own, Vec::new());
    }
    let k = split(size);
    let left = index < k;
    let (hash, mut proof) = if left {
        root_from(own, index, k, next)
    } else {
        root_from(own, index - k, size - k, next)
    };
    *next += 1;
    let sibling = [*next; 32];
    proof.push(sibling);
    let hash = if left {
        node(&hash, &sibling)
    } else {
        node(&sibling, &hash)
    };
    (hash, proof)
}

fn literal(bytes: &[u8]) -> String {
    let mut text = String::from("b\"");
    for byte in bytes {
        write!(text, "\\x{byte:02x}").unwrap();
    }
    text + "\""
}

fn list(hashes: &[Hash]) -> String {
    let hashes: Vec<_> = hashes.iter().map(|hash| literal(hash)).collect();
    format!("[{}]", hashes.join(", "))
}

fn proof_of(name: &str, capacity: usize, hashes: &[Hash]) -> String {
    let count = hashes.len();
    format!(
        "    let {name}: Vec<[u8; 32], {capacity}> = vec::from_array::<[u8; 32], {count}, {capacity}>({});\n",
        list(hashes)
    )
}

#[test]
fn the_tests_of_the_module_and_of_the_release_log_agree_on_both_engines() {
    let module = preview::check("std/merkle.mb", std_file).checked.unwrap();
    assert_eq!(secrecy::check(&module.program), []);
    let options = InterpOptions::default();
    all_pass(&module.program, &options);
    all_pass(&program(RELEASE_LOG).checked().program, &options);
}

#[test]
fn trees_of_up_to_30_entries_have_the_roots_and_proofs_of_the_definition() {
    let entries: Vec<Vec<u8>> = (0..30).map(|i| vec![i; usize::from(i) * 3]).collect();
    let mut tests = String::from(
        "fn entry(i: u64) -> bytes {
    return wire::from_array([i as u8; 90])[0..3 * i];
}
fn leaves<const N: usize>(size: u64) -> Vec<[u8; 32], N> {
    let mut found: Vec<[u8; 32], N> = Vec::empty();
    for i in 0..size {
        found = match push(found, merkle::leaf(entry(i))) {
            Result::Ok(longer) => longer,
            Result::Err(full) => found,
        };
    }
    return found;
}\n",
    );
    for (capacity, size) in [
        (1u64, 1),
        (2, 2),
        (3, 3),
        (4, 3),
        (5, 5),
        (8, 7),
        (9, 9),
        (15, 15),
        (16, 15),
        (17, 17),
        (30, 29),
        (30, 30),
    ] {
        let entries = &entries[..size];
        let expected = literal(&root(entries));
        let height = capacity.next_power_of_two().ilog2();
        writeln!(
            tests,
            "test \"root of {size} in {capacity}\" {{
    assert(merkle::root(leaves::<{capacity}>({size})) == {expected});
}}"
        )
        .unwrap();
        let mut indexes = vec![0, size / 2, size - 1];
        indexes.dedup();
        for index in indexes {
            let hashes = path(index, entries);
            let proof = format!(
                "vec::from_array::<[u8; 32], {}, {height}>({})",
                hashes.len(),
                list(&hashes)
            );
            writeln!(
                tests,
                "test \"proof of {index} of {size} in {capacity}\" {{
    assert(merkle::prove(leaves::<{capacity}>({size}), {index}) == Option::Some({proof}));
    assert(merkle::verify({}, {index}, {size}, {proof}, {expected}));
}}",
                literal(&entries[index])
            )
            .unwrap();
        }
    }
    passes(&tests);
}

#[test]
fn a_proof_of_up_to_30_hashes_is_checked_at_any_64_bit_index() {
    let mut tests = String::new();
    for (index, size) in [
        (0, 1 << 30),
        ((1 << 30) - 1, 1 << 30),
        (123_456_789, 400_000_001),
        (400_000_000, 400_000_001),
        (1 << 40, (1 << 40) + 3),
        ((1 << 63) + 5, (1 << 63) + 6),
        ((1 << 63) + (1 << 20), (1 << 63) + (1 << 20) + 1),
    ] {
        let (expected, hashes) = root_from(leaf(b"entry"), index, size, &mut 0);
        let expected = literal(&expected);
        let short = &hashes[..hashes.len() - 1];
        let mut swapped = hashes.clone();
        swapped.reverse();
        writeln!(tests, "test \"{index} of {size}\" {{").unwrap();
        tests += &proof_of("proof", 30, &hashes);
        writeln!(
            tests,
            "    assert(merkle::verify(b\"entry\", {index}, {size}, proof, {expected}));
    assert(!merkle::verify(b\"entry\", {}, {size}, proof, {expected}));
    assert(!merkle::verify(b\"Entry\", {index}, {size}, proof, {expected}));
}}
test \"{index} of {size}, damaged\" {{",
            index ^ 1
        )
        .unwrap();
        tests += &proof_of("short", 30, short);
        tests += &proof_of("swapped", 30, &swapped);
        writeln!(
            tests,
            "    assert(!merkle::verify(b\"entry\", {index}, {size}, short, {expected}));
    assert({} || !merkle::verify(b\"entry\", {index}, {size}, swapped, {expected}));",
            swapped == hashes
        )
        .unwrap();
        if hashes.len() < 30 {
            let mut long = hashes.clone();
            long.push([0; 32]);
            tests += &proof_of("long", 30, &long);
            writeln!(
                tests,
                "    assert(!merkle::verify(b\"entry\", {index}, {size}, long, {expected}));"
            )
            .unwrap();
        }
        tests += "}\n";
    }
    passes(&tests);
}

#[test]
fn a_missing_hash_that_equals_the_computed_one_is_refused() {
    let mut tests = String::new();
    for half in [1, 2, 1 << 29] {
        let (hash, short) = root_from(leaf(b"entry"), 0, half, &mut 0);
        let expected = literal(&node(&hash, &hash));
        let size = 2 * half;
        let mut whole = short.clone();
        whole.push(hash);
        writeln!(tests, "test \"0 of {size}, equal halves\" {{").unwrap();
        tests += &proof_of("short", 30, &short);
        tests += &proof_of("whole", 30, &whole);
        writeln!(
            tests,
            "    assert(merkle::verify(b\"entry\", 0, {size}, whole, {expected}));
    assert(!merkle::verify(b\"entry\", 0, {size}, short, {expected}));
}}"
        )
        .unwrap();
    }
    passes(&tests);
}

#[test]
fn a_tree_that_exceeds_the_default_profile_is_refused_before_it_runs() {
    for call in [
        "let none: Vec<[u8; 32], 32> = Vec::empty();
    assert(merkle::root(none) == merkle::root(none));",
        "let none: Vec<[u8; 32], 32> = Vec::empty();
    assert(merkle::prove(none, 0) == Option::None);",
        "let none: Vec<[u8; 32], 31> = Vec::empty();
    assert(!merkle::verify(b\"\", 0, 0, none, [0; 32]));",
    ] {
        let whole = program(&format!("{HEAD}test \"large\" {{\n    {call}\n}}"));
        let options = InterpOptions::default();
        let profile = Profile::default_profile();
        let report = run_tests_differential(&whole.checked().program, &profile, &options);
        let compiled = &report.tests[0].compiled;
        assert!(
            matches!(compiled, CompiledTestOutcome::LowerRejected { .. }),
            "{call}: {compiled:?}"
        );
    }
}

#[test]
fn a_tree_without_room_for_an_entry_has_no_proof_type() {
    let source = format!(
        "{HEAD}test \"none\" {{
    let none: Vec<[u8; 32], 0> = Vec::empty();
    assert(merkle::prove(none, 0) == Option::None);
}}"
    );
    let rejected = load(&source).expect_err("a capacity of 0");
    let found: Vec<_> = rejected.diagnostics.iter().map(|d| d.code).collect();
    assert_eq!(found, [codes::UNSATISFIED]);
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
fn an_entry_and_a_hash_may_be_secret() {
    for (result, body) in [
        ("[u8; 32]", "merkle::leaf(wire::from_array(x))"),
        ("[u8; 32]", "merkle::node(x, [0; 32])"),
        ("[u8; 32]", "merkle::node([0; 32], x)"),
        (
            "bool",
            "merkle::verify(wire::from_array(x), i, n, p, [0; 32])",
        ),
        ("bool", "merkle::verify(b\"\", i, n, p, x)"),
    ] {
        let function = |label: &str| {
            format!(
                "fn f(x: secret [u8; 32], i: u64, n: u64, p: Vec<[u8; 32], 3>) -> {label}{result} {{ return {body}; }}"
            )
        };
        assert_eq!(findings(&function("")), [""; 0], "{body}");
        assert_eq!(
            findings(&function("public ")),
            [codes::SECRET_TO_PUBLIC],
            "{body}"
        );
    }
}

#[test]
fn a_list_an_index_and_a_size_must_be_public() {
    for (secret, body) in [
        ("Vec<[u8; 32], 3>", "merkle::root(x) == [0; 32]"),
        ("Vec<[u8; 32], 3>", "merkle::prove(x, i) == Option::None"),
        ("u64", "merkle::prove(p, x) == Option::None"),
        ("u64", "merkle::verify(b\"\", x, i, p, [0; 32])"),
        ("u64", "merkle::verify(b\"\", i, x, p, [0; 32])"),
        (
            "Vec<[u8; 32], 3>",
            "merkle::verify(b\"\", i, i, x, [0; 32])",
        ),
    ] {
        let function = format!(
            "fn f(x: secret {secret}, i: u64, p: Vec<[u8; 32], 3>) -> bool {{ return {body}; }}"
        );
        assert_eq!(findings(&function), [codes::SECRET_IN_CALLEE], "{function}");
    }
}
