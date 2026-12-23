use std::collections::BTreeSet;

use super::replay;

const NAMES: &str = include_str!("../../../milkybar-proto/tests/expected/runnable.txt");
/// It has no group, so no list has it, and it has no twin.
pub const GROUPLESS: &str = "examples/primitives/hash_commit.mb";
const OVER_SECP256K1: [&str; 3] = [
    "examples/groups/commit_reveal_secp256k1.mb",
    "examples/groups/diffie_hellman_secp256k1.mb",
    "examples/groups/schnorr_secp256k1.mb",
];

/// The examples that name secp256k1, and the twins of all.
pub fn secp256k1_examples() -> Vec<(String, String)> {
    let mut examples = replay::examples();
    examples.retain(|(_, text)| text.contains("Secp256k1"));
    examples.extend(replay::twins());
    examples
}

/// Requires every example over secp256k1 that the legacy frontend ran, and none without a group.
pub fn expect_secp256k1(found: &BTreeSet<String>) {
    expect_all("secp256k1", found);
    for name in OVER_SECP256K1 {
        assert!(found.contains(name), "not run: {name}");
    }
    let mut names = found.iter();
    assert!(!names.any(|name| name.starts_with(GROUPLESS)));
}

/// Requires every example over `curve` that the legacy frontend ran.
pub fn expect_all(curve: &str, found: &BTreeSet<String>) {
    let (_, rest) = (NAMES.split_once(&format!("== over {curve}\n"))).expect("a list");
    let names = rest.split("\n== ").next().unwrap_or(rest).lines();
    let missing: Vec<_> = names.filter(|name| !found.contains(*name)).collect();
    assert!(missing.is_empty(), "not run: {missing:#?}");
}
