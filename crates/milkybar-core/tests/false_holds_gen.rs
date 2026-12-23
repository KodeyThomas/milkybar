#[path = "common/false_holds.rs"]
mod false_holds;
#[path = "common/rendered.rs"]
mod rendered;
#[path = "common/trees.rs"]
mod trees;

use false_holds::{
    DEFAULT_SEED, Drawn, Drbg, case_count, compromised, derivable, env_seed, expect_no_proof,
    only_verdict,
};
use milkybar_core::attack::{AttackOptions, attack};
use milkybar_core::{ast, span};
use rendered::tree;
use sha2::{Digest, Sha256};
use trees::{entries, write};

const KEPT: &str = include_str!("kept/generated.txt");

fn verdict(src: &str, seed: [u8; 32]) -> &'static str {
    let report = attack(&tree(src), &AttackOptions::default(), &mut Drbg::new(seed))
        .unwrap_or_else(|e| panic!("generator bug: {e:?}\n{src}"));
    only_verdict(&report, src)
}

fn search(cases: &[Drawn]) {
    let judged: Vec<_> = cases.iter().map(|case| case.judge(verdict)).collect();
    expect_no_proof(&judged);
}

/// `kept/generated.txt` has the first protocols of the default seed, each with the shape that wrote
/// it and the digest of the tree that the legacy parser gave for it.
#[test]
fn the_tree_of_each_kept_protocol_is_the_one_of_the_legacy_parser() {
    for entry in entries(KEPT) {
        let digest = Sha256::digest(write(&tree(entry.text)));
        let found: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(found, entry.sha256, "{}\n{}", entry.name, entry.text);
    }
}

#[test]
fn the_default_seed_still_gives_the_kept_protocols() {
    let kept = entries(KEPT);
    let drawn = derivable(DEFAULT_SEED, kept.len());
    for (kept, drawn) in kept.iter().zip(&drawn) {
        assert_eq!(kept.name, drawn.case.shape, "case {}", drawn.at);
        assert_eq!(kept.text, drawn.text(), "case {}", drawn.at);
    }
}

#[test]
fn derivable_targets_never_hold() {
    search(&derivable(env_seed(), case_count()));
}

#[test]
fn goals_of_a_compromised_protocol_never_hold() {
    search(&compromised(env_seed(), case_count()));
}
