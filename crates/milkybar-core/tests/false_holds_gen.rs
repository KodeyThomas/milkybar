#[path = "common/false_holds.rs"]
mod false_holds;
#[path = "common/rendered.rs"]
mod rendered;
#[path = "common/trees.rs"]
mod trees;

use std::collections::BTreeMap;

use false_holds::{Case, Drbg, case_count, env_seed, generate, hex};
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::{ast, span};
use rendered::tree;
use sha2::{Digest, Sha256};
use trees::{entries, write};

const KEPT: &str = include_str!("kept/generated.txt");

fn verdict(src: &str, seed: [u8; 32]) -> &'static str {
    let report = attack(&tree(src), &AttackOptions::default(), &mut Drbg::new(seed))
        .unwrap_or_else(|e| panic!("generator bug: {e:?}\n{src}"));
    assert_eq!(report.results.len(), 1, "one goal per protocol\n{src}");
    match report.results[0].verdict {
        Verdict::Holds(_) => "HOLDS",
        Verdict::Violated { .. } => "VIOLATED",
        Verdict::Unknown(_) => "UNKNOWN",
        Verdict::Unsupported(_) => "UNSUPPORTED",
        Verdict::Vacuous(_) => "VACUOUS",
    }
}

fn minimise(case: &Case, seed: [u8; 32], bad: &str) -> String {
    let mut drop = Vec::new();
    for id in 0..case.proto.noise {
        drop.push(id);
        if verdict(&case.proto.render(&drop), seed) != bad {
            drop.pop();
        }
    }
    case.proto.render(&drop)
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
fn derivable_targets_never_hold() {
    let seed = env_seed();
    let cases = case_count();
    let mut master = Drbg::new(seed);
    let mut tally: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut failures = Vec::new();
    for i in 0..cases {
        let case_seed = master.sub_seed();
        let case = generate(case_seed);
        let src = case.proto.render(&[]);
        let v = verdict(&src, case_seed);
        *tally.entry((case.shape, v)).or_default() += 1;
        if !matches!(v, "VIOLATED" | "UNKNOWN") {
            failures.push(format!(
                "case {i} ({}), case seed {}: {v}\nwhy the target is derivable: {}\n{}",
                case.shape,
                hex(&case_seed),
                case.why,
                minimise(&case, case_seed, v)
            ));
        }
    }
    eprintln!("false-holds seed {} cases {cases}", hex(&seed));
    for ((shape, v), n) in &tally {
        eprintln!("  {shape:20} {v:8} {n}");
    }
    assert!(
        failures.is_empty(),
        "seed {}: {} of {cases} derivable targets not VIOLATED/UNKNOWN\n\n{}",
        hex(&seed),
        failures.len(),
        failures.join("\n\n")
    );
}
