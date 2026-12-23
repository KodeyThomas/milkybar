#[path = "common/false_holds.rs"]
mod false_holds;
#[path = "common/rendered.rs"]
mod rendered;
#[path = "common/trees.rs"]
mod trees;

use std::collections::BTreeMap;

use false_holds::{Case, Drbg, case_count, env_seed, generate, hex};
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_core::{ast, parser, span};
use rendered::tree;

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

#[test]
fn the_generated_trees_are_those_of_the_legacy_parser() {
    let mut master = Drbg::new(env_seed());
    for _ in 0..case_count() {
        let proto = generate(master.sub_seed()).proto;
        let every: Vec<_> = (0..proto.noise).collect();
        let dropped = (0..=proto.noise).map(|n| &every[..n]);
        for drop in dropped.chain(every.chunks(1)) {
            let source = proto.render(drop);
            assert_eq!(parser::parse_str(&source), Ok(tree(&source)), "{source}");
        }
    }
}

#[test]
fn write_the_generated_protocols() {
    use sha2::{Digest, Sha256};
    let mut master = Drbg::new(env_seed());
    let mut text = String::new();
    for _ in 0..case_count() {
        let case = generate(master.sub_seed());
        let source = case.proto.render(&[]);
        let tree = parser::parse_str(&source).unwrap();
        let digest = Sha256::digest(trees::write(&tree));
        let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        text += &format!("== {} {digest}\n{source}\n", case.shape);
    }
    let records = std::path::PathBuf::from(std::env::var_os("RECORDS").expect("RECORDS"));
    std::fs::write(records.join("generated.txt"), text).unwrap();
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
