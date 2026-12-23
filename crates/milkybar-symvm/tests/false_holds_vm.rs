//! The cases of `false_holds_gen.rs` in `milkybar-core`, attacked by the VM engine.

#[path = "common/engines.rs"]
mod engines;
#[path = "../../milkybar-core/tests/common/false_holds.rs"]
mod false_holds;
#[path = "../../milkybar-core/tests/common/rendered.rs"]
mod rendered;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use engines::{compiled, vm_attack_on};
use false_holds::{
    Drawn, Drbg, case_count, compromised, derivable, env_seed, expect_no_proof, only_verdict,
};
use milkybar_core::attack::summary::Summary;
use milkybar_core::attack::{AttackOptions, attack_with_summary};
use milkybar_core::{ast, span};
use replay::Root;

/// The verdict of `scan --engine vm`, which attacks a protocol that no VM runs, such as one with
/// ML-KEM, with a summary that says so.
fn verdict(source: &str, seed: [u8; 32]) -> &'static str {
    let root = Root::read(&rendered::unified(source))
        .unwrap_or_else(|why| panic!("generator bug: {why}\n{source}"));
    let (options, mut rng) = (AttackOptions::default(), Drbg::new(seed));
    let report = if let Some(subject) = compiled(&root) {
        vm_attack_on(&subject.proto, &subject, &options, &mut rng)
    } else {
        let nothing = Summary {
            gap: Some("the protocol does not lower".into()),
            ..Summary::default()
        };
        attack_with_summary(root.protocol(), &nothing, None, &options, &mut rng)
    };
    let report = report.unwrap_or_else(|e| panic!("generator bug: {e:?}\n{source}"));
    only_verdict(&report, source)
}

fn search(cases: &[Drawn]) {
    expect_no_proof(&replay::in_parallel(cases, |case| case.judge(verdict)));
}

/// The first third of the cases, because one takes the VM engine many times as long as the AST
/// engine.
#[test]
fn the_vm_engine_never_proves_a_derivable_target() {
    search(&derivable(env_seed(), case_count().div_ceil(3)));
}

#[test]
fn the_vm_engine_never_proves_a_goal_of_a_compromised_protocol() {
    search(&compromised(env_seed(), case_count()));
}
