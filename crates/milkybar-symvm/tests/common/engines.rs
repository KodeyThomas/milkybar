//! Attacks on a protocol with both engines, and the goals that only the VM engine proves. A test
//! that includes this file also includes `replay.rs` of `milkybar-proto`.

#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use milkybar_core::ast::Protocol;
use milkybar_core::attack::summary::Summary;
use milkybar_core::attack::{AttackOptions, AttackReport, Verdict, attack_with_summary};
use milkybar_core::span::Diagnostic;
use milkybar_host::replay::StateReplay;
use milkybar_proto::Generated;
use milkybar_proto::artifact::Artifacts;
use milkybar_symvm::summary::summarize;
use milkybar_vm::Profile;
use rand_core::{CryptoRng, OsRng, RngCore};

use super::replay::{self, Root};

pub fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

pub struct Subject {
    pub proto: Protocol,
    pub generated: Generated,
    pub artifacts: Artifacts,
    pub summary: Summary,
}

pub fn subject(source: &str) -> Result<Subject, String> {
    let root = Root::read(source)?;
    compiled(&root).ok_or_else(|| "no VM runs the protocol".into())
}

/// The code of a protocol and its summary, or none if no VM runs it.
pub fn compiled(root: &Root) -> Option<Subject> {
    let (generated, artifacts) = root.lowered(&profile())?;
    let summary = summarize(&generated, &artifacts, &profile(), 16);
    Some(Subject {
        proto: root.protocol().clone(),
        generated,
        artifacts,
        summary,
    })
}

pub fn text(example: &str) -> String {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    std::fs::read_to_string(examples.join(example)).unwrap()
}

pub fn vm_attack(subject: &Subject, options: &AttackOptions) -> Result<AttackReport, Diagnostic> {
    vm_attack_on(&subject.proto, subject, options, &mut OsRng)
}

/// The attack on `proto`, whose code is that of `subject`.
pub fn vm_attack_on(
    proto: &Protocol,
    subject: &Subject,
    options: &AttackOptions,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<AttackReport, Diagnostic> {
    let Subject {
        generated,
        artifacts,
        summary,
        ..
    } = subject;
    let replay = StateReplay::new(generated, artifacts, profile()).expect("interprets");
    attack_with_summary(proto, summary, Some(&replay), options, rng)
}

pub fn corpus<T: Send>(f: impl Fn(String, Subject) -> T + Sync) -> Vec<T> {
    let examples = replay::examples();
    let workers = thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let next = AtomicUsize::new(0);
    let work = || {
        let mut done = Vec::new();
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some((name, source)) = examples.get(i) else {
                return done;
            };
            if let Ok(subject) = subject(source) {
                done.push((i, f(name.clone(), subject)));
            }
        }
    };
    let mut results: Vec<(usize, T)> = thread::scope(|s| {
        let handles: Vec<_> = (0..workers).map(|_| s.spawn(work)).collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect()
    });
    results.sort_by_key(|r| r.0);
    results.into_iter().map(|r| r.1).collect()
}

pub fn kind(v: &Verdict) -> &'static str {
    match v {
        Verdict::Holds(_) => "HOLDS",
        Verdict::Violated { .. } => "VIOLATED",
        Verdict::Unknown(_) => "UNKNOWN",
        Verdict::Unsupported(_) => "UNSUPPORTED",
        Verdict::Vacuous(_) => "VACUOUS",
    }
}

pub fn kinds(r: &AttackReport) -> Vec<(String, &'static str)> {
    (r.results.iter())
        .map(|g| (g.goal.clone(), kind(&g.verdict)))
        .collect()
}

pub fn proves_a_goal(verdicts: &[(String, &str)]) -> bool {
    verdicts.iter().any(|(_, verdict)| *verdict == "HOLDS")
}

/// A goal that the VM engine proves and the AST engine does not.
pub struct VmOnly {
    pub example: &'static str,
    /// The name of the mutation, or none for the example as it is written.
    pub mutation: Option<&'static str>,
    pub goal: &'static str,
    pub reason: &'static str,
}

/// The only goals that the VM engine may prove alone. One that no test finds fails.
pub const VM_ONLY: &[VmOnly] = &[];

pub type Found = (String, Option<String>, String);

pub fn unjustified(found: &BTreeSet<Found>, listed: &[&VmOnly]) -> Vec<String> {
    let places: BTreeSet<Found> = (listed.iter())
        .map(|e| {
            let mutation = e.mutation.map(String::from);
            (e.example.to_string(), mutation, e.goal.to_string())
        })
        .collect();
    let new = (found.difference(&places)).map(|f| format!("only the VM engine proves {f:?}"));
    let unused = (places.difference(found)).map(|f| format!("no test finds the exception {f:?}"));
    let unexplained = (listed.iter())
        .filter(|e| e.reason.trim().is_empty())
        .map(|e| format!("no reason for the exception on {}: {}", e.example, e.goal));
    new.chain(unused).chain(unexplained).collect()
}

pub fn proved_only_by_the_vm(ast: &[(String, &str)], vm: &[(String, &str)]) -> Vec<String> {
    assert_eq!(ast.len(), vm.len(), "{ast:?} {vm:?}");
    (ast.iter().zip(vm))
        .inspect(|((a, _), (v, _))| assert_eq!(a, v))
        .filter(|((_, ast), (_, vm))| *vm == "HOLDS" && *ast != "HOLDS")
        .map(|(_, (goal, _))| goal.clone())
        .collect()
}
