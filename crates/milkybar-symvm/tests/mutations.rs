#[path = "common/engines.rs"]
mod engines;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use std::collections::BTreeSet;

use engines::{
    Found, Subject, VM_ONLY, VmOnly, corpus, kinds, profile, proved_only_by_the_vm, proves_a_goal,
    subject, text, unjustified, vm_attack,
};
use milkybar_core::ast::{
    BindingKind, LeakDecl, LocalStmt, Protocol, RoleItem, StepItem, ThreatDecl, TimedCorrupt,
};
use milkybar_core::attack::{AttackOptions, attack, attack_with_summary};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::group::Profile;
use milkybar_host::replay::StateReplay;

/// The examples of `docs` that write out the only encoding and hash of their group, and are
/// otherwise those of the same name in `corpus`. The engines get the same mutations from both.
const SAME_AS_IN_CORPUS: [&str; 7] = [
    "chaum_pedersen.mb",
    "dh_mac_hash.mb",
    "elgamal_exchange.mb",
    "pedersen_hiding.mb",
    "pedersen_opening.mb",
    "replay_fiat_shamir.mb",
    "weak_fiat_shamir.mb",
];

fn is_same_as_in_corpus(name: &str) -> bool {
    (name.strip_prefix("examples/docs/")).is_some_and(|file| SAME_AS_IN_CORPUS.contains(&file))
}

fn without_spans(text: &str) -> String {
    let mut parts = text.split("Span {");
    let before = parts.next().unwrap_or_default();
    let after = parts.map(|part| part.split_once('}').expect("the end of a span").1);
    std::iter::once(before).chain(after).collect()
}

/// All that the engines read of an example, without the source positions: its group as they
/// resolve it, the protocol, the record and the summary of the roles, and the bytecode.
fn read_by_the_engines(example: &str) -> (Profile, String, Vec<Option<Vec<u8>>>) {
    let Subject {
        mut proto,
        generated,
        artifacts,
        summary,
    } = subject(&text(example)).unwrap_or_else(|why| panic!("{example}: {why}"));
    let group = proto.group_profile().expect("a group");
    for declared in &mut proto.groups {
        declared.clauses = None;
    }
    let read = without_spans(&format!("{proto:?} {generated:?} {summary:?}"));
    let sets = artifacts.roles.iter().chain([&artifacts.global_verify]);
    let code = sets.map(|set| set.as_ref().map(|set| set.bytes.clone()));
    (group, read, code.collect())
}

#[test]
fn an_example_is_skipped_only_if_the_engines_read_the_same_one_in_corpus() {
    for file in SAME_AS_IN_CORPUS {
        let skipped = read_by_the_engines(&format!("docs/{file}"));
        let kept = read_by_the_engines(&format!("corpus/{file}"));
        assert_eq!(skipped.0, kept.0, "{file}: the group");
        assert!(skipped.1 == kept.1, "{file}: the protocol or its roles");
        assert!(skipped.2 == kept.2, "{file}: the bytecode");
    }
}

#[test]
fn an_exception_needs_a_difference_and_a_reason() {
    let found = |goals: &[&str]| -> BTreeSet<Found> {
        let found = goals
            .iter()
            .map(|goal| ("a.mb".into(), None, goal.to_string()));
        found.collect()
    };
    let listed = |goal, reason| VmOnly {
        example: "a.mb",
        mutation: None,
        goal,
        reason,
    };
    let explained = listed("secrecy A.x", "both claims are the same");
    let unexplained = listed("secrecy A.x", " ");
    assert!(unjustified(&found(&["secrecy A.x"]), &[&explained]).is_empty());
    let wrong: [(&[&str], &[&VmOnly]); 4] = [
        (&["secrecy A.x"], &[]),
        (&["secrecy A.x", "secrecy A.y"], &[&explained]),
        (&[], &[&explained]),
        (&["secrecy A.x"], &[&unexplained]),
    ];
    for (goals, listed) in wrong {
        let failures = unjustified(&found(goals), listed);
        assert_eq!(failures.len(), 1, "{goals:?}: {failures:?}");
    }
}

/// The changes of the threat block, by name. None of them changes the code of a role.
fn threat_mutations(proto: &Protocol) -> Vec<(String, Protocol)> {
    let threat = proto.threat.clone().unwrap_or(ThreatDecl {
        sessions: Vec::new(),
        network: None,
        passive: false,
        corrupt: Vec::new(),
        corrupt_after: Vec::new(),
        leaks: Vec::new(),
        interleave: false,
        rom_programmable: false,
        span: proto.span,
    });
    let mut mutations = Vec::new();
    let mut add = |name: String, change: &dyn Fn(&mut ThreatDecl)| {
        let mut threat = threat.clone();
        change(&mut threat);
        let mut mutated = proto.clone();
        mutated.threat = Some(threat);
        mutations.push((name, mutated));
    };
    let first = proto.steps.first().map(|step| &step.name);
    for role in &proto.roles {
        let owner = &role.name;
        add(format!("corrupt {}", owner.name), &|t| {
            t.corrupt.push(owner.clone());
        });
        if let Some(step) = first {
            let name = format!("corrupt {} after step {}", owner.name, step.name);
            add(name, &|t| {
                t.corrupt_after.push(TimedCorrupt {
                    role: owner.clone(),
                    after_step: step.clone(),
                    span: t.span,
                });
            });
        }
        for item in &role.items {
            let RoleItem::Binding(b) = item else { continue };
            if !matches!(b.kind, BindingKind::Secret | BindingKind::Nonce) {
                continue;
            }
            for step in std::iter::once(None).chain(first.map(Some)) {
                let after = step.map_or_else(String::new, |s| format!(" after step {}", s.name));
                add(
                    format!("leak {}.{}{after}", owner.name, b.name.name),
                    &|t| {
                        t.leaks.push(LeakDecl {
                            owner: owner.clone(),
                            var: b.name.clone(),
                            after_step: step.cloned(),
                            span: t.span,
                        });
                    },
                );
            }
        }
    }
    add("other `interleave`".into(), &|t| {
        t.interleave = !t.interleave;
    });
    add("other `rom programmable`".into(), &|t| {
        t.rom_programmable = !t.rom_programmable;
    });
    add("other `network`".into(), &|t| {
        t.passive = !t.passive;
        t.network = None;
    });
    mutations
}

/// The texts in which one `secret` or `nonce` is `public` or a `let` instead, by name.
fn kind_mutations(proto: &Protocol, source: &str) -> Vec<(String, String)> {
    let set_up = (proto.roles.iter()).flat_map(|role| {
        let bindings = role.items.iter().filter_map(|item| match item {
            RoleItem::Binding(b) => Some(b),
            RoleItem::Knows(_) => None,
        });
        bindings.map(move |b| (&role.name.name, b))
    });
    let blocks = (proto.steps.iter().flat_map(|step| &step.items)).filter_map(|item| match item {
        StepItem::RoleBlock(block) => Some(block),
        StepItem::Send(_) => None,
    });
    let bound = blocks.flat_map(|block| {
        let bindings = block.stmts.iter().filter_map(|stmt| match stmt {
            LocalStmt::Binding(b) => Some(b),
            _ => None,
        });
        bindings.map(move |b| (&block.role.name, b))
    });
    let mut mutations = Vec::new();
    for (role, b) in set_up.chain(bound) {
        let from = match b.kind {
            BindingKind::Secret => "secret",
            BindingKind::Nonce => "nonce",
            BindingKind::Public | BindingKind::Let => continue,
        };
        let name = &b.name.name;
        let before = source[..b.name.span.start].trim_end();
        let at = (before.strip_suffix(from))
            .unwrap_or_else(|| panic!("no `{from}` before `{name}` in {before}"))
            .len();
        for to in ["public", "let"] {
            let text = [&source[..at], to, &source[at + from.len()..]].concat();
            mutations.push((format!("`{to}` for `{from}` {role}.{name}"), text));
        }
    }
    mutations
}

/// The goals of `proto`, whose code is that of `subject`, that only the VM engine proves.
fn vm_only(proto: &Protocol, subject: &Subject) -> Vec<String> {
    let options = AttackOptions::default();
    let rng = || Sha256CtrDrbg::new([0x5a; 32]);
    let Subject {
        generated,
        artifacts,
        summary,
        ..
    } = subject;
    let replay = StateReplay::new(generated, artifacts, profile()).expect("interprets");
    let vm = attack_with_summary(proto, summary, Some(&replay), &options, &mut rng());
    let vm = kinds(&vm.expect("the VM engine runs"));
    if !proves_a_goal(&vm) {
        return Vec::new();
    }
    let ast = attack(proto, &options, &mut rng()).expect("the AST engine runs");
    proved_only_by_the_vm(&kinds(&ast), &vm)
}

#[test]
fn no_mutation_of_an_example_is_proved_only_by_the_vm() {
    let threats = corpus(|name, s| {
        if is_same_as_in_corpus(&name) {
            return None;
        }
        let report = vm_attack(&s, &AttackOptions::default()).ok()?;
        if !proves_a_goal(&kinds(&report)) {
            return None;
        }
        let mutations = threat_mutations(&s.proto);
        let count = mutations.len();
        let mut found = Vec::new();
        for (mutation, proto) in mutations {
            let goals = vm_only(&proto, &s).into_iter();
            found.extend(goals.map(|goal| (name.clone(), Some(mutation.clone()), goal)));
        }
        let source = text(name.strip_prefix("examples/").expect("an example"));
        let kinds: Vec<_> = (kind_mutations(&s.proto, &source).into_iter())
            .map(|(mutation, text)| (name.clone(), mutation, text))
            .collect();
        Some((count, found, kinds))
    });
    let (mut examples, mut mutated) = (0, 0);
    let (mut found, mut texts) = (BTreeSet::new(), Vec::new());
    for (count, vm_only, kinds) in threats.into_iter().flatten() {
        examples += 1;
        mutated += count;
        found.extend(vm_only);
        texts.extend(kinds);
    }
    let kinds = replay::in_parallel(&texts, |(name, mutation, text)| {
        let subject = subject(text).unwrap_or_else(|why| panic!("{name}: {mutation}: {why}"));
        let goals = vm_only(&subject.proto, &subject).into_iter();
        let found = goals.map(|goal| (name.clone(), Some(mutation.clone()), goal));
        found.collect::<Vec<_>>()
    });
    found.extend(kinds.into_iter().flatten());
    eprintln!(
        "{examples} examples with a goal that the VM engine proves: {mutated} mutations of the \
         threat block, {} of a binding",
        texts.len()
    );
    assert!(mutated > 0 && !texts.is_empty());
    let listed: Vec<_> = VM_ONLY.iter().filter(|e| e.mutation.is_some()).collect();
    let failures = unjustified(&found, &listed);
    assert!(failures.is_empty(), "{failures:#?}");
}
