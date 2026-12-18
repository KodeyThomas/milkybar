use super::*;
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_host::SplitMix64;

fn example(path: &str) -> (String, Protocol) {
    let path = format!("{}/../../examples/{path}", env!("CARGO_MANIFEST_DIR"));
    let source = std::fs::read_to_string(path).unwrap();
    let proto = milkybar_core::parser::parse_str(&source).unwrap();
    (source, proto)
}

/// The protocol's first `ATTACK` trace.
fn first_attack(proto: &Protocol) -> AttackTrace {
    let report = attack(proto, &AttackOptions::default(), &mut SplitMix64(7)).unwrap();
    report
        .results
        .into_iter()
        .find_map(|r| match r.verdict {
            Verdict::Attack { attack_trace, .. } => Some(*attack_trace),
            _ => None,
        })
        .expect("an attack")
}

/// In this attack Alice rejects in step `respond`, and the attacker sends `tA` in her name. With
/// that `assert` skipped in her generated code, the VM's Alice sends `tA` herself.
#[test]
fn a_role_that_skips_an_assert_is_not_reproduced() {
    let profile = Profile::default_profile();
    let (source, proto) = example("corpus/reflection_tag_confirmation.mb");
    let trace = first_attack(&proto);
    assert!(trace.wires.iter().any(|w| w.injected));
    let lowered = Lowered::new(&proto, &source, &profile).unwrap();
    assert!(matches!(
        lowered.replay(&profile, &trace),
        Replay::Confirmed { .. }
    ));

    let mut host = Host::new(&lowered.g, &lowered.artifacts, profile.clone());
    host.sessions = trace.sessions;
    let mut net = ScriptedNetwork::new(&lowered.g, &trace).unwrap();
    let run = host.run(&mut TraceDraws::new(&trace), &mut net).unwrap();
    let alice = lowered.role("Alice").unwrap();
    let Some(Abort::Rejected(site)) = &run.sessions[0].aborted[alice] else {
        panic!("Alice does not reject")
    };
    let mut broken = lowered.g.clone();
    let mut lines: Vec<&str> = broken.source.lines().collect();
    assert!(lines[site.line - 1].trim_start().starts_with("assert("));
    lines[site.line - 1] = "    assert(true);";
    broken.source = lines.join("\n") + "\n";
    let broken = Lowered::from_generated(&source, broken, &profile).unwrap();
    let replay = broken.replay(&profile, &trace).to_string();
    assert!(
        replay.starts_with(
            "NOT reproduced on vm-isa-1: role Alice, step respond, variable tA, session 0: expected nothing sent, got Bytes("
        ),
        "{replay}"
    );
}

/// The derived secret is checked against the owner's serialised state, not the trace.
#[test]
fn a_wrong_secret_is_not_reproduced() {
    let profile = Profile::default_profile();
    let (source, proto) = example("goals/bad_mask_cancel.mb");
    let mut trace = first_attack(&proto);
    let lowered = Lowered::new(&proto, &source, &profile).unwrap();
    assert!(matches!(
        lowered.replay(&profile, &trace),
        Replay::Confirmed { .. }
    ));
    let AttackClaim::SecrecyDerived { value, .. } = &mut trace.claim else {
        panic!("a secrecy claim")
    };
    let Value::Scalar(s) = value else {
        panic!("a scalar secret")
    };
    *s = *s + *s;
    let replay = lowered.replay(&profile, &trace).to_string();
    assert!(
        replay.starts_with("NOT reproduced on vm-isa-1: role Alice, ")
            && replay.contains("variable x: expected "),
        "{replay}"
    );
}
