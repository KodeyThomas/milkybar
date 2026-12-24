use super::*;
use milkybar_core::attack::{AttackOptions, Verdict, attack};
use milkybar_host::SplitMix64;
use milkybar_lang::{module, preview};
use milkybar_proto::plan::Program;

/// An example and the same text with one piece of it replaced.
fn example(path: &str, replaced: Option<(&str, &str)>) -> (String, Program) {
    let path = format!("{}/../../examples/{path}", env!("CARGO_MANIFEST_DIR"));
    let mut source = std::fs::read_to_string(&path).unwrap();
    if let Some((from, to)) = replaced {
        assert!(source.contains(from), "{path} has no `{from}`");
        source = source.replacen(from, to, 1);
    }
    let loaded = preview::check(&path, |wanted| {
        if wanted == path {
            Some(source.clone())
        } else {
            module::std_file(wanted)
        }
    });
    let program = Program::with_leaks(&path, loaded.sources, loaded.checked.unwrap()).unwrap();
    (source, program)
}

fn lowered((source, program): &(String, Program), profile: &Profile) -> Lowered {
    Lowered::new(&|p: &Profile| program.for_replay(p), source, profile).unwrap()
}

fn first_attack((_, program): &(String, Program)) -> AttackTrace {
    let proto = &program.plan().unwrap().engine_input;
    let report = attack(proto, &AttackOptions::default(), &mut SplitMix64(7)).unwrap();
    report
        .results
        .into_iter()
        .find_map(|r| match r.verdict {
            Verdict::Violated { attack_trace, .. } => Some(*attack_trace),
            _ => None,
        })
        .expect("an attack")
}

#[test]
fn a_role_that_skips_an_assert_is_not_reproduced() {
    let profile = Profile::default_profile();
    let path = "corpus/reflection_tag_confirmation.mb";
    let honest = example(path, None);
    let trace = first_attack(&honest);
    assert!(trace.wires.iter().any(|w| w.injected));
    let original = lowered(&honest, &profile);
    assert!(matches!(
        original.replay(&profile, &trace, &Shown::All),
        Replay::Confirmed { .. }
    ));

    let mut host = Host::new(&original.g, &original.artifacts, profile.clone());
    host.sessions = trace.sessions;
    let mut net = ScriptedNetwork::new(&original.g, &trace).unwrap();
    let run = host.run(&mut TraceDraws::new(&trace), &mut net).unwrap();
    let alice = original.role("Alice").unwrap();
    assert!(matches!(
        run.sessions[0].aborted[alice],
        Some(Abort::Rejected(_))
    ));

    let skipped = (
        r#"assert tB == hash("rt-confirm", cB, K_a);"#,
        "assert tB == tB;",
    );
    let broken = lowered(&example(path, Some(skipped)), &profile);
    let replay = broken.replay(&profile, &trace, &Shown::All).line(2);
    assert!(
        replay.starts_with(
            "NOT reproduced on vm-isa-2: role Alice, step respond, variable tA, session 0: expected nothing sent, got Bytes("
        ),
        "{replay}"
    );
}

#[test]
fn a_wrong_secret_is_not_reproduced() {
    let profile = Profile::default_profile();
    let example = example("goals/bad_mask_cancel.mb", None);
    let mut trace = first_attack(&example);
    let lowered = lowered(&example, &profile);
    assert!(matches!(
        lowered.replay(&profile, &trace, &Shown::All),
        Replay::Confirmed { .. }
    ));
    let AttackClaim::SecrecyDerived { value, .. } = &mut trace.claim else {
        panic!("a secrecy claim")
    };
    let Value::Scalar(s) = value else {
        panic!("a scalar secret")
    };
    *s = *s + *s;
    let replay = lowered.replay(&profile, &trace, &Shown::All).line(2);
    assert!(
        replay.starts_with("NOT reproduced on vm-isa-2: role Alice, ")
            && replay.contains("variable x: expected "),
        "{replay}"
    );
    let shown = Shown::new(false, example.1.plan().unwrap());
    let replay = lowered.replay(&profile, &trace, &shown).line(2);
    let hidden = "variable x: expected <secret>, got <secret> (the attacker's derivation)";
    assert!(replay.ends_with(hidden), "{replay}");
}
