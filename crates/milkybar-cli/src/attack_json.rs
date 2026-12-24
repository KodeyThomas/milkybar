use milkybar_core::attack::{
    AttackClaim, AttackTrace, GoalResult, HOLDS_ASSUMPTION, Verdict, WireAction,
};
use milkybar_core::term::Value;

use crate::confirm_vm::Replay;
use crate::engine::{self, Disagreement, Engine};
use crate::json::Json;
use crate::secrets::Shown;

fn num(n: usize) -> Json {
    Json::Num(n as u64)
}

fn value(v: &Value) -> Json {
    v.display().into()
}

fn named(values: &[(String, Value)], shown: impl Fn(&str, String) -> String) -> Json {
    values
        .iter()
        .map(|(name, v)| {
            let value = shown(name, v.display());
            Json::obj([("name", name.as_str().into()), ("value", value.into())])
        })
        .collect()
}

pub(crate) fn goal(
    line: usize,
    r: &GoalResult,
    replay: Option<&(Replay, u16)>,
    shown: &Shown,
) -> Json {
    let mut out = Json::obj([
        ("goal", r.goal.as_str().into()),
        ("line", num(line)),
        ("verdict", engine::kind(&r.verdict).into()),
        ("reason", engine::reason(&r.verdict).into()),
    ]);
    if matches!(r.verdict, Verdict::Holds(_))
        && let Json::Obj(map) = &mut out
    {
        map.insert("assumption".into(), HOLDS_ASSUMPTION.into());
    }
    if let (
        Verdict::Violated {
            derivation,
            attack_trace,
            ..
        },
        Json::Obj(map),
    ) = (&r.verdict, &mut out)
    {
        map.insert(
            "derivation".into(),
            derivation.iter().map(String::as_str).collect(),
        );
        map.insert("attack_trace".into(), trace(attack_trace, shown));
        map.insert("vm_replay".into(), vm_replay(replay));
    }
    out
}

pub(crate) fn with_engine(mut goal: Json, engine: Engine, d: Option<&Disagreement>) -> Json {
    let Json::Obj(map) = &mut goal else {
        return goal;
    };
    if engine != Engine::Ast {
        map.insert("engine".into(), engine.name().into());
    }
    if let Some(d) = d {
        let side = |v: &Verdict| {
            Json::obj([
                ("verdict", engine::kind(v).into()),
                ("reason", engine::reason(v).into()),
            ])
        };
        let engines = Json::obj([
            ("ast", side(&d.ast)),
            ("vm", side(&d.vm)),
            ("conflict", Json::Bool(d.conflict)),
        ]);
        map.insert("engines".into(), engines);
    }
    goal
}

fn vm_replay(replay: Option<&(Replay, u16)>) -> Json {
    let Some((replay, isa)) = replay else {
        return Json::obj([("status", "disabled".into())]);
    };
    let (status, isa) = (replay.status().into(), format!("vm-isa-{isa}").into());
    match replay {
        Replay::Confirmed { sha256, gas, .. } => Json::obj([
            ("status", status),
            ("isa", isa),
            ("artifact_sha256", sha256.as_str().into()),
            ("gas", Json::Num(*gas)),
        ]),
        Replay::NotReproduced(why) | Replay::Unknown(why) | Replay::Skipped(why) => Json::obj([
            ("status", status),
            ("isa", isa),
            ("reason", why.as_str().into()),
        ]),
    }
}

fn trace(t: &AttackTrace, shown: &Shown) -> Json {
    let wires = t.wires.iter().map(|w| {
        let action = match &w.action {
            WireAction::Honest => Json::obj([("kind", "honest".into())]),
            WireAction::Replay { from_session } => Json::obj([
                ("kind", "replay".into()),
                ("from_session", num(*from_session)),
            ]),
            WireAction::Chosen => Json::obj([("kind", "chosen".into())]),
            WireAction::Offset => Json::obj([("kind", "offset".into())]),
            WireAction::Identity => Json::obj([("kind", "identity".into())]),
            WireAction::Derived { description } => Json::obj([
                ("kind", "derived".into()),
                ("description", description.as_str().into()),
            ]),
        };
        Json::obj([
            ("session", num(w.session)),
            ("slot", num(w.slot)),
            ("step", w.step.as_str().into()),
            ("from", w.from.as_str().into()),
            ("to", w.to.as_str().into()),
            ("var", w.var.as_str().into()),
            ("reveal", Json::Bool(w.reveal)),
            ("action", action),
            ("sent", value(&w.sent)),
            ("delivered", w.delivered.as_ref().map_or(Json::Null, value)),
        ])
    });
    let claim = match &t.claim {
        AttackClaim::SecrecyDerived {
            owner,
            var,
            session,
            value: v,
        } => Json::obj([
            ("kind", "secrecy_derived".into()),
            ("owner", owner.as_str().into()),
            ("var", var.as_str().into()),
            ("session", session.map(|s| s as u64).into()),
            ("value", shown.binding(owner, var, v.display()).into()),
        ]),
        AttackClaim::AgreementViolated {
            verifier,
            peer,
            session,
            injective,
            values,
        } => Json::obj([
            ("kind", "agreement_violated".into()),
            ("verifier", verifier.as_str().into()),
            ("peer", peer.as_str().into()),
            ("session", num(*session)),
            ("injective", Json::Bool(*injective)),
            (
                "values",
                named(values, |name, value| shown.binding(verifier, name, value)),
            ),
        ]),
        AttackClaim::SoundnessForged { verifier, session } => Json::obj([
            ("kind", "soundness_forged".into()),
            ("verifier", verifier.as_str().into()),
            ("session", num(*session)),
        ]),
        AttackClaim::NoExtractor {
            verifier,
            owner,
            var,
        } => Json::obj([
            ("kind", "no_extractor".into()),
            ("verifier", verifier.as_str().into()),
            ("owner", owner.as_str().into()),
            ("var", var.as_str().into()),
        ]),
    };
    Json::obj([
        ("sessions", num(t.sessions)),
        (
            "draws",
            named(&t.draws, |name, value| shown.draw(name, value)),
        ),
        ("wires", Json::Arr(wires.collect())),
        ("claim", claim),
    ])
}

#[cfg(test)]
mod tests {
    use milkybar_core::attack::{AttackOptions, attack};
    use milkybar_core::drbg::Sha256CtrDrbg;
    use milkybar_lang::{module, preview};
    use milkybar_proto::plan::Program;

    use crate::json::Json;
    use crate::secrets::Shown;

    #[test]
    fn an_attack_carries_its_trace() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/goals/bad_nonce_reuse.mb"
        );
        let loaded = preview::check(path, |path| match path.strip_prefix("std/") {
            Some(_) => module::std_file(path),
            None => std::fs::read_to_string(path).ok(),
        });
        let program = Program::with_leaks(path, loaded.sources, loaded.checked.unwrap()).unwrap();
        let input = &program.plan().unwrap().engine_input;
        let mut rng = Sha256CtrDrbg::new([7; 32]);
        let report = attack(input, &AttackOptions::default(), &mut rng).unwrap();
        let r = &report.results[0];
        let json = Json::parse(&super::goal(40, r, None, &Shown::All).to_string()).unwrap();
        assert_eq!(json.get("verdict").unwrap().str(), Ok("VIOLATED"));
        assert_eq!(json.get("goal").unwrap().str(), Ok("secrecy Prover.x"));
        assert_eq!(json.get("line").unwrap().num(), Ok(40));
        let trace = json.get("attack_trace").unwrap();
        let claim = trace.get("claim").unwrap();
        assert_eq!(claim.get("kind").unwrap().str(), Ok("secrecy_derived"));
        assert_eq!(claim.get("session").unwrap(), &Json::Null);
        assert_eq!(trace.get("wires").unwrap().arr().unwrap().len(), 5);
        let vm = json.get("vm_replay").unwrap();
        assert_eq!(vm.get("status").unwrap().str(), Ok("disabled"));
    }
}
