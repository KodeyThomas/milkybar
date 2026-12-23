#[path = "common/adapter.rs"]
mod adapter;
#[path = "../../milkybar-proto/tests/common/replay.rs"]
mod replay;

use std::collections::HashMap;
use std::path::Path;

use milkybar_lang::value::Value;
use milkybar_lower::{LoweredSet, Manifest};
use milkybar_proto::drive::{self, Executor, Stop};
use milkybar_proto::{Generated, artifact::Artifacts};
use milkybar_symvm::pin::{self, PINS};
use milkybar_symvm::{Codec, Group, Input, Intrinsic, Lift, Node, Reason, Unknown, lift};
use milkybar_vm::{Outcome, Profile, TrapKind, U256};
use replay::{Frontend, on_both};

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

fn word(x: milkybar_lang::U256) -> U256 {
    U256(x.limbs)
}

struct Record<'a> {
    entries: HashMap<&'a str, (&'a LoweredSet, &'a Manifest)>,
    calls: Vec<(String, Vec<Vec<u8>>)>,
}

impl Executor for Record<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        let (set, manifest) = self.entries[symbol];
        let byte = |b: &u8| Value::Int(milkybar_lang::U256::from_u64(*b as u64));
        let values: Vec<Value> = args
            .iter()
            .map(|a| Value::Array(a.iter().map(byte).collect()))
            .collect();
        let words = manifest.encode_args(&values).expect("entry arguments");
        let outcome = set
            .artifact
            .execute(manifest.function_index, &words, &profile());
        self.calls
            .push((symbol.into(), args.iter().map(|a| a.to_vec()).collect()));
        match outcome.expect("runs") {
            Outcome::Success { output, .. } => Ok(output),
            other => Err(Stop::Fault(other.to_string())),
        }
    }
}

fn intrinsics(set: &LoweredSet, group: &Group) -> Vec<Intrinsic> {
    PINS.iter()
        .filter(|p| p.group == group.pin_group())
        .filter_map(|p| {
            let f = (set.functions.iter()).find(|f| !f.is_wrapper && f.name == p.lowered_name())?;
            Some(Intrinsic {
                function: f.vm_index,
                meaning: p.meaning,
                body_sha256: Some(set.artifact.function_hash(f.vm_index)),
            })
        })
        .collect()
}

fn example(frontend: Frontend, name: &str) -> (Generated, Artifacts) {
    let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let source = std::fs::read_to_string(examples.join(name)).unwrap();
    (frontend.read(&source).unwrap()).lower(&profile()).unwrap()
}

fn reference_group(g: &Generated) -> Group {
    let c = &g.curve;
    let generators: Vec<[U256; 2]> = c.generators.iter().map(|g| g.affine.map(word)).collect();
    Group::new(word(c.order), c.descriptor.map(word), &generators).unwrap()
}

fn lifts(
    frontend: Frontend,
    bind: impl Fn(&LoweredSet, &Group) -> Vec<Intrinsic>,
) -> Vec<(String, Result<Lift, Unknown>)> {
    let (g, artifacts) = example(frontend, "corpus/schnorr_fiat_shamir.mb");
    let group = reference_group(&g);
    let entries: HashMap<_, _> = artifacts
        .all()
        .flat_map(|set| {
            set.entries
                .iter()
                .map(move |m| (m.symbol.as_str(), (set, m)))
        })
        .collect();
    let mut rec = Record {
        entries: entries.clone(),
        calls: Vec::new(),
    };
    let draws: Vec<[u8; 64]> = (0..g.draws.len())
        .map(|i| std::array::from_fn(|j| (i * 64 + j) as u8 ^ 0x5a))
        .collect();
    drive::run(&g, &mut rec, &draws, &mut |_, b| Some(b.to_vec())).unwrap();
    rec.calls
        .into_iter()
        .map(|(symbol, args)| {
            let (set, m) = entries[symbol.as_str()];
            let inputs: Vec<Input> = args.into_iter().map(Input::Bytes).collect();
            let bound = bind(set, &group);
            let l = lift(
                &set.artifact,
                m.function_index,
                &inputs,
                &group,
                &bound,
                &profile(),
            );
            (symbol, l.expect("runs"))
        })
        .collect()
}

fn lifted<'a>(lifts: &'a [(String, Result<Lift, Unknown>)], symbol: &str) -> &'a Lift {
    let (_, l) = lifts.iter().find(|(s, _)| s == symbol).unwrap();
    l.as_ref().unwrap_or_else(|u| panic!("{symbol}: {u:?}"))
}

#[test]
fn every_entry_lifts_whole_through_the_pinned_meanings() {
    on_both(every_entry_lifts_whole);
}

fn every_entry_lifts_whole(frontend: Frontend) {
    let lifts = lifts(frontend, intrinsics);
    assert_eq!(lifts.len(), 5);
    for (symbol, l) in &lifts {
        assert!(l.is_ok(), "{symbol}: {l:?}");
    }
    let prove = lifted(&lifts, "Prover_step_prove_0");
    let nodes: Vec<&Node> = prove.nodes.iter().map(|(n, _)| n).collect();
    assert!(nodes.iter().any(|n| matches!(n, Node::Wide(_))));
    let (tag, payload) = nodes
        .iter()
        .find_map(|n| match n {
            Node::HashScalar(t, p) => Some((*t, p.clone())),
            _ => None,
        })
        .expect("the challenge");
    assert_eq!(
        *nodes[tag as usize],
        Node::Bytes(b"schnorr-fs-corpus".to_vec())
    );
    assert_eq!(payload.len(), 2);
    for p in payload {
        assert!(
            matches!(nodes[p as usize], Node::Item(2, _)),
            "{:?}",
            nodes[p as usize]
        );
    }
    assert!(nodes.iter().any(|n| matches!(n, Node::Encode(..))));

    let verify = lifted(&lifts, "Verifier_verify");
    let node = |n: u32| &verify.nodes[n as usize].0;
    assert!(
        (verify.constraints.iter()).any(|&(n, v)| v && matches!(node(n), Node::Eq(..))),
        "{:?}",
        verify.constraints
    );
    let stored = |n: &Node| matches!(n, Node::Decode(Codec::Coords(_), _));
    assert!(verify.nodes.iter().any(|(n, _)| stored(n)));
    let receive = lifted(&lifts, "Verifier_step_prove_0");
    let node = |n: u32| &receive.nodes[n as usize].0;
    assert!(
        receive
            .constraints
            .iter()
            .any(|&(n, v)| v && matches!(node(n), Node::Valid(..))),
        "{:?}",
        receive.constraints
    );
}

fn unbound(lifts: &[(String, Result<Lift, Unknown>)]) {
    let prove = lifts
        .iter()
        .find(|(s, _)| s == "Prover_step_prove_0")
        .unwrap();
    assert!(
        matches!(
            prove.1,
            Err(Unknown {
                reason: Reason::Unbound,
                ..
            })
        ),
        "{:?}",
        prove.1
    );
}

#[test]
fn the_adapter_functions_that_no_role_calls_lift_whole() {
    for of in adapter::GROUPS {
        let (g, _) = example(
            Frontend::Unified,
            match of {
                pin::Group::Ristretto255 => "schnorr.mb",
                pin::Group::Secp256k1 => "groups/schnorr_secp256k1.mb",
            },
        );
        let group = reference_group(&g);
        assert_eq!(group.pin_group(), of);
        let set = adapter::lowered(of, &profile());
        let bound = intrinsics(&set, &group);
        for (function, args) in adapter::CALLS {
            let (manifest, _) = adapter::call(&set, function, args);
            let inputs: Vec<Input> = args.iter().map(|a| Input::Bytes(a.to_vec())).collect();
            let entry = manifest.function_index;
            let lifted = lift(&set.artifact, entry, &inputs, &group, &bound, &profile());
            let l = (lifted.expect("runs")).unwrap_or_else(|u| panic!("{of:?} {function}: {u:?}"));
            let has = |kind: fn(&Node) -> bool| l.nodes.iter().any(|(n, _)| kind(n));
            let is_modelled = match function {
                "draws" => has(|n| matches!(n, Node::Wide(_))),
                "decodes" => has(|n| matches!(n, Node::Valid(Codec::Scalar, _))),
                "adds" => has(|n| matches!(n, Node::Add(..))),
                "subtracts" => has(|n| matches!(n, Node::Sub(..))),
                "multiplies" => has(|n| matches!(n, Node::Msm(_))),
                _ if args[0][0] == 0 => !has(|n| matches!(n, Node::Inv(_))),
                _ => has(|n| matches!(n, Node::Inv(_))),
            };
            assert!(is_modelled, "{of:?} {function}: {:?}", l.nodes);
            let traps = matches!(
                l.outcome,
                Outcome::Trap {
                    kind: TrapKind::User(_),
                    ..
                }
            );
            assert_eq!(traps, args[0][0] == 0, "{of:?} {function}: {:?}", l.outcome);
        }
    }
}

#[test]
fn a_body_that_is_not_the_pinned_one_is_unknown() {
    let other_bodies = |set: &LoweredSet, g: &Group| {
        let mut bound = intrinsics(set, g);
        for i in &mut bound {
            if let Some(h) = &mut i.body_sha256 {
                h[0] ^= 1;
            }
        }
        bound
    };
    on_both(|frontend| unbound(&lifts(frontend, other_bodies)));
}

#[test]
fn a_row_named_with_another_meaning_is_unknown() {
    let other_meanings = |set: &LoweredSet, g: &Group| {
        let mut bound = intrinsics(set, g);
        let meanings: Vec<_> = bound.iter().map(|i| i.meaning).collect();
        for (i, m) in bound.iter_mut().zip(meanings.iter().cycle().skip(1)) {
            i.meaning = *m;
        }
        bound
    };
    on_both(|frontend| unbound(&lifts(frontend, other_meanings)));
}

#[test]
fn without_the_binding_the_codec_bodies_stop_the_lift() {
    on_both(|frontend| {
        let lifts = lifts(frontend, |_, _| Vec::new());
        assert!(lifts.iter().any(|(_, l)| l.is_err()));
    });
}
