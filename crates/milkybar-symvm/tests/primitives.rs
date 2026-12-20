//! WS20 part a M6a: honest sessions of the `examples/primitives` protocols that use HMAC,
//! HKDF and ChaCha20-Poly1305 lift through the pinned scheme bodies to `App` nodes (README,
//! section 4.8), and a scheme body that disagrees with its reference meaning is `UNKNOWN`.

use std::collections::HashMap;
use std::path::Path;

use milkybar_lang::value::Value;
use milkybar_lower::{LoweredSet, Manifest};
use milkybar_proto::drive::{self, Executor, Stop};
use milkybar_symvm::pin::PINS;
use milkybar_symvm::{Group, Input, Intrinsic, Lift, Unknown, lift};
use milkybar_vm::{Outcome, Profile, U256};

fn profile() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::researcher(1_000_000_000_000)
    }
}

fn word(x: milkybar_lang::U256) -> U256 {
    U256(x.limbs)
}

/// Each entry call of an honest session: its symbol and byte arguments.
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

/// The manifest's intrinsics: each pinned row's function, by name, with its `body_sha256`.
fn intrinsics(set: &LoweredSet, group: &Group) -> Vec<Intrinsic> {
    PINS.iter()
        .filter(|p| p.group == group.pin_group())
        .filter_map(|p| {
            let f = (set.functions.iter()).find(|f| !f.is_wrapper && f.name == p.function)?;
            Some(Intrinsic {
                function: f.vm_index,
                meaning: p.meaning,
                body_sha256: set.artifact.function_hash(f.vm_index),
            })
        })
        .collect()
}

/// Lifts every entry call of an honest session of `example`.
fn lifts(example: &str) -> Vec<(String, Result<Lift, Unknown>, String)> {
    let root = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."));
    let source = std::fs::read_to_string(root.join(format!("examples/primitives/{example}.mb")));
    let proto = milkybar_core::parser::parse_str(&source.unwrap()).unwrap();
    let g = milkybar_proto::generate(&proto).unwrap();
    if let Some(i) = g.source.find("fn Server_verify") {
        println!("{}", &g.source[i..(i + 1200).min(g.source.len())]);
    }
    let artifacts = milkybar_proto::artifact::lower(&g, &profile()).unwrap();
    let c = &g.curve;
    let generators: Vec<[U256; 2]> = c.generators.iter().map(|g| g.affine.map(word)).collect();
    let group = Group::new(word(c.order), c.descriptor.map(word), &generators).unwrap();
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
            let bound = intrinsics(set, &group);
            let l = lift(
                &set.artifact,
                m.function_index,
                &inputs,
                &group,
                &bound,
                &profile(),
            );
            let a = &set.artifact;
            let at = |pc: u32| {
                let f = (0..a.funcs().len())
                    .find(|&f| a.funcs()[f].entry_pc <= pc && pc < a.region_end(f))
                    .unwrap();
                let name = set.functions.iter().find(|x| x.vm_index == f);
                name.map_or(format!("fn {f}"), |x| x.name.clone())
            };
            let l = l.expect("runs");
            let w = l.as_ref().err().map_or(String::new(), |u| at(u.pc));
            (symbol, l, w)
        })
        .collect()
}

#[test]
fn debug_lifts() {
    for ex in ["psk_channel", "kdf_labels"] {
        for (s, l, w) in lifts(ex) {
            match l {
                Ok(l) => println!("{ex} {s}: whole, {} nodes", l.nodes.len()),
                Err(u) => println!("{ex} {s}: {u:?} in {w}"),
            }
        }
    }
}
