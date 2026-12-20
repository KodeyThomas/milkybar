//! The main correctness gate: for every runnable example, and over secp256k1 for its twin and
//! the secp256k1 examples, the generated entries driven on the reference interpreter, and as
//! lowered artifacts on the VM, under the runtime's recorded RNG stream reproduce the runtime's
//! wire bytes, final role state and check results, honest and under `milkybar run --tamper VAR`;
//! and a flipped wire bit is accepted or rejected exactly as the runtime's replay of that
//! delivery.

mod common;

use std::collections::{BTreeMap, BTreeSet, HashSet};

use milkybar_core::ast::Protocol;
use milkybar_core::group::{Elem, Fq, GroupId};
use milkybar_core::runtime::{self, Fault, Replay};
use milkybar_core::term::Value;
use milkybar_host::oracle::{RunOptions, RunReport};
use milkybar_lang::InterpOptions;
use milkybar_proto::artifact::{self, Vm};
use milkybar_proto::drive::{self, Abort, Executor, Interp, Network, Session};
use milkybar_proto::{AssertKind, Channel, Generated, Ty};
use milkybar_vm::Profile;
use rand_core::{CryptoRng, RngCore};

/// A deterministic RNG that records every `fill_bytes` call: one call per `random(...)`.
struct Recorder {
    state: u64,
    draws: Vec<Vec<u8>>,
}

impl Recorder {
    fn new(seed: u64) -> Recorder {
        Recorder {
            state: seed,
            draws: Vec::new(),
        }
    }
}

impl RngCore for Recorder {
    fn next_u32(&mut self) -> u32 {
        unreachable!("the runtime draws through fill_bytes")
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!("the runtime draws through fill_bytes")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for b in dest.iter_mut() {
            // splitmix64
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            *b = (z ^ (z >> 31)) as u8;
        }
        self.draws.push(dest.to_vec());
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Recorder {}

/// A value's wire encoding: `None` for a point with none (the secp256k1 identity).
fn encode(v: &Value) -> Option<Vec<u8>> {
    Some(match v {
        Value::Scalar(s) => s.to_bytes().to_vec(),
        Value::Point(p) => p.encode()?,
        Value::Bytes(b) => b.clone(),
        Value::Bool(b) => vec![*b as u8],
        Value::Counter(c) => c.to_be_bytes().to_vec(),
        Value::Str(s) => panic!("string {s:?} on the wire"),
    })
}

fn decode(group: GroupId, ty: Ty, b: &[u8]) -> Option<Value> {
    match ty {
        Ty::Scalar => Fq::from_canonical(group, b).map(Value::Scalar),
        Ty::Point => Elem::decode(group, b).map(Value::Point),
        Ty::Bytes(_) => Some(Value::Bytes(b.to_vec())),
        Ty::Bool => (b[0] <= 1).then_some(Value::Bool(b[0] == 1)),
        Ty::Counter => Some(Value::Counter(u64::from_be_bytes(b.try_into().ok()?))),
    }
}

/// The runtime's `--tamper` corruption, applied to a wire encoding: `None` when the corrupted
/// value has no encoding, which the runtime's codec loses.
fn corrupt(group: GroupId, ty: Ty, b: &[u8]) -> Option<Vec<u8>> {
    encode(
        &match decode(group, ty, b).expect("honest wire value decodes") {
            Value::Scalar(s) => Value::Scalar(s + Fq::one(s.group())),
            Value::Point(p) => Value::Point(p + Elem::generator(p.group())),
            Value::Bytes(mut b) => {
                b[0] ^= 1;
                Value::Bytes(b)
            }
            Value::Bool(b) => Value::Bool(!b),
            Value::Counter(c) => Value::Counter(c ^ 1),
            Value::Str(_) => unreachable!(),
        },
    )
}

/// How each flipped wire bit was checked.
#[derive(Default)]
struct Flips {
    invalid: usize,
    replayed: usize,
    blocked: usize,
}

struct Case<'a> {
    proto: &'a Protocol,
    g: &'a Generated,
    group: GroupId,
    exec: Box<dyn Executor + 'a>,
    /// Converts state points to their encoding.
    interp: Interp,
    seed: u64,
}

impl Case<'_> {
    /// The runtime under a recorded stream, and that stream as the generated draws.
    fn runtime(&self, faults: Vec<Fault>) -> Result<(RunReport, Vec<[u8; 64]>), String> {
        let mut rng = Recorder::new(self.seed);
        let report = milkybar_host::oracle::run(self.proto, &RunOptions { faults }, &mut rng)
            .map_err(|d| format!("runtime: {}", d.message))?;
        if rng.draws.len() != self.g.draws.len() {
            return Err(format!(
                "the runtime drew {} times, the generated code {}",
                rng.draws.len(),
                self.g.draws.len()
            ));
        }
        let mut draws = Vec::new();
        for (i, (raw, d)) in rng.draws.iter().zip(&self.g.draws).enumerate() {
            let want = match d.ty {
                Ty::Scalar => self.group.spec().wide_len,
                Ty::Bytes(n) => n,
                _ => 32,
            };
            if raw.len() != want {
                return Err(format!(
                    "draw {i} ({}.{}) is {} bytes",
                    d.role,
                    d.var,
                    raw.len()
                ));
            }
            let mut slot = [0u8; 64];
            slot[..raw.len()].copy_from_slice(raw);
            draws.push(slot);
        }
        Ok((report, draws))
    }

    fn session(&mut self, draws: &[[u8; 64]], network: &mut Network) -> Result<Session, String> {
        drive::run(self.g, self.exec.as_mut(), draws, network)
    }

    fn honest(&mut self) -> Result<Vec<[u8; 64]>, String> {
        let (report, draws) = self.runtime(vec![])?;
        let s = self.session(&draws, &mut |_, b| Some(b.to_vec()))?;
        if !s.all_accepted(self.g) {
            return Err(format!(
                "honest run rejected: {:?} {:?}",
                s.aborted, s.global
            ));
        }
        let wire: Vec<_> = self
            .g
            .messages
            .iter()
            .enumerate()
            .filter_map(|(i, m)| match &m.channel {
                Channel::Wire { wire, step, .. } => Some((*wire, i, step, m)),
                Channel::Known => None,
            })
            .collect();
        if wire.len() != report.wire.len() {
            return Err(format!(
                "{} wire messages, runtime {}",
                wire.len(),
                report.wire.len()
            ));
        }
        for (w, i, step, m) in wire {
            let r = &report.wire[w];
            let ours = (
                step.as_str(),
                m.from.as_str(),
                m.to.as_str(),
                m.var.as_str(),
            );
            if ours
                != (
                    r.step.as_str(),
                    r.from.as_str(),
                    r.to.as_str(),
                    r.var.as_str(),
                )
            {
                return Err(format!("wire {w}: {ours:?} is not the runtime's"));
            }
            if s.sent[i] != encode(&r.sent) {
                return Err(format!("wire {w} ({}): bytes differ", m.var));
            }
        }
        for (ri, role) in self.g.roles.iter().enumerate() {
            let Some(state) = &s.states[ri] else { continue };
            for v in &role.state {
                let raw = &state[v.offset..v.offset + self.g.backend.state_len(v.ty)];
                let ours = match v.ty {
                    Ty::Point => self
                        .interp
                        .call("mbp_point_wire", &[raw])
                        .map_err(|e| format!("{e:?}"))?,
                    _ => raw.to_vec(),
                };
                // `mbp_point_wire` gives the identity, which has no encoding, as all zero.
                let theirs = &report.roles[&role.name][&v.name];
                let zero = || vec![0; self.g.backend.wire_len(v.ty)];
                if ours != encode(theirs).unwrap_or_else(zero) {
                    return Err(format!("state {}.{} differs", role.name, v.name));
                }
            }
        }
        Ok(draws)
    }

    /// `milkybar run --tamper VAR` against the same corruption on the generated roles' wire.
    fn tamper(&mut self, var: &str) -> Result<(), String> {
        let (report, draws) = self.runtime(vec![Fault::Tamper(var.to_string())])?;
        let (msgs, group) = (self.g.messages.clone(), self.group);
        let s = self.session(&draws, &mut |i, b| {
            let m = &msgs[i];
            match m.channel {
                Channel::Wire { .. } if m.var == var => corrupt(group, m.ty, b),
                _ => Some(b.to_vec()),
            }
        })?;
        let failed: HashSet<_> = report
            .checks
            .iter()
            .filter(|c| !c.passed)
            .map(|c| c.span)
            .collect();
        if s.all_accepted(self.g) != report.all_passed() {
            return Err(format!(
                "--tamper {var}: runtime all_passed={}, generated {:?} {:?}",
                report.all_passed(),
                s.aborted,
                s.global
            ));
        }
        let rejections = s
            .aborted
            .iter()
            .flatten()
            .filter_map(|a| match a {
                Abort::Rejected(site) => Some(site.clone()),
                Abort::Blocked(_) => None,
            })
            .chain(s.global.clone().and_then(Result::err));
        for site in rejections {
            if site.kind != AssertKind::Protocol || !failed.contains(&site.span) {
                return Err(format!(
                    "--tamper {var}: generated rejection {site:?} is not a runtime failure"
                ));
            }
        }
        Ok(())
    }

    /// Flip the low bit of byte `at` of a wire message (from the end when negative). An invalid
    /// encoding must be rejected by its receiver's decode; a valid one must give the same
    /// accepting roles as the runtime's replay of that delivery (`runtime::replay`, which aborts a
    /// role on a failed assert as the generated code does).
    fn flip(
        &mut self,
        draws: &[[u8; 64]],
        target: usize,
        at: isize,
        n: &mut Flips,
    ) -> Result<(), String> {
        let m = self.g.messages[target].clone();
        let Channel::Wire { wire, .. } = m.channel else {
            return Ok(());
        };
        let mut delivered = None;
        let s = self.session(draws, &mut |i, b| {
            let mut b = b.to_vec();
            if i == target {
                let at = at.rem_euclid(b.len() as isize) as usize;
                b[at] ^= 1;
                delivered = Some(b.clone());
            }
            Some(b)
        })?;
        let to = self.g.roles.iter().position(|r| r.name == m.to).unwrap();
        let Some(value) = decode(self.group, m.ty, delivered.as_ref().unwrap()) else {
            return match &s.aborted[to] {
                Some(Abort::Rejected(site)) if site.kind == AssertKind::Decode(target) => {
                    n.invalid += 1;
                    Ok(())
                }
                other => Err(format!(
                    "flipped {} decodes invalid but the receiver got {other:?}",
                    m.var
                )),
            };
        };
        let labels = self.g.draws.iter().zip(draws).map(|(d, raw)| {
            let label = match &d.step {
                None => format!("{}.{}", d.role, d.var),
                Some(_) => format!("{}.{}#0", d.role, d.var),
            };
            let wide = self.group.spec().wide_len;
            let value = match d.ty {
                Ty::Scalar => Value::Scalar(Fq::from_wide(self.group, &raw[..wide])),
                Ty::Bytes(n) => Value::Bytes(raw[..n].to_vec()),
                _ => Value::Bytes(raw[..32].to_vec()),
            };
            (label, value)
        });
        let plan = Replay {
            sessions: 1,
            draws: labels.collect(),
            deliveries: BTreeMap::from([(wire, Some(value))]),
        };
        let replay =
            runtime::replay(self.proto, &plan).map_err(|d| format!("replay: {}", d.message))?;
        let ours: BTreeSet<String> = self
            .g
            .roles
            .iter()
            .zip(&s.accepted)
            .filter(|(_, a)| **a)
            .map(|(r, _)| r.name.clone())
            .collect();
        // The replay delivers nothing after an aborted sender and aborts a receiver only when it
        // reads the missing value; the generated host blocks the receiving entry. So a role that
        // blocked may accept in the replay only; otherwise acceptance must match exactly.
        let blocked = s
            .aborted
            .iter()
            .any(|a| matches!(a, Some(Abort::Blocked(_))));
        let agree = match blocked {
            true => ours.is_subset(&replay.accepted[0]),
            false => ours == replay.accepted[0],
        };
        if !agree {
            return Err(format!(
                "flipped {}: generated accepts {ours:?}, replay {:?}",
                m.var, replay.accepted[0]
            ));
        }
        if blocked {
            n.blocked += 1;
            return Ok(());
        }
        n.replayed += 1;
        Ok(())
    }
}

/// The whole gate for one example, on the interpreter or (with a profile) on the VM.
fn check(name: &str, proto: &Protocol, vm: Option<&Profile>, n: &mut Flips) -> Result<(), String> {
    let g = milkybar_proto::generate(proto).map_err(|d| d.message)?;
    let options = InterpOptions {
        fuel: u64::MAX / 2,
        mem_bytes: 1 << 32,
        call_depth: 64,
        ..InterpOptions::default()
    };
    let artifacts = vm.map(|p| artifact::lower(&g, p)).transpose()?;
    let exec: Box<dyn Executor> = match (&artifacts, vm) {
        (Some(a), Some(p)) => Box::new(Vm::new(a, p.clone())),
        _ => Box::new(Interp::new(&g, options)?),
    };
    let seed = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
    });
    let mut case = Case {
        proto,
        g: &g,
        group: g.backend.profile.group,
        exec,
        interp: Interp::new(&g, options)?,
        seed,
    };
    let draws = case.honest()?;
    let vars: BTreeSet<String> = case
        .g
        .messages
        .iter()
        .filter(|m| matches!(m.channel, Channel::Wire { .. }))
        .map(|m| m.var.clone())
        .collect();
    for var in &vars {
        case.tamper(var)?;
    }
    // The first byte, and over secp256k1 also the last: flipping a compressed point's prefix
    // only negates it, while its x is invalid about half the time.
    let at: &[isize] = match case.group {
        GroupId::Ristretto255 => &[0],
        GroupId::Secp256k1 => &[0, -1],
    };
    for target in 0..case.g.messages.len() {
        for &at in at {
            case.flip(&draws, target, at, n)?;
        }
    }
    Ok(())
}

fn sweep(examples: Vec<(String, String, Protocol)>, vm: Option<&Profile>) {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let results: Vec<(Vec<String>, Flips)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let examples = &examples;
                scope.spawn(move || {
                    let mut flips = Flips::default();
                    let failures = examples
                        .iter()
                        .skip(t)
                        .step_by(threads)
                        .filter_map(|(name, _, proto)| {
                            check(name, proto, vm, &mut flips)
                                .err()
                                .map(|e| format!("{name}: {e}"))
                        })
                        .collect();
                    (failures, flips)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let failures: Vec<&String> = results.iter().flat_map(|(f, _)| f).collect();
    let sum = |f: fn(&Flips) -> usize| results.iter().map(|(_, n)| f(n)).sum::<usize>();
    println!(
        "{} examples; flipped wire bits: {} rejected as malformed, {} replayed (equal acceptance), {} replayed with a blocked role (subset)",
        examples.len(),
        sum(|n| n.invalid),
        sum(|n| n.replayed),
        sum(|n| n.blocked)
    );
    assert!(
        failures.is_empty(),
        "{} of {} examples differ:\n{}",
        failures.len(),
        examples.len(),
        failures
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn generated_roles_match_the_runtime() {
    sweep(common::runnable(), None);
}

#[test]
fn compiled_roles_match_the_runtime() {
    sweep(common::runnable(), Some(&Profile::default_profile()));
}

#[test]
fn generated_secp256k1_roles_match_the_runtime() {
    sweep(common::secp256k1(), None);
}

#[test]
fn compiled_secp256k1_roles_match_the_runtime() {
    sweep(common::secp256k1(), Some(&Profile::default_profile()));
}

/// `vm-isa-2`, where the curve arithmetic and the hash compressions are precompiles: the same
/// wire bytes, so the frozen v1 protocol hash is unchanged.
fn isa_2() -> Profile {
    Profile {
        gas_schedule_id: 2,
        ..Profile::default_profile()
    }
}

#[test]
fn compiled_roles_match_the_runtime_on_vm_isa_2() {
    sweep(common::runnable(), Some(&isa_2()));
}

#[test]
fn compiled_secp256k1_roles_match_the_runtime_on_vm_isa_2() {
    sweep(common::secp256k1(), Some(&isa_2()));
}

#[test]
fn inverse_of_zero_traps() {
    let src = "protocol T { role A { secret x = random(Scalar); let y = inv(x - x); } }";
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    assert!(
        milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut Recorder::new(1)).is_err()
    );
    let g = milkybar_proto::generate(&proto).unwrap();
    let honest = &mut |_: usize, b: &[u8]| Some(b.to_vec());
    let mut interp = Interp::new(&g, InterpOptions::default()).unwrap();
    let err = drive::run(&g, &mut interp, &[[7; 64]], honest).unwrap_err();
    assert!(err.contains("IndexOutOfBounds"), "{err}");
    let profile = Profile::researcher(1 << 40);
    let artifacts = artifact::lower(&g, &profile).unwrap();
    let err = drive::run(&g, &mut Vm::new(&artifacts, profile), &[[7; 64]], honest).unwrap_err();
    assert!(err.contains("Trap"), "{err}");
}

/// Over secp256k1 the identity has no encoding: sending it is the sender's `REVERT` and hashing it
/// the hashing role's, as the runtime's replay aborts that role and `run` refuses. The receiver
/// blocks, where the replay, which never makes it read the value, accepts it.
#[test]
fn secp256k1_identity_is_the_senders_revert() {
    let sources = [
        ("send", "A { let Z = X - X; } A -> B: Z;"),
        (
            "hash",
            "A { let c = hash_scalar(\"t\", X - X); } A -> B: c;",
        ),
    ];
    for (what, step) in sources {
        let src = format!(
            "protocol T {{ group G = Secp256k1 encoding sec1_compressed hash sha256; \
             role A {{ secret x = random(Scalar); let X = x * G; }} role B {{ }} \
             step s {{ {step} }} verify A {{ assert X == X; }} verify B {{ assert true; }} }}"
        );
        let proto = milkybar_core::parser::parse_str(&src).unwrap();
        assert!(
            milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut Recorder::new(1))
                .is_err()
        );
        let x = Value::Scalar(Fq::from_u64(GroupId::Secp256k1, 5));
        let plan = Replay {
            sessions: 1,
            draws: vec![("A.x".into(), x)],
            deliveries: BTreeMap::new(),
        };
        let replay = runtime::replay(&proto, &plan).unwrap();
        assert_eq!(
            replay.accepted[0],
            BTreeSet::from(["B".to_string()]),
            "{what}"
        );

        let g = milkybar_proto::generate(&proto).unwrap();
        let profile = Profile::researcher(1 << 40);
        let artifacts = artifact::lower(&g, &profile).unwrap();
        let interp = Interp::new(&g, InterpOptions::default()).unwrap();
        let execs: [Box<dyn Executor>; 2] =
            [Box::new(interp), Box::new(Vm::new(&artifacts, profile))];
        let mut draw = [0u8; 64];
        draw[47] = 5;
        for mut exec in execs {
            let s = drive::run(&g, exec.as_mut(), &[draw], &mut |_, b| Some(b.to_vec())).unwrap();
            let Some(Abort::Rejected(site)) = &s.aborted[0] else {
                panic!("{what}: A was not rejected: {:?}", s.aborted);
            };
            assert!(
                matches!(site.kind, AssertKind::Encode(_)),
                "{what}: {site:?}"
            );
            assert!(matches!(s.aborted[1], Some(Abort::Blocked(_))), "{what}");
        }
    }
}

/// Over secp256k1 a `knows` import of the identity aborts the owner and blocks the importer,
/// in the runtime's replay (`run` refuses it, as a send) and in the generated code on the
/// interpreter and the VM.
#[test]
fn secp256k1_knows_of_the_identity_aborts_the_owner() {
    let src = "protocol T { group G = Secp256k1 encoding sec1_compressed hash sha256; \
               role A { secret a = random(Scalar); let Z = a * G - a * G; } role B { knows A.Z; } \
               role C { secret c = random(Scalar); } \
               step s { C { let d = c; } C -> B: d; } \
               verify B { assert true; } verify C { assert true; } }";
    let proto = milkybar_core::parser::parse_str(src).unwrap();
    let err = milkybar_host::oracle::run(&proto, &RunOptions::default(), &mut Recorder::new(1))
        .unwrap_err();
    assert!(err.message.contains("cannot encode"), "{}", err.message);
    let scalar = |n| Value::Scalar(Fq::from_u64(GroupId::Secp256k1, n));
    let plan = Replay {
        sessions: 1,
        draws: vec![("A.a".into(), scalar(3)), ("C.c".into(), scalar(4))],
        deliveries: BTreeMap::new(),
    };
    let replay = runtime::replay(&proto, &plan).unwrap();
    assert_eq!(replay.accepted[0], BTreeSet::from(["C".to_string()]));

    let g = milkybar_proto::generate(&proto).unwrap();
    let profile = Profile::researcher(1 << 40);
    let artifacts = artifact::lower(&g, &profile).unwrap();
    let interp = Interp::new(&g, InterpOptions::default()).unwrap();
    let execs: [Box<dyn Executor>; 2] = [Box::new(interp), Box::new(Vm::new(&artifacts, profile))];
    let (mut a, mut c) = ([0u8; 64], [0u8; 64]);
    (a[47], c[47]) = (3, 4);
    for mut exec in execs {
        let s = drive::run(&g, exec.as_mut(), &[a, c], &mut |_, b| Some(b.to_vec())).unwrap();
        assert!(
            matches!(&s.aborted[0], Some(Abort::Rejected(site)) if site.kind == AssertKind::Encode(Some(0))),
            "{:?}",
            s.aborted
        );
        assert!(matches!(s.aborted[1], Some(Abort::Blocked(_))));
        assert_eq!(s.accepted, [false, false, true]);
    }
}
