//! `milkybar attack <file.mb> [--profile P] [--gas N] [--isa 1|2]`: replays each `ATTACK`'s trace
//! on the protocol's lowered roles through `milkybar-host`, then checks its claim against the
//! roles' serialised states on the VM. On by default; `--no-confirm-vm` turns it off.

use std::cell::RefCell;
use std::process;

use milkybar_core::ast::Protocol;
use milkybar_core::attack::{AttackClaim, AttackTrace, Verdict};
use milkybar_core::term::Value;
use milkybar_host::{Divergence, Host, Run, ScriptedNetwork, TraceDraws, wire_bytes};
use milkybar_lang::InterpOptions;
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::drive::{Abort, Executor, Interp, Session};
use milkybar_proto::{Channel, EntryKind, Generated, Ty};
use milkybar_vm::Profile;

/// The exit code when an `ATTACK` does not reproduce on the VM: the model and the implementation
/// disagree. Distinct from `milkybar attack`'s 0 (decided, no attack), 1 (error), 2 (attack) and 3
/// (undecided), and it takes precedence over all of them.
pub const NOT_REPRODUCED: i32 = 4;

/// The VM replay of one `ATTACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replay {
    /// The claim holds on the VM: the claim role's artifact, the run's total gas and each
    /// VM call's symbol (with its session when there are several) and gas, in order.
    Confirmed {
        sha256: String,
        gas: u64,
        steps: Vec<(String, u64)>,
    },
    /// The first point where the VM run departs from the trace or its claim.
    NotReproduced(String),
    /// A trap, exhaustion or a claim the VM cannot run: no evidence either way.
    Unknown(String),
    /// The protocol does not compile, so nothing ran: the AST verdict stands unconfirmed.
    Skipped(String),
}

impl Replay {
    /// The replay's report, naming the ISA it ran on (`vm-isa-{isa}`).
    pub fn line(&self, isa: u16) -> String {
        match self {
            Replay::Confirmed { sha256, gas, .. } => {
                format!("confirmed on vm-isa-{isa} (artifact sha256={sha256}, gas={gas})")
            }
            Replay::NotReproduced(why) => format!("NOT reproduced on vm-isa-{isa}: {why}"),
            Replay::Unknown(why) => format!("replay UNKNOWN: {why}"),
            Replay::Skipped(why) => format!(
                "replay skipped, the protocol does not compile ({why}); the AST verdict stands unconfirmed"
            ),
        }
    }

    /// The stable `status` of `milkybar attack --json`'s `vm_replay` field.
    pub fn status(&self) -> &'static str {
        match self {
            Replay::Confirmed { .. } => "confirmed",
            Replay::NotReproduced(_) => "not_reproduced",
            Replay::Unknown(_) => "unknown",
            Replay::Skipped(_) => "skipped",
        }
    }
}

/// Keep an ATTACK only if its replay confirmed it; otherwise it becomes UNKNOWN, naming why. For
/// an attack through a WS20 primitive, whose concrete values only the VM's run of the real
/// scheme demonstrates (part a decision 6).
pub fn require_replay(verdict: &mut Verdict, replay: Option<&(Replay, u16)>) {
    let Verdict::Attack { summary, .. } = &*verdict else {
        return;
    };
    let why = match replay {
        Some((Replay::Confirmed { .. }, _)) => return,
        Some((Replay::Skipped(why), _)) => format!("the protocol does not compile ({why})"),
        Some((r, isa)) => r.line(*isa),
        None => "the VM replay is off (--no-confirm-vm)".into(),
    };
    *verdict = Verdict::Unknown(format!(
        "found an attack through a symmetric primitive, which stands only once the VM replays it, \
         but {why}: {summary}"
    ));
}

/// The VM replay of one `milkybar attack` run: the profile, the protocol lowered on first use,
/// and how many attacks failed to reproduce.
pub struct ConfirmVm {
    profile: Profile,
    lowered: Option<Result<Lowered, String>>,
    not_reproduced: usize,
}

impl ConfirmVm {
    /// Reads `--no-confirm-vm`, `--confirm-vm` (the default, kept as a no-op), `--profile P`,
    /// `--gas N` and `--isa 1|2` from the `attack` flags; `None` with `--no-confirm-vm`. Exits 1
    /// on a usage error, as `milkybar attack` does.
    pub fn from_flags(args: &crate::flags::Args) -> Option<ConfirmVm> {
        let usage = |m: &str| -> ! { crate::flags::usage("attack", m) };
        let (name, isa) = (args.value("--profile"), args.value("--isa"));
        let gas = args.value("--gas").map(|raw| {
            raw.parse::<u64>().unwrap_or_else(|_| {
                usage(&format!("--gas needs a non-negative integer, got `{raw}`"))
            })
        });
        let isa = isa.map(|v| crate::isa::parse(Some(v)).unwrap_or_else(|e| usage(e)));
        if args.has("--no-confirm-vm") {
            if args.has("--confirm-vm") || name.is_some() || gas.is_some() || isa.is_some() {
                usage("--no-confirm-vm takes no --confirm-vm, --profile, --gas or --isa");
            }
            return None;
        }
        let profile = match (name.unwrap_or("default"), gas) {
            ("default", None) => Profile::default_profile(),
            ("researcher", Some(gas)) => Profile::researcher(gas),
            ("researcher", None) => usage("`--profile researcher` needs --gas N"),
            ("default", Some(_)) => usage("`--profile default` takes no --gas"),
            (other, _) => usage(&format!("unknown profile '{other}'")),
        };
        let profile = crate::isa::apply(profile, isa.unwrap_or(crate::isa::DEFAULT));
        if let Err(e) = profile.validate() {
            usage(&format!("invalid profile: {e}"));
        }
        Some(ConfirmVm {
            profile,
            lowered: None,
            not_reproduced: 0,
        })
    }

    /// The ISA version the profile lowers for.
    pub fn isa(&self) -> u16 {
        milkybar_lower::target_isa(&self.profile).version()
    }

    /// Skip every replay: an ill-formed protocol is never compiled (symvm README §3, C3).
    pub fn ill_formed(&mut self, errors: &[milkybar_core::span::Diagnostic]) {
        if let Some(first) = errors.first() {
            let why = format!(
                "{} ill-formed error(s), first: {}",
                errors.len(),
                first.message
            );
            self.lowered = Some(Err(why));
        }
    }

    /// Replay one attack of `proto` (whose text is `source`) on the VM.
    pub fn confirm(&mut self, proto: &Protocol, source: &str, trace: &AttackTrace) -> Replay {
        let _progress = crate::tty::Progress::start("replaying the attack on the VM");
        let profile = &self.profile;
        let replay = match self
            .lowered
            .get_or_insert_with(|| Lowered::new(proto, source, profile))
        {
            Ok(lowered) => lowered.replay(profile, trace),
            Err(e) => Replay::Skipped(e.clone()),
        };
        // Test-only hook: a replay that disagrees with the engine, to check it is never silent.
        let replay = match std::env::var_os("MILKYBAR_TEST_FORCE_VM_MISMATCH") {
            Some(_) => Replay::NotReproduced("forced by MILKYBAR_TEST_FORCE_VM_MISMATCH".into()),
            None => replay,
        };
        self.not_reproduced += matches!(replay, Replay::NotReproduced(_)) as usize;
        replay
    }

    /// Exit with [`NOT_REPRODUCED`] if any attack failed to reproduce.
    pub fn exit_if_not_reproduced(&self) {
        if self.not_reproduced > 0 {
            eprintln!(
                "error: {} attack(s) NOT reproduced on vm-isa-{}: the model and the implementation disagree",
                self.not_reproduced,
                self.isa()
            );
            process::exit(NOT_REPRODUCED);
        }
    }
}

/// A protocol's text, generated program and lowered roles, and an interpreter to decode state
/// points.
pub struct Lowered {
    source: String,
    g: Generated,
    artifacts: Artifacts,
    interp: RefCell<Interp>,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn show(ty: Ty, bytes: Option<&[u8]>) -> String {
    bytes.map_or("nothing sent".into(), |b| {
        format!("{}({})", ty.name(), hex(b))
    })
}

impl Lowered {
    pub fn new(proto: &Protocol, source: &str, profile: &Profile) -> Result<Lowered, String> {
        milkybar_proto::generate(proto)
            .map_err(|d| format!("generation: {}", d.message))
            .and_then(|g| Lowered::from_generated(source, g, profile))
    }

    /// Lower an already generated program (a test may alter it first).
    pub fn from_generated(
        source: &str,
        g: Generated,
        profile: &Profile,
    ) -> Result<Lowered, String> {
        let artifacts = milkybar_proto::artifact::lower(&g, profile)
            .map_err(|e| format!("lowering failed: {e}"))?;
        let options = InterpOptions {
            fuel: u64::MAX / 2,
            mem_bytes: 1 << 32,
            call_depth: 64,
            ..InterpOptions::default()
        };
        let interp = RefCell::new(Interp::new(&g, options)?);
        Ok(Lowered {
            source: source.to_string(),
            g,
            artifacts,
            interp,
        })
    }

    /// Replay `trace` through a [`ScriptedNetwork`] and [`TraceDraws`], then check its claim.
    pub fn replay(&self, profile: &Profile, trace: &AttackTrace) -> Replay {
        let run = || {
            let mut host = Host::new(&self.g, &self.artifacts, profile.clone());
            host.sessions = trace.sessions;
            let mut net = ScriptedNetwork::new(&self.g, trace).map_err(Replay::Unknown)?;
            let run = host
                .run(&mut TraceDraws::new(trace), &mut net)
                .map_err(|u| Replay::Unknown(u.to_string()))?;
            if let Some(d) = net.finish().first() {
                return Err(Replay::NotReproduced(self.divergence(&host, &run, d)));
            }
            let role = self.check(&host, &run, &trace.claim)?;
            let set = self.artifacts.roles[role].as_ref().ok_or_else(|| {
                Replay::Unknown(format!("role {} has no artifact", self.g.roles[role].name))
            })?;
            Ok(Replay::Confirmed {
                sha256: hex(&set.artifact.artifact_hash()),
                gas: run.gas(),
                steps: run
                    .steps
                    .iter()
                    .map(|s| match s.session.filter(|_| trace.sessions > 1) {
                        Some(n) => (format!("{} (session {n})", s.symbol), s.gas()),
                        None => (s.symbol.clone(), s.gas()),
                    })
                    .collect(),
            })
        };
        run().unwrap_or_else(|r| r)
    }

    /// The first divergence, as role, step, variable, expected and got.
    fn divergence(&self, host: &Host, run: &Run, d: &Divergence) -> String {
        let m = &self.g.messages[d.message];
        let Channel::Wire { step, .. } = &m.channel else {
            unreachable!("the network only sees wire messages")
        };
        let mut s = format!(
            "role {}, step {step}, variable {}, session {}: expected {}, got {}",
            m.from,
            m.var,
            d.session,
            show(m.ty, d.expected.as_deref()),
            show(m.ty, d.got.as_deref())
        );
        let sender = self.g.roles.iter().position(|r| r.name == m.from);
        let abort = sender.and_then(|r| run.sessions.get(d.session)?.aborted[r].as_ref());
        if d.got.is_none()
            && let Some(abort) = abort
        {
            s += &format!(" ({} {})", m.from, self.abort(host, abort));
        }
        s
    }

    /// Why a role stopped, naming the step and protocol line of a rejection.
    fn abort(&self, host: &Host, abort: &Abort) -> String {
        match abort {
            Abort::Rejected(site) => {
                let entry = host.entry_of(site).and_then(|sym| {
                    self.g
                        .roles
                        .iter()
                        .flat_map(|r| &r.entries)
                        .find(|e| e.symbol == sym)
                });
                let at = match entry.map(|e| &e.kind) {
                    Some(EntryKind::Step { step, .. }) => format!("step {step}"),
                    Some(EntryKind::Verify) => "verify".into(),
                    _ => "setup".into(),
                };
                let line = site.span.line_col(&self.source).0;
                format!("rejected in {at} at line {line}")
            }
            Abort::Blocked(m) => format!("blocked on {}", self.g.messages[*m].var),
        }
    }

    fn role(&self, name: &str) -> Result<usize, Replay> {
        self.g
            .roles
            .iter()
            .position(|r| r.name == name)
            .ok_or_else(|| Replay::Unknown(format!("no role {name}")))
    }

    fn session<'r>(&self, run: &'r Run, s: usize) -> Result<&'r Session, Replay> {
        run.sessions
            .get(s)
            .ok_or_else(|| Replay::Unknown(format!("the run has no session {s}")))
    }

    /// `role.var`'s wire encoding in a session's final state: `None` if the role never ran or has
    /// no such variable.
    fn value(&self, s: &Session, role: usize, var: &str) -> Result<Option<Vec<u8>>, Replay> {
        let r = &self.g.roles[role];
        let (Some(v), Some(state)) = (r.state.iter().find(|v| v.name == var), &s.states[role])
        else {
            return Ok(None);
        };
        let raw = &state[v.offset..v.offset + self.g.backend.state_len(v.ty)];
        match v.ty {
            Ty::Point => self
                .interp
                .borrow_mut()
                .call("mbp_point_wire", &[raw])
                .map(Some)
                .map_err(|e| Replay::Unknown(format!("decoding {}.{var}: {e:?}", r.name))),
            _ => Ok(Some(raw.to_vec())),
        }
    }

    /// The first of `values` that `role` does not hold in `s`, as `variable X: expected .., got ..`.
    fn mismatch(
        &self,
        s: &Session,
        role: usize,
        values: &[(String, Value)],
    ) -> Result<Option<String>, Replay> {
        let show = |b: Option<&[u8]>| b.map_or("unbound".into(), hex);
        for (name, value) in values {
            let (want, got) = (wire_bytes(value), self.value(s, role, name)?);
            if got != want {
                return Ok(Some(format!(
                    "variable {name}: expected {}, got {}",
                    show(want.as_deref()),
                    show(got.as_deref())
                )));
            }
        }
        Ok(None)
    }

    /// `role` accepted in `s`, or why not.
    fn accepts(&self, host: &Host, run: &Run, role: usize, s: usize) -> Result<(), Replay> {
        let session = self.session(run, s)?;
        if session.accepted[role] {
            return Ok(());
        }
        let name = &self.g.roles[role].name;
        let why = session.aborted[role]
            .as_ref()
            .map_or("its verify entry did not run".into(), |a| {
                self.abort(host, a)
            });
        Err(Replay::NotReproduced(format!(
            "role {name}, step verify, session {s}: expected acceptance, got {why}"
        )))
    }

    /// Check the claim on the VM run; the role whose artifact it rests on.
    fn check(&self, host: &Host, run: &Run, claim: &AttackClaim) -> Result<usize, Replay> {
        match claim {
            AttackClaim::SecrecyDerived {
                owner,
                var,
                session,
                value,
            } => {
                let r = self.role(owner)?;
                let (s, at) = match session {
                    Some(s) => (self.session(run, *s)?, format!("session {s}")),
                    None => (&run.setup, "setup".into()),
                };
                if let Some(m) = self.mismatch(s, r, &[(var.clone(), value.clone())])? {
                    return Err(Replay::NotReproduced(format!(
                        "role {owner}, {at} state, {m} (the attacker's derivation)"
                    )));
                }
                Ok(r)
            }
            AttackClaim::AgreementViolated {
                verifier,
                peer,
                session,
                injective,
                values,
            } => {
                let (v, p) = (self.role(verifier)?, self.role(peer)?);
                self.accepts(host, run, v, *session)?;
                if let Some(m) = self.mismatch(self.session(run, *session)?, v, values)? {
                    return Err(Replay::NotReproduced(format!(
                        "role {verifier}, session {session} state, {m}"
                    )));
                }
                // As the engine counts: sessions where the role holds the values (and, for the
                // verifier, accepted).
                let matching = |r: usize| -> Result<Vec<usize>, Replay> {
                    let mut out = Vec::new();
                    for (i, s) in run.sessions.iter().enumerate() {
                        if (r == p || s.accepted[r]) && self.mismatch(s, r, values)?.is_none() {
                            out.push(i);
                        }
                    }
                    Ok(out)
                };
                let (peers, verifiers) = (matching(p)?, matching(v)?);
                let violated = match injective {
                    true => peers.len() < verifiers.len(),
                    false => peers.is_empty(),
                };
                if !violated {
                    return Err(Replay::NotReproduced(format!(
                        "role {peer}, session {}: holds the values {verifier} accepted",
                        peers[0]
                    )));
                }
                Ok(v)
            }
            AttackClaim::SoundnessForged { verifier, session } => {
                let v = self.role(verifier)?;
                self.accepts(host, run, v, *session)?;
                Ok(v)
            }
            AttackClaim::NoExtractor { .. } => Err(Replay::Unknown(
                "a no-extractor claim rewinds a programmed hash oracle, which the VM does not run"
                    .into(),
            )),
        }
    }
}

#[cfg(test)]
#[path = "confirm_vm_tests.rs"]
mod tests;
