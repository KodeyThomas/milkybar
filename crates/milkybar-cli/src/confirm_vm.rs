use std::process;

use milkybar_core::ast::Protocol;
use milkybar_core::attack::{AttackClaim, AttackTrace, Verdict};
use milkybar_core::term::Value;
use milkybar_host::{Divergence, Host, Run, ScriptedNetwork, TraceDraws, wire_bytes};
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::drive::{Abort, Session};
use milkybar_proto::{Channel, EntryKind, Generated, Ty};
use milkybar_vm::Profile;

pub const NOT_REPRODUCED: i32 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replay {
    Confirmed {
        sha256: String,
        gas: u64,
        steps: Vec<(String, u64)>,
    },
    NotReproduced(String),
    Unknown(String),
    Skipped(String),
}

impl Replay {
    pub fn line(&self, isa: u16) -> String {
        match self {
            Self::Confirmed { sha256, gas, .. } => {
                format!("confirmed on vm-isa-{isa} (artifact sha256={sha256}, gas={gas})")
            }
            Self::NotReproduced(why) => format!("NOT reproduced on vm-isa-{isa}: {why}"),
            Self::Unknown(why) => format!("replay UNKNOWN: {why}"),
            Self::Skipped(why) => format!(
                "replay skipped, the protocol does not compile ({why}); the AST verdict stands unconfirmed"
            ),
        }
    }

    pub fn rename(&mut self, rename: impl Fn(&mut String)) {
        if let Self::NotReproduced(why) | Self::Unknown(why) | Self::Skipped(why) = self {
            rename(why);
        }
    }

    pub fn status(&self) -> &'static str {
        match self {
            Self::Confirmed { .. } => "confirmed",
            Self::NotReproduced(_) => "not_reproduced",
            Self::Unknown(_) => "unknown",
            Self::Skipped(_) => "skipped",
        }
    }
}

pub fn require_replay(verdict: &mut Verdict, replay: Option<&(Replay, u16)>) {
    let Verdict::Violated { summary, .. } = &*verdict else {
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

pub struct ConfirmVm {
    profile: Profile,
    lowered: Option<Result<Lowered, String>>,
    not_reproduced: usize,
}

impl ConfirmVm {
    pub fn from_flags(args: &crate::flags::Args) -> Option<Self> {
        let name = args.value("--profile");
        let gas = args.value("--gas");
        if args.has("--no-confirm-vm") {
            if args.has("--confirm-vm") || name.is_some() || gas.is_some() {
                crate::flags::usage(
                    "scan",
                    "--no-confirm-vm takes no --confirm-vm, --profile or --gas",
                );
            }
            return None;
        }
        let profile = crate::vm_run::named_profile("scan", name, gas, None);
        Some(Self {
            profile,
            lowered: None,
            not_reproduced: 0,
        })
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    pub fn isa(&self) -> u16 {
        milkybar_vm::verifier::ISA_VERSION
    }

    pub fn ill_formed(&mut self, errors: &[&milkybar_core::span::Diagnostic]) {
        if let Some(first) = errors.first() {
            let why = format!(
                "{} ill-formed error(s), first: {}",
                errors.len(),
                first.message
            );
            self.lowered = Some(Err(why));
        }
    }

    pub fn confirm(&mut self, compile: &Compile, source: &str, trace: &AttackTrace) -> Replay {
        let _progress = crate::tty::Progress::start("replaying the attack on the VM");
        let profile = &self.profile;
        let replay = match self
            .lowered
            .get_or_insert_with(|| Lowered::new(compile, source, profile))
        {
            Ok(lowered) => lowered.replay(profile, trace),
            Err(e) => Replay::Skipped(e.clone()),
        };
        let replay = match std::env::var_os("MILKYBAR_TEST_FORCE_VM_MISMATCH") {
            Some(_) => Replay::NotReproduced("forced by MILKYBAR_TEST_FORCE_VM_MISMATCH".into()),
            None => replay,
        };
        self.not_reproduced += matches!(replay, Replay::NotReproduced(_)) as usize;
        replay
    }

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

pub type Compiled = (Generated, Artifacts);

pub type Compile<'a> = dyn Fn(&Profile) -> Result<Compiled, NotCompiled> + 'a;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotCompiled {
    Generated(String),
    Lowered(String),
}

pub fn generated(proto: &Protocol, profile: &Profile) -> Result<Compiled, NotCompiled> {
    let g = milkybar_proto::generate(proto).map_err(|d| NotCompiled::Generated(d.message))?;
    let artifacts = milkybar_proto::artifact::lower(&g, profile).map_err(NotCompiled::Lowered)?;
    Ok((g, artifacts))
}

pub struct Lowered {
    source: String,
    g: Generated,
    artifacts: Artifacts,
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
    pub fn new(compile: &Compile, source: &str, profile: &Profile) -> Result<Self, String> {
        let (g, artifacts) = compile(profile).map_err(|refused| match refused {
            NotCompiled::Generated(why) => format!("generation: {why}"),
            NotCompiled::Lowered(why) => format!("lowering failed: {why}"),
        })?;
        Ok(Self {
            source: source.to_string(),
            g,
            artifacts,
        })
    }

    pub fn replay(&self, profile: &Profile, trace: &AttackTrace) -> Replay {
        let run = || {
            let mut host = Host::new(&self.g, &self.artifacts, profile.clone());
            host.sessions = trace.sessions;
            let mut net = ScriptedNetwork::new(&self.g, trace).map_err(Replay::Unknown)?;
            let run = host
                .run(&mut TraceDraws::new(trace), &mut net)
                .map_err(|u| Replay::Unknown(u.to_string()))?;
            if let Some(d) = net.finish().first() {
                return Err(Replay::NotReproduced(self.divergence(&run, d)));
            }
            let role = self.check(&run, &trace.claim)?;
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

    fn divergence(&self, run: &Run, d: &Divergence) -> String {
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
            s += &format!(" ({} {})", m.from, self.abort(abort));
        }
        s
    }

    fn abort(&self, abort: &Abort) -> String {
        match abort {
            Abort::Rejected(site) => {
                let mut entries = self.g.roles.iter().flat_map(|r| &r.entries);
                let entry = entries.find(|e| e.symbol == site.entry);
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

    fn value(&self, s: &Session, role: usize, var: &str) -> Result<Option<Vec<u8>>, Replay> {
        let r = &self.g.roles[role];
        let (Some(v), Some(state)) = (r.state.iter().find(|v| v.name == var), &s.states[role])
        else {
            return Ok(None);
        };
        let raw = &state[v.offset..v.offset + self.g.backend.state_len(v.ty)];
        match v.ty {
            Ty::Point => self
                .artifacts
                .point_wire(raw)
                .map(Some)
                .map_err(|e| Replay::Unknown(format!("decoding {}.{var}: {e}", r.name))),
            _ => Ok(Some(raw.to_vec())),
        }
    }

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

    fn accepts(&self, run: &Run, role: usize, s: usize) -> Result<(), Replay> {
        let session = self.session(run, s)?;
        if session.accepted[role] {
            return Ok(());
        }
        let name = &self.g.roles[role].name;
        let why = session.aborted[role]
            .as_ref()
            .map_or_else(|| "its verify entry did not run".into(), |a| self.abort(a));
        Err(Replay::NotReproduced(format!(
            "role {name}, step verify, session {s}: expected acceptance, got {why}"
        )))
    }

    fn check(&self, run: &Run, claim: &AttackClaim) -> Result<usize, Replay> {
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
                self.accepts(run, v, *session)?;
                if let Some(m) = self.mismatch(self.session(run, *session)?, v, values)? {
                    return Err(Replay::NotReproduced(format!(
                        "role {verifier}, session {session} state, {m}"
                    )));
                }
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
                self.accepts(run, v, *session)?;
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
