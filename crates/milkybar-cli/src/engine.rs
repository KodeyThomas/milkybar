//! `milkybar attack --engine ast|vm|both` (symvm README §7, WS18 M11): the AST engine, the
//! attack engine over the symbolic VM's entry summaries, or both side by side with the more
//! conservative verdict per goal.

use milkybar_core::ast::Protocol;
use milkybar_core::attack::summary::Summary;
use milkybar_core::attack::{
    AttackOptions, AttackReport, GoalResult, Verdict, attack_with_summary,
};
use milkybar_host::replay::StateReplay;
use milkybar_symvm::summary::summarize;
use milkybar_vm::Profile;
use rand_core::{CryptoRng, RngCore};

/// Random inputs each lifted entry is validated on (symvm README §4.1).
const VALIDATION_RUNS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Ast,
    Vm,
    Both,
}

impl Engine {
    pub fn parse(s: &str) -> Option<Engine> {
        match s {
            "ast" => Some(Engine::Ast),
            "vm" => Some(Engine::Vm),
            "both" => Some(Engine::Both),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Engine::Ast => "ast",
            Engine::Vm => "vm",
            Engine::Both => "both",
        }
    }
}

/// The VM engine's report: the protocol generated and lowered for `profile`, its entries
/// summarized, and attacks replayed on the lowered roles for the declared counts' re-check.
/// Anything short of a summary (another ISA, a protocol that does not compile) is a summary
/// gap, so every goal is `UNKNOWN`.
pub fn vm_report<R: RngCore + CryptoRng>(
    proto: &Protocol,
    profile: &Profile,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, milkybar_core::span::Diagnostic> {
    let gap = |why: String| Summary {
        gap: Some(why),
        ..Summary::default()
    };
    let isa = milkybar_lower::target_isa(profile).version();
    if isa != 2 {
        let why = format!("the VM engine runs at vm-isa-2 only, not vm-isa-{isa}");
        return attack_with_summary(proto, &gap(why), None, options, rng);
    }
    let g = match milkybar_proto::generate(proto) {
        Ok(g) => g,
        Err(d) => {
            let why = format!("the protocol does not generate: {}", d.message);
            return attack_with_summary(proto, &gap(why), None, options, rng);
        }
    };
    let artifacts = match milkybar_proto::artifact::lower(&g, profile) {
        Ok(a) => a,
        Err(e) => {
            let why = format!("the protocol does not lower: {e}");
            return attack_with_summary(proto, &gap(why), None, options, rng);
        }
    };
    let summary = summarize(&g, &artifacts, profile, VALIDATION_RUNS);
    let replay = StateReplay::new(&g, &artifacts, profile.clone()).ok();
    let replay = replay
        .as_ref()
        .map(|r| r as &dyn milkybar_core::attack::TraceReplay);
    attack_with_summary(proto, &summary, replay, options, rng)
}

pub fn kind(v: &Verdict) -> &'static str {
    match v {
        Verdict::Holds(_) => "HOLDS",
        Verdict::Attack { .. } => "ATTACK",
        Verdict::Unknown(_) => "UNKNOWN",
        Verdict::Unsupported(_) => "UNSUPPORTED",
        Verdict::Vacuous(_) => "VACUOUS",
    }
}

pub fn reason(v: &Verdict) -> &str {
    match v {
        Verdict::Holds(m) | Verdict::Unknown(m) | Verdict::Unsupported(m) | Verdict::Vacuous(m) => {
            m
        }
        Verdict::Attack { summary, .. } => summary,
    }
}

/// One goal's verdicts on both engines, where they differ.
pub struct Disagreement {
    pub ast: Verdict,
    pub vm: Verdict,
    /// One engine found an attack where the other proved the goal: one of them is wrong.
    pub conflict: bool,
}

/// Both engines' reports merged goal by goal into the more conservative verdict:
///
/// - the same kind of verdict: the AST engine's;
/// - an `ATTACK` against `HOLDS` or `VACUOUS`: a conflict, reported `UNKNOWN`;
/// - an `ATTACK` against an undecided verdict: the `ATTACK`, which the VM replay confirms;
/// - otherwise (a proof against an undecided verdict, or two different proofs): `UNKNOWN`.
///
/// Each goal's disagreement, if any, comes back beside the merged report.
pub fn merge(ast: AttackReport, vm: &AttackReport) -> (AttackReport, Vec<Option<Disagreement>>) {
    let mut merged = ast;
    let mut disagreements = Vec::new();
    merged.exhaustive &= vm.exhaustive;
    let new: Vec<String> = (vm.notes.iter())
        .filter(|n| !merged.notes.contains(n))
        .map(|n| format!("vm engine: {n}"))
        .collect();
    merged.notes.extend(new);
    for (a, v) in merged.results.iter_mut().zip(&vm.results) {
        let (ka, kv) = (kind(&a.verdict), kind(&v.verdict));
        if ka == kv {
            disagreements.push(None);
            continue;
        }
        let proved = |k| matches!(k, "HOLDS" | "VACUOUS");
        let conflict = (ka == "ATTACK" && proved(kv)) || (kv == "ATTACK" && proved(ka));
        let verdict = match (ka, kv) {
            _ if conflict => Verdict::Unknown(format!(
                "the engines conflict: the AST engine says {ka}, the VM engine {kv}; one of them is wrong"
            )),
            ("ATTACK", _) => a.verdict.clone(),
            (_, "ATTACK") => v.verdict.clone(),
            _ => Verdict::Unknown(format!(
                "the engines differ: the AST engine says {ka} ({}), the VM engine {kv} ({})",
                reason(&a.verdict),
                reason(&v.verdict)
            )),
        };
        let previous = std::mem::replace(&mut a.verdict, verdict);
        disagreements.push(Some(Disagreement {
            ast: previous,
            vm: v.verdict.clone(),
            conflict,
        }));
    }
    (merged, disagreements)
}

/// How many goals the engines conflict on.
pub fn conflicts(disagreements: &[Option<Disagreement>]) -> usize {
    disagreements
        .iter()
        .flatten()
        .filter(|d| d.conflict)
        .count()
}

/// Both reports list the same goals in the same order.
pub fn same_goals(a: &[GoalResult], b: &[GoalResult]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.goal == y.goal && x.span == y.span)
}

#[cfg(test)]
mod tests {
    use milkybar_core::span::Span;

    use super::*;

    fn report(verdicts: Vec<Verdict>) -> AttackReport {
        let results = (verdicts.into_iter().enumerate())
            .map(|(i, verdict)| GoalResult {
                goal: format!("goal {i}"),
                span: Span::new(i, i + 1),
                verdict,
            })
            .collect();
        AttackReport {
            results,
            configs: 0,
            exhaustive: true,
            sessions: 1,
            notes: Vec::new(),
        }
    }

    fn attack() -> Verdict {
        Verdict::Attack {
            summary: "found".into(),
            trace: Vec::new(),
            derivation: Vec::new(),
            attack_trace: Box::new(milkybar_core::attack::AttackTrace {
                sessions: 1,
                draws: Vec::new(),
                wires: Vec::new(),
                claim: milkybar_core::attack::AttackClaim::SoundnessForged {
                    verifier: "V".into(),
                    session: 0,
                },
            }),
        }
    }

    /// The merge keeps agreement, an attack against an undecided verdict, and reports a proof
    /// against an attack as a conflict and any other difference as `UNKNOWN`.
    #[test]
    fn the_merge_is_conservative() {
        let holds = || Verdict::Holds("proved".into());
        let unknown = || Verdict::Unknown("open".into());
        let ast = report(vec![
            holds(),
            holds(),
            attack(),
            holds(),
            Verdict::Vacuous("v".into()),
        ]);
        let vm = report(vec![holds(), unknown(), unknown(), attack(), attack()]);
        let (merged, d) = merge(ast, &vm);
        let kinds: Vec<_> = merged.results.iter().map(|r| kind(&r.verdict)).collect();
        assert_eq!(kinds, ["HOLDS", "UNKNOWN", "ATTACK", "UNKNOWN", "UNKNOWN"]);
        let conflict: Vec<_> = d.iter().map(|d| d.as_ref().map(|d| d.conflict)).collect();
        assert_eq!(
            conflict,
            [None, Some(false), Some(false), Some(true), Some(true)]
        );
        assert_eq!(conflicts(&d), 2);
        assert!(reason(&merged.results[3].verdict).contains("conflict"));
    }
}
