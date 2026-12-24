use milkybar_core::ast::Protocol;
use milkybar_core::attack::summary::Summary;
use milkybar_core::attack::{
    AttackOptions, AttackReport, GoalResult, Verdict, attack_with_summary,
};
use milkybar_host::replay::StateReplay;
use milkybar_symvm::summary::summarize;
use milkybar_vm::Profile;
use rand_core::{CryptoRng, RngCore};

use crate::confirm_vm::Compile;

const VALIDATION_RUNS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Ast,
    Vm,
    Both,
}

impl Engine {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ast" => Some(Self::Ast),
            "vm" => Some(Self::Vm),
            "both" => Some(Self::Both),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ast => "ast",
            Self::Vm => "vm",
            Self::Both => "both",
        }
    }
}

pub fn vm_report<R: RngCore + CryptoRng>(
    proto: &Protocol,
    compile: &Compile,
    profile: &Profile,
    options: &AttackOptions,
    rng: &mut R,
) -> Result<AttackReport, milkybar_core::span::Diagnostic> {
    let gap = |why: String| Summary {
        gap: Some(why),
        ..Summary::default()
    };
    let (g, artifacts) = match compile(profile) {
        Ok(compiled) => compiled,
        Err(why) => {
            let why = format!("the protocol does not lower: {why}");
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
        Verdict::Violated { .. } => "VIOLATED",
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
        Verdict::Violated { summary, .. } => summary,
    }
}

pub struct Disagreement {
    pub ast: Verdict,
    pub vm: Verdict,
    pub conflict: bool,
}

pub fn merge(ast: AttackReport, vm: &AttackReport) -> (AttackReport, Vec<Option<Disagreement>>) {
    let mut merged = ast;
    let mut disagreements = Vec::new();
    merged.exhaustive &= vm.exhaustive;
    merged.replay_required |= vm.replay_required;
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
        let conflict = (ka == "VIOLATED" && proved(kv)) || (kv == "VIOLATED" && proved(ka));
        let verdict = match (ka, kv) {
            _ if conflict => Verdict::Unknown(format!(
                "the engines conflict: the AST engine says {ka}, the VM engine {kv}; one of them is wrong"
            )),
            ("VIOLATED", _) => a.verdict.clone(),
            (_, "VIOLATED") => v.verdict.clone(),
            _ => Verdict::Unknown(format!(
                "the engines differ: the AST engine says {ka} ({}), the VM engine {kv} ({})",
                reason(&a.verdict),
                reason(&v.verdict)
            )),
        };
        if kv == "VIOLATED" {
            a.forgeries.clone_from(&v.forgeries);
        }
        let previous = std::mem::replace(&mut a.verdict, verdict);
        a.basis = None;
        a.settle();
        disagreements.push(Some(Disagreement {
            ast: previous,
            vm: v.verdict.clone(),
            conflict,
        }));
    }
    (merged, disagreements)
}

pub fn conflicts(disagreements: &[Option<Disagreement>]) -> usize {
    disagreements
        .iter()
        .flatten()
        .filter(|d| d.conflict)
        .count()
}

pub fn same_goals(a: &[GoalResult], b: &[GoalResult]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| x.goal == y.goal && x.span == y.span)
}

#[cfg(test)]
mod tests {
    use milkybar_core::attack::{Basis, Forgery};
    use milkybar_core::span::Span;

    use super::*;

    fn report(verdicts: Vec<Verdict>) -> AttackReport {
        let results = (verdicts.into_iter().enumerate())
            .map(|(i, verdict)| GoalResult::new(format!("goal {i}"), Span::new(i, i + 1), verdict))
            .collect();
        AttackReport {
            results,
            configs: 0,
            exhaustive: true,
            sessions: 1,
            notes: Vec::new(),
            replay_required: false,
        }
    }

    fn attack() -> Verdict {
        Verdict::Violated {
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
        assert_eq!(
            kinds,
            ["HOLDS", "UNKNOWN", "VIOLATED", "UNKNOWN", "UNKNOWN"]
        );
        let conflict: Vec<_> = d.iter().map(|d| d.as_ref().map(|d| d.conflict)).collect();
        assert_eq!(
            conflict,
            [None, Some(false), Some(false), Some(true), Some(true)]
        );
        assert_eq!(conflicts(&d), 2);
        assert!(reason(&merged.results[3].verdict).contains("conflict"));
    }

    #[test]
    fn the_merge_keeps_only_the_facts_of_its_verdict() {
        let basis = Some(Basis::Rule("rule"));
        let forgeries = vec![Forgery {
            summary: "found".into(),
            derivation: Vec::new(),
        }];
        let unknown = || Verdict::Unknown("open".into());
        let holds = || Verdict::Holds("proved".into());
        let mut ast = report(vec![holds(), holds(), unknown(), attack()]);
        ast.results[0].basis = basis;
        ast.results[1].basis = basis;
        ast.results[3].forgeries.clone_from(&forgeries);
        let mut vm = report(vec![holds(), unknown(), attack(), holds()]);
        vm.results[2].forgeries.clone_from(&forgeries);
        let (merged, _) = merge(ast, &vm);
        let bases: Vec<_> = merged.results.iter().map(|r| r.basis).collect();
        assert_eq!(bases, [basis, None, None, None]);
        let kept: Vec<_> = merged.results.iter().map(|r| r.forgeries.len()).collect();
        assert_eq!(kept, [0, 0, 1, 0]);
    }
}
