use std::collections::HashSet;

use milkybar_core::ast::{BindingStmt, ExprKind, LocalStmt, Protocol, RoleItem, StepItem};
use milkybar_core::attack::{AttackClaim, Verdict};
use milkybar_lang::property::HIDDEN;
use milkybar_proto::Label;
use milkybar_proto::plan::{Plan, as_written};

pub const ALLOW_SECRETS: &str = "--dangerously-allow-secrets";

/// Whether a value with this label is secret. One without a label is.
pub fn is_secret(label: Option<&Label>) -> bool {
    label.is_none_or(|label| label.secret)
}

pub fn warn() {
    eprintln!("warning: {ALLOW_SECRETS} prints every secret of this run");
}

/// The values of a protocol that a report shows.
pub enum Shown {
    All,
    Public {
        bindings: HashSet<(String, String)>,
        /// The public bindings that are nothing but a draw. A draw inside a larger expression has
        /// the name of the binding too, but not its label.
        draws: HashSet<String>,
    },
}

impl Shown {
    pub fn new(allows_secrets: bool, plan: &Plan) -> Self {
        if allows_secrets {
            return Self::All;
        }
        let sequence = &plan.sequence;
        let mut bindings = HashSet::new();
        let mut secret = HashSet::new();
        for (at, binding) in sequence.bindings.iter().enumerate() {
            let name = written(&sequence.roles[binding.role], &binding.name);
            if is_secret(plan.flow.labels.get(at)) {
                secret.insert(name);
            } else {
                bindings.insert(name);
            }
        }
        bindings.retain(|name| !secret.contains(name));
        let draws = drawn(&plan.engine_input)
            .filter(|name| bindings.contains(name))
            .map(|(role, name)| format!("{role}.{name}"))
            .collect();
        Self::Public { bindings, draws }
    }

    /// `value` of a binding, or what stands for it.
    pub fn binding(&self, role: &str, name: &str, value: String) -> String {
        match self {
            Self::Public { bindings, .. } if !bindings.contains(&written(role, name)) => {
                HIDDEN.into()
            }
            _ => value,
        }
    }

    /// `value` of the draw that a trace of `scan` calls `name`, such as `Prover.k#0`.
    pub fn draw(&self, name: &str, value: String) -> String {
        let mut binding = String::from(name.split_once('#').map_or(name, |(name, _)| name));
        as_written(&mut binding);
        match self {
            Self::Public { draws, .. } if !draws.contains(&binding) => HIDDEN.into(),
            _ => value,
        }
    }

    /// Hides the secrets in the text of `verdict`, which quotes the values that roles accept. Its
    /// trace keeps them, since a replay needs them.
    pub fn in_text(&self, verdict: &mut Verdict) {
        let Verdict::Violated {
            summary,
            attack_trace,
            ..
        } = verdict
        else {
            return;
        };
        if let AttackClaim::AgreementViolated {
            verifier, values, ..
        } = &attack_trace.claim
        {
            for (name, value) in values {
                let value = value.display();
                let quoted = format!("{name} = {value}");
                let shown = self.binding(verifier, name, value);
                *summary = summary.replace(&quoted, &format!("{name} = {shown}"));
            }
        }
    }
}

fn written(role: &str, name: &str) -> (String, String) {
    let (mut role, mut name) = (role.to_string(), name.to_string());
    as_written(&mut role);
    as_written(&mut name);
    (role, name)
}

/// The role and the name of each binding whose whole value is one draw.
fn drawn(protocol: &Protocol) -> impl Iterator<Item = (String, String)> {
    let own = protocol.roles.iter().flat_map(|role| {
        let bindings = role.items.iter().filter_map(|item| match item {
            RoleItem::Binding(binding) => Some(binding),
            RoleItem::Knows(_) => None,
        });
        bindings.map(move |binding| (&role.name, binding))
    });
    let blocks = protocol.steps.iter().flat_map(|step| &step.items);
    let blocks = blocks.filter_map(|item| match item {
        StepItem::RoleBlock(block) => Some(block),
        StepItem::Send(_) => None,
    });
    let local = blocks.flat_map(|block| {
        let bindings = block.stmts.iter().filter_map(|stmt| match stmt {
            LocalStmt::Binding(binding) => Some(binding),
            LocalStmt::Assert(_) | LocalStmt::Set(_) => None,
        });
        bindings.map(move |binding| (&block.role, binding))
    });
    own.chain(local)
        .filter(|(_, binding)| is_draw(binding))
        .map(|(role, binding)| written(&role.name, &binding.name.name))
}

fn is_draw(binding: &BindingStmt) -> bool {
    matches!(&binding.value.kind, ExprKind::Call { callee, .. } if callee.name == "random")
}
