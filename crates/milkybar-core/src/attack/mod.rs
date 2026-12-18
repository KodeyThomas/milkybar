//! Bounded active-attacker search over symbolic protocol runs.

mod algebra;
mod budget;
mod coverage;
mod deriv;
mod driver;
mod eval;
mod fragment;
mod goals;
mod know;
mod linalg;
mod report;
mod search;
mod sim;
mod soundness;
mod syntax;

#[cfg(test)]
mod deriv_tests;
#[cfg(test)]
mod linalg_tests;
#[cfg(test)]
mod tests;

use crate::span::Span;

pub use driver::attack;

#[derive(Debug, Clone)]
pub enum Verdict {
    Holds(String),
    Attack {
        summary: String,
        trace: Vec<String>,
        derivation: Vec<String>,
    },
    Unknown(String),
    Unsupported(String),
    Vacuous(String),
}

#[derive(Debug, Clone)]
pub struct GoalResult {
    pub goal: String,
    pub span: Span,
    pub verdict: Verdict,
}

#[derive(Debug, Clone)]
pub struct AttackReport {
    pub results: Vec<GoalResult>,
    pub configs: usize,
    pub exhaustive: bool,
    pub sessions: usize,
    pub notes: Vec<String>,
}

impl AttackReport {
    pub fn has_attack(&self) -> bool {
        self.results
            .iter()
            .any(|r| matches!(r.verdict, Verdict::Attack { .. }))
    }
}

#[derive(Debug, Clone)]
pub struct AttackOptions {
    pub budget: usize,
}

impl Default for AttackOptions {
    fn default() -> Self {
        AttackOptions { budget: 20000 }
    }
}
