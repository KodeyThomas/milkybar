mod algebra;
mod asym;
mod bind;
mod budget;
mod bytes;
mod concurrency;
mod coverage;
mod declared;
mod delivery;
mod deriv;
mod driver;
mod eval;
mod facts;
mod fragment;
mod freehash;
mod goals;
mod know;
mod linalg;
mod low_entropy;
mod oracle;
mod report;
mod schedule;
mod search;
mod shield;
mod sim;
mod soundness;
mod source;
mod special;
mod state;
pub mod summary;
mod symmetric;
mod syntax;
mod theory;
mod timed;

#[cfg(test)]
mod asym_tests;
#[cfg(test)]
mod bind_tests;
#[cfg(test)]
mod bytes_tests;
#[cfg(test)]
mod concurrency_tests;
#[cfg(test)]
mod delivery_tests;
#[cfg(test)]
mod deriv_tests;
#[cfg(test)]
mod interleave_tests;
#[cfg(test)]
mod linalg_tests;
#[cfg(test)]
mod low_entropy_tests;
#[cfg(test)]
mod oracle_tests;
#[cfg(test)]
mod quotient_tests;
#[cfg(test)]
mod shield_tests;
#[cfg(test)]
mod source_tests;
#[cfg(test)]
mod special_tests;
#[cfg(test)]
mod symmetric_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod theory_tests;
#[cfg(test)]
mod timed_tests;

use crate::span::Span;
use crate::term::Value;

pub use budget::{MAX_ATTACK_WORK, MAX_SECRECY_EXTRA};
pub use declared::{TraceReplay, VmReplay};
pub use driver::attack;
pub const HOLDS_ASSUMPTION: &str = low_entropy::HOLDS_ASSUMPTION;
pub const MIN_ENTROPY_BITS: u64 = low_entropy::MIN_ENTROPY_BITS;
pub use source::{Agreement, RuleOutcome, attack_with_summary, compare, compare_rules};

pub trait Schemes: std::fmt::Debug + Send + Sync {
    fn hmac(&self, key: &[u8], msg: &[u8]) -> Option<Vec<u8>>;
    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>>;
    fn seal(&self, key: &[u8], nonce: &[u8], ad: &[u8], m: &[u8]) -> Option<Vec<u8>>;
    fn open(&self, key: &[u8], nonce: &[u8], ad: &[u8], c: &[u8]) -> Option<Vec<u8>>;
    fn asym(&self, scheme: &str, op: &str, args: &[&[u8]]) -> Option<Vec<u8>> {
        let _ = (scheme, op, args);
        None
    }
}

pub const ASYM_SCHEMES: &[&str] = &["ed25519", "bip340", "dhkem_x25519_hkdf_sha256"];

#[derive(Debug, Clone)]
pub enum Verdict {
    Holds(String),
    Violated {
        summary: String,
        trace: Vec<String>,
        derivation: Vec<String>,
        attack_trace: Box<AttackTrace>,
    },
    Unknown(String),
    Unsupported(String),
    Vacuous(String),
}

#[derive(Debug, Clone)]
pub struct AttackTrace {
    pub sessions: usize,
    pub draws: Vec<(String, Value)>,
    pub wires: Vec<WireEvent>,
    pub claim: AttackClaim,
}

#[derive(Debug, Clone)]
pub struct WireEvent {
    pub session: usize,
    pub slot: usize,
    pub step: String,
    pub from: String,
    pub to: String,
    pub var: String,
    pub reveal: bool,
    pub action: WireAction,
    pub sent: Value,
    pub delivered: Option<Value>,
    pub injected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireAction {
    Honest,
    Replay { from_session: usize },
    Chosen,
    Offset,
    Identity,
    Derived { description: String },
}

#[derive(Debug, Clone)]
pub enum AttackClaim {
    SecrecyDerived {
        owner: String,
        var: String,
        session: Option<usize>,
        value: Value,
    },
    AgreementViolated {
        verifier: String,
        peer: String,
        session: usize,
        injective: bool,
        values: Vec<(String, Value)>,
    },
    SoundnessForged {
        verifier: String,
        session: usize,
    },
    NoExtractor {
        verifier: String,
        owner: String,
        var: String,
    },
}

pub const PROOF_RULE: &str = "none, as a proof rule rather than a search";
pub const SPECIAL_SOUNDNESS: &str = "special soundness";

/// What a goal without an attack rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// `exhaustive` tells whether it ran every configuration within these bounds.
    Search {
        sessions: usize,
        configurations: usize,
        exhaustive: bool,
    },
    Rule(&'static str),
}

/// What a `forward` or `healing` goal gives the attacker, by role and name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compromised {
    /// The step after which it happens, or none if that is the end of the run.
    pub after_step: Option<String>,
    pub values: Vec<(String, String)>,
}

/// One of several attacks on a goal, in the words of a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forgery {
    pub summary: String,
    pub derivation: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GoalResult {
    pub goal: String,
    pub span: Span,
    pub verdict: Verdict,
    pub basis: Option<Basis>,
    pub compromised: Option<Compromised>,
    /// The attacks that a `Violated` verdict tells of if there are several. The first is the one
    /// in its trace.
    pub forgeries: Vec<Forgery>,
}

#[derive(Debug, Clone)]
pub struct AttackReport {
    pub results: Vec<GoalResult>,
    pub configs: usize,
    pub exhaustive: bool,
    pub sessions: usize,
    pub notes: Vec<String>,
    pub replay_required: bool,
}

impl AttackReport {
    pub fn has_attack(&self) -> bool {
        self.results
            .iter()
            .any(|r| matches!(r.verdict, Verdict::Violated { .. }))
    }
}

#[derive(Debug, Clone)]
pub struct AttackOptions {
    pub budget: usize,
    pub schemes: Option<std::sync::Arc<dyn Schemes>>,
}

impl Default for AttackOptions {
    fn default() -> Self {
        Self {
            budget: 20000,
            schemes: None,
        }
    }
}
