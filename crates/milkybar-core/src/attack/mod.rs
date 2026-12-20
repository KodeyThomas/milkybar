//! Bounded active-attacker search over symbolic protocol runs.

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
pub use source::{Agreement, RuleOutcome, attack_with_summary, compare, compare_rules};

/// The concrete symmetric schemes of WS20 part a (`hmac_sha256`, `hkdf_sha256`,
/// `chacha20_poly1305`) on bytes, as the generated code computes them. Part a decision 5 keeps
/// their implementations in `lib/lang` only, so `milkybar-core` holds none: a caller that runs
/// those (the CLI, through `milkybar-proto`) passes them in [`AttackOptions::schemes`], and the
/// engine's concrete values are then the schemes' bytes, so an attack trace replays on the VM.
/// `None` from a method is a failure of the implementation, which stops the evaluation.
pub trait Schemes: std::fmt::Debug + Send + Sync {
    /// HMAC-SHA-256(key, msg).
    fn hmac(&self, key: &[u8], msg: &[u8]) -> Option<Vec<u8>>;
    /// HKDF-Expand(prk, info, len).
    fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>>;
    /// ChaCha20-Poly1305 encryption: the ciphertext and its 16-byte tag.
    fn seal(&self, key: &[u8], nonce: &[u8], ad: &[u8], m: &[u8]) -> Option<Vec<u8>>;
    /// ChaCha20-Poly1305 decryption: the plaintext, empty when the tag does not verify.
    fn open(&self, key: &[u8], nonce: &[u8], ad: &[u8], c: &[u8]) -> Option<Vec<u8>>;
    /// Operation `op` of a signature or KEM scheme of [`ASYM_SCHEMES`] on byte arguments:
    /// `pk(sk)`, `sign(sk, msg)` and `verify(pk, msg, sig)`, which answers one byte, `1` or
    /// `0`; a KEM's `pk(sk)`, `encaps(pk, r)`, `key(pk, r)` and `decaps(sk, c)`, where an empty
    /// answer from `key` or `decaps` is the scheme's refusal. `None` when the implementation
    /// has no such scheme or fails.
    fn asym(&self, scheme: &str, op: &str, args: &[&[u8]]) -> Option<Vec<u8>> {
        let _ = (scheme, op, args);
        None
    }
}

/// The signature and KEM schemes the VM runs (WS20 part a, M5), whose attacks can replay.
/// `ecdsa_secp256k1` is left out (its DER signatures have no fixed length and its theory is
/// best-effort), and so is ML-KEM, which stays symbolic (decision 5).
pub const ASYM_SCHEMES: &[&str] = &["ed25519", "bip340", "dhkem_x25519_hkdf_sha256"];

#[derive(Debug, Clone)]
pub enum Verdict {
    Holds(String),
    Attack {
        summary: String,
        trace: Vec<String>,
        derivation: Vec<String>,
        /// The confirming run, structured for replay.
        attack_trace: Box<AttackTrace>,
    },
    Unknown(String),
    Unsupported(String),
    Vacuous(String),
}

/// A concrete attack run. Sessions run one after another, `0..sessions`, on
/// top of role-level bindings evaluated once and shared by every session.
#[derive(Debug, Clone)]
pub struct AttackTrace {
    pub sessions: usize,
    /// Every honest `random(...)` value the run drew, in draw order, labelled
    /// `Role.var` for a role-level binding and `Role.var#s` in session `s`.
    pub draws: Vec<(String, Value)>,
    pub wires: Vec<WireEvent>,
    pub claim: AttackClaim,
}

/// One message on the wire. `slot` is the send's position in the whole run:
/// `session * sends_per_session + position within the session`.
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
    /// What the receiver got; `None` for a dropped message.
    pub delivered: Option<Value>,
    /// The sender had stopped, so nothing was sent: the attacker injected
    /// `delivered` on its behalf (and `sent` repeats it).
    pub injected: bool,
}

/// How the attacker handled a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireAction {
    Honest,
    Replay { from_session: usize },
    Chosen,
    Offset,
    Identity,
    Derived { description: String },
}

/// What the run demonstrates.
#[derive(Debug, Clone)]
pub enum AttackClaim {
    /// The attacker derives `owner.var`, whose concrete value is `value`;
    /// `session` is `None` for a role-level binding.
    SecrecyDerived {
        owner: String,
        var: String,
        session: Option<usize>,
        value: Value,
    },
    /// `verifier` accepts in `session` holding `values`, but no (distinct, when
    /// `injective`) `peer` session ran with them.
    AgreementViolated {
        verifier: String,
        peer: String,
        session: usize,
        injective: bool,
        values: Vec<(String, Value)>,
    },
    /// `verifier` accepts in `session` though no one who knows the witness took part.
    SoundnessForged { verifier: String, session: usize },
    /// Two accepting transcripts of a rewound `owner` do not determine
    /// `owner.var`, so no extractor exists. The run uses a programmed hash
    /// oracle, which the concrete runtime does not model.
    NoExtractor {
        verifier: String,
        owner: String,
        var: String,
    },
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
    /// Every ATTACK goes through a WS20 primitive computed by [`AttackOptions::schemes`]: it
    /// holds only once its trace replays on the VM (part a decision 6), and the caller reports it
    /// UNKNOWN otherwise.
    pub replay_required: bool,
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
    /// The concrete symmetric schemes. Without them a protocol with WS20 primitives is evaluated
    /// on ideal stand-ins and none of its attacks is reported as ATTACK (it could not replay);
    /// with them its attacks are, and [`AttackReport::replay_required`] tells the caller that
    /// each must replay on the VM to stand.
    pub schemes: Option<std::sync::Arc<dyn Schemes>>,
}

impl Default for AttackOptions {
    fn default() -> Self {
        AttackOptions {
            budget: 20000,
            schemes: None,
        }
    }
}
