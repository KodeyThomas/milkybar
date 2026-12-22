use crate::ir;
use crate::span::Span;

pub const MAX_SESSIONS: u32 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    pub text: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldValue {
    pub role: Name,
    pub value: Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    pub passive: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Corrupt {
    pub roles: Vec<Name>,
    pub after_step: Option<Name>,
    pub extent: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leak {
    pub value: HeldValue,
    pub after_step: Option<Name>,
    pub extent: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threat {
    pub sessions: Vec<(Name, u32)>,
    pub network: Option<Network>,
    pub corrupt: Vec<Corrupt>,
    pub leaks: Vec<Leak>,
    pub interleave: Option<Span>,
    pub rom_programmable: Option<Span>,
    pub extent: Span,
}

/// What a secrecy goal reveals on top of the `threat` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compromise {
    Forward { after_step: Option<Name> },
    Healing { after_step: Name },
}

impl Compromise {
    pub fn after_step(&self) -> Option<&Name> {
        match self {
            Self::Forward { after_step } => after_step.as_ref(),
            Self::Healing { after_step } => Some(after_step),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Claim<S = ir::Stmt> {
    Secrecy {
        value: HeldValue,
        compromise: Option<Compromise>,
    },
    Agreement {
        verifier: Name,
        peer: Name,
        values: Vec<Name>,
        injective: bool,
    },
    Soundness {
        verifier: Name,
        value: HeldValue,
    },
    ZeroKnowledge(HeldValue),
    Never(S),
}

#[derive(Debug, Clone)]
pub struct Goal<S = ir::Stmt> {
    pub claim: Claim<S>,
    pub extent: Span,
}
