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
pub struct Leak {
    pub value: HeldValue,
    pub extent: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threat {
    pub sessions: Vec<(Name, u32)>,
    pub network: Option<Network>,
    pub corrupt: Vec<Name>,
    pub leaks: Vec<Leak>,
    pub interleave: Option<Span>,
    pub rom_programmable: Option<Span>,
    pub extent: Span,
}

#[derive(Debug, Clone)]
pub enum Claim<S = ir::Stmt> {
    Secrecy(HeldValue),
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
