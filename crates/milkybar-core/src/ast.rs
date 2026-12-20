use crate::span::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protocol {
    pub name: Ident,
    /// Generator declarations, `group G = ...;`, in declaration order.
    pub groups: Vec<GroupDecl>,
    /// The declaration without a generator name, `group Ristretto255 encoding ... hash ...;`.
    pub group_spec: Option<GroupSpecDecl>,
    /// Symmetric primitive declarations, `mac M = hmac_sha256;` (WS20 part a).
    pub prims: Vec<PrimDecl>,
    /// Pre-shared keys, `psk k: E.Key shared A, B;` (WS20 part a).
    pub psks: Vec<PskDecl>,
    /// Hash declarations, `hash H = sha256;` (WS20 part a, M2). `H.hash(..)` is the protocol's
    /// hash, the built-in `hash(..)`: [`crate::expand::expand`] rewrites it to that.
    pub hashes: Vec<HashDecl>,
    pub fns: Vec<FnDecl>,
    pub roles: Vec<RoleDecl>,
    pub steps: Vec<StepDecl>,
    pub verifies: Vec<VerifyDecl>,
    pub threat: Option<ThreatDecl>,
    pub goals: Vec<GoalDecl>,
    pub span: Span,
}

/// The kind of a primitive declaration (WS20 part a, §2). Only the kinds the
/// attack engine models are parsed so far: the symmetric ones (WS15 M15.8),
/// signatures and KEMs (M15.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimKind {
    Mac,
    Kdf,
    Aead,
    Sig,
    Kem,
}

impl PrimKind {
    pub fn keyword(self) -> &'static str {
        match self {
            PrimKind::Mac => "mac",
            PrimKind::Kdf => "kdf",
            PrimKind::Aead => "aead",
            PrimKind::Sig => "sig",
            PrimKind::Kem => "kem",
        }
    }

    /// The schemes each kind accepts (WS20 part a, decision 10).
    pub fn schemes(self) -> &'static [&'static str] {
        match self {
            PrimKind::Mac => &["hmac_sha256"],
            PrimKind::Kdf => &["hkdf_sha256"],
            PrimKind::Aead => &["chacha20_poly1305"],
            PrimKind::Sig => &["ed25519", "bip340", "ecdsa_secp256k1"],
            PrimKind::Kem => &[
                "dhkem_x25519_hkdf_sha256",
                "ml_kem_512",
                "ml_kem_768",
                "ml_kem_1024",
            ],
        }
    }

    /// The declaration's types, `NAME.Type`.
    pub fn types(self) -> &'static [&'static str] {
        match self {
            PrimKind::Mac => &["Key", "Tag"],
            PrimKind::Kdf => &["Prk"],
            PrimKind::Aead => &["Key", "Nonce", "Ct"],
            PrimKind::Sig => &["Sk", "Pk", "Sig"],
            PrimKind::Kem => &["Sk", "Pk", "Coins", "Ct", "Key"],
        }
    }
}

/// `KIND NAME = SCHEME;`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimDecl {
    pub kind: PrimKind,
    pub name: Ident,
    pub scheme: Ident,
    pub span: Span,
}

/// `hash NAME = SCHEME;`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDecl {
    pub name: Ident,
    pub scheme: Ident,
    pub span: Span,
}

/// The hash schemes a `hash` declaration accepts: those the group catalog has, since a protocol
/// has one hash (WS20 part a, decision 2).
pub const HASH_SCHEMES: [&str; 1] = ["sha256"];

/// `psk NAME: TYPE shared R1, R2..;`: a long-term secret the host draws once
/// and every named role holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PskDecl {
    pub name: Ident,
    pub ty: Ident,
    pub roles: Vec<Ident>,
    pub span: Span,
}

impl Protocol {
    /// Whether the protocol has any WS20 declaration: a primitive, a `psk` or a `hash`.
    pub fn has_ws20_decls(&self) -> bool {
        !(self.prims.is_empty() && self.psks.is_empty() && self.hashes.is_empty())
    }

    /// No group (WS20 part a, phase W): no `group` line and a WS20 declaration. Such a protocol
    /// has no `Scalar` or `Point` and hashes in its own domain; one with no WS20 declaration
    /// keeps the legacy default.
    pub fn groupless(&self) -> bool {
        self.groups.is_empty() && self.group_spec.is_none() && self.has_ws20_decls()
    }

    /// The primitive declaration called `name`.
    pub fn prim(&self, name: &str) -> Option<&PrimDecl> {
        self.prims.iter().find(|p| p.name.name == name)
    }

    /// Splits a qualified name `NAME.item` whose `NAME` is a primitive
    /// declaration: `E.enc` or `E.Key`.
    pub fn prim_item<'a>(&self, qualified: &'a str) -> Option<(&PrimDecl, &'a str)> {
        let (name, item) = qualified.split_once('.')?;
        Some((self.prim(name)?, item))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnDecl {
    pub name: Ident,
    pub params: Vec<FnParam>,
    pub ret_ty: Ident,
    pub lets: Vec<FnLetStmt>,
    pub body: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnParam {
    pub name: Ident,
    pub ty: Ident,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FnLetStmt {
    pub name: Ident,
    pub ty: Option<Ident>,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDecl {
    pub generator: Ident,
    pub curve: Ident,
    /// `encoding E hash H`; `None` in the legacy form `group G = Ristretto255;`.
    pub clauses: Option<GroupClauses>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupClauses {
    pub encoding: Ident,
    pub hash: Ident,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSpecDecl {
    pub curve: Ident,
    pub clauses: GroupClauses,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleDecl {
    pub name: Ident,
    pub items: Vec<RoleItem>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleItem {
    Knows(KnowsStmt),
    Binding(BindingStmt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnowsStmt {
    pub owner: Ident,
    pub var: Ident,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingKind {
    Secret,
    Public,
    Nonce,
    Let,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingStmt {
    pub kind: BindingKind,
    /// `state secret|public`: a role-level binding that persists across the
    /// role's sessions and that `set` assigns (WS20 part b, §3).
    pub state: bool,
    pub name: Ident,
    pub ty: Option<Ident>,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepDecl {
    pub name: Ident,
    pub items: Vec<StepItem>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepItem {
    RoleBlock(RoleBlock),
    Send(SendStmt),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleBlock {
    pub role: Ident,
    pub stmts: Vec<LocalStmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalStmt {
    Binding(BindingStmt),
    Assert(AssertStmt),
    Set(SetStmt),
}

/// `set NAME = EXPR;`: assigns a `state` binding of the block's role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetStmt {
    pub name: Ident,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendStmt {
    pub is_reveal: bool,
    pub from: Ident,
    pub to: Ident,
    pub vars: Vec<Ident>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyDecl {
    /// `Some(role)` for a local role verification, `None` for a global protocol invariant.
    pub role: Option<Ident>,
    pub asserts: Vec<AssertStmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertStmt {
    pub expr: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expr {
    pub kind: ExprKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExprKind {
    Ident(String),
    Qualified {
        role: Ident,
        var: Ident,
    },
    Int(u64),
    String(String),
    /// A byte literal, `b"..."` or `0x..`: a public `Bytes<N>` constant.
    Bytes(Vec<u8>),
    Bool(bool),
    /// `expr[start..end]` with constant bounds.
    Slice {
        expr: Box<Expr>,
        start: u64,
        end: u64,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        left: Box<Expr>,
        right: Box<Expr>,
    },
    Call {
        callee: Ident,
        args: Vec<Expr>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    /// `++` on byte strings.
    Concat,
    Eq,
    Neq,
    /// The orderings, on `Counter` only.
    Lt,
    Le,
    Gt,
    Ge,
}

impl BinaryOp {
    /// The operator's source spelling.
    pub fn symbol(self) -> &'static str {
        match self {
            BinaryOp::Add => "+",
            BinaryOp::Sub => "-",
            BinaryOp::Mul => "*",
            BinaryOp::Concat => "++",
            BinaryOp::Eq => "==",
            BinaryOp::Neq => "!=",
            BinaryOp::Lt => "<",
            BinaryOp::Le => "<=",
            BinaryOp::Gt => ">",
            BinaryOp::Ge => ">=",
        }
    }

    /// Whether the operator is one of the four orderings.
    pub fn is_order(self) -> bool {
        matches!(
            self,
            BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge
        )
    }
}

/// The largest `Counter`, `2^64 - 1`; `+ 1` on it aborts the role.
pub const COUNTER_MAX: u64 = u64::MAX;

/// The widest byte string, `Bytes<65536>` (WS20 part b, decision 1).
pub const MAX_BYTES: u64 = 65536;

/// The type name of `Bytes<n>`: `Bytes` for 32, its permanent alias, so every
/// protocol that wrote `Bytes` keeps the name it had.
pub fn bytes_type(n: u64) -> String {
    match n {
        32 => "Bytes".into(),
        n => format!("Bytes<{n}>"),
    }
}

/// The width a byte-string type name declares: 32 for `Bytes`, `n` for
/// `Bytes<n>`, whether or not `n` is in range.
pub fn bytes_width(name: &str) -> Option<u64> {
    match name {
        "Bytes" => Some(32),
        _ => name.strip_prefix("Bytes<")?.strip_suffix('>')?.parse().ok(),
    }
}

/// The largest per-role `sessions` count a `threat` block accepts.
pub const MAX_SESSIONS: u32 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatDecl {
    pub sessions: Vec<(Ident, u32)>,
    /// The declared `network` mode, if any; `passive` follows it.
    pub network: Option<Ident>,
    pub passive: bool,
    pub corrupt: Vec<Ident>,
    /// `corrupt R after step s;`: `R` is corrupted once step `s` has run
    /// (attack README §5).
    pub corrupt_after: Vec<TimedCorrupt>,
    pub leaks: Vec<LeakDecl>,
    /// `interleave;`: sessions may run concurrently (attack README §4).
    pub interleave: bool,
    /// `rom programmable;`: the programmable-oracle analysis abstraction
    /// (attack README §4.6); it never gives HOLDS.
    pub rom_programmable: bool,
    pub span: Span,
}

impl ThreatDecl {
    /// Whether any role is corrupted, from the start or after a step.
    pub fn corrupts(&self) -> bool {
        !self.corrupt.is_empty() || !self.corrupt_after.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedCorrupt {
    pub role: Ident,
    pub after_step: Ident,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakDecl {
    pub owner: Ident,
    pub var: Ident,
    pub after_step: Option<Ident>,
    pub span: Span,
}

/// The compromise point of a timed secrecy goal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedGoal {
    /// `healing`: the owner is corrupted at `step` and the target, bound after
    /// it, must recover; otherwise `forward` with every role's long-term state
    /// revealed once `step` has run.
    pub healing: bool,
    pub step: Ident,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalDecl {
    pub kind: GoalKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoalKind {
    Secrecy {
        owner: Ident,
        var: Ident,
        forward: bool,
        /// `forward after step s` or `healing after step s` (attack README §5.2).
        timed: Option<TimedGoal>,
    },
    Agreement {
        verifier: Ident,
        peer: Ident,
        vars: Vec<Ident>,
        injective: bool,
    },
    Soundness {
        verifier: Ident,
        owner: Ident,
        var: Ident,
    },
    ZeroKnowledge {
        owner: Ident,
        var: Ident,
    },
    Never {
        expr: Expr,
    },
}
