use crate::span::Span;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ident {
    pub name: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protocol {
    pub name: Ident,
    pub groups: Vec<GroupDecl>,
    pub group_spec: Option<GroupSpecDecl>,
    pub prims: Vec<PrimDecl>,
    pub psks: Vec<PskDecl>,
    pub hashes: Vec<HashDecl>,
    pub fns: Vec<FnDecl>,
    pub roles: Vec<RoleDecl>,
    pub steps: Vec<StepDecl>,
    pub verifies: Vec<VerifyDecl>,
    pub threat: Option<ThreatDecl>,
    pub goals: Vec<GoalDecl>,
    pub span: Span,
}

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
            Self::Mac => "mac",
            Self::Kdf => "kdf",
            Self::Aead => "aead",
            Self::Sig => "sig",
            Self::Kem => "kem",
        }
    }

    pub fn schemes(self) -> &'static [&'static str] {
        match self {
            Self::Mac => &["hmac_sha256"],
            Self::Kdf => &["hkdf_sha256"],
            Self::Aead => &["chacha20_poly1305"],
            Self::Sig => &["ed25519", "bip340", "ecdsa_secp256k1"],
            Self::Kem => &[
                "dhkem_x25519_hkdf_sha256",
                "ml_kem_512",
                "ml_kem_768",
                "ml_kem_1024",
            ],
        }
    }

    pub fn types(self) -> &'static [&'static str] {
        match self {
            Self::Mac => &["Key", "Tag"],
            Self::Kdf => &["Prk"],
            Self::Aead => &["Key", "Nonce", "Ct"],
            Self::Sig => &["Sk", "Pk", "Sig"],
            Self::Kem => &["Sk", "Pk", "Coins", "Ct", "Key"],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimDecl {
    pub kind: PrimKind,
    pub name: Ident,
    pub scheme: Ident,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashDecl {
    pub name: Ident,
    pub scheme: Ident,
    pub span: Span,
}

pub const HASH_SCHEMES: [&str; 1] = ["sha256"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PskDecl {
    pub name: Ident,
    pub ty: Ident,
    pub roles: Vec<Ident>,
    pub span: Span,
}

impl Protocol {
    pub fn has_ws20_decls(&self) -> bool {
        !(self.prims.is_empty() && self.psks.is_empty() && self.hashes.is_empty())
    }

    pub fn groupless(&self) -> bool {
        self.groups.is_empty() && self.group_spec.is_none() && self.has_ws20_decls()
    }

    pub fn prim(&self, name: &str) -> Option<&PrimDecl> {
        self.prims.iter().find(|p| p.name.name == name)
    }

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
    Bytes(Vec<u8>),
    Bool(bool),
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
    Concat,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
}

impl BinaryOp {
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Concat => "++",
            Self::Eq => "==",
            Self::Neq => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }

    pub fn is_order(self) -> bool {
        matches!(self, Self::Lt | Self::Le | Self::Gt | Self::Ge)
    }
}

/// The callee of a value that the engine has no form for. Its first argument names the type of the
/// value, as in `random`, and the others are what it depends on. No source can spell the name.
pub const OPAQUE: &str = "$opaque";

pub const COUNTER_MAX: u64 = u64::MAX;

pub const MAX_BYTES: u64 = 65536;

pub fn bytes_type(n: u64) -> String {
    match n {
        32 => "Bytes".into(),
        n => format!("Bytes<{n}>"),
    }
}

pub fn bytes_width(name: &str) -> Option<u64> {
    match name {
        "Bytes" => Some(32),
        _ => name.strip_prefix("Bytes<")?.strip_suffix('>')?.parse().ok(),
    }
}

pub const MAX_SESSIONS: u32 = 8;

/// How deep the calls of helpers may nest when they are inlined, and how many nodes that may add.
pub const MAX_EXPAND_DEPTH: usize = 32;
pub const MAX_EXPAND_NODES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatDecl {
    pub sessions: Vec<(Ident, u32)>,
    pub network: Option<Ident>,
    pub passive: bool,
    pub corrupt: Vec<Ident>,
    pub corrupt_after: Vec<TimedCorrupt>,
    pub leaks: Vec<LeakDecl>,
    pub interleave: bool,
    pub rom_programmable: bool,
    pub span: Span,
}

impl ThreatDecl {
    pub fn corrupts(&self) -> bool {
        !self.corrupt.is_empty() || !self.corrupt_after.is_empty()
    }

    pub fn sessions_of(&self, role: &str) -> u32 {
        let listed = self.sessions.iter().find(|(r, _)| r.name == role);
        let count = listed.or_else(|| self.sessions.iter().max_by_key(|(_, count)| *count));
        count.map_or(1, |(_, count)| *count)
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimedGoal {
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
