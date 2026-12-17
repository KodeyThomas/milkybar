//! Untyped and typed ASTs for the toy implementation language.

use super::u256::U256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UTy {
    Named(String),
    Array(String, usize),
}

#[derive(Clone, Debug)]
pub struct UProgram {
    pub funcs: Vec<UFunc>,
}

#[derive(Clone, Debug)]
pub struct UFunc {
    pub name: String,
    pub params: Vec<(String, UTy)>,
    pub ret: UTy,
    pub body: Vec<UStmt>,
}

#[derive(Clone, Debug)]
pub enum UStmt {
    Let { name: String, ty: Option<UTy>, init: UExpr },
    Assign { target: ULval, value: UExpr },
    Return(UExpr),
    ExprStmt(UExpr),
    If { cond: UExpr, then: Vec<UStmt>, els: Option<Vec<UStmt>> },
    While { cond: UExpr, body: Vec<UStmt> },
    For { var: String, start: UExpr, end: UExpr, body: Vec<UStmt> },
}

#[derive(Clone, Debug)]
pub enum ULval {
    Var(String),
    Index(String, UExpr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UUnOp {
    NotLog,
    BitNot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    And,
    Or,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
pub enum UExpr {
    Int(U256),
    Bool(bool),
    Var(String),
    Unary(UUnOp, Box<UExpr>),
    Binary(UBinOp, Box<UExpr>, Box<UExpr>),
    Cast(Box<UExpr>, UTy),
    Call(String, Vec<UExpr>),
    Index(Box<UExpr>, Box<UExpr>),
    ArrayRepeat(Box<UExpr>, usize),
    ArrayList(Vec<UExpr>),
}

// ---------------------------------------------------------------------------
// Typed, resolved IR shared by every tier.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scalar {
    U8,
    U32,
    U64,
    U256,
}

impl Scalar {
    pub fn bits(self) -> u32 {
        match self {
            Scalar::U8 => 8,
            Scalar::U32 => 32,
            Scalar::U64 => 64,
            Scalar::U256 => 256,
        }
    }

    pub fn elem_size(self) -> usize {
        match self {
            Scalar::U8 => 1,
            Scalar::U32 => 4,
            Scalar::U64 => 8,
            Scalar::U256 => 32,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Scalar::U8 => "u8",
            Scalar::U32 => "u32",
            Scalar::U64 => "u64",
            Scalar::U256 => "u256",
        }
    }

    pub fn from_name(s: &str) -> Option<Scalar> {
        match s {
            "u8" => Some(Scalar::U8),
            "u32" => Some(Scalar::U32),
            "u64" => Some(Scalar::U64),
            "u256" => Some(Scalar::U256),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ty {
    U8,
    U32,
    U64,
    U256,
    Bool,
    Arr(Scalar, usize),
}

impl Ty {
    pub fn from_uty(t: &UTy) -> Result<Ty, String> {
        match t {
            UTy::Named(n) => match n.as_str() {
                "u8" => Ok(Ty::U8),
                "u32" => Ok(Ty::U32),
                "u64" => Ok(Ty::U64),
                "u256" => Ok(Ty::U256),
                "bool" => Ok(Ty::Bool),
                _ => Err(format!("unknown type `{n}`")),
            },
            UTy::Array(n, len) => {
                let s = Scalar::from_name(n).ok_or_else(|| format!("invalid array element type `{n}`"))?;
                if *len == 0 || *len > 4096 {
                    return Err(format!("array length {len} out of range 1..=4096"));
                }
                Ok(Ty::Arr(s, *len))
            }
        }
    }

    pub fn scalar(&self) -> Option<Scalar> {
        match self {
            Ty::U8 => Some(Scalar::U8),
            Ty::U32 => Some(Scalar::U32),
            Ty::U64 => Some(Scalar::U64),
            Ty::U256 => Some(Scalar::U256),
            _ => None,
        }
    }

    pub fn is_numeric(&self) -> bool {
        self.scalar().is_some()
    }

    pub fn size_bytes(&self) -> usize {
        match self {
            Ty::U8 | Ty::Bool => 1,
            Ty::U32 => 4,
            Ty::U64 => 8,
            Ty::U256 => 32,
            Ty::Arr(s, n) => s.elem_size() * n,
        }
    }

    pub fn name(&self) -> String {
        match self {
            Ty::U8 => "u8".into(),
            Ty::U32 => "u32".into(),
            Ty::U64 => "u64".into(),
            Ty::U256 => "u256".into(),
            Ty::Bool => "bool".into(),
            Ty::Arr(s, n) => format!("{}[{n}]", s.name()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TProgram {
    pub funcs: Vec<TFunc>,
    pub by_name: Vec<(String, usize)>,
}

impl TProgram {
    pub fn func_id(&self, name: &str) -> Option<usize> {
        self.by_name.iter().find(|(n, _)| n == name).map(|(_, i)| *i)
    }
}

#[derive(Clone, Debug)]
pub struct TFunc {
    pub name: String,
    /// Slots 0..params.len() are the parameters, in order.
    pub params: Vec<usize>,
    pub ret: Ty,
    pub slots: Vec<Ty>,
    pub body: TBlock,
}

#[derive(Clone, Debug)]
pub struct TBlock {
    pub stmts: Vec<TStmt>,
}

#[derive(Clone, Debug)]
pub enum TStmt {
    Let { slot: usize, init: TExpr },
    Assign { slot: usize, value: TExpr },
    AssignIndex { slot: usize, idx: TExpr, value: TExpr },
    Return(TExpr),
    ExprStmt(TExpr),
    If { cond: TExpr, then: TBlock, els: Option<TBlock> },
    While { cond: TExpr, body: TBlock },
    For { slot: usize, start: TExpr, end: TExpr, body: TBlock },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TUnOp {
    NotLog,
    BitNot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Clone, Debug)]
pub struct TExpr {
    pub ty: Ty,
    pub kind: TExprKind,
}

#[derive(Clone, Debug)]
pub enum TExprKind {
    Int(U256),
    Bool(bool),
    Var(usize),
    Unary(TUnOp, Box<TExpr>),
    Binary(TBinOp, Box<TExpr>, Box<TExpr>),
    Cast(Box<TExpr>),
    Call(usize, Vec<TExpr>),
    Rotl(Box<TExpr>, Box<TExpr>),
    Rotr(Box<TExpr>, Box<TExpr>),
    Index { slot: usize, idx: Box<TExpr> },
    ArrayRepeat(Box<TExpr>, usize),
    ArrayList(Vec<TExpr>),
}
