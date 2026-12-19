//! Structured (non-SSA) typed IR; every node carries a resolved [`Type`] and a [`Span`].

use crate::span::{Diagnostic, Span};
use crate::u256::U256;

pub use crate::ast::{BinOp, UnOp};
pub use crate::types::{Label, StructDef, Type};

#[derive(Debug, Clone)]
pub struct Program {
    pub structs: Vec<StructDef>,
    pub consts: Vec<ConstDef>,
    pub funcs: Vec<FuncDef>,
    pub tests: Vec<TestDef>,
    /// The checker's warnings (L0428).
    pub warnings: Vec<Diagnostic>,
}

impl Program {
    pub fn function(&self, name: &str) -> Option<&FuncDef> {
        self.funcs.iter().find(|f| f.name == name)
    }

    pub fn const_by_name(&self, name: &str) -> Option<&ConstDef> {
        self.consts.iter().find(|c| c.name == name)
    }
}

#[derive(Debug, Clone)]
pub struct ConstDef {
    pub name: String,
    pub ty: Type,
    pub value: ConstValue,
    pub span: Span,
}

/// A folded constant; integers keep their width so folding matches the interpreter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstValue {
    Int(U256, crate::types::Bits),
    Bool(bool),
    Bytes(Vec<u8>),
    Unit,
    Array(Vec<ConstValue>),
    Struct(Vec<ConstValue>),
}

/// The value of `e` when it is an integer literal or a reference to an integer constant.
pub fn const_int(consts: &[ConstDef], e: &Expr) -> Option<U256> {
    match e {
        Expr::Int { value, .. } => Some(*value),
        Expr::Const { name, .. } => match consts.iter().find(|c| &c.name == name)?.value {
            ConstValue::Int(v, _) => Some(v),
            _ => None,
        },
        _ => None,
    }
}

/// The WS16 §2.3 bit-length bound of an integer `Binary` or `Cast`, set by [`crate::bounds`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    /// An upper bound on the bit length of the result, at most the type width.
    pub bits: u32,
    /// The exact result provably fits the type, so an overflow check here can never fire.
    pub fits: bool,
}

impl Bound {
    /// No information: the bound of a non-integer operation, and the checker's placeholder.
    pub const UNKNOWN: Bound = Bound {
        bits: 256,
        fits: false,
    };
}

#[derive(Debug, Clone)]
pub struct FuncDef {
    pub name: String,
    pub params: Vec<(String, Type)>,
    pub ret: Type,
    pub labels: Labels,
    pub body: Block,
    pub span: Span,
}

/// The qualifiers of a function signature; the default is unannotated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Labels {
    /// Parallel to `FuncDef::params`; may be shorter when unannotated.
    pub params: Vec<Option<Label>>,
    pub ret: Option<Label>,
}

#[derive(Debug, Clone)]
pub struct TestDef {
    pub name: String,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Let {
        name: String,
        mutable: bool,
        ty: Type,
        label: Option<Label>,
        value: Expr,
        span: Span,
    },
    Assign {
        place: Place,
        value: Expr,
        span: Span,
    },
    /// A call whose result is discarded (the only legal expression statement).
    Call(Expr),
    /// A nested block (used as an `else` body).
    Block(Block),
    If {
        cond: Expr,
        then: Block,
        els: Option<Box<Stmt>>,
        span: Span,
    },
    For {
        var: String,
        ty: Type,
        start: Expr,
        end: Expr,
        body: Block,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    Assert {
        cond: Expr,
        span: Span,
    },
}

impl Stmt {
    pub fn span(&self) -> Span {
        match self {
            Stmt::Let { span, .. }
            | Stmt::Assign { span, .. }
            | Stmt::If { span, .. }
            | Stmt::For { span, .. }
            | Stmt::Return { span, .. }
            | Stmt::Assert { span, .. } => *span,
            Stmt::Call(e) => e.span(),
            Stmt::Block(b) => b.span,
        }
    }
}

/// A resolved mutable location.
#[derive(Debug, Clone)]
pub enum Place {
    Local {
        name: String,
    },
    Index {
        base: Box<Place>,
        index: Expr,
    },
    Field {
        base: Box<Place>,
        field: usize,
        field_name: String,
    },
}

#[derive(Debug, Clone)]
pub enum Expr {
    Int {
        value: U256,
        ty: Type,
        span: Span,
    },
    Bool {
        value: bool,
        span: Span,
    },
    Bytes {
        value: Vec<u8>,
        span: Span,
    },
    Unit {
        span: Span,
    },
    Local {
        name: String,
        ty: Type,
        span: Span,
    },
    Const {
        name: String,
        ty: Type,
        span: Span,
    },
    Unary {
        op: UnOp,
        operand: Box<Expr>,
        ty: Type,
        span: Span,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
        ty: Type,
        bound: Bound,
        span: Span,
    },
    Call {
        name: String,
        args: Vec<Expr>,
        ret: Type,
        span: Span,
    },
    Field {
        base: Box<Expr>,
        field: usize,
        field_name: String,
        ty: Type,
        span: Span,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
        ty: Type,
        span: Span,
    },
    Len {
        target: Box<Expr>,
        span: Span,
    },
    Cast {
        value: Box<Expr>,
        ty: Type,
        bound: Bound,
        span: Span,
    },
    StructLit {
        name: String,
        id: usize,
        /// Field expressions in source order (evaluation order), each with its declaration slot.
        fields: Vec<(usize, String, Expr)>,
        span: Span,
    },
    ArrayLit {
        elements: Vec<Expr>,
        elem_ty: Type,
        len: u64,
        span: Span,
    },
    /// `[e; N]`: evaluates `e` once and copies the value `N` times.
    ArrayRepeat {
        element: Box<Expr>,
        count: u64,
        elem_ty: Type,
        span: Span,
    },
    Slice {
        target: Box<Expr>,
        lo: Box<Expr>,
        hi: Box<Expr>,
        span: Span,
    },
    /// `declassify(value, "reason")`: the identity at run time.
    Declassify {
        value: Box<Expr>,
        reason: String,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Expr::Int { span, .. }
            | Expr::Bool { span, .. }
            | Expr::Bytes { span, .. }
            | Expr::Unit { span }
            | Expr::Local { span, .. }
            | Expr::Const { span, .. }
            | Expr::Unary { span, .. }
            | Expr::Binary { span, .. }
            | Expr::Call { span, .. }
            | Expr::Field { span, .. }
            | Expr::Index { span, .. }
            | Expr::Len { span, .. }
            | Expr::Cast { span, .. }
            | Expr::StructLit { span, .. }
            | Expr::ArrayLit { span, .. }
            | Expr::ArrayRepeat { span, .. }
            | Expr::Slice { span, .. }
            | Expr::Declassify { span, .. } => *span,
        }
    }
}

/// The resolved type of an IR expression (owned clone, all nodes annotated).
pub fn expr_type(e: &Expr) -> Type {
    use crate::types::Bits;
    match e {
        Expr::Int { ty, .. }
        | Expr::Local { ty, .. }
        | Expr::Const { ty, .. }
        | Expr::Unary { ty, .. }
        | Expr::Binary { ty, .. }
        | Expr::Field { ty, .. }
        | Expr::Index { ty, .. }
        | Expr::Cast { ty, .. } => ty.clone(),
        Expr::Call { ret, .. } => ret.clone(),
        Expr::Bool { .. } => Type::Bool,
        Expr::Bytes { .. } => Type::Bytes,
        Expr::Unit { .. } => Type::Unit,
        Expr::Len { .. } => Type::U(Bits::B64),
        Expr::StructLit { id, .. } => Type::Struct(*id),
        Expr::ArrayLit { elem_ty, len, .. } => Type::Array(Box::new(elem_ty.clone()), *len),
        Expr::ArrayRepeat { elem_ty, count, .. } => Type::Array(Box::new(elem_ty.clone()), *count),
        Expr::Slice { .. } => Type::Bytes,
        Expr::Declassify { value, .. } => expr_type(value),
    }
}
