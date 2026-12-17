//! Typed intermediate representation with source spans.
//!
//! The IR is **structured** (nested control-flow trees), not SSA. See
//! `design/lang-subset.md` §"Typed IR" for the rationale: the reference
//! interpreter is a tree walker, spans stay attached to the exact source
//! node that produced them, the pretty-printer is a near-inverse of the
//! checker, and the future VM lowering converts these trees to basic blocks
//! with validated jumps (SSA is a compiler-internal form, not the canonical
//! IR). Every node carries a resolved [`Type`] and a [`Span`].

use crate::span::Span;
use crate::u256::U256;

pub use crate::ast::{BinOp, UnOp};
pub use crate::types::{StructDef, Type};

#[derive(Debug, Clone)]
pub struct Program {
    pub structs: Vec<StructDef>,
    pub consts: Vec<ConstDef>,
    pub funcs: Vec<FuncDef>,
    pub tests: Vec<TestDef>,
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

/// A fully evaluated compile-time constant (scalar or aggregate).
///
/// Integer values carry their width: folding is width-typed exactly as the
/// interpreter is (§4.1), so an operand's width must survive nesting rather
/// than be re-derived from the syntax that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstValue {
    Int(U256, crate::types::Bits),
    Bool(bool),
    Bytes(Vec<u8>),
    Unit,
    Array(Vec<ConstValue>),
    Struct(Vec<ConstValue>),
}

#[derive(Debug, Clone)]
pub struct FuncDef {
    pub name: String,
    pub params: Vec<(String, Type)>,
    pub ret: Type,
    pub body: Block,
    pub span: Span,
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
        span: Span,
    },
    StructLit {
        name: String,
        id: usize,
        /// Field expressions in **source order**, each paired with its
        /// declaration slot. Evaluation follows the source order (§7.3); the
        /// slot only says where the value is stored in the finished struct.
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
            | Expr::Slice { span, .. } => *span,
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
    }
}
