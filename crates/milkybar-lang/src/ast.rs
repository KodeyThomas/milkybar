//! Untyped abstract syntax tree produced by the parser.
//!
//! A name in an expression or a type is an identifier or a path `a::b::c`, held as one string with
//! its segments joined by `::`. An identifier never contains `:`, so the two cannot be confused.

use crate::span::Span;
use crate::types::{Bits, Label};
use crate::u256::U256;

/// A source-level (unresolved) type annotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    U(Bits),
    Bool,
    Bytes,
    Unit,
    Array(Box<Type>, u64),
    Named(String),
    /// `Checked<T>`, the built-in struct `{ ok: bool, v: T }`.
    Checked(Box<Type>),
    /// `secret T` or `public T`.
    Qualified(Label, Box<Type>),
}

#[derive(Debug, Clone)]
pub struct StructDef {
    /// Marked `pub`: usable from other modules (`module`).
    pub public: bool,
    pub name: String,
    pub fields: Vec<(String, Type, Span)>,
    pub span: Span,
}

/// `field NAME = MODULUS;`, optionally with a Pocklington certificate: `... by { q^e: a, ... }`.
#[derive(Debug, Clone)]
pub struct FieldDecl {
    pub name: String,
    pub public: bool,
    pub modulus: Expr,
    pub cert: Option<Vec<CertFactor>>,
    pub span: Span,
}

/// `q^e: a`, or `q^e: a by { ... }` with the certificate of `q`.
#[derive(Debug, Clone)]
pub struct CertFactor {
    pub prime: Expr,
    pub exp: u32,
    pub witness: Expr,
    pub cert: Option<Vec<CertFactor>>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ConstDef {
    /// Marked `pub`: usable from other modules (`module`).
    pub public: bool,
    pub name: String,
    pub ty: Type,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Param {
    pub name: String,
    pub ty: Type,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FuncDef {
    /// Marked `pub`: usable from other modules (`module`).
    pub public: bool,
    pub name: String,
    pub params: Vec<Param>,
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

/// `import "PATH" as ALIAS;`
#[derive(Debug, Clone)]
pub struct Import {
    pub path: String,
    pub alias: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Program {
    pub fields: Vec<FieldDecl>,
    pub imports: Vec<Import>,
    pub structs: Vec<StructDef>,
    pub consts: Vec<ConstDef>,
    pub funcs: Vec<FuncDef>,
    pub tests: Vec<TestDef>,
}

#[derive(Debug, Clone)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    pub span: Span,
}

impl Block {
    pub fn spans(&self) -> Span {
        self.span
    }
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Let {
        name: String,
        mutable: bool,
        ty: Option<Type>,
        value: Expr,
        span: Span,
    },
    Assign {
        place: Place,
        value: Expr,
        span: Span,
    },
    Expr(Expr),
    /// A nested block used as the body of an `else` branch.
    Block(Block),
    If {
        cond: Expr,
        then: Block,
        els: Option<Box<Stmt>>,
        span: Span,
    },
    For {
        var: String,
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

/// A mutable location: a local, an array/bytes element, or a struct field
/// (possibly nested).
#[derive(Debug, Clone)]
pub enum Place {
    Local {
        name: String,
        span: Span,
    },
    Index {
        base: Box<Place>,
        index: Expr,
        span: Span,
    },
    Field {
        base: Box<Place>,
        field: String,
        span: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Not,    // !
    BitNot, // ~
    /// `-a`, on field values only.
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    /// `+%`, `-%`, `*%`: wrap mod 2^N, where `+ - *` trap on overflow.
    WrapAdd,
    WrapSub,
    WrapMul,
    Div,
    Rem,
    Shl,
    Shr,
    BitAnd,
    BitOr,
    BitXor,
    And,
    Or,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl BinOp {
    /// Unmasked integer result of an arithmetic, bitwise or shift operator.
    pub(crate) fn wrapping(self, a: U256, b: U256) -> Option<U256> {
        Some(match self {
            BinOp::Add | BinOp::WrapAdd => a.wrapping_add(b),
            BinOp::Sub | BinOp::WrapSub => a.wrapping_sub(b),
            BinOp::Mul | BinOp::WrapMul => a.wrapping_mul(b),
            BinOp::Div => a.div_rem(b).0,
            BinOp::Rem => a.div_rem(b).1,
            BinOp::Shl => a.wrapping_shl(b.shift_amount()),
            BinOp::Shr => a.wrapping_shr(b.shift_amount()),
            BinOp::BitAnd => a.and_bits(b),
            BinOp::BitOr => a.or_bits(b),
            BinOp::BitXor => a.xor_bits(b),
            _ => return None,
        })
    }

    /// Whether checked `+ - *` on `bits`-bit operands overflows; false for any other operator.
    pub(crate) fn overflows(self, a: U256, b: U256, bits: u32) -> bool {
        match self {
            BinOp::Sub => a < b,
            BinOp::Add if bits == 256 => a.wrapping_add(b) < a,
            BinOp::Mul if bits == 256 => !a.is_zero() && a.wrapping_mul(b).div_rem(a).0 != b,
            BinOp::Add | BinOp::Mul => self.wrapping(a, b).is_some_and(|r| r > U256::mask(bits)),
            _ => false,
        }
    }

    pub(crate) fn compare<T: Ord>(self, a: &T, b: &T) -> Option<bool> {
        Some(match self {
            BinOp::Eq => a == b,
            BinOp::Ne => a != b,
            BinOp::Lt => a < b,
            BinOp::Le => a <= b,
            BinOp::Gt => a > b,
            BinOp::Ge => a >= b,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone)]
pub enum Expr {
    Int {
        value: U256,
        /// `Some(width)` for a suffixed literal (`42u8`); `None` lets the checker unify.
        ty: Option<Type>,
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
        span: Span,
    },
    Unary {
        op: UnOp,
        operand: Box<Expr>,
        span: Span,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
        span: Span,
    },
    Call {
        name: String,
        args: Vec<Expr>,
        span: Span,
    },
    Field {
        base: Box<Expr>,
        field: String,
        span: Span,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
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
        fields: Vec<(String, Expr)>,
        span: Span,
    },
    ArrayLit {
        elements: Vec<Expr>,
        span: Span,
    },
    ArrayRepeat {
        element: Box<Expr>,
        count: u64,
        span: Span,
    },
    Slice {
        target: Box<Expr>,
        lo: Box<Expr>,
        hi: Box<Expr>,
        span: Span,
    },
    /// `declassify(value, "reason")`.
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
