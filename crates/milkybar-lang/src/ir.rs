//! Structured (non-SSA) typed IR; every node carries a resolved [`Type`] and a [`Span`].

use crate::span::{Diagnostic, Span};
use crate::u256::U256;

pub use crate::ast::{BinOp, UnOp};
pub use crate::types::{FieldDef, Label, StructDef, Type};

#[derive(Debug, Clone)]
pub struct Program {
    pub fields: Vec<FieldDef>,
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
    /// A canonical value of field `Program::fields[id]`.
    Field(U256, usize),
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
    /// A built-in of the field types (WS16 §4.2–4.3), an integer built-in (§2.1), or `select`.
    Builtin {
        builtin: Builtin,
        args: Vec<Expr>,
        ty: Type,
        span: Span,
    },
}

/// The built-in functions. A field built-in names its field, `Program::fields[id]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    /// `select(c, a, b)`: `a` if `c`, else `b`, for any one-word type; branch-free.
    Select,
    Field(usize, FieldFn),
    Int(IntFn),
}

/// `checked_*` and `saturating_*` on `uN` operands of one type (WS16 §2.1), all branch-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntFn {
    /// `BinOp::Add`, `BinOp::Sub` or `BinOp::Mul`.
    pub op: BinOp,
    /// `saturating_*`, which clamps to `0` or `2^N - 1`; else `checked_*`, a `Checked<uN>` whose
    /// `v` is the wrapped result and `ok` false on overflow.
    pub saturating: bool,
}

impl IntFn {
    pub const ALL: [IntFn; 6] = [
        IntFn::new(BinOp::Add, false),
        IntFn::new(BinOp::Sub, false),
        IntFn::new(BinOp::Mul, false),
        IntFn::new(BinOp::Add, true),
        IntFn::new(BinOp::Sub, true),
        IntFn::new(BinOp::Mul, true),
    ];

    const fn new(op: BinOp, saturating: bool) -> Self {
        IntFn { op, saturating }
    }

    pub fn name(self) -> &'static str {
        match (self.saturating, self.op) {
            (false, BinOp::Add) => "checked_add",
            (false, BinOp::Sub) => "checked_sub",
            (false, _) => "checked_mul",
            (true, BinOp::Add) => "saturating_add",
            (true, BinOp::Sub) => "saturating_sub",
            (true, _) => "saturating_mul",
        }
    }

    /// The wrapped result of `a op b` on `bits`-bit operands and whether it is exact.
    pub(crate) fn eval(self, a: U256, b: U256, bits: u32) -> (U256, bool) {
        let wrapped = self.op.wrapping(a, b).unwrap_or_default();
        let v = wrapped.and_bits(U256::mask(bits));
        (v, !self.op.overflows(a, b, bits))
    }
}

/// The field built-ins: the free ones, resolved by argument type, then `F::name`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldFn {
    Inv,
    TryInv,
    Sqrt,
    Pow,
    ToU256,
    ToLeBytes,
    ToBeBytes,
    FromU256,
    Reduce,
    ReduceWide,
    FromLeBytes,
    FromBeBytes,
    ReduceLeBytes,
    ReduceBeBytes,
}

impl FieldFn {
    pub const FREE: [FieldFn; 7] = [
        FieldFn::Inv,
        FieldFn::TryInv,
        FieldFn::Sqrt,
        FieldFn::Pow,
        FieldFn::ToU256,
        FieldFn::ToLeBytes,
        FieldFn::ToBeBytes,
    ];
    pub const ASSOCIATED: [FieldFn; 7] = [
        FieldFn::FromU256,
        FieldFn::Reduce,
        FieldFn::ReduceWide,
        FieldFn::FromLeBytes,
        FieldFn::FromBeBytes,
        FieldFn::ReduceLeBytes,
        FieldFn::ReduceBeBytes,
    ];

    pub fn name(self) -> &'static str {
        match self {
            FieldFn::Inv => "inv",
            FieldFn::TryInv => "try_inv",
            FieldFn::Sqrt => "sqrt",
            FieldFn::Pow => "pow",
            FieldFn::ToU256 => "to_u256",
            FieldFn::ToLeBytes => "to_le_bytes",
            FieldFn::ToBeBytes => "to_be_bytes",
            FieldFn::FromU256 => "from_u256",
            FieldFn::Reduce => "reduce",
            FieldFn::ReduceWide => "reduce_wide",
            FieldFn::FromLeBytes => "from_le_bytes",
            FieldFn::FromBeBytes => "from_be_bytes",
            FieldFn::ReduceLeBytes => "reduce_le_bytes",
            FieldFn::ReduceBeBytes => "reduce_be_bytes",
        }
    }

    /// Whether the built-in is written `F::name(..)`.
    pub fn is_associated(self) -> bool {
        Self::ASSOCIATED.contains(&self)
    }
}

impl Builtin {
    /// Whether `name` is a reserved built-in function: no program defines it, and a module
    /// path never qualifies it.
    pub fn reserved(name: &str) -> bool {
        [crate::TARGET_ISA, crate::DECLASSIFY, Builtin::Select.name()].contains(&name)
            || FieldFn::FREE.iter().any(|f| f.name() == name)
            || IntFn::ALL.iter().any(|f| f.name() == name)
    }

    pub fn name(self) -> &'static str {
        match self {
            Builtin::Select => "select",
            Builtin::Field(_, f) => f.name(),
            Builtin::Int(f) => f.name(),
        }
    }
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
            | Expr::Declassify { span, .. }
            | Expr::Builtin { span, .. } => *span,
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
        | Expr::Cast { ty, .. }
        | Expr::Builtin { ty, .. } => ty.clone(),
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
