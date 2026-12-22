use crate::int::IntType;
use crate::span::{Diagnostic, Span};
use crate::types::Bits;
use crate::u256::U256;

pub use crate::ast::{BinOp, UnOp};
pub use crate::types::{ByteOrder, FieldDef, Label, StructDef, Type};

#[derive(Debug, Clone)]
pub struct Program {
    pub fields: Vec<FieldDef>,
    pub structs: Vec<StructDef>,
    pub consts: Vec<ConstDef>,
    pub funcs: Vec<FuncDef>,
    pub tests: Vec<TestDef>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConstValue {
    Int(U256, IntType),
    Bool(bool),
    Bytes(Vec<u8>),
    Unit,
    Array(Vec<Self>),
    Struct(Vec<Self>),
    Field(U256, usize),
}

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bound {
    pub bits: u32,
    pub fits: bool,
}

impl Bound {
    pub const UNKNOWN: Self = Self {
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Labels {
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
    Call(Expr),
    Block(Block),
    If {
        cond: Expr,
        then: Block,
        els: Option<Box<Self>>,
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
            Self::Let { span, .. }
            | Self::Assign { span, .. }
            | Self::If { span, .. }
            | Self::For { span, .. }
            | Self::Return { span, .. }
            | Self::Assert { span, .. } => *span,
            Self::Call(e) => e.span(),
            Self::Block(b) => b.span,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Place {
    Local {
        name: String,
    },
    Index {
        base: Box<Self>,
        index: Expr,
    },
    Field {
        base: Box<Self>,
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
        operand: Box<Self>,
        ty: Type,
        span: Span,
    },
    Binary {
        op: BinOp,
        lhs: Box<Self>,
        rhs: Box<Self>,
        ty: Type,
        bound: Bound,
        span: Span,
    },
    Call {
        name: String,
        args: Vec<Self>,
        ret: Type,
        span: Span,
    },
    Field {
        base: Box<Self>,
        field: usize,
        field_name: String,
        ty: Type,
        span: Span,
    },
    Index {
        base: Box<Self>,
        index: Box<Self>,
        ty: Type,
        span: Span,
    },
    Len {
        target: Box<Self>,
        span: Span,
    },
    Cast {
        value: Box<Self>,
        ty: Type,
        bound: Bound,
        span: Span,
    },
    StructLit {
        name: String,
        id: usize,
        fields: Vec<(usize, String, Self)>,
        span: Span,
    },
    ArrayLit {
        elements: Vec<Self>,
        elem_ty: Type,
        len: u64,
        span: Span,
    },
    ArrayRepeat {
        element: Box<Self>,
        count: u64,
        elem_ty: Type,
        span: Span,
    },
    Slice {
        target: Box<Self>,
        lo: Box<Self>,
        hi: Box<Self>,
        span: Span,
    },
    Declassify {
        value: Box<Self>,
        reason: String,
        span: Span,
    },
    Builtin {
        builtin: Builtin,
        args: Vec<Self>,
        ty: Type,
        span: Span,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    Select,
    Reinterpret,
    Field(usize, FieldFn),
    Int(IntFn),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntFn {
    pub op: BinOp,
    pub saturating: bool,
}

impl IntFn {
    pub const ALL: [Self; 6] = [
        Self::new(BinOp::Add, false),
        Self::new(BinOp::Sub, false),
        Self::new(BinOp::Mul, false),
        Self::new(BinOp::Add, true),
        Self::new(BinOp::Sub, true),
        Self::new(BinOp::Mul, true),
    ];

    const fn new(op: BinOp, saturating: bool) -> Self {
        Self { op, saturating }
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

    pub(crate) fn eval(self, a: U256, b: U256, bits: u32) -> (U256, bool) {
        let wrapped = self.op.wrapping(a, b).unwrap_or_default();
        let v = wrapped.and_bits(U256::mask(bits));
        (v, !self.op.overflows(a, b, bits))
    }
}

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
    pub const FREE: [Self; 7] = [
        Self::Inv,
        Self::TryInv,
        Self::Sqrt,
        Self::Pow,
        Self::ToU256,
        Self::ToLeBytes,
        Self::ToBeBytes,
    ];
    pub const ASSOCIATED: [Self; 7] = [
        Self::FromU256,
        Self::Reduce,
        Self::ReduceWide,
        Self::FromLeBytes,
        Self::FromBeBytes,
        Self::ReduceLeBytes,
        Self::ReduceBeBytes,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Inv => "inv",
            Self::TryInv => "try_inv",
            Self::Sqrt => "sqrt",
            Self::Pow => "pow",
            Self::ToU256 => "to_u256",
            Self::ToLeBytes => "to_le_bytes",
            Self::ToBeBytes => "to_be_bytes",
            Self::FromU256 => "from_u256",
            Self::Reduce => "reduce",
            Self::ReduceWide => "reduce_wide",
            Self::FromLeBytes => "from_le_bytes",
            Self::FromBeBytes => "from_be_bytes",
            Self::ReduceLeBytes => "reduce_le_bytes",
            Self::ReduceBeBytes => "reduce_be_bytes",
        }
    }

    pub fn is_associated(self) -> bool {
        Self::ASSOCIATED.contains(&self)
    }

    /// The parameter types for the field `id`, whose values encode as `len` bytes.
    pub fn params(self, id: usize, len: u64) -> Vec<Type> {
        let u256 = Type::U(Bits::B256);
        match self {
            Self::Pow => vec![Type::Field(id), u256],
            Self::FromU256 | Self::Reduce => vec![u256],
            Self::ReduceWide => vec![u256.clone(), u256],
            Self::FromLeBytes | Self::FromBeBytes => vec![Type::bytes(len)],
            Self::ReduceLeBytes | Self::ReduceBeBytes => vec![Type::bytes(2 * len)],
            _ => vec![Type::Field(id)],
        }
    }

    /// The result type, inside `Checked` if the function is fallible.
    pub fn output(self, id: usize, len: u64) -> Type {
        match self {
            Self::ToU256 => Type::U(Bits::B256),
            Self::ToLeBytes | Self::ToBeBytes => Type::bytes(len),
            _ => Type::Field(id),
        }
    }

    /// Whether the result is a `Checked` value.
    pub fn is_fallible(self) -> bool {
        matches!(
            self,
            Self::TryInv | Self::Sqrt | Self::FromU256 | Self::FromLeBytes | Self::FromBeBytes
        )
    }
}

impl Builtin {
    pub fn reserved(name: &str) -> bool {
        [crate::TARGET_ISA, crate::DECLASSIFY, Self::Select.name()].contains(&name)
            || FieldFn::FREE.iter().any(|f| f.name() == name)
            || IntFn::ALL.iter().any(|f| f.name() == name)
    }

    /// Whether `name` is an item that every unified module has without declaring it.
    pub fn is_item(name: &str) -> bool {
        Self::reserved(name) || matches!(name, crate::LEN | crate::CHECKED)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::Reinterpret => crate::REINTERPRET,
            Self::Field(_, f) => f.name(),
            Self::Int(f) => f.name(),
        }
    }
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Self::Int { span, .. }
            | Self::Bool { span, .. }
            | Self::Bytes { span, .. }
            | Self::Unit { span }
            | Self::Local { span, .. }
            | Self::Const { span, .. }
            | Self::Unary { span, .. }
            | Self::Binary { span, .. }
            | Self::Call { span, .. }
            | Self::Field { span, .. }
            | Self::Index { span, .. }
            | Self::Len { span, .. }
            | Self::Cast { span, .. }
            | Self::StructLit { span, .. }
            | Self::ArrayLit { span, .. }
            | Self::ArrayRepeat { span, .. }
            | Self::Slice { span, .. }
            | Self::Declassify { span, .. }
            | Self::Builtin { span, .. } => *span,
        }
    }
}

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
