use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use crate::int::IntType;
use crate::integer::Integer;
use crate::preview::Primitive;
use crate::secrecy::Audit;
use crate::span::{Diagnostic, Span};
use crate::types::Bits;
use crate::u256::U256;
use crate::wide::{Wide, WideInt};

pub use crate::ast::{BinOp, UnOp};
pub use crate::types::{ByteOrder, FieldDef, Label, Modulus, StructDef, Type, Variant};

#[derive(Debug, Clone)]
pub struct Program<N = u64> {
    pub fields: Vec<FieldDef>,
    pub structs: Vec<StructDef<N>>,
    pub consts: Vec<ConstDef<N>>,
    pub funcs: Vec<FuncDef<N>>,
    pub tests: Vec<TestDef<N>>,
    pub warnings: Vec<Diagnostic>,
    /// The releases and warnings of the generic definitions, which their instances repeat.
    pub generic: Audit,
    pub operator_calls: HashSet<Span>,
    /// The opaque structures in messages, with the lengths that their modules give them.
    pub encodings: BTreeMap<usize, u64>,
}

impl<N> Program<N> {
    pub fn function(&self, name: &str) -> Option<&FuncDef<N>> {
        self.funcs.iter().find(|f| f.name == name)
    }

    pub fn const_by_name(&self, name: &str) -> Option<&ConstDef<N>> {
        self.consts.iter().find(|c| c.name == name)
    }
}

#[derive(Debug, Clone)]
pub struct ConstDef<N = u64> {
    pub name: String,
    pub ty: Type<N>,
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
    Struct(usize, Vec<Self>),
    Field(U256, usize),
    Wide(Wide, WideInt),
    WideField(Wide, usize),
}

impl ConstValue {
    /// The bytes in this constant, if it is a `Bytes<N>`.
    pub fn fixed_bytes<N>(&self, structs: &[StructDef<N>]) -> Option<Vec<u8>> {
        let Self::Struct(id, fields) = self else {
            return None;
        };
        structs[*id].fixed_bytes()?;
        let Some(Self::Array(items)) = fields.first() else {
            return None;
        };
        let byte = |item: &Self| match item {
            Self::Int(value, _) => Some(value.as_u64() as u8),
            _ => None,
        };
        items.iter().map(byte).collect()
    }
}

pub fn const_int<N>(consts: &[ConstDef<N>], e: &Expr<N>) -> Option<U256> {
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
pub struct FuncDef<N = u64> {
    pub name: String,
    /// Where the arguments start in the name of an instance of a generic function.
    pub args_at: Option<usize>,
    pub params: Vec<(String, Type<N>)>,
    pub ret: Type<N>,
    pub labels: Labels,
    pub contract: Contract<N>,
    pub body: Block<N>,
    pub span: Span,
}

/// The `requires` and `ensures` clauses of a function. Nothing evaluates them until
/// `contract::enforce` turns them into assertions.
#[derive(Debug, Clone)]
pub struct Contract<N = u64> {
    pub requires: Vec<Clause<N>>,
    pub ensures: Vec<Clause<N>>,
}

impl<N> Default for Contract<N> {
    fn default() -> Self {
        Self {
            requires: Vec::new(),
            ensures: Vec::new(),
        }
    }
}

impl<N> Contract<N> {
    pub fn is_empty(&self) -> bool {
        self.clauses().next().is_none()
    }

    pub fn clauses(&self) -> impl Iterator<Item = &Clause<N>> {
        self.requires.iter().chain(&self.ensures)
    }
}

#[derive(Debug, Clone)]
pub struct Clause<N = u64> {
    pub cond: Expr<N>,
    pub span: Span,
}

/// What broke a contract if the assertion that checks one of its clauses is false.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blame {
    /// The call that a precondition judges, or none if the host made it.
    Call(Option<Span>),
    /// The return that a postcondition judges.
    Return(Span),
}

impl Blame {
    pub fn clause(self) -> &'static str {
        match self {
            Self::Call(_) => "precondition",
            Self::Return(_) => "postcondition",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Labels {
    pub params: Vec<Option<Label>>,
    pub ret: Option<Label>,
}

#[derive(Debug, Clone)]
pub struct TestDef<N = u64> {
    pub name: String,
    pub body: Block<N>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Block<N = u64> {
    pub stmts: Vec<Stmt<N>>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum Stmt<N = u64> {
    Let {
        name: String,
        mutable: bool,
        ty: Type<N>,
        label: Option<Label>,
        value: Expr<N>,
        span: Span,
    },
    Assign {
        place: Place<N>,
        value: Expr<N>,
        span: Span,
    },
    Call(Expr<N>),
    Block(Block<N>),
    If {
        cond: Expr<N>,
        then: Block<N>,
        els: Option<Box<Self>>,
        span: Span,
    },
    For {
        var: String,
        ty: Type<N>,
        start: Expr<N>,
        end: Expr<N>,
        body: Block<N>,
        span: Span,
    },
    Return {
        value: Option<Expr<N>>,
        span: Span,
    },
    Assert {
        cond: Expr<N>,
        /// Set if this checks a contract clause, which is then at `span`.
        blame: Option<Blame>,
        span: Span,
    },
}

impl<N> Stmt<N> {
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
pub enum Place<N = u64> {
    Local {
        name: String,
    },
    Index {
        base: Box<Self>,
        index: Expr<N>,
    },
    Field {
        base: Box<Self>,
        field: usize,
        field_name: String,
    },
}

#[derive(Debug, Clone)]
pub enum Expr<N = u64> {
    Int {
        value: U256,
        ty: Type<N>,
        span: Span,
    },
    /// A literal of a type whose values take more than one word.
    Wide {
        value: Integer,
        ty: Type<N>,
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
        ty: Type<N>,
        span: Span,
    },
    Const {
        name: String,
        ty: Type<N>,
        span: Span,
    },
    Unary {
        op: UnOp,
        operand: Box<Self>,
        ty: Type<N>,
        span: Span,
    },
    Binary {
        op: BinOp,
        lhs: Box<Self>,
        rhs: Box<Self>,
        ty: Type<N>,
        bound: Bound,
        span: Span,
    },
    Call {
        name: Arc<str>,
        args: Vec<Self>,
        ret: Type<N>,
        span: Span,
    },
    Field {
        base: Box<Self>,
        field: usize,
        field_name: String,
        ty: Type<N>,
        span: Span,
    },
    Index {
        base: Box<Self>,
        index: Box<Self>,
        ty: Type<N>,
        span: Span,
    },
    Len {
        target: Box<Self>,
        span: Span,
    },
    Cast {
        value: Box<Self>,
        ty: Type<N>,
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
        elem_ty: Type<N>,
        len: N,
        span: Span,
    },
    ArrayRepeat {
        element: Box<Self>,
        count: N,
        elem_ty: Type<N>,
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
        ty: Type<N>,
        span: Span,
    },
    /// Evaluates the subject once, then the arm of its variant. Every variant has one arm.
    Match {
        subject: Box<Self>,
        arms: Vec<Arm<N>>,
        ty: Type<N>,
        span: Span,
    },
}

#[derive(Debug, Clone)]
pub struct Arm<N = u64> {
    pub variant: usize,
    /// The immutable locals of the arm, one for each payload field of the variant, in order.
    pub bindings: Vec<(String, Type<N>)>,
    pub value: Expr<N>,
    /// The pattern.
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Builtin {
    Select,
    Reinterpret,
    Field(usize, FieldFn),
    Int(IntFn),
    /// Joins two `Bytes<N>`.
    Join,
    /// The bytes of a `Bytes<N>` from the second argument up to the third, two literals.
    Slice,
    Hash,
    Primitive(Primitive),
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
    Value,
    New,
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
    pub const ASSOCIATED: [Self; 9] = [
        Self::FromU256,
        Self::Reduce,
        Self::ReduceWide,
        Self::FromLeBytes,
        Self::FromBeBytes,
        Self::ReduceLeBytes,
        Self::ReduceBeBytes,
        Self::Value,
        Self::New,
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
            Self::Value => "value",
            Self::New => "new",
        }
    }

    pub fn is_associated(self) -> bool {
        Self::ASSOCIATED.contains(&self)
    }

    /// The parameter types for `field`, the field `id`. Where [`Self::takes_any_width`] holds, the
    /// last one stands for every unsigned type.
    pub fn params<N: From<u64> + Clone>(self, id: usize, field: &FieldDef) -> Vec<Type<N>> {
        let u256 = Type::U(Bits::B256);
        let len = field.byte_len();
        match self {
            Self::Pow => vec![Type::Field(id), u256],
            Self::FromU256 | Self::Reduce | Self::New => vec![u256],
            Self::ReduceWide => vec![u256.clone(), u256],
            Self::FromLeBytes | Self::FromBeBytes => vec![Type::bytes(len)],
            Self::ReduceLeBytes | Self::ReduceBeBytes => vec![Type::bytes(2 * len)],
            _ => vec![Type::Field(id)],
        }
    }

    pub fn takes_any_width(self) -> bool {
        matches!(self, Self::Pow | Self::Reduce | Self::New)
    }

    /// Whether the function names `u256`, so that it needs a modulus of at most 256 bits.
    pub fn needs_word(self) -> bool {
        matches!(self, Self::ToU256 | Self::FromU256 | Self::ReduceWide)
    }

    /// The result type, inside `Checked` if the function is fallible.
    pub fn output<N: From<u64>>(self, id: usize, field: &FieldDef) -> Type<N> {
        match self {
            Self::ToU256 | Self::Value => field.value_type(),
            Self::ToLeBytes | Self::ToBeBytes => Type::bytes(field.byte_len()),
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

impl<N> FuncDef<N> {
    /// Whether this is an instance of a generic function.
    pub fn is_instance(&self) -> bool {
        self.args_at.is_some()
    }

    /// The name of the declaration, without the arguments of an instance.
    pub fn declared_name(&self) -> &str {
        &self.name[..self.args_at.unwrap_or(self.name.len())]
    }
}

impl Builtin {
    pub fn reserved(name: &str) -> bool {
        [
            crate::TARGET_ISA,
            crate::DECLASSIFY,
            crate::UINT,
            crate::INT,
            Self::Select.name(),
        ]
        .contains(&name)
            || FieldFn::FREE.iter().any(|f| f.name() == name)
            || IntFn::ALL.iter().any(|f| f.name() == name)
    }

    /// Whether `name` is an item that every unified module has without declaring it.
    pub fn is_item(name: &str) -> bool {
        Self::reserved(name) || matches!(name, crate::LEN | crate::CHECKED | crate::JOIN)
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::Reinterpret => crate::REINTERPRET,
            Self::Field(_, f) => f.name(),
            Self::Int(f) => f.name(),
            Self::Join => crate::JOIN,
            Self::Slice => "[..]",
            Self::Hash => "hash",
            Self::Primitive(primitive) => primitive.operation.name(),
        }
    }
}

impl<N> Expr<N> {
    /// The bytes in this literal, if it is a `Bytes<N>`.
    pub fn fixed_bytes(&self, structs: &[StructDef<N>]) -> Option<Vec<u8>> {
        let Self::StructLit { id, fields, .. } = self else {
            return None;
        };
        structs[*id].fixed_bytes()?;
        let Some((.., Self::ArrayLit { elements, .. })) = fields.first() else {
            return None;
        };
        let byte = |element: &Self| match element {
            Self::Int { value, .. } => Some(value.as_u64() as u8),
            _ => None,
        };
        elements.iter().map(byte).collect()
    }

    pub fn span(&self) -> Span {
        match self {
            Self::Int { span, .. }
            | Self::Wide { span, .. }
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
            | Self::Builtin { span, .. }
            | Self::Match { span, .. } => *span,
        }
    }
}

pub fn expr_type<N: Clone>(e: &Expr<N>) -> Type<N> {
    use crate::types::Bits;
    match e {
        Expr::Int { ty, .. }
        | Expr::Wide { ty, .. }
        | Expr::Local { ty, .. }
        | Expr::Const { ty, .. }
        | Expr::Unary { ty, .. }
        | Expr::Binary { ty, .. }
        | Expr::Field { ty, .. }
        | Expr::Index { ty, .. }
        | Expr::Cast { ty, .. }
        | Expr::Builtin { ty, .. }
        | Expr::Match { ty, .. } => ty.clone(),
        Expr::Call { ret, .. } => ret.clone(),
        Expr::Bool { .. } => Type::Bool,
        Expr::Bytes { .. } => Type::Bytes,
        Expr::Unit { .. } => Type::Unit,
        Expr::Len { .. } => Type::U(Bits::B64),
        Expr::StructLit { id, .. } => Type::Struct(*id),
        Expr::ArrayLit { elem_ty, len, .. } => Type::Array(Box::new(elem_ty.clone()), len.clone()),
        Expr::ArrayRepeat { elem_ty, count, .. } => {
            Type::Array(Box::new(elem_ty.clone()), count.clone())
        }
        Expr::Slice { .. } => Type::Bytes,
        Expr::Declassify { value, .. } => expr_type(value),
    }
}
