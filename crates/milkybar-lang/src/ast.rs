use std::fmt;
use std::num::NonZeroU32;
use std::ops::{Deref, DerefMut, Range};

use crate::codes;
use crate::int::IntType;
use crate::integer::Integer;
use crate::preview::Curve;
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, ByteOrder, Label, Variant};
use crate::u256::U256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    U(Bits),
    I(Bits),
    /// `UInt<bits>` or `Int<bits>`.
    Sized {
        signed: bool,
        bits: Length,
    },
    Bool,
    Bytes,
    Unit,
    Array(Box<Self>, Length),
    Named(TypeName),
    /// A generic structure with its arguments.
    Instance(TypeName, Box<[TypeArg]>),
    Checked(Box<Self>),
    Qualified(Label, Box<Self>),
}

/// The name of a declared type, and where a source writes it. Two names are equal wherever they are.
#[derive(Debug, Clone)]
pub struct TypeName {
    text: String,
    /// One more than the offset of the first character.
    at: Option<NonZeroU32>,
}

impl TypeName {
    pub(crate) fn written(text: String, start: usize) -> Self {
        let at = u32::try_from(start + 1).ok().and_then(NonZeroU32::new);
        Self { text, at }
    }

    pub(crate) fn start(&self) -> Option<usize> {
        self.at.map(|at| at.get() as usize - 1)
    }
}

impl<T: Into<String>> From<T> for TypeName {
    fn from(text: T) -> Self {
        let text = text.into();
        Self { text, at: None }
    }
}

impl Deref for TypeName {
    type Target = String;

    fn deref(&self) -> &String {
        &self.text
    }
}

impl DerefMut for TypeName {
    fn deref_mut(&mut self) -> &mut String {
        &mut self.text
    }
}

impl PartialEq for TypeName {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text
    }
}

impl Eq for TypeName {}

impl PartialEq<str> for TypeName {
    fn eq(&self, other: &str) -> bool {
        self.text == other
    }
}

impl PartialEq<TypeName> for String {
    fn eq(&self, other: &TypeName) -> bool {
        *self == other.text
    }
}

impl fmt::Display for TypeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl From<IntType> for Type {
    fn from(int: IntType) -> Self {
        if int.signed {
            Self::I(int.bits)
        } else {
            Self::U(int.bits)
        }
    }
}

impl Type {
    pub(crate) fn is_named(&self, name: &str) -> bool {
        matches!(self, Self::Named(n) if n == name)
    }

    /// The built-in type that a word alone names.
    pub(crate) fn scalar(name: &str) -> Option<Self> {
        match name {
            "bool" => Some(Self::Bool),
            "bytes" => Some(Self::Bytes),
            _ => IntType::from_name(name).map(Self::from),
        }
    }
}

/// An argument of a generic item. A name alone is a `Const` until the linker finds that its
/// parameter is a type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeArg {
    Type(Type, Span),
    Const(Expr),
}

impl TypeArg {
    pub(crate) fn name(&self) -> Option<&str> {
        match self {
            Self::Const(Expr::Local { name, .. }) => Some(name),
            _ => None,
        }
    }

    pub(crate) fn make_type(&mut self) {
        if let Self::Const(Expr::Local { name, span }) = self {
            let name = std::mem::take(name);
            let named = |name| Type::Named(TypeName::written(name, span.start));
            let ty = Type::scalar(&name).unwrap_or_else(|| named(name));
            *self = Self::Type(ty, *span);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Length {
    Literal(u64),
    Expr(Box<Expr>),
}

impl From<u64> for Length {
    fn from(n: u64) -> Self {
        Self::Literal(n)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Generics {
    pub params: Vec<GenericParam>,
    pub predicates: Vec<Predicate>,
}

impl Generics {
    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }

    pub(crate) fn position(&self, name: &str) -> Option<usize> {
        self.params.iter().position(|p| p.name == name)
    }

    pub(crate) fn has_type(&self, name: &str) -> bool {
        (self.position(name)).is_some_and(|i| self.params[i].kind == ParamKind::Type)
    }
}

#[derive(Debug, Clone)]
pub struct GenericParam {
    pub name: String,
    pub kind: ParamKind,
    /// The traits that the argument of a type parameter implements.
    pub bounds: Vec<Bound>,
    pub span: Span,
}

/// A trait that a type must implement, as in `Module<Scalar = F>`.
#[derive(Debug, Clone)]
pub struct Bound {
    pub name: String,
    pub items: Vec<ItemBound>,
    pub span: Span,
}

/// What a bound demands of an associated type of its trait.
#[derive(Debug, Clone)]
pub struct ItemBound {
    pub name: String,
    pub rule: ItemRule,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum ItemRule {
    Is(Type),
    Implements(Vec<Bound>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamKind {
    Type,
    Const(ConstKind),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstKind {
    /// A size from 0 to 2^64 - 1.
    Usize,
    /// An exact number that is not negative.
    Nat,
}

impl ConstKind {
    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            crate::USIZE => Some(Self::Usize),
            "nat" => Some(Self::Nat),
            _ => None,
        }
    }
}

/// A comparison of two constant expressions in a `where` clause.
#[derive(Debug, Clone)]
pub struct Predicate {
    pub op: BinOp,
    pub lhs: Expr,
    pub rhs: Expr,
    pub span: Span,
}

/// Another name for a type, with the same identity.
#[derive(Debug, Clone)]
pub struct AliasDef {
    pub public: bool,
    pub name: String,
    pub ty: Type,
    pub ty_span: Span,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct StructDef {
    pub public: bool,
    /// Whether only its module may read the fields or construct it.
    pub opaque: bool,
    /// Whether this is a `distinct` type, whose one field is `value`.
    pub distinct: bool,
    /// The variants of an `enum`, laid out as in `types::StructDef`.
    pub variants: Vec<Variant>,
    pub name: String,
    pub generics: Generics,
    pub fields: Vec<(String, Type, Span)>,
    pub span: Span,
}

impl StructDef {
    pub(crate) fn is_vector(&self) -> bool {
        (self.fields.first()).is_some_and(|(name, ..)| name == crate::LENGTH)
    }
}

#[derive(Debug, Clone)]
pub struct FieldDecl {
    pub name: String,
    pub public: bool,
    pub modulus: Expr,
    pub cert: Option<Vec<CertFactor>>,
    pub encoding: ByteOrder,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct CertFactor {
    pub prime: Expr,
    pub exp: u32,
    pub witness: Expr,
    pub cert: Option<Vec<Self>>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ConstDef {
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

/// The clauses between the signature of a function and its body.
#[derive(Debug, Clone, Default)]
pub struct Contract {
    pub requires: Vec<Clause>,
    pub ensures: Vec<Clause>,
}

#[derive(Debug, Clone)]
pub struct Clause {
    pub cond: Expr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct FuncDef {
    pub public: bool,
    pub name: String,
    /// The `impl` block that holds the function, among those of the program. Its parameters come
    /// first in `generics`.
    pub owner: Option<usize>,
    pub generics: Generics,
    pub params: Vec<Param>,
    pub ret: Type,
    pub contract: Contract,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TraitDef {
    pub public: bool,
    /// Whether `std/algebra.mb` declares it.
    pub library: bool,
    pub name: String,
    pub bounds: Vec<Bound>,
    pub types: Vec<TraitType>,
    pub consts: Vec<TraitConst>,
    pub funcs: Vec<TraitFn>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TraitType {
    pub name: String,
    pub bounds: Vec<Bound>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TraitConst {
    pub name: String,
    pub kind: ConstKind,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct TraitFn {
    pub name: String,
    pub params: Vec<Param>,
    pub ret: Type,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ImplDef {
    pub generics: Generics,
    /// The trait, or none if the block adds functions to the type alone.
    pub of: Option<(String, Span)>,
    pub ty: Type,
    pub ty_span: Span,
    /// Whether this implements the trait for every named field, which only `std/algebra.mb` does.
    /// The one parameter then stands for the field.
    pub all_fields: bool,
    pub types: Vec<ImplType>,
    pub consts: Vec<ImplConst>,
    /// Its functions among those of the program.
    pub funcs: Range<usize>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ImplType {
    pub name: String,
    pub ty: Type,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ImplConst {
    pub name: String,
    pub kind: ConstKind,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct ModuleScope {
    /// Where the text of the module starts among the sources.
    pub start: usize,
    /// The traits whose functions the module can call on a type by the name of the type.
    pub traits: Vec<usize>,
    pub group_line: Option<Curve>,
}

#[derive(Debug, Clone)]
pub struct TestDef {
    pub name: String,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Import {
    pub path: String,
    pub alias: String,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct Program {
    pub fields: Vec<FieldDecl>,
    pub aliases: Vec<AliasDef>,
    pub structs: Vec<StructDef>,
    pub consts: Vec<ConstDef>,
    pub funcs: Vec<FuncDef>,
    pub tests: Vec<TestDef>,
    pub traits: Vec<TraitDef>,
    pub impls: Vec<ImplDef>,
    /// The modules in the order of their text.
    pub scopes: Vec<ModuleScope>,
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
            Self::Expr(e) => e.span(),
            Self::Block(block) => block.span,
        }
    }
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
        /// Whether it is a `set`, which stores in a persistent field of a role.
        set: bool,
        place: Place,
        value: Expr,
        span: Span,
    },
    Expr(Expr),
    Block(Block),
    If {
        cond: Expr,
        then: Block,
        els: Option<Box<Self>>,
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

#[derive(Debug, Clone)]
pub enum Place {
    Local {
        name: String,
        span: Span,
    },
    Index {
        base: Box<Self>,
        index: Expr,
        span: Span,
    },
    Field {
        base: Box<Self>,
        field: String,
        span: Span,
    },
}

impl Place {
    /// The place that `target` names, if it can be assigned to.
    pub(crate) fn of(target: Expr) -> Result<Self, Diagnostic> {
        match target {
            Expr::Local { name, span } => Ok(Self::Local { name, span }),
            Expr::Field { base, field, span } => Ok(Self::Field {
                base: Box::new(Self::of(*base)?),
                field,
                span,
            }),
            Expr::Index { base, index, span } => Ok(Self::Index {
                base: Box::new(Self::of(*base)?),
                index: *index,
                span,
            }),
            other => Err(Diagnostic::error(
                codes::SYNTAX,
                "invalid assignment target (expected a variable, field, or index)",
                other.span(),
            )),
        }
    }

    /// The variable that an assignment to this place changes, and where it is written.
    pub fn root(&self) -> (&str, Span) {
        match self {
            Self::Local { name, span } => (name, *span),
            Self::Index { base, .. } | Self::Field { base, .. } => base.root(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnOp {
    Not,
    BitNot,
    Neg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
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
    pub(crate) fn wrapping(self, a: U256, b: U256) -> Option<U256> {
        Some(match self {
            Self::Add | Self::WrapAdd => a.wrapping_add(b),
            Self::Sub | Self::WrapSub => a.wrapping_sub(b),
            Self::Mul | Self::WrapMul => a.wrapping_mul(b),
            Self::Div => a.div_rem(b).0,
            Self::Rem => a.div_rem(b).1,
            Self::Shl => a.wrapping_shl(b.shift_amount()),
            Self::Shr => a.wrapping_shr(b.shift_amount()),
            Self::BitAnd => a.and_bits(b),
            Self::BitOr => a.or_bits(b),
            Self::BitXor => a.xor_bits(b),
            _ => return None,
        })
    }

    pub(crate) fn overflows(self, a: U256, b: U256, bits: u32) -> bool {
        match self {
            Self::Sub => a < b,
            Self::Add if bits == 256 => a.wrapping_add(b) < a,
            Self::Mul if bits == 256 => !a.mul_wide(b).1.is_zero(),
            Self::Add | Self::Mul => self.wrapping(a, b).is_some_and(|r| r.bit_len() > bits),
            _ => false,
        }
    }

    pub(crate) fn needs_unsigned(self) -> bool {
        matches!(
            self,
            Self::Shl | Self::Shr | Self::BitAnd | Self::BitOr | Self::BitXor
        )
    }

    pub(crate) fn is_comparison(self) -> bool {
        self.compare(&(), &()).is_some()
    }

    pub(crate) fn compare<T: Ord>(self, a: &T, b: &T) -> Option<bool> {
        Some(match self {
            Self::Eq => a == b,
            Self::Ne => a != b,
            Self::Lt => a < b,
            Self::Le => a <= b,
            Self::Gt => a > b,
            Self::Ge => a >= b,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Int {
        value: Integer,
        ty: Option<IntType>,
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
        operand: Box<Self>,
        span: Span,
    },
    Binary {
        op: BinOp,
        lhs: Box<Self>,
        rhs: Box<Self>,
        span: Span,
    },
    Call {
        name: String,
        type_args: Vec<TypeArg>,
        args: Vec<Self>,
        span: Span,
    },
    Field {
        base: Box<Self>,
        field: String,
        span: Span,
    },
    Index {
        base: Box<Self>,
        index: Box<Self>,
        span: Span,
    },
    Len {
        target: Box<Self>,
        span: Span,
    },
    Cast {
        value: Box<Self>,
        ty: Type,
        span: Span,
    },
    StructLit {
        name: String,
        fields: Vec<(String, Self)>,
        span: Span,
    },
    ArrayLit {
        elements: Vec<Self>,
        span: Span,
    },
    ArrayRepeat {
        element: Box<Self>,
        count: Length,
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
    /// A variant with its payload, or without parentheses if `args` is absent.
    Variant {
        ty: String,
        variant: String,
        args: Option<Vec<Self>>,
        span: Span,
    },
    Match {
        subject: Box<Self>,
        arms: Vec<Arm>,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arm {
    /// The name of the enum in the pattern.
    pub ty: String,
    pub variant: String,
    /// The names of the payload, or none for a pattern without parentheses.
    pub bindings: Option<Vec<(String, Span)>>,
    pub value: Expr,
    /// The pattern.
    pub span: Span,
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Self::Int { span, .. }
            | Self::Bool { span, .. }
            | Self::Bytes { span, .. }
            | Self::Unit { span }
            | Self::Local { span, .. }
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
            | Self::Variant { span, .. }
            | Self::Match { span, .. } => *span,
        }
    }
}

/// `ty` as a source could write it.
pub(crate) fn written(ty: &Type) -> String {
    let argument = |arg: &TypeArg| match arg {
        TypeArg::Type(ty, _) => written(ty),
        TypeArg::Const(e) => written_constant(e),
    };
    let length = |length: &Length| match length {
        Length::Literal(n) => n.to_string(),
        Length::Expr(e) => written_constant(e),
    };
    match ty {
        Type::U(bits) => IntType::unsigned(*bits).to_string(),
        Type::I(bits) => IntType::signed(*bits).to_string(),
        Type::Sized { signed, bits } => {
            let name = if *signed { crate::INT } else { crate::UINT };
            format!("{name}<{}>", length(bits))
        }
        Type::Bool => "bool".into(),
        Type::Bytes => "bytes".into(),
        Type::Unit => "()".into(),
        Type::Array(elem, n) => format!("[{}; {}]", written(elem), length(n)),
        Type::Named(name) => name.to_string(),
        Type::Instance(name, args) => {
            let args: Vec<_> = args.iter().map(argument).collect();
            format!("{name}<{}>", args.join(", "))
        }
        Type::Checked(inner) => format!("{}<{}>", crate::CHECKED, written(inner)),
        Type::Qualified(label, inner) => format!("{label} {}", written(inner)),
    }
}

fn written_constant(e: &Expr) -> String {
    match e {
        Expr::Int { value, .. } => value.to_string(),
        Expr::Local { name, .. } => name.clone(),
        _ => "_".into(),
    }
}
