use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::{self, Write as _};
use std::ops::{Deref, Range};
use std::sync::Arc;

use crate::int::IntType;
use crate::integer::Integer;
use crate::u256::U256;
use crate::wide::{WideInt, word_bits};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bits {
    B8,
    B16,
    B32,
    B64,
    B128,
    B256,
}

impl Bits {
    pub fn width(self) -> u32 {
        match self {
            Self::B8 => 8,
            Self::B16 => 16,
            Self::B32 => 32,
            Self::B64 => 64,
            Self::B128 => 128,
            Self::B256 => 256,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::B8 => "u8",
            Self::B16 => "u16",
            Self::B32 => "u32",
            Self::B64 => "u64",
            Self::B128 => "u128",
            Self::B256 => "u256",
        }
    }

    pub(crate) const ALL: [Self; 6] = [
        Self::B8,
        Self::B16,
        Self::B32,
        Self::B64,
        Self::B128,
        Self::B256,
    ];

    pub fn contains(self, value: U256) -> bool {
        value.bit_len() <= self.width()
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|b| b.name() == s)
    }

    pub fn from_width(width: u64) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|b| u64::from(b.width()) == width)
    }
}

impl fmt::Display for Bits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Label {
    Public,
    Secret,
}

impl Label {
    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "public" => Some(Self::Public),
            "secret" => Some(Self::Secret),
            _ => None,
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Public => "public",
            Self::Secret => "secret",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Type<N = u64> {
    U(Bits),
    I(Bits),
    Wide(WideInt<N>),
    Bool,
    Bytes,
    Unit,
    Array(Elem<N>, N),
    Struct(usize),
    Field(usize),
    /// A type parameter, which only a definition has. A checked program has its arguments.
    Param(String),
}

/// The type of the elements of an array. Copies share it, so each `type` alias for an array of the
/// one before adds one level and not a copy of them all. They can nest more levels than the stack
/// holds calls, so nothing here calls itself for each level.
#[derive(Clone)]
pub struct Elem<N>(Option<Arc<Type<N>>>);

impl<N> Elem<N> {
    fn is(&self, other: &Self) -> bool {
        (self.0.as_ref().zip(other.0.as_ref())).is_some_and(|(a, b)| Arc::ptr_eq(a, b))
    }
}

impl<N> Deref for Elem<N> {
    type Target = Type<N>;

    fn deref(&self) -> &Type<N> {
        self.0.as_deref().expect("only `drop` takes the type")
    }
}

impl<N> Drop for Elem<N> {
    fn drop(&mut self) {
        let mut last = self.0.take().and_then(Arc::into_inner);
        while let Some(Type::Array(mut elem, _)) = last {
            last = elem.0.take().and_then(Arc::into_inner);
        }
    }
}

impl<N: fmt::Debug> fmt::Debug for Elem<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut lens = Vec::new();
        let mut ty: &Type<N> = self;
        while let Type::Array(elem, len) = ty {
            write!(f, "Array(")?;
            lens.push(len);
            ty = elem;
        }
        write!(f, "{ty:?}")?;
        (lens.iter().rev()).try_for_each(|len| write!(f, ", {len:?})"))
    }
}

impl<N: PartialEq> PartialEq for Elem<N> {
    fn eq(&self, other: &Self) -> bool {
        let (mut a, mut b) = (self, other);
        while !a.is(b) {
            let (Type::Array(x, n), Type::Array(y, m)) = (&**a, &**b) else {
                return **a == **b;
            };
            if n != m {
                return false;
            }
            (a, b) = (x, y);
        }
        true
    }
}

impl<N: Eq> Eq for Elem<N> {}

impl<N: PartialOrd> PartialOrd for Elem<N> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let (mut a, mut b) = (self, other);
        let mut lens = Vec::new();
        let mut order = loop {
            if a.is(b) {
                break Some(Ordering::Equal);
            }
            let (Type::Array(x, n), Type::Array(y, m)) = (&**a, &**b) else {
                break (**a).partial_cmp(&**b);
            };
            lens.push((n, m));
            (a, b) = (x, y);
        };
        while order == Some(Ordering::Equal)
            && let Some((n, m)) = lens.pop()
        {
            order = n.partial_cmp(m);
        }
        order
    }
}

impl<N: Ord> Ord for Elem<N> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.partial_cmp(other).expect("lengths have an order")
    }
}

impl<N> From<IntType> for Type<N> {
    fn from(int: IntType) -> Self {
        if int.signed {
            Self::I(int.bits)
        } else {
            Self::U(int.bits)
        }
    }
}

impl Type {
    /// Reads an integer type as it is displayed, such as `i8` or `UInt<512>`.
    pub fn integer(name: &str) -> Option<Self> {
        IntType::from_name(name)
            .map(Self::from)
            .or_else(|| WideInt::from_name(name).map(Self::Wide))
    }
}

impl<N> Type<N> {
    pub fn array(elem: Self, len: N) -> Self {
        Self::Array(Elem(Some(Arc::new(elem))), len)
    }

    /// A fixed array of `len` bytes.
    pub fn bytes(len: u64) -> Self
    where
        N: From<u64>,
    {
        Self::array(Self::U(Bits::B8), len.into())
    }

    /// The type below all arrays that nest in this one, or this type if it is none.
    pub fn innermost(&self) -> &Self {
        let mut ty = self;
        while let Self::Array(elem, _) = ty {
            ty = elem;
        }
        ty
    }

    /// The text of this type, with `name` for the type below the arrays.
    pub(crate) fn text(&self, name: impl FnOnce(&Self) -> String) -> String
    where
        N: fmt::Display,
    {
        let mut lens = Vec::new();
        let mut ty = self;
        while let Self::Array(elem, len) = ty {
            lens.push(len);
            ty = elem;
        }
        let mut text = "[".repeat(lens.len()) + &name(ty);
        for len in lens.iter().rev() {
            let _ = write!(text, "; {len}]");
        }
        text
    }

    /// The integer type, if a value takes at most 256 bits.
    pub fn int(&self) -> Option<IntType> {
        match *self {
            Self::U(bits) => Some(IntType::unsigned(bits)),
            Self::I(bits) => Some(IntType::signed(bits)),
            _ => None,
        }
    }

    pub fn is_int(&self) -> bool {
        self.is_unsigned() || self.is_signed()
    }

    pub fn is_unsigned(&self) -> bool {
        matches!(self, Self::U(_) | Self::Wide(WideInt { signed: false, .. }))
    }

    pub fn is_signed(&self) -> bool {
        matches!(self, Self::I(_) | Self::Wide(WideInt { signed: true, .. }))
    }

    pub fn is_field(&self) -> bool {
        matches!(self, Self::Field(_))
    }

    pub fn is_unit(&self) -> bool {
        matches!(self, Self::Unit)
    }

    /// The type inside a distinct type, however often it is wrapped, or else this type.
    pub fn underlying<'a>(&'a self, structs: &'a [StructDef<N>]) -> &'a Self {
        let mut ty = self;
        while let Self::Struct(id) = ty
            && structs[*id].distinct
            && let Some((_, inner)) = structs[*id].fields.first()
        {
            ty = inner;
        }
        ty
    }

    /// Whether a value of this type holds a `bytes` at any depth.
    pub fn has_bytes(&self, structs: &[StructDef<N>]) -> bool {
        self.holds(structs, &|ty| matches!(ty, Self::Bytes))
    }

    /// Whether `==` compares two values of this type. Nothing says how to compare the values of a
    /// type parameter.
    pub fn is_equatable(&self, structs: &[StructDef<N>]) -> bool {
        !self.holds(structs, &|ty| matches!(ty, Self::Param(_)))
    }

    /// The number of bytes in a value, if this is a `Bytes<N>`.
    pub fn fixed_bytes<'a>(&self, structs: &'a [StructDef<N>]) -> Option<&'a N> {
        match self {
            Self::Struct(id) => structs[*id].fixed_bytes(),
            _ => None,
        }
    }

    pub(crate) fn holds(&self, structs: &[StructDef<N>], wanted: &dyn Fn(&Self) -> bool) -> bool {
        let mut seen = HashSet::new();
        let mut open = vec![self];
        while let Some(ty) = open.pop() {
            if wanted(ty) {
                return true;
            }
            match ty {
                Self::Array(elem, _) => open.push(elem),
                Self::Struct(id) if seen.insert(*id) => {
                    open.extend(structs[*id].fields.iter().map(|(_, field)| field));
                }
                _ => {}
            }
        }
        false
    }
}

impl<N: fmt::Display> fmt::Display for Type<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::U(b) => write!(f, "{b}"),
            Self::I(bits) => write!(f, "{}", IntType::signed(*bits)),
            Self::Wide(int) => write!(f, "{int}"),
            Self::Bool => write!(f, "bool"),
            Self::Bytes => write!(f, "bytes"),
            Self::Unit => write!(f, "()"),
            Self::Array(..) => f.write_str(&self.text(Self::to_string)),
            Self::Struct(id) => write!(f, "struct#{id}"),
            Self::Field(id) => write!(f, "field#{id}"),
            Self::Param(name) => f.write_str(name),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    pub name: String,
    /// The fields of the structure that hold its payload.
    pub fields: Range<usize>,
}

#[derive(Debug, Clone)]
pub struct StructDef<N = u64> {
    pub name: String,
    /// Whether this is a `distinct` type, whose one field is `value`.
    pub distinct: bool,
    /// Whether only its module may read the fields or construct it.
    pub opaque: bool,
    /// The variants of an `enum`, or none for any other type. The first field of an `enum` is the
    /// `u32` index of the variant. The fields of every other variant hold zeros.
    pub variants: Vec<Variant>,
    pub fields: Vec<(String, Type<N>)>,
    pub labels: Vec<Option<Label>>,
}

impl<N> StructDef<N> {
    pub fn is_enum(&self) -> bool {
        !self.variants.is_empty()
    }

    /// The element type and the capacity of a `Vec<T, N>`. Its fields are the `u32` length and an
    /// array of N elements, which holds zeros from the length on.
    pub fn vector(&self) -> Option<(&Type<N>, &N)> {
        match self.fields.as_slice() {
            [(length, _), (_, Type::Array(elem, capacity))] if length == crate::LENGTH => {
                Some((elem, capacity))
            }
            _ => None,
        }
    }

    /// The number of bytes in a value, if this is a `Bytes<N>`. Its one field is an array of them.
    pub fn fixed_bytes(&self) -> Option<&N> {
        match self.fields.as_slice() {
            [(content, Type::Array(_, width))] if content == crate::CONTENT => Some(width),
            _ => None,
        }
    }

    /// The declaration and the name of this type, if a primitive of a protocol declares it, as in
    /// `S.Sk`. Its one field is that of a `Bytes<N>`.
    pub fn declared(&self) -> Option<(&str, &str)> {
        self.fixed_bytes()?;
        self.name.rsplit_once('.')
    }

    pub(crate) fn has_one_label(&self) -> bool {
        self.is_enum() || self.vector().is_some()
    }

    /// Whether this is the built-in `Checked<T>`, which no module can declare or construct.
    pub fn is_checked(&self) -> bool {
        self.name.starts_with("Checked<")
    }

    pub fn field(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|(n, _)| n == name)
    }
}

/// The structures of a checked program, each after those that it holds.
pub fn inside_out<N>(structs: &[StructDef<N>]) -> Vec<usize> {
    let mut order = Vec::with_capacity(structs.len());
    let mut is_listed = vec![false; structs.len()];
    let mut open: Vec<usize> = (0..structs.len()).rev().collect();
    while let Some(&id) = open.last() {
        let waiting = open.len();
        if !is_listed[id] {
            let held = structs[id].fields.iter().map(|(_, ty)| ty.innermost());
            open.extend(held.filter_map(|ty| match ty {
                Type::Struct(held) if !is_listed[*held] => Some(*held),
                _ => None,
            }));
        }
        if open.len() == waiting {
            open.pop();
            if !std::mem::replace(&mut is_listed[id], true) {
                order.push(id);
            }
        }
    }
    order
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ByteOrder {
    #[default]
    Big,
    Little,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDef {
    pub name: String,
    pub modulus: Modulus,
    /// The byte order of a value in a message.
    pub encoding: ByteOrder,
}

/// A prime and its least quadratic non-residue `z`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modulus {
    Word(WordModulus),
    Wide { m: Integer, z: Integer },
}

/// A modulus of at most 256 bits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WordModulus {
    pub m: U256,
    pub z: U256,
    pub n0: u64,
    pub r: U256,
    pub r2: U256,
}

impl FieldDef {
    pub fn modulus(&self) -> Integer {
        match &self.modulus {
            Modulus::Word(word) => word.m.into(),
            Modulus::Wide { m, .. } => m.clone(),
        }
    }

    pub fn is_wide(&self) -> bool {
        matches!(self.modulus, Modulus::Wide { .. })
    }

    /// How many bytes a value takes in a message.
    pub fn byte_len(&self) -> u64 {
        match &self.modulus {
            Modulus::Word(word) => u64::from(word.m.bit_len().div_ceil(8)),
            Modulus::Wide { m, .. } => m.bit_len().div_ceil(8),
        }
    }

    /// How many 256-bit words a value takes in storage.
    pub fn words(&self) -> u64 {
        match &self.modulus {
            Modulus::Word(_) => 1,
            Modulus::Wide { m, .. } => word_bits(m) / 256,
        }
    }

    /// The integer type that holds the canonical value.
    pub fn value_type<N: From<u64>>(&self) -> Type<N> {
        match &self.modulus {
            Modulus::Word(_) => Type::U(Bits::B256),
            Modulus::Wide { m, .. } => Type::Wide(WideInt {
                signed: false,
                bits: word_bits(m).into(),
            }),
        }
    }
}
