//! Resolved (post-check) types for the typed IR.

use std::fmt;

use crate::u256::U256;

/// The six fixed-width unsigned integer widths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
            Bits::B8 => 8,
            Bits::B16 => 16,
            Bits::B32 => 32,
            Bits::B64 => 64,
            Bits::B128 => 128,
            Bits::B256 => 256,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Bits::B8 => "u8",
            Bits::B16 => "u16",
            Bits::B32 => "u32",
            Bits::B64 => "u64",
            Bits::B128 => "u128",
            Bits::B256 => "u256",
        }
    }

    const ALL: [Bits; 6] = [
        Bits::B8,
        Bits::B16,
        Bits::B32,
        Bits::B64,
        Bits::B128,
        Bits::B256,
    ];

    pub fn from_width(w: u32) -> Option<Bits> {
        Self::ALL.into_iter().find(|b| b.width() == w)
    }

    pub fn from_name(s: &str) -> Option<Bits> {
        Self::ALL.into_iter().find(|b| b.name() == s)
    }
}

impl fmt::Display for Bits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A `secret` or `public` type qualifier (WS14). Declarations keep it as an
/// `Option<Label>`, where `None` means unannotated. The interpreter and the
/// lowering ignore it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Label {
    Public,
    Secret,
}

impl Label {
    pub fn from_name(s: &str) -> Option<Label> {
        match s {
            "public" => Some(Label::Public),
            "secret" => Some(Label::Secret),
            _ => None,
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Label::Public => "public",
            Label::Secret => "secret",
        })
    }
}

/// A resolved type. Structs and fields are referred to by index into `Program::structs` and
/// `Program::fields`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    U(Bits),
    Bool,
    Bytes,
    Unit,
    Array(Box<Type>, u64),
    Struct(usize),
    /// A value of a declared prime field: one canonical word.
    Field(usize),
}

impl Type {
    pub fn is_int(&self) -> bool {
        matches!(self, Type::U(_))
    }

    pub fn is_field(&self) -> bool {
        matches!(self, Type::Field(_))
    }

    pub fn is_unit(&self) -> bool {
        matches!(self, Type::Unit)
    }

    /// Integer width in bits, if this is an integer type.
    pub fn int_bits(&self) -> Option<u32> {
        match self {
            Type::U(b) => Some(b.width()),
            _ => None,
        }
    }

    /// Whether `==`/`!=` are defined for this type (structural equality).
    pub fn is_equatable(&self) -> bool {
        match self {
            Type::U(_) | Type::Bool | Type::Bytes | Type::Unit | Type::Field(_) => true,
            Type::Array(elem, _) => elem.is_equatable(),
            Type::Struct(_) => true, // structs are equatable when their fields are
        }
    }

    /// Footprint in 32-byte words; `bytes` rounds up to whole words.
    pub fn words(&self) -> u64 {
        match self {
            Type::U(_) | Type::Bool | Type::Unit | Type::Field(_) => 1,
            Type::Bytes => 0, // length is dynamic; charged at runtime
            Type::Array(elem, n) => n.saturating_mul(elem.words()),
            Type::Struct(_) => 1, // refined by the interpreter against fields
        }
    }
}

impl fmt::Display for Type {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Type::U(b) => write!(f, "{b}"),
            Type::Bool => write!(f, "bool"),
            Type::Bytes => write!(f, "bytes"),
            Type::Unit => write!(f, "()"),
            Type::Array(elem, n) => write!(f, "[{elem}; {n}]"),
            Type::Struct(id) => write!(f, "struct#{id}"),
            Type::Field(id) => write!(f, "field#{id}"),
        }
    }
}

/// A resolved struct definition.
#[derive(Debug, Clone)]
pub struct StructDef {
    pub name: String,
    pub fields: Vec<(String, Type)>,
    /// The qualifier of each field, parallel to `fields`.
    pub labels: Vec<Option<Label>>,
}

impl StructDef {
    /// Field index by name.
    pub fn field(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|(n, _)| n == name)
    }
}

/// A checked `field` declaration: an odd prime modulus with its derived constants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldDef {
    pub name: String,
    pub modulus: U256,
    /// The least quadratic non-residue, `F_SQRT`'s `z`.
    pub z: U256,
    /// The Montgomery constants: `-m^-1 mod 2^64`, `2^256 mod m` and `2^512 mod m`.
    pub n0: u64,
    pub r: U256,
    pub r2: U256,
}
