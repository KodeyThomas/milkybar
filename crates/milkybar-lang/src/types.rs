//! Resolved (post-check) types for the typed IR.

use std::fmt;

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

    pub fn from_width(w: u32) -> Option<Bits> {
        match w {
            8 => Some(Bits::B8),
            16 => Some(Bits::B16),
            32 => Some(Bits::B32),
            64 => Some(Bits::B64),
            128 => Some(Bits::B128),
            256 => Some(Bits::B256),
            _ => None,
        }
    }
}

impl fmt::Display for Bits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A resolved type. Structs are referred to by index into `Program::structs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Type {
    U(Bits),
    Bool,
    Bytes,
    Unit,
    Array(Box<Type>, u64),
    Struct(usize),
}

impl Type {
    pub fn is_int(&self) -> bool {
        matches!(self, Type::U(_))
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
            Type::U(_) | Type::Bool | Type::Bytes | Type::Unit => true,
            Type::Array(elem, _) => elem.is_equatable(),
            Type::Struct(_) => true, // structs are equatable when their fields are
        }
    }

    /// Static array length, if this is an array.
    pub fn array_len(&self) -> Option<u64> {
        match self {
            Type::Array(_, n) => Some(*n),
            _ => None,
        }
    }

    /// Memory footprint in 32-byte words (one word per scalar; aggregates sum
    /// their elements; `bytes` rounds its length up to whole words).
    pub fn words(&self) -> u64 {
        match self {
            Type::U(_) | Type::Bool | Type::Unit => 1,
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
        }
    }
}

/// A resolved struct definition.
#[derive(Debug, Clone)]
pub struct StructDef {
    pub name: String,
    pub fields: Vec<(String, Type)>,
}

impl StructDef {
    /// Field index by name.
    pub fn field(&self, name: &str) -> Option<usize> {
        self.fields.iter().position(|(n, _)| n == name)
    }
}
