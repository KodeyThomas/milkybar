use std::fmt;

use milkybar_lang::ir::ByteOrder;
use milkybar_lang::{Bits, IntType, U256};

use crate::{RISTRETTO255, Ty};

/// The bytes of a message, which a manifest describes in the text of its `Display` form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Encoding {
    Bool,
    Int(IntType),
    Field { modulus: U256, order: ByteOrder },
    Scalar,
    Point,
    Array(Box<Self>, usize),
    Struct(Vec<(String, Self)>),
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool => f.write_str("bool-u8"),
            Self::Int(int) if int.bits == Bits::B8 => f.write_str(int.name()),
            Self::Int(int) => write!(f, "{}-be", int.name()),
            Self::Field { modulus, order } => {
                let order = match order {
                    ByteOrder::Big => "be",
                    ByteOrder::Little => "le",
                };
                write!(f, "field-{}-{order}", modulus.to_hex())
            }
            Self::Scalar => f.write_str(&RISTRETTO255.encoding(Ty::Scalar)),
            Self::Point => f.write_str(&RISTRETTO255.encoding(Ty::Point)),
            Self::Array(elem, len) => write!(f, "[{elem}; {len}]"),
            Self::Struct(fields) => {
                f.write_str("{")?;
                for (i, (name, field)) in fields.iter().enumerate() {
                    let separator = if i == 0 { "" } else { ", " };
                    write!(f, "{separator}{name}: {field}")?;
                }
                f.write_str("}")
            }
        }
    }
}
