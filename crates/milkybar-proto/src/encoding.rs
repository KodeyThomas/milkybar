use std::fmt;

use milkybar_core::group::{Elem, Fq, GroupId};
use milkybar_lang::field::byte_len;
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

/// What is wrong with a component of a delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Defect {
    Length { expected: usize, found: usize },
    Bool(u8),
    Field { modulus: U256 },
    Scalar,
    Point,
}

#[derive(Clone, Copy)]
enum Step<'a> {
    Field(&'a str),
    Index(usize),
}

struct Delivery<'a> {
    rest: &'a [u8],
    path: Vec<Step<'a>>,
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

impl fmt::Display for Defect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length { expected, found } => {
                let plural = if *expected == 1 { "" } else { "s" };
                write!(f, "expected {expected} byte{plural}, found {found}")
            }
            Self::Bool(byte) => write!(f, "a `bool` is the byte 00 or 01, found {byte:02x}"),
            Self::Field { modulus } => {
                write!(f, "a field value is below {}", modulus.to_hex())
            }
            Self::Scalar => f.write_str("a `Scalar` is below the order of its group"),
            Self::Point => f.write_str("these bytes are the encoding of no `Point`"),
        }
    }
}

impl fmt::Display for Step<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Field(name) => write!(f, ".{name}"),
            Self::Index(index) => write!(f, "[{index}]"),
        }
    }
}

impl Encoding {
    fn len(&self) -> usize {
        match self {
            Self::Point => RISTRETTO255.wire_len(Ty::Point),
            _ => self.nested_len(),
        }
    }

    fn nested_len(&self) -> usize {
        match self {
            Self::Bool => 1,
            Self::Int(int) => int.width() as usize / 8,
            Self::Field { modulus, .. } => byte_len(*modulus) as usize,
            Self::Scalar => RISTRETTO255.wire_len(Ty::Scalar),
            Self::Point => RISTRETTO255.state_len(Ty::Point),
            Self::Array(elem, len) => elem.nested_len() * len,
            Self::Struct(fields) => fields.iter().map(|(_, field)| field.nested_len()).sum(),
        }
    }

    /// The first malformed component of a delivery, as its path below the message.
    pub fn defect(&self, delivered: &[u8]) -> Option<(String, Defect)> {
        let (expected, found) = (self.len(), delivered.len());
        if expected != found {
            return Some((String::new(), Defect::Length { expected, found }));
        }
        let mut delivery = Delivery {
            rest: delivered,
            path: Vec::new(),
        };
        let defect = self.check(&mut delivery).err()?;
        let path = delivery.path.iter().map(Step::to_string).collect();
        Some((path, defect))
    }

    fn check<'a>(&'a self, delivery: &mut Delivery<'a>) -> Result<(), Defect> {
        match self {
            Self::Bool => match delivery.take(1)?[0] {
                0 | 1 => Ok(()),
                byte => Err(Defect::Bool(byte)),
            },
            Self::Int(_) => delivery.take(self.len()).map(drop),
            Self::Field { modulus, order } => {
                let bytes = delivery.take(self.len())?;
                let push = |value: U256, &byte: &u8| {
                    (value.wrapping_shl(8)).or_bits(U256::from_u64(u64::from(byte)))
                };
                let value = match order {
                    ByteOrder::Big => bytes.iter().fold(U256::ZERO, push),
                    ByteOrder::Little => bytes.iter().rev().fold(U256::ZERO, push),
                };
                if value < *modulus {
                    Ok(())
                } else {
                    Err(Defect::Field { modulus: *modulus })
                }
            }
            Self::Scalar => {
                let bytes = delivery.take(self.len())?;
                let scalar = Fq::from_canonical(GroupId::Ristretto255, bytes);
                scalar.map(drop).ok_or(Defect::Scalar)
            }
            Self::Point => {
                let nested = !delivery.path.is_empty();
                let bytes = delivery.take(if nested {
                    self.nested_len()
                } else {
                    self.len()
                })?;
                let point = Elem::decode(GroupId::Ristretto255, &bytes[..self.len()]);
                point.map(drop).ok_or(Defect::Point)
            }
            Self::Array(elem, len) if elem.nested_len() > 0 => {
                (0..*len).try_for_each(|i| delivery.enter(Step::Index(i), elem))
            }
            Self::Array(..) => Ok(()),
            Self::Struct(fields) => (fields.iter())
                .try_for_each(|(name, field)| delivery.enter(Step::Field(name), field)),
        }
    }
}

impl<'a> Delivery<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Defect> {
        let found = self.rest.len();
        (self.rest.split_off(..len)).ok_or(Defect::Length {
            expected: len,
            found,
        })
    }

    fn enter(&mut self, step: Step<'a>, component: &'a Encoding) -> Result<(), Defect> {
        self.path.push(step);
        component.check(self)?;
        self.path.pop();
        Ok(())
    }
}
