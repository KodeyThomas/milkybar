use std::fmt;

use milkybar_core::group::{Elem, Fq, GroupId};
use milkybar_lang::field::byte_len;
use milkybar_lang::ir::ByteOrder;
use milkybar_lang::{Bits, IntType, U256};

use crate::{RISTRETTO255, Ty};

pub(crate) const MAX_LEN: usize = u32::MAX as usize;
pub(crate) const MAX_PARTS: usize = 1 << 12;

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

struct Text<'t> {
    rest: &'t str,
    parts: usize,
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
    /// The name in a manifest of the only type with this encoding, if there is just one.
    pub fn type_name(&self) -> Option<&'static str> {
        match self {
            Self::Bool => Some("Bool"),
            Self::Int(int) => Some(int.name()),
            Self::Scalar => Some("Scalar"),
            Self::Point => Some("Point"),
            Self::Field { .. } | Self::Array(..) | Self::Struct(_) => None,
        }
    }

    /// The encoding with this text in a manifest, or none if it is the text of no encoding.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parser = Text {
            rest: text,
            parts: MAX_PARTS,
        };
        let encoding = parser.encoding()?;
        encoding.checked_len()?;
        (encoding.to_string() == text).then_some(encoding)
    }

    fn checked_len(&self) -> Option<usize> {
        let len = match self {
            Self::Bool => 1,
            Self::Int(int) => int.width() as usize / 8,
            Self::Field { modulus, .. } => byte_len(*modulus) as usize,
            Self::Scalar => RISTRETTO255.wire_len(Ty::Scalar),
            Self::Point => RISTRETTO255.state_len(Ty::Point),
            Self::Array(elem, len) => elem.checked_len()?.checked_mul(*len)?,
            Self::Struct(fields) => total(fields.iter().map(|(_, field)| field))?,
        };
        (len <= MAX_LEN).then_some(len)
    }

    fn len(&self) -> usize {
        match self {
            Self::Point => RISTRETTO255.wire_len(Ty::Point),
            _ => self.nested_len(),
        }
    }

    fn nested_len(&self) -> usize {
        self.checked_len().expect("bounded when built")
    }

    pub fn storage(&self) -> Ty {
        match self {
            Self::Bool => Ty::Bool,
            Self::Scalar => Ty::Scalar,
            Self::Point => Ty::Point,
            _ => Ty::Bytes(self.len()),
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

fn total<'e>(mut parts: impl Iterator<Item = &'e Encoding>) -> Option<usize> {
    parts.try_fold(0usize, |sum, part| sum.checked_add(part.checked_len()?))
}

impl<'t> Text<'t> {
    fn eat(&mut self, token: &str) -> Option<()> {
        self.rest = self.rest.strip_prefix(token)?;
        Some(())
    }

    fn word(&mut self) -> Option<&'t str> {
        let ends = |c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-'));
        let (word, rest) = self
            .rest
            .split_at(self.rest.find(ends).unwrap_or(self.rest.len()));
        self.rest = rest;
        (!word.is_empty()).then_some(word)
    }

    fn list<T>(
        &mut self,
        close: &str,
        mut item: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let mut items = Vec::new();
        while self.eat(close).is_none() {
            if !items.is_empty() {
                self.eat(", ")?;
            }
            items.push(item(self)?);
        }
        Some(items)
    }

    fn encoding(&mut self) -> Option<Encoding> {
        self.parts = self.parts.checked_sub(1)?;
        if self.eat("[").is_some() {
            let elem = self.encoding()?;
            self.eat("; ")?;
            let len = self.word()?.parse().ok()?;
            self.eat("]")?;
            return Some(Encoding::Array(Box::new(elem), len));
        }
        if self.eat("{").is_some() {
            let field = |text: &mut Self| {
                let name = text.word()?;
                text.eat(": ")?;
                Some((name.to_string(), text.encoding()?))
            };
            return self.list("}", field).map(Encoding::Struct);
        }
        basic(self.word()?)
    }
}

fn basic(word: &str) -> Option<Encoding> {
    let named = [Encoding::Bool, Encoding::Scalar, Encoding::Point];
    if let Some(encoding) = named.into_iter().find(|e| e.to_string() == word) {
        return Some(encoding);
    }
    let Some(field) = word.strip_prefix("field-0x") else {
        let int = word.strip_suffix("-be").unwrap_or(word);
        return IntType::from_name(int).map(Encoding::Int);
    };
    let (modulus, order) = field.split_once('-')?;
    let order = match order {
        "be" => ByteOrder::Big,
        "le" => ByteOrder::Little,
        _ => return None,
    };
    let modulus = U256::parse(modulus, 16).filter(|modulus| modulus.bit_len() > 1)?;
    Some(Encoding::Field { modulus, order })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_encoding_is_read_back_from_its_text() {
        for text in [
            "bool-u8",
            "u8",
            "i8",
            "u16-be",
            "i256-be",
            "field-0xd01-le",
            "field-0x11-be",
            "scalar-le32",
            "point-ristretto255",
            "{on: bool-u8, a: scalar-le32, b: point-ristretto255}",
            "[u8; 0]",
            "[[bool-u8; 2]; 3]",
            "{}",
            "{value: {}}",
            "{items: [u32-be; 3], receipt: {number: u16-be, paid: bool-u8}}",
        ] {
            let encoding = Encoding::parse(text).expect(text);
            assert_eq!(encoding.to_string(), text);
        }
    }

    #[test]
    fn a_malformed_encoding_is_refused() {
        for text in [
            "",
            " bool-u8",
            "bool",
            "bool-u8 ",
            "bytes32",
            "scalar-be32",
            "point-sec1-compressed",
            "u8-be",
            "u16",
            "u16-le",
            "u512-be",
            "field-0x11",
            "field-0x11-xx",
            "field-0x011-be",
            "field-0xD01-be",
            "field-0x1-be",
            "field-17-be",
            "[u8]",
            "[u8; ]",
            "[u8;2]",
            "[u8; +2]",
            "[u8; 02]",
            "[u8; 2",
            "[u8; 2]]",
            "[u64-be; 536870912]",
            "[[u64-be; 18446744073709551615]; 18446744073709551615]",
            "{a: u8",
            "{a: u8,}",
            "{a: u8, }",
            "{a u8}",
            "{: u8}",
            "{a: }",
            "{a: u8,b: u8}",
            "{a: u8}{b: u8}",
        ] {
            assert_eq!(Encoding::parse(text), None, "{text}");
        }
        let deep = |levels: usize| format!("{}u8{}", "{a: ".repeat(levels), "}".repeat(levels));
        assert!(Encoding::parse(&deep(100)).is_some());
        assert_eq!(Encoding::parse(&deep(1 << 20)), None);
    }
}
