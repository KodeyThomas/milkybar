use std::borrow::Cow;
use std::fmt;
use std::ops::RangeInclusive;

use milkybar_core::group::{Elem, Fq, GroupId};
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::ByteOrder;
use milkybar_lang::preview::{Curve, Element};
use milkybar_lang::{Bits, IntType, WideInt};

use crate::{Backend, Ty};

pub(crate) const MAX_LEN: usize = u32::MAX as usize;
pub(crate) const MAX_PARTS: usize = 1 << 12;
pub(crate) const MAX_DEPTH: usize = 128;
const MAX_BYTES: usize = milkybar_core::ast::MAX_BYTES as usize;
const INDEX_LEN: usize = 4;
const COUNT_LEN: usize = 4;

/// The bytes of a message, which a manifest describes in the text of its `Display` form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Encoding {
    Bool,
    Int(IntType),
    Wide(WideInt),
    Field {
        modulus: Integer,
        order: ByteOrder,
    },
    Element(Element),
    /// An opaque value, whose module encodes it.
    Codec(Codec),
    Scalar(Curve),
    Point(Curve),
    /// A `Bytes<N>`, which is its N bytes.
    Bytes(usize),
    Array(Box<Self>, usize),
    Struct(Vec<(String, Self)>),
    /// The variants with their payloads. The wire has the payload of one variant, a buffer or a
    /// state those of all, with zeros for every other variant.
    Enum(Vec<(String, Vec<Self>)>),
    /// At most this many elements after their count. The wire has the elements up to the count, a
    /// buffer or a state all of them, with zeros after the count.
    Vector(Box<Self>, usize),
}

/// The encoding that a module gives its opaque type. A manifest has only the length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Codec {
    pub ty: Option<String>,
    pub len: usize,
}

/// What is wrong with a component of a delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Defect {
    Length { expected: usize, found: usize },
    Bool(u8),
    Field { modulus: Integer },
    Element(Element),
    Codec(String),
    Scalar,
    Point,
    Variant { index: u32, variants: usize },
    Count { count: u32, capacity: usize },
}

#[derive(Clone, Copy)]
enum Step<'a> {
    Field(&'a str),
    Index(usize),
    Payload(&'a str, usize),
}

/// What [`Encoding::tampered`] does to the component that it changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    AddOne,
    AddGenerator,
    FlipBit,
    Negate,
    OtherVariant,
    OtherLength,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Altered {
    pub wire: Vec<u8>,
    pub change: Change,
    /// The changed component below the message, such as `.paid`, or empty for all of it.
    pub path: String,
}

struct Text<'t> {
    rest: &'t str,
    curve: Option<Curve>,
    parts: usize,
    depth: usize,
}

struct Delivery<'a> {
    rest: &'a [u8],
    path: Vec<Step<'a>>,
    decodes: &'a dyn Fn(&str, &[u8]) -> bool,
}

impl Codec {
    pub(crate) fn of_type(ty: &str, len: usize) -> Self {
        Self {
            ty: Some(ty.to_string()),
            len,
        }
    }
}

impl fmt::Display for Encoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool => f.write_str("bool-u8"),
            Self::Int(int) if int.bits == Bits::B8 => f.write_str(int.name()),
            Self::Int(int) => write!(f, "{}-be", int.name()),
            Self::Wide(int) => write!(f, "{int}-be"),
            Self::Field { modulus, order } => {
                let order = match order {
                    ByteOrder::Big => "be",
                    ByteOrder::Little => "le",
                };
                write!(f, "field-{}-{order}", modulus.to_hex())
            }
            Self::Element(element) => write!(f, "{element}-be"),
            Self::Codec(codec) => write!(f, "codec{}", codec.len),
            Self::Scalar(curve) | Self::Point(curve) => {
                f.write_str(&Backend::of_curve(Some(*curve)).encoding(self.storage()))
            }
            Self::Bytes(_) => f.write_str(&Backend::of_curve(None).encoding(self.storage())),
            Self::Array(elem, len) => write!(f, "[{elem}; {len}]"),
            Self::Vector(elem, capacity) => write!(f, "vec({elem}; {capacity})"),
            Self::Struct(fields) => {
                f.write_str("{")?;
                for (i, (name, field)) in fields.iter().enumerate() {
                    let separator = if i == 0 { "" } else { ", " };
                    write!(f, "{separator}{name}: {field}")?;
                }
                f.write_str("}")
            }
            Self::Enum(variants) => {
                f.write_str("enum(")?;
                for (i, (name, payload)) in variants.iter().enumerate() {
                    let separator = if i == 0 { "" } else { ", " };
                    write!(f, "{separator}{name}")?;
                    match payload.as_slice() {
                        [] => {}
                        [part] => write!(f, ": {part}")?,
                        [first, rest @ ..] => {
                            write!(f, ": ({first}")?;
                            for part in rest {
                                write!(f, ", {part}")?;
                            }
                            f.write_str(")")?;
                        }
                    }
                }
                f.write_str(")")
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
            Self::Bool(_) => f.write_str("a `bool` is the byte 00 or 01"),
            Self::Field { modulus } => {
                write!(f, "a field value is below {}", modulus.to_hex())
            }
            Self::Element(element) => {
                write!(
                    f,
                    "a value of {element} is at most {}",
                    element.largest_value().to_hex()
                )
            }
            Self::Codec(ty) => write!(f, "these bytes are the encoding of no `{ty}`"),
            Self::Scalar => f.write_str("a `Scalar` is below the order of its group"),
            Self::Point => f.write_str("these bytes are the encoding of no `Point`"),
            Self::Variant { variants, .. } => write!(f, "a variant index is below {variants}"),
            Self::Count { capacity, .. } => {
                write!(f, "a `Vec` has at most {capacity} elements")
            }
        }
    }
}

impl fmt::Display for Step<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Field(name) => write!(f, ".{name}"),
            Self::Index(index) => write!(f, "[{index}]"),
            Self::Payload(variant, index) => write!(f, ".{variant}.{index}"),
        }
    }
}

/// Changes the first part that has another value, as `Encoding::change` does.
fn change_first<'a>(
    parts: impl Iterator<Item = (Step<'a>, &'a Encoding)>,
    sent: &mut &[u8],
    wire: &mut Vec<u8>,
    path: &mut Vec<Step<'a>>,
) -> Option<Option<Change>> {
    for (step, part) in parts {
        path.push(step);
        if let Some(change) = part.change(sent, wire, path)? {
            return Some(Some(change));
        }
        path.pop();
    }
    Some(None)
}

impl Encoding {
    /// The name in a manifest of the only type with this encoding, if there is just one.
    pub fn type_name(&self) -> Option<Cow<'static, str>> {
        match self {
            Self::Bool => Some("Bool".into()),
            Self::Int(int) => Some(int.name().into()),
            Self::Wide(int) => Some(int.to_string().into()),
            Self::Scalar(_) => Some("Scalar".into()),
            Self::Point(_) => Some("Point".into()),
            Self::Bytes(len) => Some(Ty::Bytes(*len).name()),
            Self::Field { .. }
            | Self::Element(_)
            | Self::Codec(_)
            | Self::Array(..)
            | Self::Struct(_)
            | Self::Enum(_)
            | Self::Vector(..) => None,
        }
    }

    /// Whether a manifest can give a message with this encoding the type `ty`.
    pub fn is_of_type(&self, ty: &str) -> bool {
        self.type_name().is_none_or(|name| {
            let counts = *self == Self::Int(IntType::unsigned(Bits::B64));
            name == ty || counts && ty == Ty::Counter.name()
        })
    }

    /// The encoding with this text in the manifest of a protocol over `curve`, or none if it is
    /// the text of no encoding there.
    pub fn parse(text: &str, curve: Option<Curve>) -> Option<Self> {
        let mut parser = Text {
            rest: text,
            curve,
            parts: MAX_PARTS,
            depth: MAX_DEPTH,
        };
        let encoding = parser.encoding()?;
        encoding.checked_len()?;
        (encoding.to_string() == text).then_some(encoding)
    }

    fn checked_len(&self) -> Option<usize> {
        let len = match self {
            Self::Bool => 1,
            Self::Int(int) => int.width() as usize / 8,
            Self::Wide(int) => int.bits as usize / 8,
            Self::Field { modulus, .. } => modulus.bit_len().div_ceil(8) as usize,
            Self::Element(element) => element.encoded_len(),
            Self::Codec(codec) => codec.len,
            Self::Scalar(curve) | Self::Point(curve) => {
                Backend::of_curve(Some(*curve)).wire_len(self.storage())
            }
            Self::Bytes(len) => *len,
            Self::Array(elem, len) => elem.checked_len()?.checked_mul(*len)?,
            Self::Vector(elem, capacity) if *capacity <= MAX_LEN => {
                (elem.checked_len()?.checked_mul(*capacity)?).checked_add(COUNT_LEN)?
            }
            Self::Vector(..) => return None,
            Self::Struct(fields) => total(fields.iter().map(|(_, field)| field))?,
            Self::Enum(variants) => {
                total(variants.iter().flat_map(|(_, payload)| payload))?.checked_add(INDEX_LEN)?
            }
        };
        (len <= MAX_LEN).then_some(len)
    }

    pub(crate) fn len(&self) -> usize {
        self.checked_len().expect("bounded when built")
    }

    /// The bytes of a value in the buffers of an entry.
    pub fn storage_len(&self) -> usize {
        self.len()
    }

    pub fn storage(&self) -> Ty {
        match self {
            Self::Bool => Ty::Bool,
            Self::Scalar(_) => Ty::Scalar,
            Self::Point(_) => Ty::Point,
            _ => Ty::Bytes(self.len()),
        }
    }

    /// Whether the wire can have fewer bytes than a buffer.
    pub fn varies(&self) -> bool {
        match self {
            Self::Bool
            | Self::Int(_)
            | Self::Wide(_)
            | Self::Field { .. }
            | Self::Element(_)
            | Self::Codec(_)
            | Self::Scalar(_)
            | Self::Point(_)
            | Self::Bytes(_) => false,
            Self::Array(elem, _) => elem.varies(),
            Self::Struct(fields) => fields.iter().any(|(_, field)| field.varies()),
            Self::Enum(_) | Self::Vector(..) => true,
        }
    }

    /// The fewest and the most bytes on the wire.
    pub fn wire_len(&self) -> RangeInclusive<usize> {
        let sum = |(low, high), part: &Self| {
            let len = part.wire_len();
            (low + len.start(), high + len.end())
        };
        let (low, high) = match self {
            Self::Bool
            | Self::Int(_)
            | Self::Wide(_)
            | Self::Field { .. }
            | Self::Element(_)
            | Self::Codec(_)
            | Self::Scalar(_)
            | Self::Point(_)
            | Self::Bytes(_) => (self.len(), self.len()),
            Self::Array(elem, len) => {
                let elem = elem.wire_len();
                (elem.start() * len, elem.end() * len)
            }
            Self::Struct(fields) => fields.iter().map(|(_, field)| field).fold((0, 0), sum),
            Self::Vector(elem, capacity) => {
                (COUNT_LEN, COUNT_LEN + elem.wire_len().end() * capacity)
            }
            Self::Enum(variants) => (variants.iter())
                .map(|(_, payload)| payload.iter().fold((INDEX_LEN, INDEX_LEN), sum))
                .reduce(|(low, high), (l, h)| (low.min(l), high.max(h)))
                .unwrap_or_default(),
        };
        low..=high
    }

    pub(crate) fn pack(&self, mut buffer: &[u8]) -> Option<Vec<u8>> {
        let mut wire = Vec::with_capacity(buffer.len());
        self.pack_from(&mut buffer, &mut wire)?;
        buffer.is_empty().then_some(wire)
    }

    fn pack_from(&self, buffer: &mut &[u8], wire: &mut Vec<u8>) -> Option<()> {
        match self {
            Self::Array(elem, len) if elem.varies() => {
                (0..*len).try_for_each(|_| elem.pack_from(buffer, wire))
            }
            Self::Struct(fields) => {
                (fields.iter()).try_for_each(|(_, field)| field.pack_from(buffer, wire))
            }
            Self::Enum(variants) => {
                let index = buffer.split_off(..INDEX_LEN)?;
                wire.extend(index);
                let (_, chosen) = variants.get(position(index))?;
                for (_, payload) in variants {
                    if std::ptr::eq(payload, chosen) {
                        (payload.iter()).try_for_each(|part| part.pack_from(buffer, wire))?;
                    } else {
                        buffer.split_off(..total(payload.iter())?)?;
                    }
                }
                Some(())
            }
            Self::Vector(elem, capacity) => {
                let count = buffer.split_off(..COUNT_LEN)?;
                wire.extend(count);
                let count = position(count);
                let unused = capacity.checked_sub(count)? * elem.len();
                if elem.len() > 0 {
                    (0..count).try_for_each(|_| elem.pack_from(buffer, wire))?;
                }
                buffer.split_off(..unused).map(drop)
            }
            _ => {
                wire.extend(buffer.split_off(..self.len())?);
                Some(())
            }
        }
    }

    pub(crate) fn unpack(&self, mut wire: &[u8], buffer: &mut Vec<u8>) -> Option<()> {
        self.unpack_from(&mut wire, buffer)?;
        wire.is_empty().then_some(())
    }

    fn unpack_from(&self, wire: &mut &[u8], buffer: &mut Vec<u8>) -> Option<()> {
        match self {
            Self::Array(elem, len) if elem.varies() => {
                (0..*len).try_for_each(|_| elem.unpack_from(wire, buffer))
            }
            Self::Struct(fields) => {
                (fields.iter()).try_for_each(|(_, field)| field.unpack_from(wire, buffer))
            }
            Self::Enum(variants) => {
                let index = wire.split_off(..INDEX_LEN)?;
                buffer.extend(index);
                let (_, chosen) = variants.get(position(index))?;
                for (_, payload) in variants {
                    if std::ptr::eq(payload, chosen) {
                        (payload.iter()).try_for_each(|part| part.unpack_from(wire, buffer))?;
                    } else {
                        buffer.resize(buffer.len() + total(payload.iter())?, 0);
                    }
                }
                Some(())
            }
            Self::Vector(elem, capacity) => {
                let count = wire.split_off(..COUNT_LEN)?;
                buffer.extend(count);
                let count = position(count);
                let unused = capacity.checked_sub(count)? * elem.len();
                if elem.len() > 0 {
                    (0..count).try_for_each(|_| elem.unpack_from(wire, buffer))?;
                }
                buffer.resize(buffer.len() + unused, 0);
                Some(())
            }
            _ => {
                buffer.extend(wire.split_off(..self.len())?);
                Some(())
            }
        }
    }

    /// Another value of the same type for the value in `sent`, which differs from it in the first
    /// component that has another value. None if the type has only one value.
    pub fn tampered(&self, sent: &[u8]) -> Option<Vec<u8>> {
        self.altered(sent).map(|altered| altered.wire)
    }

    /// As `tampered`, and tells what it changed.
    pub fn altered(&self, sent: &[u8]) -> Option<Altered> {
        let mut wire = Vec::with_capacity(sent.len());
        let mut rest = sent;
        let mut path = Vec::new();
        let change = self.change(&mut rest, &mut wire, &mut path)??;
        wire.extend(rest);
        Some(Altered {
            wire,
            change,
            path: path.iter().map(Step::to_string).collect(),
        })
    }

    /// Whether [`Self::tampered`] has another value for every value of this type.
    pub fn can_be_tampered(&self) -> bool {
        match self {
            Self::Codec(_) => false,
            Self::Array(elem, len) => *len > 0 && elem.can_be_tampered(),
            Self::Struct(fields) => fields.iter().any(|(_, field)| field.can_be_tampered()),
            Self::Enum(variants) => (0..variants.len()).all(|index| {
                variants[index].1.iter().any(Self::can_be_tampered)
                    || next_variant(variants, index).is_some()
            }),
            Self::Vector(elem, capacity) => {
                *capacity > 0 && (elem.can_be_tampered() || elem.example().is_some())
            }
            _ => true,
        }
    }

    /// Whether a part is a value of an opaque type, which only its module knows.
    pub fn holds_codec(&self) -> bool {
        match self {
            Self::Codec(_) => true,
            Self::Array(elem, _) | Self::Vector(elem, _) => elem.holds_codec(),
            Self::Struct(fields) => fields.iter().any(|(_, field)| field.holds_codec()),
            Self::Enum(variants) => {
                (variants.iter().flat_map(|(_, payload)| payload)).any(Self::holds_codec)
            }
            _ => false,
        }
    }

    /// Moves a value from `sent` to `wire` up to the component that it changes, whose `path` it
    /// leaves. The inner option is none if nothing has another value, and the outer one if `sent`
    /// is malformed there.
    fn change<'a>(
        &'a self,
        sent: &mut &[u8],
        wire: &mut Vec<u8>,
        path: &mut Vec<Step<'a>>,
    ) -> Option<Option<Change>> {
        let start = wire.len();
        Some(Some(match self {
            Self::Bool => {
                wire.push(u8::from(sent.split_off(..1)?[0] == 0));
                Change::Negate
            }
            Self::Int(_) | Self::Wide(_) => {
                wire.extend(sent.split_off(..self.len())?);
                *wire.last_mut()? ^= 1;
                Change::FlipBit
            }
            Self::Bytes(len) => {
                wire.extend(sent.split_off(..*len)?);
                wire[start] ^= 1;
                Change::FlipBit
            }
            Self::Field { modulus, order } => {
                let largest = modulus - &1.into();
                wire.extend(plus_one(sent.split_off(..self.len())?, &largest, *order));
                Change::AddOne
            }
            Self::Element(element) => {
                let sent = sent.split_off(..self.len())?;
                wire.extend(plus_one(sent, &element.largest_value(), ByteOrder::Big));
                Change::AddOne
            }
            Self::Codec(codec) => {
                wire.extend(sent.split_off(..codec.len)?);
                return Some(None);
            }
            Self::Scalar(curve) => {
                let group = group_id(*curve);
                let scalar = Fq::from_canonical(group, sent.split_off(..self.len())?)?;
                wire.extend((scalar + Fq::one(group)).to_bytes());
                Change::AddOne
            }
            Self::Point(curve) => {
                let group = group_id(*curve);
                let generator = Elem::generator(group);
                let next = Elem::decode(group, sent.split_off(..self.len())?)? + generator;
                wire.extend(next.encode().or_else(|| (next + generator).encode())?);
                Change::AddGenerator
            }
            Self::Array(elem, len) => {
                let parts = if elem.len() > 0 { *len } else { 0 };
                let parts = (0..parts).map(|index| (Step::Index(index), &**elem));
                return change_first(parts, sent, wire, path);
            }
            Self::Struct(fields) => {
                let parts = fields
                    .iter()
                    .map(|(name, field)| (Step::Field(name), field));
                return change_first(parts, sent, wire, path);
            }
            Self::Enum(variants) => {
                let index = sent.split_off(..INDEX_LEN)?;
                wire.extend(index);
                let (name, payload) = variants.get(position(index))?;
                let parts = (payload.iter().enumerate())
                    .map(|(index, part)| (Step::Payload(name, index), part));
                if let Some(change) = change_first(parts, sent, wire, path)? {
                    return Some(Some(change));
                }
                let Some((next, payload)) = next_variant(variants, position(index)) else {
                    return Some(None);
                };
                wire.truncate(start);
                wire.extend((next as u32).to_be_bytes());
                wire.extend(payload);
                Change::OtherVariant
            }
            Self::Vector(elem, capacity) => {
                let count = sent.split_off(..COUNT_LEN)?;
                wire.extend(count);
                let count = position(count);
                let mut last = wire.len();
                if elem.len() > 0 {
                    for index in 0..count {
                        last = wire.len();
                        let part = std::iter::once((Step::Index(index), &**elem));
                        if let Some(change) = change_first(part, sent, wire, path)? {
                            return Some(Some(change));
                        }
                    }
                }
                let shorter = count.checked_sub(1);
                if shorter.is_some() {
                    wire.truncate(last);
                } else {
                    match elem.example() {
                        Some(example) if *capacity > 0 => wire.extend(example),
                        _ => return Some(None),
                    }
                }
                let count = shorter.unwrap_or(1) as u32;
                wire[start..start + COUNT_LEN].copy_from_slice(&count.to_be_bytes());
                Change::OtherLength
            }
        }))
    }

    /// The bytes of some value on the wire. None if only a module knows the values of a part.
    pub fn example(&self) -> Option<Vec<u8>> {
        Some(match self {
            Self::Codec(_) => return None,
            Self::Point(curve) => {
                (Elem::generator(group_id(*curve)).encode()).expect("a generator has an encoding")
            }
            Self::Array(_, 0) => Vec::new(),
            Self::Array(elem, len) => elem.example()?.repeat(*len),
            Self::Struct(fields) => examples(fields.iter().map(|(_, field)| field))?,
            Self::Enum(variants) => {
                let (index, payload) = next_variant(variants, variants.len() - 1)
                    .or_else(|| Some((0, examples(variants[0].1.iter())?)))?;
                [&(index as u32).to_be_bytes()[..], &payload].concat()
            }
            Self::Vector(..) => vec![0; COUNT_LEN],
            Self::Bool
            | Self::Int(_)
            | Self::Wide(_)
            | Self::Field { .. }
            | Self::Element(_)
            | Self::Scalar(_)
            | Self::Bytes(_) => vec![0; self.len()],
        })
    }

    /// The first malformed component of a delivery, as its path below the message. `decodes` says
    /// whether bytes are the encoding of a value of an opaque type.
    pub fn defect(
        &self,
        delivered: &[u8],
        decodes: &dyn Fn(&str, &[u8]) -> bool,
    ) -> Option<(String, Defect)> {
        let found = delivered.len();
        if !self.varies() && found != self.len() {
            let expected = self.len();
            return Some((String::new(), Defect::Length { expected, found }));
        }
        let mut delivery = Delivery {
            rest: delivered,
            path: Vec::new(),
            decodes,
        };
        let Err(defect) = self.check(&mut delivery) else {
            let expected = found - delivery.rest.len();
            return (expected != found)
                .then(|| (String::new(), Defect::Length { expected, found }));
        };
        let path = delivery.path.iter().map(Step::to_string).collect();
        Some((path, defect))
    }

    fn check<'a>(&'a self, delivery: &mut Delivery<'a>) -> Result<(), Defect> {
        match self {
            Self::Bool => match delivery.take(1)?[0] {
                0 | 1 => Ok(()),
                byte => Err(Defect::Bool(byte)),
            },
            Self::Int(_) | Self::Wide(_) | Self::Bytes(_) => delivery.take(self.len()).map(drop),
            Self::Field { modulus, order } => {
                let mut bytes = delivery.take(self.len())?.to_vec();
                if *order == ByteOrder::Little {
                    bytes.reverse();
                }
                if Integer::from_be_bytes(&bytes) < *modulus {
                    Ok(())
                } else {
                    let modulus = modulus.clone();
                    Err(Defect::Field { modulus })
                }
            }
            Self::Element(element) => {
                let bytes = delivery.take(element.encoded_len())?;
                if Integer::from_be_bytes(bytes) <= element.largest_value() {
                    Ok(())
                } else {
                    Err(Defect::Element(element.clone()))
                }
            }
            Self::Codec(Codec { ty, len }) => {
                let bytes = delivery.take(*len)?;
                match ty {
                    Some(ty) if !(delivery.decodes)(ty, bytes) => Err(Defect::Codec(ty.clone())),
                    _ => Ok(()),
                }
            }
            Self::Scalar(curve) => {
                let bytes = delivery.take(self.len())?;
                let scalar = Fq::from_canonical(group_id(*curve), bytes);
                scalar.map(drop).ok_or(Defect::Scalar)
            }
            Self::Point(curve) => {
                let bytes = delivery.take(self.len())?;
                let point = Elem::decode(group_id(*curve), bytes);
                point.map(drop).ok_or(Defect::Point)
            }
            Self::Array(elem, len) if elem.len() > 0 => {
                (0..*len).try_for_each(|i| delivery.enter(Step::Index(i), elem))
            }
            Self::Array(..) => Ok(()),
            Self::Struct(fields) => (fields.iter())
                .try_for_each(|(name, field)| delivery.enter(Step::Field(name), field)),
            Self::Enum(variants) => {
                let index = delivery.take(INDEX_LEN)?;
                let Some((name, payload)) = variants.get(position(index)) else {
                    return Err(Defect::Variant {
                        index: number(index),
                        variants: variants.len(),
                    });
                };
                (payload.iter().enumerate())
                    .try_for_each(|(i, part)| delivery.enter(Step::Payload(name, i), part))
            }
            Self::Vector(elem, capacity) => {
                let count = delivery.take(COUNT_LEN)?;
                if position(count) > *capacity {
                    return Err(Defect::Count {
                        count: number(count),
                        capacity: *capacity,
                    });
                }
                if elem.len() == 0 {
                    return Ok(());
                }
                (0..position(count)).try_for_each(|i| delivery.enter(Step::Index(i), elem))
            }
        }
    }
}

/// The value after this one, or 0 after the largest.
fn plus_one(value: &[u8], largest: &Integer, order: ByteOrder) -> Vec<u8> {
    let mut bytes = value.to_vec();
    if order == ByteOrder::Little {
        bytes.reverse();
    }
    let value = Integer::from_be_bytes(&bytes);
    let next = if value < *largest {
        &value + &1.into()
    } else {
        Integer::ZERO
    };
    bytes = next.to_be_bytes(bytes.len());
    if order == ByteOrder::Little {
        bytes.reverse();
    }
    bytes
}

fn examples<'e>(parts: impl Iterator<Item = &'e Encoding>) -> Option<Vec<u8>> {
    let parts = parts.map(Encoding::example).collect::<Option<Vec<_>>>()?;
    Some(parts.concat())
}

/// The first other variant after `index` with a known payload, and that payload.
fn next_variant(variants: &[(String, Vec<Encoding>)], index: usize) -> Option<(usize, Vec<u8>)> {
    (1..variants.len())
        .map(|step| (index + step) % variants.len())
        .find_map(|next| Some((next, examples(variants[next].1.iter())?)))
}

fn group_id(curve: Curve) -> GroupId {
    Backend::of_curve(Some(curve)).profile.group
}

fn total<'e>(mut parts: impl Iterator<Item = &'e Encoding>) -> Option<usize> {
    parts.try_fold(0usize, |sum, part| sum.checked_add(part.checked_len()?))
}

fn number(index: &[u8]) -> u32 {
    (index.iter()).fold(0, |number, &byte| number << 8 | u32::from(byte))
}

fn position(index: &[u8]) -> usize {
    number(index) as usize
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

    fn name(&mut self) -> Option<String> {
        let word = self.word()?;
        let spelled = !word.contains('-') && !word.starts_with(|c: char| c.is_ascii_digit());
        spelled.then(|| word.to_string())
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

    fn part(&mut self) -> Option<Encoding> {
        self.depth = self.depth.checked_sub(1)?;
        let part = self.encoding()?;
        self.depth += 1;
        (!matches!(part, Encoding::Point(_))).then_some(part)
    }

    fn encoding(&mut self) -> Option<Encoding> {
        self.parts = self.parts.checked_sub(1)?;
        if self.eat("[").is_some() {
            let elem = self.part()?;
            self.eat("; ")?;
            let len = self.word()?.parse().ok()?;
            self.eat("]")?;
            return Some(Encoding::Array(Box::new(elem), len));
        }
        if self.eat("vec(").is_some() {
            let elem = self.part()?;
            self.eat("; ")?;
            let capacity = self.word()?.parse().ok()?;
            self.eat(")")?;
            return Some(Encoding::Vector(Box::new(elem), capacity));
        }
        if self.eat("{").is_some() {
            let field = |text: &mut Self| {
                let name = text.name()?;
                text.eat(": ")?;
                Some((name, text.part()?))
            };
            return self.list("}", field).map(Encoding::Struct);
        }
        if self.eat("enum(").is_some() {
            let variants = self.list(")", |text| {
                let name = text.name()?;
                let payload = if text.eat(": ").is_none() {
                    Vec::new()
                } else if text.eat("(").is_some() {
                    text.list(")", Self::part)?
                } else {
                    vec![text.part()?]
                };
                Some((name, payload))
            })?;
            return (!variants.is_empty()).then_some(Encoding::Enum(variants));
        }
        let word = self.word()?;
        if self.eat("<").is_some() {
            let int = WideInt::from_name(&format!("{word}<{}>", self.word()?))?;
            self.eat(">-be")?;
            return Some(Encoding::Wide(int));
        }
        basic(word, self.curve)
    }
}

fn basic(word: &str, curve: Option<Curve>) -> Option<Encoding> {
    let grouped = curve.map(|curve| [Encoding::Scalar(curve), Encoding::Point(curve)]);
    let mut named = grouped.into_iter().flatten().chain([Encoding::Bool]);
    if let Some(encoding) = named.find(|e| e.to_string() == word) {
        return Some(encoding);
    }
    if let Some(len) = word.strip_prefix("bytes") {
        let len = len
            .parse()
            .ok()
            .filter(|len| (1..=MAX_BYTES).contains(len))?;
        return Some(Encoding::Bytes(len));
    }
    if let Some(len) = word.strip_prefix("codec") {
        let len = len.parse().ok()?;
        return Some(Encoding::Codec(Codec { ty: None, len }));
    }
    if let Some(element) = word.strip_suffix("-be").and_then(Element::parse) {
        return Some(Encoding::Element(element));
    }
    let Some(field) = word.strip_prefix("field-0x") else {
        let int = word.strip_suffix("-be").unwrap_or(word);
        return IntType::from_name(int).map(Encoding::Int);
    };
    let (digits, order) = field.split_once('-')?;
    let order = match order {
        "be" => ByteOrder::Big,
        "le" => ByteOrder::Little,
        _ => return None,
    };
    let modulus = Integer::parse(digits, 16).filter(|modulus| modulus.bit_len() > 1)?;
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
            "UInt<512>-be",
            "Int<65536>-be",
            "field-0x10000000000000000000000000000000000000000000000000000000000000001-be",
            "enum(None, Some: {all: [UInt<512>-be; 2], x: Int<768>-be})",
            "field-0xd01-le",
            "field-0x11-be",
            "residue-0x2-be",
            "binary-0x2-be",
            "[binary-0x11b-be; 2]",
            "[residue-0x10000000000000000000000000000000000000000000000000000000000000001-be; 2]",
            "scalar-le32",
            "point-ristretto255",
            "bytes1",
            "bytes65536",
            "codec0",
            "{at: [codec33; 2], on: bool-u8}",
            "{tag: bytes4, rows: [bytes16; 2]}",
            "{on: bool-u8, a: scalar-le32}",
            "[u8; 0]",
            "[[bool-u8; 2]; 3]",
            "{}",
            "{value: {}}",
            "{items: [u32-be; 3], receipt: {number: u16-be, paid: bool-u8}}",
            "enum(Accepted: u64-be, Declined)",
            "enum(Only)",
            "vec(u8; 0)",
            "vec({}; 4294967295)",
            "[vec(enum(Some: vec(u16-be; 2), None); 3); 2]",
            "enum(Pair: (u8, {}), One: [bool-u8; 2], None)",
            "[enum(Some: enum(Some: {at: enum(A: (u8, bool-u8), B)}, None), None); 2]",
        ] {
            let encoding = Encoding::parse(text, Some(Curve::Ristretto255)).expect(text);
            assert_eq!(encoding.to_string(), text);
        }
    }

    #[test]
    fn a_tampered_value_is_another_value_of_its_type() {
        for (text, sent, tampered) in [
            ("bool-u8", &[1][..], &[0][..]),
            ("u8", &[7], &[6]),
            ("u16-be", &[1, 0], &[1, 1]),
            ("i16-be", &[0xff, 0xff], &[0xff, 0xfe]),
            ("bytes3", &[4, 5, 6], &[5, 5, 6]),
            ("field-0x11-be", &[3], &[4]),
            ("field-0x11-be", &[16], &[0]),
            ("field-0xd01-le", &[0xff, 1], &[0, 2]),
            ("residue-0xc-be", &[11], &[0]),
            ("binary-0x11b-be", &[254], &[255]),
            ("binary-0x11b-be", &[255], &[0]),
            ("[u8; 3]", &[1, 2, 3], &[0, 2, 3]),
            ("{none: {}, on: bool-u8, id: u8}", &[0, 9], &[1, 9]),
            ("enum(A: u8, B)", &[0, 0, 0, 0, 5], &[0, 0, 0, 0, 4]),
            ("enum(A: u8, B)", &[0, 0, 0, 1], &[0, 0, 0, 0, 0]),
            ("enum(A, B: {})", &[0, 0, 0, 0], &[0, 0, 0, 1]),
            ("vec(u8; 2)", &[0, 0, 0, 0], &[0, 0, 0, 1, 0]),
            ("vec(u8; 2)", &[0, 0, 0, 2, 8, 9], &[0, 0, 0, 2, 9, 9]),
            ("vec({}; 2)", &[0, 0, 0, 2], &[0, 0, 0, 1]),
            ("{at: codec2, on: bool-u8}", &[5, 6, 1], &[5, 6, 0]),
            ("enum(A: codec1, B, C: u8)", &[0, 0, 0, 0, 5], &[0, 0, 0, 1]),
            ("enum(A: codec1, B, C)", &[0, 0, 0, 2], &[0, 0, 0, 1]),
        ] {
            let encoding = Encoding::parse(text, None).expect(text);
            assert_eq!(encoding.defect(sent, &|_, _| true), None, "{text}");
            assert_eq!(encoding.tampered(sent).as_deref(), Some(tampered), "{text}");
            assert_eq!(encoding.defect(tampered, &|_, _| true), None, "{text}");
            assert!(encoding.can_be_tampered(), "{text}");
        }
        for curve in [Curve::Ristretto255, Curve::Secp256k1] {
            let minus_generator =
                Elem::identity(group_id(curve)) - Elem::generator(group_id(curve));
            let point = Encoding::Point(curve);
            for sent in [point.example().unwrap(), minus_generator.encode().unwrap()] {
                let tampered = point.tampered(&sent).expect("another point");
                assert_ne!(tampered, sent);
                assert_eq!(point.defect(&tampered, &|_, _| true), None);
            }
            let scalar = Encoding::Scalar(curve);
            let one = scalar.tampered(&scalar.example().unwrap()).unwrap();
            assert_eq!(one, Fq::one(group_id(curve)).to_bytes());
        }
        for text in [
            "{}",
            "[u8; 0]",
            "enum(Only: {})",
            "vec(u8; 0)",
            "[{}; 2]",
            "codec1",
            "enum(A: codec1, B)",
            "vec(codec1; 2)",
        ] {
            let encoding = Encoding::parse(text, None).expect(text);
            assert!(!encoding.can_be_tampered(), "{text}");
        }
    }

    #[test]
    fn an_altered_value_tells_what_changed() {
        for (text, sent, change, path) in [
            (
                "{at: codec2, on: bool-u8}",
                &[5, 6, 1][..],
                Change::Negate,
                ".on",
            ),
            ("[bool-u8; 2]", &[1, 0], Change::Negate, "[0]"),
            ("[{none: {}, n: u8}; 2]", &[1, 2], Change::FlipBit, "[0].n"),
            (
                "enum(A: codec1, B, C: u8)",
                &[0, 0, 0, 2, 5],
                Change::FlipBit,
                ".C.0",
            ),
            (
                "enum(A: codec1, B, C: u8)",
                &[0, 0, 0, 0, 5],
                Change::OtherVariant,
                "",
            ),
            ("vec(u8; 2)", &[0, 0, 0, 0], Change::OtherLength, ""),
        ] {
            let encoding = Encoding::parse(text, None).expect(text);
            let altered = encoding.altered(sent).expect(text);
            assert_eq!(
                (altered.change, altered.path.as_str()),
                (change, path),
                "{text}"
            );
        }
    }

    #[test]
    fn a_group_value_is_read_only_with_the_encoding_of_its_curve() {
        let curves = [None, Some(Curve::Ristretto255), Some(Curve::Secp256k1)];
        for (text, owner, len) in [
            ("scalar-le32", Curve::Ristretto255, 32),
            ("point-ristretto255", Curve::Ristretto255, 32),
            ("{on: bool-u8, a: scalar-le32}", Curve::Ristretto255, 33),
            ("scalar-be32", Curve::Secp256k1, 32),
            ("point-sec1-compressed", Curve::Secp256k1, 33),
            ("{on: bool-u8, a: scalar-be32}", Curve::Secp256k1, 33),
        ] {
            for curve in curves {
                let encoding = Encoding::parse(text, curve);
                let read = encoding.map(|e| (e.to_string(), e.len()));
                let expected = (curve == Some(owner)).then(|| (text.to_string(), len));
                assert_eq!(read, expected, "{text} {curve:?}");
            }
        }
        for text in [
            "[point-sec1-compressed; 2]",
            "{a: point-sec1-compressed}",
            "vec(point-sec1-compressed; 2)",
        ] {
            assert_eq!(
                Encoding::parse(text, Some(Curve::Secp256k1)),
                None,
                "{text}"
            );
        }
    }

    #[test]
    fn a_malformed_encoding_is_refused() {
        for text in [
            "",
            " bool-u8",
            "bool",
            "bool-u8 ",
            "bytes",
            "bytes0",
            "bytes032",
            "bytes65537",
            "codec",
            "codec01",
            "codec1-be",
            "codec4294967296",
            "bytes32-be",
            "[bytes32",
            "scalar-be32",
            "point-sec1-compressed",
            "{a: point-ristretto255}",
            "[point-ristretto255; 2]",
            "enum(A: point-ristretto255)",
            "enum(A: (u8, point-ristretto255), B)",
            "[{on: bool-u8, a: {b: point-ristretto255}}; 2]",
            "u8-be",
            "u16",
            "u16-le",
            "u512-be",
            "UInt<512>",
            "UInt<512>-le",
            "UInt<256>-be",
            "UInt<513>-be",
            "UInt<0512>-be",
            "UInt<65792>-be",
            "UInt<512",
            "u8<512>-be",
            "field-0x11",
            "field-0x11-xx",
            "field-0x011-be",
            "field-0xD01-be",
            "field-0x1-be",
            "field-17-be",
            "residue-0xc",
            "residue-0xc-le",
            "residue-0x0c-be",
            "residue-0xC-be",
            "residue-0x1-be",
            "residue-0x0-be",
            "residue-12-be",
            "binary-0x11b",
            "binary-0x11b-le",
            "binary-0x11B-be",
            "binary-0x1-be",
            "binary-283-be",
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
            "vec",
            "vec()",
            "vec(u8)",
            "vec(u8;2)",
            "vec(u8; 02)",
            "vec(u8; 2",
            "vec(point-ristretto255; 2)",
            "vec({}; 4294967296)",
            "vec(u8; 4294967295)",
            "enum",
            "enum()",
            "enum(A",
            "enum(A,)",
            "enum(A,B)",
            "enum(: u8)",
            "enum(A: )",
            "enum(A: ())",
            "enum(A: (u8))",
            "enum(A: (u8, u8)",
            "enum(A: u8, bool-u8)",
            "enum(2)",
            "{2: u8}",
            "enum (A)",
            "Enum(A)",
        ] {
            assert_eq!(
                Encoding::parse(text, Some(Curve::Ristretto255)),
                None,
                "{text}"
            );
        }
        let deep = |levels: usize| format!("{}u8{}", "{a: ".repeat(levels), "}".repeat(levels));
        assert!(Encoding::parse(&deep(MAX_DEPTH), None).is_some());
        assert_eq!(Encoding::parse(&deep(MAX_DEPTH + 1), None), None);
        assert_eq!(Encoding::parse(&deep(1 << 20), None), None);
    }
    fn parsed(text: &str) -> Encoding {
        Encoding::parse(text, None).expect(text)
    }

    fn unpacked(encoding: &Encoding, wire: &[u8]) -> Option<Vec<u8>> {
        let mut buffer = Vec::new();
        encoding.unpack(wire, &mut buffer).map(|()| buffer)
    }

    #[test]
    fn a_variant_has_its_own_payload_on_the_wire_and_every_payload_in_a_buffer() {
        let nested =
            "{n: u8, d: [enum(Accepted: u16-be, Pair: (u8, bool-u8), Declined); 2], on: bool-u8}";
        let option = "enum(Some: enum(Some: u8, None), None)";
        let vector = "vec(enum(A: u8, B); 2)";
        let cases: [(&str, &[u8], &[u8]); 12] = [
            (vector, &[0, 0, 0, 0], &[0; 14]),
            (
                vector,
                &[0, 0, 0, 1, 0, 0, 0, 1],
                &[0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            ),
            (
                vector,
                &[0, 0, 0, 2, 0, 0, 0, 0, 7, 0, 0, 0, 1],
                &[0, 0, 0, 2, 0, 0, 0, 0, 7, 0, 0, 0, 1, 0],
            ),
            ("vec({}; 4294967295)", &[0xff; 4], &[0xff; 4]),
            (
                "enum(A: u16-be, B)",
                &[0, 0, 0, 0, 1, 2],
                &[0, 0, 0, 0, 1, 2],
            ),
            ("enum(A: u16-be, B)", &[0, 0, 0, 1], &[0, 0, 0, 1, 0, 0]),
            ("enum(A, B, C)", &[0, 0, 0, 2], &[0, 0, 0, 2]),
            (
                option,
                &[0, 0, 0, 0, 0, 0, 0, 0, 7],
                &[0, 0, 0, 0, 0, 0, 0, 0, 7],
            ),
            (
                option,
                &[0, 0, 0, 0, 0, 0, 0, 1],
                &[0, 0, 0, 0, 0, 0, 0, 1, 0],
            ),
            (option, &[0, 0, 0, 1], &[0, 0, 0, 1, 0, 0, 0, 0, 0]),
            (
                nested,
                &[9, 0, 0, 0, 1, 5, 1, 0, 0, 0, 2, 1],
                &[9, 0, 0, 0, 1, 0, 0, 5, 1, 0, 0, 0, 2, 0, 0, 0, 0, 1],
            ),
            (
                nested,
                &[9, 0, 0, 0, 0, 1, 2, 0, 0, 0, 1, 3, 0, 0],
                &[9, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 0, 1, 0, 0, 3, 0, 0],
            ),
        ];
        for (text, wire, buffer) in cases {
            let encoding = parsed(text);
            assert_eq!(encoding.len(), buffer.len(), "{text}");
            assert!(encoding.wire_len().contains(&wire.len()), "{text}");
            assert_eq!(encoding.pack(buffer).as_deref(), Some(wire), "{text}");
            assert_eq!(unpacked(&encoding, wire).as_deref(), Some(buffer), "{text}");
            assert_eq!(encoding.defect(wire, &|_, _| true), None, "{text}");
            for len in 0..wire.len() {
                assert_eq!(unpacked(&encoding, &wire[..len]), None, "{text} {len}");
                assert!(
                    encoding.defect(&wire[..len], &|_, _| true).is_some(),
                    "{text} {len}"
                );
            }
            assert_eq!(unpacked(&encoding, &[wire, &[0]].concat()), None, "{text}");
        }
        assert_eq!(parsed(nested).wire_len(), 10..=14);
        assert_eq!(parsed(option).wire_len(), 4..=9);
        assert_eq!(parsed(vector).wire_len(), 4..=14);
        assert_eq!(parsed("vec(u8; 1)").pack(&[0, 0, 0, 2, 0]), None);
        assert_eq!(unpacked(&parsed("vec(u8; 1)"), &[0, 0, 0, 2, 0, 0]), None);
        assert_eq!(parsed("enum(A: u8)").pack(&[0, 0, 0, 1, 0]), None);
        assert_eq!(parsed("enum(A: u8)").pack(&[0, 0, 0, 0]), None);
    }

    #[test]
    fn every_short_delivery_is_unpacked_unless_it_is_malformed() {
        let encoding = parsed("[enum(A: bool-u8, B, C: (field-0x3-be, enum(D, E: u8))); 2]");
        let mut accepted = 0;
        let mut wires = vec![Vec::new()];
        while let Some(wire) = wires.pop() {
            let defect = encoding
                .defect(&wire, &|_, _| true)
                .map(|(_, defect)| defect);
            let buffer = unpacked(&encoding, &wire);
            match (&defect, &buffer) {
                (None, Some(buffer)) => {
                    accepted += 1;
                    assert_eq!(encoding.pack(buffer), Some(wire.clone()));
                }
                (Some(Defect::Bool(_) | Defect::Field { .. }), _) => {}
                (Some(Defect::Length { .. } | Defect::Variant { .. }), None) => {}
                _ => panic!("{wire:?}: {defect:?} {buffer:?}"),
            }
            if matches!(defect, Some(Defect::Length { expected, found }) if expected > found) {
                let indices = [
                    [0, 0, 0, 0],
                    [0, 0, 0, 1],
                    [0, 0, 0, 2],
                    [0, 0, 0, 3],
                    [1, 0, 0, 0],
                ];
                wires.extend(indices.map(|index| [wire.as_slice(), &index].concat()));
                wires.extend((0..4).map(|byte| [wire.as_slice(), &[byte]].concat()));
            }
        }
        assert!(accepted > 0);
    }

    #[test]
    fn a_defect_names_the_first_malformed_component() {
        let text = "{d: [enum(Accepted: (u16-be, bool-u8), Declined); 2], on: bool-u8}";
        let encoding = parsed(text);
        let length = |expected, found| Defect::Length { expected, found };
        let unknown = |index| Defect::Variant { index, variants: 2 };
        let cases: [(&[u8], &str, Defect); 10] = [
            (&[], ".d[0]", length(4, 0)),
            (&[0, 0, 0], ".d[0]", length(4, 3)),
            (&[0, 0, 0, 2, 9, 9], ".d[0]", unknown(2)),
            (&[255; 4], ".d[0]", unknown(u32::MAX)),
            (&[0, 0, 0, 0, 1], ".d[0].Accepted.0", length(2, 1)),
            (&[0, 0, 0, 0, 1, 2], ".d[0].Accepted.1", length(1, 0)),
            (&[0, 0, 0, 0, 1, 2, 3], ".d[0].Accepted.1", Defect::Bool(3)),
            (&[0, 0, 0, 1, 1, 0, 0, 0, 1], ".d[1]", unknown(1 << 24)),
            (&[0, 0, 0, 1, 0, 0, 0, 1], ".on", length(1, 0)),
            (&[0, 0, 0, 1, 0, 0, 0, 1, 1, 0], "", length(9, 10)),
        ];
        for (wire, path, defect) in cases {
            assert_eq!(
                encoding.defect(wire, &|_, _| true),
                Some((path.into(), defect)),
                "{wire:?}"
            );
        }
    }
}
