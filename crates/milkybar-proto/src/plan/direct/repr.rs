use std::borrow::Cow;

use milkybar_core::ast::bytes_width;
use milkybar_lang::ast::{BinOp, Expr, Place, Stmt, TypeArg};
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{ByteOrder, FieldFn, Variant};
use milkybar_lang::preview::{Curve, DECODED, ENCODED, Element, FIELD_DRAW_EXCESS, counter, group};
use milkybar_lang::wide::WideInt;
use milkybar_lang::{Bits, CONTENT, IntType, Label, REINTERPRET, STD_BYTES, VALUE, ast, ir};

use super::{At, sized};
use crate::encoding::{Codec, Encoding, MAX_DEPTH, MAX_LEN, MAX_PARTS};
use crate::{Backend, DRAW_LEN, Ty};

const RAW: &str = "raw";
const KEPT: &str = "kept";
const WORD_LEN: usize = 32;
const ELEMENT_VALUE: &str = "value";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Repr {
    Bool,
    Uint(Bits),
    Int(Bits),
    Wide(WideInt),
    Field {
        name: String,
        modulus: Integer,
        order: ByteOrder,
    },
    Element {
        name: String,
        element: Element,
    },
    Scalar(Curve),
    Point(Curve),
    Counter,
    /// A `Bytes<N>` of this width.
    Bytes(usize),
    /// A type of a declared primitive, such as `S.Sk`, with its width.
    Declared {
        name: String,
        len: usize,
    },
    Array(Box<Self>, usize),
    /// A structure, an `enum` if it has variants or a `Vec`, with the fields of `ir::StructDef`.
    Struct {
        name: String,
        distinct: bool,
        is_vector: bool,
        /// The length on the wire of an opaque structure, whose module encodes it.
        codec: Option<usize>,
        variants: Vec<Variant>,
        fields: Vec<(String, Self)>,
    },
}

#[derive(Clone, Copy)]
enum Side {
    State,
    Wire,
}

#[derive(Clone, Copy)]
pub(super) enum Source<'a> {
    Message,
    State {
        array: &'a str,
        reason: Option<&'a str>,
    },
    Draw {
        reason: Option<&'a str>,
    },
}

impl Source<'_> {
    fn side(self) -> Side {
        match self {
            Self::Message => Side::Wire,
            Self::State { .. } | Self::Draw { .. } => Side::State,
        }
    }

    fn byte(self, at: At, index: Expr) -> Expr {
        let array = match self {
            Self::Message => "msgs",
            Self::State { array, .. } => array,
            Self::Draw { .. } => "rand",
        };
        at.index(array, index)
    }

    fn scratch(self) -> &'static str {
        match self {
            Self::State { reason: None, .. } | Self::Draw { reason: None } => KEPT,
            Self::Message | Self::State { .. } | Self::Draw { .. } => RAW,
        }
    }

    fn release(self, at: At, value: Expr) -> Expr {
        match self {
            Self::State {
                reason: Some(reason),
                ..
            }
            | Self::Draw {
                reason: Some(reason),
            } => at.declassify(value, reason),
            Self::Message | Self::State { reason: None, .. } | Self::Draw { reason: None } => value,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Target<'a> {
    State(&'a [&'a str]),
    Wire {
        path: &'a [&'a str],
        reason: Option<&'a str>,
    },
}

impl Target<'_> {
    fn side(self) -> Side {
        match self {
            Self::State(_) => Side::State,
            Self::Wire { .. } => Side::Wire,
        }
    }

    fn element(self, at: At, index: Expr) -> Place {
        let (Self::State(path) | Self::Wire { path, .. }) = self;
        at.element(path, index)
    }

    fn scratch(self) -> &'static str {
        match self {
            Self::State(_) => KEPT,
            Self::Wire { .. } => RAW,
        }
    }

    fn release(self, at: At, value: Expr) -> Expr {
        match self {
            Self::Wire {
                reason: Some(reason),
                ..
            } => at.declassify(value, reason),
            Self::State(_) | Self::Wire { reason: None, .. } => value,
        }
    }

    fn released(self) -> Self {
        match self {
            Self::State(_) => self,
            Self::Wire { path, .. } => Self::Wire { path, reason: None },
        }
    }
}

/// The byte `start`, plus an index times a stride for each loop around it.
#[derive(Clone)]
pub(super) struct Offset {
    start: usize,
    loops: Vec<(String, usize)>,
}

impl From<usize> for Offset {
    fn from(start: usize) -> Self {
        Self {
            start,
            loops: Vec::new(),
        }
    }
}

impl Offset {
    pub(super) fn at(variable: &str) -> Self {
        Self {
            start: 0,
            loops: vec![(variable.to_string(), 1)],
        }
    }

    pub(super) fn after(&self, len: usize) -> Self {
        Self {
            start: self.start + len,
            loops: self.loops.clone(),
        }
    }

    fn each(&self, stride: usize) -> (String, Self) {
        let mut inner = self.clone();
        let index = format!("i{}", self.loops.len());
        inner.loops.push((index.clone(), stride));
        (index, inner)
    }

    fn expr(&self, at: At) -> Expr {
        let start = at.int(self.start, Bits::B64);
        self.loops.iter().fold(start, |sum, (index, stride)| {
            let index = at.path(&[index]);
            let step = if *stride == 1 {
                index
            } else {
                at.binary(BinOp::Mul, index, at.int(*stride, Bits::B64))
            };
            at.binary(BinOp::Add, sum, step)
        })
    }
}

impl From<IntType> for Repr {
    fn from(int: IntType) -> Self {
        if int.signed {
            Self::Int(int.bits)
        } else {
            Self::Uint(int.bits)
        }
    }
}

impl Repr {
    const WORD: Self = Self::Uint(Bits::B256);
    const COUNT: Self = Self::Uint(Bits::B64);

    /// The layout of `ty` in a protocol whose `group` lines name `curve`.
    pub(crate) fn of(
        ty: &ir::Type,
        program: &ir::Program,
        curve: Option<Curve>,
    ) -> Result<Self, String> {
        let mut parts = MAX_PARTS;
        Self::build(ty, (program, curve), &mut parts, MAX_DEPTH)
    }

    fn build(
        ty: &ir::Type,
        (program, curve): (&ir::Program, Option<Curve>),
        parts: &mut usize,
        depth: usize,
    ) -> Result<Self, String> {
        let grouped = |name| group::split_item(name).filter(|(of, _)| Some(*of) == curve);
        let inside = |ty: &ir::Type, parts: &mut usize| {
            let depth = depth.checked_sub(1).ok_or_else(|| {
                format!("nests more than {MAX_DEPTH} levels, the most a value can have")
            })?;
            Self::build(ty, (program, curve), parts, depth)
        };
        *parts = (parts.checked_sub(1))
            .ok_or_else(|| format!("has more than {MAX_PARTS} parts, the most a value can have"))?;
        let repr = match ty {
            ir::Type::Bool => Self::Bool,
            ir::Type::U(bits) => Self::Uint(*bits),
            ir::Type::I(bits) => Self::Int(*bits),
            ir::Type::Wide(int) => Self::Wide(*int),
            ir::Type::Field(id) => {
                let def = program.fields.get(*id).ok_or("is not declared")?;
                if let Some((curve, "Scalar")) = grouped(&def.name) {
                    return Ok(Self::Scalar(curve));
                }
                Self::Field {
                    name: def.name.clone(),
                    modulus: def.modulus(),
                    order: def.encoding,
                }
            }
            ir::Type::Array(elem, len) => {
                let len = usize::try_from(*len).map_err(|_| too_long())?;
                let elem = inside(elem, parts)?;
                if matches!(elem, Self::Scalar(_) | Self::Point(_)) {
                    return Err(
                        "holds values of a group, which only a binding of its own can".into(),
                    );
                }
                Self::Array(Box::new(elem), len)
            }
            ir::Type::Struct(id) => {
                let def = program.structs.get(*id).ok_or("is not declared")?;
                if def.is_checked() {
                    return Err("has no message layout".into());
                }
                if let Some((curve, "Point")) = grouped(&def.name) {
                    return Ok(Self::Point(curve));
                }
                if def.name == counter::TYPE {
                    return Ok(Self::Counter);
                }
                if let Some(width) = def.fixed_bytes() {
                    let len = usize::try_from(*width).map_err(|_| too_long())?;
                    return Ok(if def.declared().is_some() {
                        let name = def.name.clone();
                        Self::Declared { name, len }
                    } else {
                        Self::Bytes(len)
                    });
                }
                if let Some(element) = Element::of_type(&def.name) {
                    let name = def.name.clone();
                    return Ok(Self::Element { name, element });
                }
                let fields = (def.fields.iter())
                    .map(|(name, ty)| match inside(ty, parts)? {
                        Self::Point(_) => Err(
                            "holds a point of a group, which only a binding of its own can".into(),
                        ),
                        field => Ok((name.clone(), field)),
                    })
                    .collect::<Result<_, String>>()?;
                if let Some((_, &capacity)) = def.vector()
                    && u32::try_from(capacity).is_err()
                {
                    return Err(format!(
                        "has a capacity over {}, the most a message can count",
                        u32::MAX
                    ));
                }
                let codec = (program.encodings.get(id))
                    .map(|&len| usize::try_from(len).map_err(|_| too_long()))
                    .transpose()?;
                Self::Struct {
                    codec,
                    is_vector: def.vector().is_some(),
                    name: def.name.clone(),
                    distinct: def.distinct,
                    variants: def.variants.clone(),
                    fields,
                }
            }
            _ => return Err("has no message layout".into()),
        };
        let lengths = [Side::State, Side::Wire].map(|side| repr.checked_len(side));
        if lengths.contains(&None) {
            return Err(too_long());
        }
        Ok(repr)
    }

    fn checked_len(&self, side: Side) -> Option<usize> {
        let len = match self {
            Self::Bool => 1,
            Self::Uint(bits) | Self::Int(bits) => bits.width() as usize / 8,
            Self::Wide(int) => WORD_LEN * int.words() as usize,
            Self::Field { modulus, .. } => modulus.bit_len().div_ceil(8) as usize,
            Self::Element { element, .. } => element.encoded_len(),
            Self::Scalar(curve) | Self::Point(curve) => {
                let backend = Backend::of_curve(Some(*curve));
                match side {
                    Side::State => backend.state_len(self.storage()),
                    Side::Wire => backend.wire_len(self.storage()),
                }
            }
            Self::Counter => Self::COUNT.checked_len(side)?,
            Self::Bytes(len) | Self::Declared { len, .. } => *len,
            Self::Array(elem, len) => elem.checked_len(side)?.checked_mul(*len)?,
            Self::Struct {
                codec: Some(len), ..
            } if matches!(side, Side::Wire) => *len,
            Self::Struct { fields, .. } => (fields.iter())
                .try_fold(0usize, |sum, (_, field)| {
                    sum.checked_add(field.checked_len(side)?)
                })?,
        };
        (len <= MAX_LEN).then_some(len)
    }

    fn len_on(&self, side: Side) -> usize {
        self.checked_len(side).expect("bounded when built")
    }

    fn len(&self) -> usize {
        self.len_on(Side::State)
    }

    fn vector(&self) -> Option<(&Self, usize)> {
        match self {
            Self::Struct {
                is_vector: true,
                fields,
                ..
            } => match &fields[1].1 {
                Self::Array(elem, capacity) => Some((elem, *capacity)),
                _ => None,
            },
            _ => None,
        }
    }

    /// Whether a part has an encoding of its module, which need not read zeros as a value.
    pub(super) fn holds_codec(&self) -> bool {
        match self {
            Self::Array(elem, _) => elem.holds_codec(),
            Self::Struct { codec, fields, .. } => {
                codec.is_some() || fields.iter().any(|(_, field)| field.holds_codec())
            }
            _ => false,
        }
    }

    /// The variant whose payload `field` belongs to, if its zeros may be no value on the wire.
    fn conditional_variant(&self, field: usize) -> Option<usize> {
        match self {
            Self::Struct {
                variants, fields, ..
            } if fields[field].1.holds_codec() => {
                variants.iter().position(|v| v.fields.contains(&field))
            }
            _ => None,
        }
    }

    pub(crate) fn element(&self) -> Option<&Self> {
        match self {
            Self::Array(elem, _) => Some(elem),
            _ => self.vector().map(|(elem, _)| elem),
        }
    }

    pub(super) fn underlying(&self) -> &Self {
        match self {
            Self::Struct {
                distinct: true,
                fields,
                ..
            } => fields[0].1.underlying(),
            _ => self,
        }
    }

    pub(super) fn declares_secret(&self, program: &ir::Program) -> bool {
        match self {
            Self::Array(elem, _) => elem.declares_secret(program),
            Self::Struct { name, fields, .. } => {
                (program.structs.iter())
                    .any(|def| def.name == *name && def.labels.contains(&Some(Label::Secret)))
                    || (fields.iter()).any(|(_, field)| field.declares_secret(program))
            }
            _ => false,
        }
    }

    /// The bytes a draw of this type takes from the random stream, or none if it cannot be drawn.
    pub fn draw_len(&self) -> Option<usize> {
        match self.underlying() {
            Self::Array(elem, 1..=DRAW_LEN) if **elem == Self::Uint(Bits::B8) => Some(self.len()),
            Self::Bytes(len) | Self::Declared { len, .. } => {
                Some(*len).filter(|&len| len <= DRAW_LEN)
            }
            Self::Bool | Self::Uint(_) | Self::Int(_) => Some(self.len()),
            Self::Wide(_) => Some(self.len()).filter(|&len| len <= DRAW_LEN),
            Self::Field { .. } => Some(self.len() + FIELD_DRAW_EXCESS),
            Self::Scalar(curve) => Some(curve.scalar_draw_len()),
            Self::Point(_)
            | Self::Counter
            | Self::Element { .. }
            | Self::Array(..)
            | Self::Struct { .. } => None,
        }
    }

    fn integer(name: &str) -> Option<Self> {
        IntType::from_name(name)
            .map(Self::from)
            .or_else(|| WideInt::from_name(name).map(Self::Wide))
    }

    /// The bytes a draw takes from the random stream, from the type a manifest gives it. The
    /// manifest gives a draw of a field its encoding and length too.
    pub fn recorded_draw(
        name: &str,
        field: Option<(&str, usize)>,
        curve: Option<Curve>,
    ) -> Option<usize> {
        if let Some((encoding, len)) = field {
            let value = Encoding::parse(encoding, curve)
                .filter(|encoding| matches!(encoding, Encoding::Field { .. }))?;
            return Some(value.len() + FIELD_DRAW_EXCESS).filter(|&drawn| drawn == len);
        }
        let bytes = (name.strip_prefix("[u8; ")).and_then(|rest| rest.strip_suffix(']'));
        if let Some(width) = bytes_width(name) {
            let repr = Self::Bytes(width as usize);
            return (repr.name() == name).then(|| repr.draw_len())?;
        }
        let repr = match (name, Self::integer(name), bytes) {
            ("Bool", ..) => Self::Bool,
            ("Scalar", ..) => Self::Scalar(curve?),
            (_, Some(int), _) => int,
            (_, _, Some(len)) => Self::Array(Box::new(Self::Uint(Bits::B8)), len.parse().ok()?),
            _ => return None,
        };
        (repr.name() == name).then(|| repr.draw_len())?
    }

    pub fn storage(&self) -> Ty {
        match self {
            Self::Bool => Ty::Bool,
            Self::Scalar(_) => Ty::Scalar,
            Self::Point(_) => Ty::Point,
            Self::Counter => Ty::Counter,
            _ => Ty::Bytes(self.len()),
        }
    }

    /// As `storage`, for the bytes in a message, which differ if a module encodes a part.
    pub(super) fn sent(&self) -> Ty {
        match self {
            Self::Counter => Ty::Counter,
            _ => self.encoding().storage(),
        }
    }

    pub fn name(&self) -> Cow<'_, str> {
        match self {
            Self::Bool
            | Self::Scalar(_)
            | Self::Point(_)
            | Self::Counter
            | Self::Bytes(_)
            | Self::Declared { .. } => self.storage().name(),
            _ => self.source_name(),
        }
    }

    pub(super) fn source_name(&self) -> Cow<'_, str> {
        match self {
            Self::Bool => "bool".into(),
            Self::Scalar(_) | Self::Point(_) | Self::Counter => self.storage().name(),
            Self::Bytes(len) => format!("Bytes<{len}>").into(),
            Self::Uint(bits) => bits.name().into(),
            Self::Int(bits) => IntType::signed(*bits).name().into(),
            Self::Wide(int) => int.to_string().into(),
            Self::Array(elem, len) => format!("[{}; {len}]", elem.source_name()).into(),
            Self::Field { name, .. }
            | Self::Element { name, .. }
            | Self::Declared { name, .. }
            | Self::Struct { name, .. } => name.into(),
        }
    }

    pub fn encoding(&self) -> Encoding {
        if let Some((elem, capacity)) = self.vector() {
            return Encoding::Vector(Box::new(elem.encoding()), capacity);
        }
        match self {
            Self::Bool => Encoding::Bool,
            Self::Scalar(curve) => Encoding::Scalar(*curve),
            Self::Point(curve) => Encoding::Point(*curve),
            Self::Counter => Self::COUNT.encoding(),
            Self::Bytes(len) | Self::Declared { len, .. } => Encoding::Bytes(*len),
            Self::Uint(bits) => Encoding::Int(IntType::unsigned(*bits)),
            Self::Int(bits) => Encoding::Int(IntType::signed(*bits)),
            Self::Wide(int) => Encoding::Wide(*int),
            Self::Field { modulus, order, .. } => Encoding::Field {
                modulus: modulus.clone(),
                order: *order,
            },
            Self::Element { element, .. } => Encoding::Element(element.clone()),
            Self::Array(elem, len) => Encoding::Array(Box::new(elem.encoding()), *len),
            Self::Struct {
                variants, fields, ..
            } if !variants.is_empty() => {
                let payload = |variant: &Variant| {
                    let fields = &fields[variant.fields.clone()];
                    fields.iter().map(|(_, field)| field.encoding()).collect()
                };
                Encoding::Enum(
                    (variants.iter())
                        .map(|variant| (variant.name.clone(), payload(variant)))
                        .collect(),
                )
            }
            Self::Struct {
                codec: Some(len),
                name,
                ..
            } => Encoding::Codec(Codec::of_type(name, *len)),
            Self::Struct { fields, .. } => Encoding::Struct(
                (fields.iter())
                    .map(|(name, field)| (name.clone(), field.encoding()))
                    .collect(),
            ),
        }
    }

    pub(super) fn ty(&self) -> ast::Type {
        match self {
            Self::Bool => ast::Type::Bool,
            Self::Uint(bits) => ast::Type::U(*bits),
            Self::Int(bits) => ast::Type::I(*bits),
            Self::Wide(int) => sized(*int),
            Self::Array(elem, len) => ast::Type::Array(Box::new(elem.ty()), (*len as u64).into()),
            Self::Field { name, .. } | Self::Element { name, .. } | Self::Struct { name, .. } => {
                ast::Type::Named(name.as_str().into())
            }
            Self::Scalar(curve) | Self::Point(curve) => {
                ast::Type::Named(curve.item(&self.name()).into())
            }
            Self::Counter => ast::Type::Named(counter::TYPE.into()),
            Self::Bytes(len) => ast::Type::Named(typed_name(*len).into()),
            Self::Declared { name, .. } => ast::Type::Named(name.as_str().into()),
        }
    }

    pub(super) fn zero(&self, at: At) -> Expr {
        match self {
            Self::Bool => Expr::Bool {
                value: false,
                span: at.0,
            },
            Self::Uint(bits) => at.int(0, *bits),
            Self::Int(bits) => Expr::Int {
                value: Integer::ZERO,
                ty: Some(IntType::signed(*bits)),
                span: at.0,
            },
            Self::Point(curve) => Expr::Local {
                name: curve.item("IDENTITY"),
                span: at.0,
            },
            Self::Field { .. } | Self::Scalar(_) | Self::Wide(_) => literal(at, Integer::ZERO),
            Self::Element { name, .. } => element_of(at, name, literal(at, Integer::ZERO)),
            Self::Counter => Expr::StructLit {
                name: counter::TYPE.into(),
                fields: vec![(VALUE.into(), Self::COUNT.zero(at))],
                span: at.0,
            },
            Self::Bytes(len) | Self::Declared { len, .. } => Expr::StructLit {
                name: match self {
                    Self::Declared { name, .. } => name.clone(),
                    _ => typed_name(*len),
                },
                fields: vec![(CONTENT.to_string(), at.zeros(*len))],
                span: at.0,
            },
            Self::Array(elem, len) => Expr::ArrayRepeat {
                element: Box::new(elem.zero(at)),
                count: (*len as u64).into(),
                span: at.0,
            },
            Self::Struct { name, fields, .. } => Expr::StructLit {
                name: name.clone(),
                fields: (fields.iter())
                    .map(|(name, field)| (name.clone(), field.zero(at)))
                    .collect(),
                span: at.0,
            },
        }
    }

    pub(super) fn decode(
        &self,
        at: At,
        from: Source,
        offset: &Offset,
        to: Place,
        stmts: &mut Vec<Stmt>,
    ) {
        match self {
            Self::Bool => {
                let mut byte = from.byte(at, offset.expr(at));
                match from {
                    Source::Message => stmts.push(Stmt::Assert {
                        cond: at.binary(BinOp::Le, byte.clone(), at.int(1, Bits::B8)),
                        span: at.0,
                    }),
                    Source::Draw { .. } => {
                        byte = at.binary(BinOp::BitAnd, byte, at.int(1, Bits::B8));
                    }
                    Source::State { .. } => {}
                }
                let value = at.binary(BinOp::Eq, byte, at.int(1, Bits::B8));
                stmts.push(at.set(to, from.release(at, value)));
            }
            Self::Uint(Bits::B8) => {
                let byte = from.byte(at, offset.expr(at));
                stmts.push(at.set(to, from.release(at, byte)));
            }
            Self::Uint(bits) => {
                let (i, offset) = offset.each(1);
                let byte = from.release(at, from.byte(at, offset.expr(at)));
                let high = at.binary(BinOp::Shl, value_of(&to), at.int(8, Bits::B64));
                let value = at.binary(BinOp::BitOr, high, at.cast(byte, IntType::unsigned(*bits)));
                stmts.push(at.each(&i, self.len(), vec![at.set(to, value)]));
            }
            Self::Int(bits) => {
                let (raw, name) = (Self::Uint(*bits), from.scratch());
                let mut body = vec![at.declare(name, raw.zero(at))];
                raw.decode(at, from, offset, at.place(&[name]), &mut body);
                body.push(at.set(to, at.call(REINTERPRET.into(), at.path(&[name]))));
                stmts.push(at.block(body));
            }
            Self::Wide(int) => {
                let raw = from.scratch();
                let (w, offset) = offset.each(WORD_LEN);
                let word = at.element(&[raw], word_index(at, *int, &w));
                let mut words = Vec::new();
                Self::WORD.decode(at, from, &offset, word, &mut words);
                let zeros = Self::Array(Box::new(Self::WORD), int.words() as usize).zero(at);
                stmts.push(at.block(vec![
                    at.declare(raw, zeros),
                    at.each(&w, int.words() as usize, words),
                    at.set(to, at.call(REINTERPRET.into(), at.path(&[raw]))),
                ]));
            }
            Self::Field { name, order, .. } if matches!(from, Source::Draw { .. }) => {
                stmts.push(self.reduce(at, from, offset, name, *order, to));
            }
            Self::Field { name, order, .. } => {
                let read = |bytes| at.call(format!("{name}::{}", from_bytes(*order).name()), bytes);
                stmts.push(decode_buffer(at, from, offset, to, self.len(), read, true));
            }
            Self::Element { name, element } => {
                let words = self.len().div_ceil(WORD_LEN);
                let raw = from.scratch();
                let result = format!("{raw}_value");
                let (i, offset) = offset.each(1);
                let (word, shift) = word_and_shift(at, self.len(), &i);
                let byte = from.release(at, from.byte(at, offset.expr(at)));
                let byte = at.cast(byte, IntType::unsigned(Bits::B256));
                let byte = at.binary(BinOp::Shl, byte, shift);
                let sum = at.binary(BinOp::BitOr, at.index(raw, word.clone()), byte);
                let zeros = Self::Array(Box::new(Self::WORD), words).zero(at);
                let whole = if words == 1 {
                    at.index(raw, at.int(0, Bits::B64))
                } else {
                    at.call(REINTERPRET.into(), at.path(&[raw]))
                };
                let set = at.set(at.element(&[raw], word), sum);
                let mut body = vec![
                    at.declare(raw, zeros),
                    at.each(&i, self.len(), vec![set]),
                    at.declare(&result, element_of(at, name, whole)),
                ];
                if matches!(from, Source::Message) {
                    let largest = literal(at, element.largest_value());
                    body.push(Stmt::Assert {
                        cond: at.binary(BinOp::Le, at.path(&[&result, ELEMENT_VALUE]), largest),
                        span: at.0,
                    });
                }
                body.push(at.set(to, at.path(&[&result])));
                stmts.push(at.block(body));
            }
            Self::Scalar(curve) => {
                let (len, read, fallible) = match from {
                    Source::Draw { .. } => (DRAW_LEN, "draw", false),
                    Source::State { .. } => (self.len(), "load_scalar", false),
                    Source::Message => (self.len(), "decode_scalar", true),
                };
                let read = |bytes| at.call(curve.item(read), bytes);
                stmts.push(decode_buffer(at, from, offset, to, len, read, fallible));
            }
            Self::Point(curve) => {
                let (len, read, fallible) = match from {
                    Source::State { .. } => (self.len(), "load", false),
                    Source::Message | Source::Draw { .. } => {
                        (self.len_on(Side::Wire), "decode", true)
                    }
                };
                let read = |bytes| at.call(curve.item(read), bytes);
                stmts.push(decode_buffer(at, from, offset, to, len, read, fallible));
            }
            Self::Counter => {
                let value = Place::Field {
                    base: Box::new(to),
                    field: VALUE.into(),
                    span: at.0,
                };
                Self::COUNT.decode(at, from, offset, value, stmts);
            }
            Self::Bytes(len) | Self::Declared { len, .. } => {
                let content = Place::Field {
                    base: Box::new(to),
                    field: CONTENT.to_string(),
                    span: at.0,
                };
                byte_array(*len).decode(at, from, offset, content, stmts);
            }
            Self::Array(elem, len) if self.len() > 0 => {
                stmts.push(elem.decode_each(at, from, offset, to, *len, None));
            }
            Self::Array(..) => {}
            Self::Struct {
                codec: Some(len), ..
            } if matches!(from, Source::Message) => {
                let read = |bytes| self.convert(at, DECODED, vec![bytes, self.zero(at)]);
                stmts.push(decode_buffer(at, from, offset, to, *len, read, true));
            }
            Self::Struct {
                variants,
                fields,
                is_vector,
                ..
            } => {
                let part = |name: &String| Place::Field {
                    base: Box::new(to.clone()),
                    field: name.clone(),
                    span: at.0,
                };
                let highest = match &fields[..] {
                    _ if !matches!(from, Source::Message) => None,
                    [_, (_, Self::Array(_, capacity))] if *is_vector => Some(*capacity),
                    _ => variants.len().checked_sub(1),
                };
                let mut start = 0;
                for (at_field, (name, field)) in fields.iter().enumerate() {
                    let offset = offset.after(start);
                    start += field.len_on(from.side());
                    let Some(highest) = highest.filter(|_| at_field == 0) else {
                        let tag = || value_of(&part(&fields[0].0));
                        match (from, field, self.conditional_variant(at_field)) {
                            (Source::Message, Self::Array(elem, len), _)
                                if *is_vector && elem.holds_codec() =>
                            {
                                let to = part(name);
                                stmts.push(elem.decode_each(
                                    at,
                                    from,
                                    &offset,
                                    to,
                                    *len,
                                    Some(tag()),
                                ));
                            }
                            (Source::Message, _, Some(variant)) => {
                                let mut body = Vec::new();
                                field.decode(at, from, &offset, part(name), &mut body);
                                stmts.push(at.when_variant(tag(), variant, body));
                            }
                            _ => field.decode(at, from, &offset, part(name), stmts),
                        }
                        continue;
                    };
                    let mut body = vec![at.declare(RAW, field.zero(at))];
                    field.decode(at, from, &offset, at.place(&[RAW]), &mut body);
                    body.push(Stmt::Assert {
                        cond: at.binary(BinOp::Le, at.path(&[RAW]), at.int(highest, Bits::B32)),
                        span: at.0,
                    });
                    body.push(at.set(part(name), at.path(&[RAW])));
                    stmts.push(at.block(body));
                }
            }
        }
    }

    fn reduce(
        &self,
        at: At,
        from: Source,
        offset: &Offset,
        name: &str,
        order: ByteOrder,
        to: Place,
    ) -> Stmt {
        let size = self.len();
        let len = size + FIELD_DRAW_EXCESS;
        let (i, offset) = offset.each(1);
        let byte = from.release(at, from.byte(at, offset.expr(at)));
        let raw = from.scratch();
        let i_th = at.path(&[&i]);
        let count = |n| at.int(n, Bits::B64);
        let (zero, step, reduce) = if len <= WORD_LEN {
            let above = match order {
                ByteOrder::Big => at.binary(BinOp::Sub, count(len - 1), i_th),
                ByteOrder::Little => i_th,
            };
            let shift = at.binary(BinOp::Mul, count(8), above);
            let byte = at.cast(byte, IntType::unsigned(Bits::B256));
            let shifted = at.binary(BinOp::Shl, byte, shift);
            let sum = at.binary(BinOp::BitOr, at.path(&[raw]), shifted);
            let step = at.set(at.place(&[raw]), sum);
            (Self::WORD.zero(at), step, FieldFn::Reduce)
        } else {
            let (index, reduce) = match order {
                ByteOrder::Big => {
                    let zeros = count(2 * size - len);
                    (at.binary(BinOp::Add, zeros, i_th), FieldFn::ReduceBeBytes)
                }
                ByteOrder::Little => (i_th, FieldFn::ReduceLeBytes),
            };
            let step = at.set(at.element(&[raw], index), byte);
            (at.zeros(2 * size), step, reduce)
        };
        let reduced = at.call(format!("{name}::{}", reduce.name()), at.path(&[raw]));
        at.block(vec![
            at.declare(raw, zero),
            at.each(&i, len, vec![step]),
            at.set(to, reduced),
        ])
    }

    pub(super) fn encode(
        &self,
        at: At,
        value: Expr,
        to: Target,
        offset: &Offset,
        stmts: &mut Vec<Stmt>,
    ) {
        let value = match self {
            Self::Array(..)
            | Self::Struct { .. }
            | Self::Element { .. }
            | Self::Counter
            | Self::Bytes(_)
            | Self::Declared { .. } => value,
            _ => to.release(at, value),
        };
        match self {
            Self::Bool => {
                let byte = at.cast(value, IntType::unsigned(Bits::B8));
                stmts.push(at.set(to.element(at, offset.expr(at)), byte));
            }
            Self::Uint(Bits::B8) => {
                stmts.push(at.set(to.element(at, offset.expr(at)), value));
            }
            Self::Uint(bits) => {
                let (i, offset) = offset.each(1);
                let last = at.int(self.len() - 1, Bits::B64);
                let after = at.binary(BinOp::Sub, last, at.path(&[&i]));
                let shift = at.binary(BinOp::Mul, at.int(8, Bits::B64), after);
                let high = at.binary(BinOp::Shr, value, shift);
                let byte = at.binary(BinOp::BitAnd, high, at.int(0xff, *bits));
                let set = at.set(
                    to.element(at, offset.expr(at)),
                    at.cast(byte, IntType::unsigned(Bits::B8)),
                );
                stmts.push(at.each(&i, self.len(), vec![set]));
            }
            Self::Int(bits) => {
                let name = to.scratch();
                let mut body = vec![at.declare(name, at.call(REINTERPRET.into(), value))];
                Self::Uint(*bits).encode(at, at.path(&[name]), to.released(), offset, &mut body);
                stmts.push(at.block(body));
            }
            Self::Wide(int) => {
                let raw = to.scratch();
                let (w, offset) = offset.each(WORD_LEN);
                let word = at.index(raw, word_index(at, *int, &w));
                let mut words = Vec::new();
                Self::WORD.encode(at, word, to.released(), &offset, &mut words);
                stmts.push(at.block(vec![
                    at.declare(raw, at.call(REINTERPRET.into(), value)),
                    at.each(&w, int.words() as usize, words),
                ]));
            }
            Self::Field { order, .. } => {
                let bytes = at.call(to_bytes(*order).name().into(), value);
                stmts.push(encode_buffer(at, bytes, self.len(), to, offset));
            }
            Self::Element { .. } => {
                let raw = to.scratch();
                let value = Expr::Field {
                    base: Box::new(value),
                    field: ELEMENT_VALUE.to_string(),
                    span: at.0,
                };
                let value = to.release(at, value);
                let words = if self.len() <= WORD_LEN {
                    Expr::ArrayLit {
                        elements: vec![value],
                        span: at.0,
                    }
                } else {
                    at.call(REINTERPRET.into(), value)
                };
                let (i, offset) = offset.each(1);
                let (word, shift) = word_and_shift(at, self.len(), &i);
                let byte = at.binary(BinOp::Shr, at.index(raw, word), shift);
                let byte = at.binary(BinOp::BitAnd, byte, at.int(0xff, Bits::B256));
                let byte = at.cast(byte, IntType::unsigned(Bits::B8));
                let set = at.set(to.element(at, offset.expr(at)), byte);
                stmts.push(at.block(vec![
                    at.declare(raw, words),
                    at.each(&i, self.len(), vec![set]),
                ]));
            }
            Self::Scalar(curve) => {
                let bytes = at.call(curve.item("store_scalar"), value);
                stmts.push(encode_buffer(at, bytes, self.len(), to, offset));
            }
            Self::Point(curve) => {
                let (len, encode) = match to {
                    Target::State(_) => (self.len(), "store"),
                    Target::Wire { .. } => {
                        if !Backend::of_curve(Some(*curve)).encodes_identity {
                            stmts.push(Stmt::Assert {
                                cond: at.call(curve.item("encodable"), value.clone()),
                                span: at.0,
                            });
                        }
                        (self.len_on(Side::Wire), "encode")
                    }
                };
                let bytes = at.call(curve.item(encode), value);
                stmts.push(encode_buffer(at, bytes, len, to, offset));
            }
            Self::Counter => {
                let count = Expr::Field {
                    base: Box::new(value),
                    field: VALUE.into(),
                    span: at.0,
                };
                Self::COUNT.encode(at, count, to, offset, stmts);
            }
            Self::Bytes(len) | Self::Declared { len, .. } => {
                let content = Expr::Field {
                    base: Box::new(value),
                    field: CONTENT.to_string(),
                    span: at.0,
                };
                byte_array(*len).encode(at, content, to, offset, stmts);
            }
            Self::Array(elem, len) if self.len() > 0 => {
                stmts.push(elem.encode_each(at, value, to, offset, *len, None));
            }
            Self::Array(..) => {}
            Self::Struct {
                codec: Some(len), ..
            } if matches!(to, Target::Wire { .. }) => {
                let value = to.release(at, value);
                let (i, offset) = offset.each(1);
                let byte = Expr::Index {
                    base: Box::new(at.path(&[RAW, "v"])),
                    index: Box::new(at.path(&[&i])),
                    span: at.0,
                };
                let set = at.set(to.element(at, offset.expr(at)), byte);
                stmts.push(at.block(vec![
                    at.declare(RAW, self.convert(at, ENCODED, vec![value])),
                    Stmt::Assert {
                        cond: at.path(&[RAW, "ok"]),
                        span: at.0,
                    },
                    at.each(&i, *len, vec![set]),
                ]));
            }
            Self::Struct {
                fields, is_vector, ..
            } => {
                let part = |name: &String| Expr::Field {
                    base: Box::new(value.clone()),
                    field: name.clone(),
                    span: at.0,
                };
                let mut start = 0;
                for (at_field, (name, field)) in fields.iter().enumerate() {
                    let offset = offset.after(start);
                    start += field.len_on(to.side());
                    let tag = || to.release(at, part(&fields[0].0));
                    match (to, field, self.conditional_variant(at_field)) {
                        (Target::Wire { .. }, Self::Array(elem, len), _)
                            if *is_vector && elem.holds_codec() =>
                        {
                            let count = Some(tag());
                            stmts.push(elem.encode_each(at, part(name), to, &offset, *len, count));
                        }
                        (Target::Wire { .. }, _, Some(variant)) => {
                            let mut body = Vec::new();
                            field.encode(at, part(name), to, &offset, &mut body);
                            stmts.push(at.when_variant(tag(), variant, body));
                        }
                        _ => field.encode(at, part(name), to, &offset, stmts),
                    }
                }
            }
        }
    }

    /// Decodes `len` elements, or those below `count`.
    fn decode_each(
        &self,
        at: At,
        from: Source,
        offset: &Offset,
        to: Place,
        len: usize,
        count: Option<Expr>,
    ) -> Stmt {
        let (i, offset) = offset.each(self.len_on(from.side()));
        let to = Place::Index {
            base: Box::new(to),
            index: at.path(&[&i]),
            span: at.0,
        };
        let mut body = Vec::new();
        self.decode(at, from, &offset, to, &mut body);
        at.each_below(&i, len, count, body)
    }

    /// Encodes `len` elements, or those below `count`.
    fn encode_each(
        &self,
        at: At,
        value: Expr,
        to: Target,
        offset: &Offset,
        len: usize,
        count: Option<Expr>,
    ) -> Stmt {
        let (i, offset) = offset.each(self.len_on(to.side()));
        let value = Expr::Index {
            base: Box::new(value),
            index: Box::new(at.path(&[&i])),
            span: at.0,
        };
        let mut body = Vec::new();
        self.encode(at, value, to, &offset, &mut body);
        at.each_below(&i, len, count, body)
    }

    /// Calls a library function on an opaque value of this type or its bytes.
    fn convert(&self, at: At, function: &str, args: Vec<Expr>) -> Expr {
        Expr::Call {
            name: function.to_string(),
            type_args: vec![TypeArg::Type(self.ty(), at.0)],
            args,
            span: at.0,
        }
    }
}

/// The name of `Bytes<N>` in a typed program, whatever types its modules declare.
fn typed_name(len: usize) -> String {
    format!("{STD_BYTES}<{len}>")
}

fn literal(at: At, value: Integer) -> Expr {
    Expr::Int {
        value,
        ty: None,
        span: at.0,
    }
}

fn element_of(at: At, name: &str, value: Expr) -> Expr {
    Expr::StructLit {
        name: name.to_string(),
        fields: vec![(ELEMENT_VALUE.to_string(), value)],
        span: at.0,
    }
}

fn word_and_shift(at: At, len: usize, i: &str) -> (Expr, Expr) {
    let count = |n| at.int(n, Bits::B64);
    let below = at.binary(BinOp::Sub, count(len - 1), at.path(&[i]));
    let word = at.binary(BinOp::Div, below.clone(), count(WORD_LEN));
    let byte = at.binary(BinOp::Rem, below, count(WORD_LEN));
    (word, at.binary(BinOp::Mul, count(8), byte))
}

fn byte_array(len: usize) -> Repr {
    Repr::Array(Box::new(Repr::Uint(Bits::B8)), len)
}

fn from_bytes(order: ByteOrder) -> FieldFn {
    match order {
        ByteOrder::Big => FieldFn::FromBeBytes,
        ByteOrder::Little => FieldFn::FromLeBytes,
    }
}

fn to_bytes(order: ByteOrder) -> FieldFn {
    match order {
        ByteOrder::Big => FieldFn::ToBeBytes,
        ByteOrder::Little => FieldFn::ToLeBytes,
    }
}

fn word_index(at: At, int: WideInt, w: &str) -> Expr {
    let last = at.int(int.words() as usize - 1, Bits::B64);
    at.binary(BinOp::Sub, last, at.path(&[w]))
}

fn decode_buffer(
    at: At,
    from: Source,
    offset: &Offset,
    to: Place,
    len: usize,
    read: impl FnOnce(Expr) -> Expr,
    fallible: bool,
) -> Stmt {
    let name = from.scratch();
    let result = format!("{name}_value");
    let (i, offset) = offset.each(1);
    let byte = from.release(at, from.byte(at, offset.expr(at)));
    let raw = at.element(&[name], at.path(&[&i]));
    let mut body = vec![
        at.declare(name, at.zeros(len)),
        at.each(&i, len, vec![at.set(raw, byte)]),
        at.declare(&result, read(at.path(&[name]))),
    ];
    if fallible && matches!(from, Source::Message) {
        body.push(Stmt::Assert {
            cond: at.path(&[&result, "ok"]),
            span: at.0,
        });
    }
    let value: &[&str] = if fallible {
        &[&result, "v"]
    } else {
        &[&result]
    };
    body.push(at.set(to, at.path(value)));
    at.block(body)
}

fn encode_buffer(at: At, bytes: Expr, len: usize, to: Target, offset: &Offset) -> Stmt {
    let name = to.scratch();
    let (i, offset) = offset.each(1);
    let byte = at.index(name, at.path(&[&i]));
    let set = at.set(to.element(at, offset.expr(at)), byte);
    at.block(vec![at.declare(name, bytes), at.each(&i, len, vec![set])])
}

fn too_long() -> String {
    format!("takes more than {MAX_LEN} bytes, the most a value can take")
}

fn value_of(place: &Place) -> Expr {
    match place {
        Place::Local { name, span } => Expr::Local {
            name: name.clone(),
            span: *span,
        },
        Place::Index { base, index, span } => Expr::Index {
            base: Box::new(value_of(base)),
            index: Box::new(index.clone()),
            span: *span,
        },
        Place::Field { base, field, span } => Expr::Field {
            base: Box::new(value_of(base)),
            field: field.clone(),
            span: *span,
        },
    }
}
