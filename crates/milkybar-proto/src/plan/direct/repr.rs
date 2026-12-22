use std::borrow::Cow;

use milkybar_lang::ast::{BinOp, Expr, Place, Stmt};
use milkybar_lang::integer::Integer;
use milkybar_lang::ir::{ByteOrder, FieldFn};
use milkybar_lang::wide::WideInt;
use milkybar_lang::{Bits, IntType, REINTERPRET, ast, ir};

use super::{At, sized};
use crate::{DRAW_LEN, Ty};

const MAX_LEN: usize = u32::MAX as usize;
const MAX_PARTS: usize = 1 << 12;
const FIELD_ENCODING: &str = "field-";
const WORD_LEN: usize = 32;
/// How many bytes a draw of a field value takes beyond those of the value (SPEC M22).
const EXCESS_LEN: usize = 16;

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
    Array(Box<Self>, usize),
    Struct {
        name: String,
        distinct: bool,
        fields: Vec<(String, Self)>,
    },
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
    fn byte(self, at: At, index: Expr) -> Expr {
        let array = match self {
            Self::Message => "msgs",
            Self::State { array, .. } => array,
            Self::Draw { .. } => "rand",
        };
        at.index(array, index)
    }

    fn is_secret(self) -> bool {
        matches!(
            self,
            Self::State { reason: None, .. } | Self::Draw { reason: None }
        )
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

/// The locals that hold the bytes of a value and what they decode to. A secret has its own, because
/// the secrecy check gives every local of one name the same label.
pub(super) struct Buffers {
    raw: &'static str,
    read: &'static str,
}

impl Buffers {
    pub(super) fn of(secret: bool) -> Self {
        let (raw, read) = if secret {
            ("secret_raw", "secret_read")
        } else {
            ("raw", "read")
        };
        Self { raw, read }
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
    fn after(&self, len: usize) -> Self {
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

    pub(crate) fn of(ty: &ir::Type, program: &ir::Program) -> Result<Self, String> {
        let mut parts = MAX_PARTS;
        Self::build(ty, program, &mut parts)
    }

    fn build(ty: &ir::Type, program: &ir::Program, parts: &mut usize) -> Result<Self, String> {
        *parts = (parts.checked_sub(1))
            .ok_or_else(|| format!("has more than {MAX_PARTS} parts, the most a value can have"))?;
        let repr = match ty {
            ir::Type::Bool => Self::Bool,
            ir::Type::U(bits) => Self::Uint(*bits),
            ir::Type::I(bits) => Self::Int(*bits),
            ir::Type::Wide(int) => Self::Wide(*int),
            ir::Type::Field(id) => {
                let def = program.fields.get(*id).ok_or("is not declared")?;
                Self::Field {
                    name: def.name.clone(),
                    modulus: def.modulus(),
                    order: def.encoding,
                }
            }
            ir::Type::Array(elem, len) => {
                let len = usize::try_from(*len).map_err(|_| too_long())?;
                Self::Array(Box::new(Self::build(elem, program, parts)?), len)
            }
            ir::Type::Struct(id) => {
                let def = program.structs.get(*id).ok_or("is not declared")?;
                if def.is_checked() {
                    return Err("has no message layout".into());
                }
                let fields = (def.fields.iter())
                    .map(|(name, ty)| Ok((name.clone(), Self::build(ty, program, parts)?)))
                    .collect::<Result<_, String>>()?;
                Self::Struct {
                    name: def.name.clone(),
                    distinct: def.distinct,
                    fields,
                }
            }
            _ => return Err("has no message layout".into()),
        };
        repr.checked_len().map(|_| repr).ok_or_else(too_long)
    }

    fn checked_len(&self) -> Option<usize> {
        let len = match self {
            Self::Bool => 1,
            Self::Uint(bits) | Self::Int(bits) => bits.width() as usize / 8,
            Self::Wide(int) => WORD_LEN * int.words() as usize,
            Self::Field { modulus, .. } => modulus.bit_len().div_ceil(8) as usize,
            Self::Array(elem, len) => elem.checked_len()?.checked_mul(*len)?,
            Self::Struct { fields, .. } => (fields.iter())
                .try_fold(0usize, |sum, (_, field)| {
                    sum.checked_add(field.checked_len()?)
                })?,
        };
        (len <= MAX_LEN).then_some(len)
    }

    fn len(&self) -> usize {
        self.checked_len().expect("bounded when built")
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

    /// The bytes a draw of this type takes from the random stream, or none if it cannot be drawn.
    pub fn draw_len(&self) -> Option<usize> {
        match self.underlying() {
            Self::Array(elem, 1..=DRAW_LEN) if **elem == Self::Uint(Bits::B8) => Some(self.len()),
            Self::Bool | Self::Uint(_) | Self::Int(_) => Some(self.len()),
            Self::Wide(_) => Some(self.len()).filter(|&len| len <= DRAW_LEN),
            Self::Field { .. } => Some(self.len() + EXCESS_LEN),
            Self::Array(..) | Self::Struct { .. } => None,
        }
    }

    fn integer(name: &str) -> Option<Self> {
        IntType::from_name(name)
            .map(Self::from)
            .or_else(|| WideInt::from_name(name).map(Self::Wide))
    }

    /// The bytes a draw takes from the random stream, from the type a manifest gives it. The
    /// manifest gives a draw of a field its encoding and length too.
    pub fn recorded_draw(name: &str, field: Option<(&str, usize)>) -> Option<usize> {
        if let Some((encoding, len)) = field {
            return Self::recorded_field(name, encoding)?
                .draw_len()
                .filter(|&drawn| drawn == len);
        }
        let bytes = (name.strip_prefix("[u8; ")).and_then(|rest| rest.strip_suffix(']'));
        let repr = match (name, Self::integer(name), bytes) {
            ("Bool", ..) => Self::Bool,
            (_, Some(int), _) => int,
            (_, _, Some(len)) => Self::Array(Box::new(Self::Uint(Bits::B8)), len.parse().ok()?),
            _ => return None,
        };
        (repr.name() == name).then(|| repr.draw_len())?
    }

    fn recorded_field(name: &str, encoding: &str) -> Option<Self> {
        let (modulus, order) = encoding.strip_prefix(FIELD_ENCODING)?.rsplit_once('-')?;
        let repr = Self::Field {
            name: name.into(),
            modulus: Integer::parse(modulus.strip_prefix("0x")?, 16)?,
            order: if order == "le" {
                ByteOrder::Little
            } else {
                ByteOrder::Big
            },
        };
        (repr.encoding() == encoding).then_some(repr)
    }

    /// The storage of a message that a manifest describes.
    pub fn recorded(name: &str, encoding: &str, len: usize) -> Option<Ty> {
        let is_named = encoding.starts_with(['[', '{']) || encoding.starts_with(FIELD_ENCODING);
        match name {
            _ if is_named => Some(Ty::Bytes(len)),
            "Bool" => Some(Self::Bool.storage()),
            _ => Self::integer(name).map(|int| int.storage()),
        }
    }

    pub fn storage(&self) -> Ty {
        match self {
            Self::Bool => Ty::Bool,
            _ => Ty::Bytes(self.len()),
        }
    }

    pub fn name(&self) -> Cow<'_, str> {
        match self {
            Self::Bool => self.storage().name(),
            _ => self.source_name(),
        }
    }

    fn source_name(&self) -> Cow<'_, str> {
        match self {
            Self::Bool => "bool".into(),
            Self::Uint(bits) => bits.name().into(),
            Self::Int(bits) => IntType::signed(*bits).name().into(),
            Self::Wide(int) => int.to_string().into(),
            Self::Array(elem, len) => format!("[{}; {len}]", elem.source_name()).into(),
            Self::Field { name, .. } | Self::Struct { name, .. } => name.into(),
        }
    }

    pub fn encoding(&self) -> Cow<'_, str> {
        match self {
            Self::Bool => "bool-u8".into(),
            Self::Uint(Bits::B8) | Self::Int(Bits::B8) => self.source_name(),
            Self::Uint(_) | Self::Int(_) | Self::Wide(_) => {
                format!("{}-be", self.source_name()).into()
            }
            Self::Field { modulus, order, .. } => {
                let order = match order {
                    ByteOrder::Big => "be",
                    ByteOrder::Little => "le",
                };
                format!("{FIELD_ENCODING}{}-{order}", modulus.to_hex()).into()
            }
            Self::Array(elem, len) => format!("[{}; {len}]", elem.encoding()).into(),
            Self::Struct { fields, .. } => {
                let fields: Vec<_> = (fields.iter())
                    .map(|(name, field)| format!("{name}: {}", field.encoding()))
                    .collect();
                format!("{{{}}}", fields.join(", ")).into()
            }
        }
    }

    pub(super) fn ty(&self) -> ast::Type {
        match self {
            Self::Bool => ast::Type::Bool,
            Self::Uint(bits) => ast::Type::U(*bits),
            Self::Int(bits) => ast::Type::I(*bits),
            Self::Wide(int) => sized(*int),
            Self::Array(elem, len) => ast::Type::Array(Box::new(elem.ty()), (*len as u64).into()),
            Self::Field { name, .. } | Self::Struct { name, .. } => ast::Type::Named(name.clone()),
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
            Self::Field { .. } | Self::Wide(_) => Expr::Int {
                value: Integer::ZERO,
                ty: None,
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
        let Buffers { raw, read } = Buffers::of(from.is_secret());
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
                let bits = Self::Uint(*bits);
                let mut body = vec![at.declare(raw, bits.zero(at))];
                bits.decode(at, from, offset, at.place(&[raw]), &mut body);
                body.push(at.set(to, at.call(REINTERPRET.into(), at.path(&[raw]))));
                stmts.push(at.block(body));
            }
            Self::Wide(int) => {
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
                let (i, offset) = offset.each(1);
                let byte = from.release(at, from.byte(at, offset.expr(at)));
                let element = at.element(&[raw], at.path(&[&i]));
                let decode = match order {
                    ByteOrder::Big => FieldFn::FromBeBytes,
                    ByteOrder::Little => FieldFn::FromLeBytes,
                };
                let decoded = at.call(format!("{name}::{}", decode.name()), at.path(&[raw]));
                let mut body = vec![
                    at.declare(raw, at.zeros(self.len())),
                    at.each(&i, self.len(), vec![at.set(element, byte)]),
                    at.declare(read, decoded),
                ];
                if matches!(from, Source::Message) {
                    body.push(Stmt::Assert {
                        cond: at.path(&[read, "ok"]),
                        span: at.0,
                    });
                }
                body.push(at.set(to, at.path(&[read, "v"])));
                stmts.push(at.block(body));
            }
            Self::Array(elem, len) if self.len() > 0 => {
                let (i, offset) = offset.each(elem.len());
                let to = Place::Index {
                    base: Box::new(to),
                    index: at.path(&[&i]),
                    span: at.0,
                };
                let mut body = Vec::new();
                elem.decode(at, from, &offset, to, &mut body);
                stmts.push(at.each(&i, *len, body));
            }
            Self::Array(..) => {}
            Self::Struct { fields, .. } => {
                let mut start = 0;
                for (name, field) in fields {
                    let to = Place::Field {
                        base: Box::new(to.clone()),
                        field: name.clone(),
                        span: at.0,
                    };
                    field.decode(at, from, &offset.after(start), to, stmts);
                    start += field.len();
                }
            }
        }
    }

    /// Sets `to` to the integer in the first `draw_len` bytes, reduced to a value of the field.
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
        let len = size + EXCESS_LEN;
        let (i, offset) = offset.each(1);
        let byte = from.release(at, from.byte(at, offset.expr(at)));
        let raw = Buffers::of(from.is_secret()).raw;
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
        secret: bool,
        to: &[&str],
        offset: &Offset,
        stmts: &mut Vec<Stmt>,
    ) {
        let raw = Buffers::of(secret).raw;
        match self {
            Self::Bool => {
                let byte = at.cast(value, IntType::unsigned(Bits::B8));
                stmts.push(at.set(at.element(to, offset.expr(at)), byte));
            }
            Self::Uint(Bits::B8) => {
                stmts.push(at.set(at.element(to, offset.expr(at)), value));
            }
            Self::Uint(bits) => {
                let (i, offset) = offset.each(1);
                let last = at.int(self.len() - 1, Bits::B64);
                let after = at.binary(BinOp::Sub, last, at.path(&[&i]));
                let shift = at.binary(BinOp::Mul, at.int(8, Bits::B64), after);
                let high = at.binary(BinOp::Shr, value, shift);
                let byte = at.binary(BinOp::BitAnd, high, at.int(0xff, *bits));
                let set = at.set(
                    at.element(to, offset.expr(at)),
                    at.cast(byte, IntType::unsigned(Bits::B8)),
                );
                stmts.push(at.each(&i, self.len(), vec![set]));
            }
            Self::Int(bits) => {
                let mut body = vec![at.declare(raw, at.call(REINTERPRET.into(), value))];
                Self::Uint(*bits).encode(at, at.path(&[raw]), secret, to, offset, &mut body);
                stmts.push(at.block(body));
            }
            Self::Wide(int) => {
                let (w, offset) = offset.each(WORD_LEN);
                let word = at.index(raw, word_index(at, *int, &w));
                let mut words = Vec::new();
                Self::WORD.encode(at, word, secret, to, &offset, &mut words);
                stmts.push(at.block(vec![
                    at.declare(raw, at.call(REINTERPRET.into(), value)),
                    at.each(&w, int.words() as usize, words),
                ]));
            }
            Self::Field { order, .. } => {
                let (i, offset) = offset.each(1);
                let encode = match order {
                    ByteOrder::Big => FieldFn::ToBeBytes,
                    ByteOrder::Little => FieldFn::ToLeBytes,
                };
                let byte = at.index(raw, at.path(&[&i]));
                let set = at.set(at.element(to, offset.expr(at)), byte);
                stmts.push(at.block(vec![
                    at.declare(raw, at.call(encode.name().into(), value)),
                    at.each(&i, self.len(), vec![set]),
                ]));
            }
            Self::Array(elem, len) if self.len() > 0 => {
                let (i, offset) = offset.each(elem.len());
                let value = Expr::Index {
                    base: Box::new(value),
                    index: Box::new(at.path(&[&i])),
                    span: at.0,
                };
                let mut body = Vec::new();
                elem.encode(at, value, secret, to, &offset, &mut body);
                stmts.push(at.each(&i, *len, body));
            }
            Self::Array(..) => {}
            Self::Struct { fields, .. } => {
                let mut start = 0;
                for (name, field) in fields {
                    let value = Expr::Field {
                        base: Box::new(value.clone()),
                        field: name.clone(),
                        span: at.0,
                    };
                    field.encode(at, value, secret, to, &offset.after(start), stmts);
                    start += field.len();
                }
            }
        }
    }
}

/// Where the word that `each` loop `w` reaches in a message stands among the words of an integer,
/// which start with the least significant.
fn word_index(at: At, int: WideInt, w: &str) -> Expr {
    let last = at.int(int.words() as usize - 1, Bits::B64);
    at.binary(BinOp::Sub, last, at.path(&[w]))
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
