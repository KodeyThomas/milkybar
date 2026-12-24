use std::fmt::Write;

use crate::int::IntType;
use crate::integer::Integer;
use crate::ir::{self, Modulus};
use crate::nested::{Nested, fold};
use crate::pretty::bytes_str;
use crate::types::{Label, StructDef, Type};
use crate::u256::U256;
use crate::value::{Items, Value};
use crate::wide::Wide;

/// The input tuples of a property, ordered with the last input varying fastest.
#[derive(Debug)]
pub struct Domain<'p> {
    program: &'p ir::Program,
    params: &'p [(String, Type)],
    first: Vec<Value>,
}

/// The number of values of an enum whose variants have no payload.
fn alternatives(ty: &Type, structs: &[StructDef]) -> Option<usize> {
    let Type::Struct(id) = ty else {
        return None;
    };
    let def = &structs[*id];
    (def.is_enum() && def.fields.len() == 1).then_some(def.variants.len())
}

fn alternative(index: U256) -> Value {
    Value::Struct(vec![Value::Int(index)].into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    Completed,
    Excluded,
}

impl Case {
    /// Reads the result of a property's function, or gives none for any other value.
    pub fn from_result(result: &Value) -> Option<Self> {
        match result {
            Value::Unit | Value::Bool(true) => Some(Self::Completed),
            Value::Bool(false) => Some(Self::Excluded),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Coverage<E> {
    pub attempted: u64,
    pub excluded: u64,
    pub completed: u64,
    pub end: End<E>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum End<E> {
    Exhaustive,
    /// No input is left and every one was excluded.
    Empty,
    CaseLimit,
    /// Every requested sample was attempted and at least one was admissible.
    Sampled,
    /// Every requested sample was excluded, which says nothing about the inputs not drawn.
    NoAdmissibleSample,
    Stopped {
        input: Vec<Value>,
        error: E,
    },
}

impl<'p> Domain<'p> {
    /// Fails with the first parameter whose type has no enumeration.
    pub fn new(
        program: &'p ir::Program,
        params: &'p [(String, Type)],
    ) -> Result<Self, &'p (String, Type)> {
        let first = |param: &'p (String, Type)| match param.1 {
            Type::Bool => Ok(Value::Bool(false)),
            Type::Field(id) => {
                let field = &program.fields[id];
                Ok(match field.modulus {
                    Modulus::Word(_) => Value::Int(U256::ZERO),
                    Modulus::Wide { .. } => Value::Wide(Wide {
                        value: Integer::from(0),
                        words: field.words(),
                    }),
                })
            }
            Type::Wide(int) => Ok(Value::Wide(Wide {
                value: int.min(),
                words: int.words(),
            })),
            _ if alternatives(&param.1, &program.structs).is_some() => Ok(alternative(U256::ZERO)),
            _ => (param.1.int()).map_or(Err(param), |int| Ok(Value::Int(int.min()))),
        };
        Ok(Self {
            program,
            params,
            first: params.iter().map(first).collect::<Result<_, _>>()?,
        })
    }

    /// The number of input tuples, if it is below 2^128.
    pub fn size(&self) -> Option<u128> {
        self.params.iter().try_fold(1u128, |size, (_, ty)| {
            size.checked_mul(match (alternatives(ty, &self.program.structs), ty) {
                (Some(count), _) => count as u128,
                (None, Type::Wide(_)) => return None,
                (None, Type::Field(id)) => {
                    let modulus = self.program.fields[*id].modulus();
                    modulus.to_u256()?.to_u128()?
                }
                (None, _) => 1u128.checked_shl(ty.int().map_or(1, IntType::width))?,
            })
        })
    }

    /// The first and the last value of each input, in declaration order.
    pub fn bounds(&self) -> impl Iterator<Item = [String; 2]> {
        self.params.iter().map(|(_, ty)| match (ty, ty.int()) {
            (_, Some(int)) => [int.min(), int.max()].map(|end| int.value(end).to_string()),
            (Type::Field(id), _) => {
                let modulus = self.program.fields[*id].modulus();
                [Integer::from(0), &modulus - &Integer::from(1)].map(|end| end.to_string())
            }
            (Type::Struct(id), _) => {
                let def = &self.program.structs[*id];
                [0, def.variants.len() - 1]
                    .map(|end| format!("{}::{}", def.name, def.variants[end].name))
            }
            _ => [false, true].map(|end| end.to_string()),
        })
    }

    /// Attempts the tuples in order until one fails, `max_cases` were attempted or none is left.
    pub fn enumerate<E>(
        &self,
        max_cases: u64,
        mut run: impl FnMut(&[Value]) -> Result<Case, E>,
    ) -> Coverage<E> {
        let mut input = self.first.clone();
        let (mut attempted, mut excluded, mut completed) = (0, 0, 0);
        let end = loop {
            if attempted == max_cases {
                break End::CaseLimit;
            }
            attempted += 1;
            match run(&input) {
                Ok(Case::Completed) => completed += 1,
                Ok(Case::Excluded) => excluded += 1,
                Err(error) => break End::Stopped { input, error },
            }
            if !self.advance(&mut input) {
                break if completed == 0 {
                    End::Empty
                } else {
                    End::Exhaustive
                };
            }
        };
        Coverage {
            attempted,
            excluded,
            completed,
            end,
        }
    }

    fn advance(&self, input: &mut [Value]) -> bool {
        (input.iter_mut().zip(self.params).rev())
            .any(|(value, (_, ty))| advance(value, ty, self.program))
    }
}

/// Names each input with its value, as in `x = 11, b = true`, or with `<secret>` in place of
/// every value labelled `secret`.
pub fn describe(
    params: &[(String, Type)],
    labels: &[Option<Label>],
    structs: &[StructDef],
    input: &[Value],
) -> String {
    let labels = labels.iter().copied().chain(std::iter::repeat(None));
    let mut out = String::new();
    for (at, (((name, ty), value), label)) in params.iter().zip(input).zip(labels).enumerate() {
        out.push_str(if at > 0 { ", " } else { "" });
        out.push_str(name);
        out.push_str(" = ");
        show(&mut out, label, ty, structs, value);
    }
    out
}

enum Shown<'a> {
    Text(&'a str),
    Value(Option<Label>, &'a Type, &'a Value),
}

fn show(out: &mut String, label: Option<Label>, ty: &Type, structs: &[StructDef], value: &Value) {
    let mut open = vec![Shown::Value(label, ty, value)];
    while let Some(next) = open.pop() {
        match next {
            Shown::Text(text) => out.push_str(text),
            Shown::Value(Some(Label::Secret), ..) => out.push_str("<secret>"),
            Shown::Value(_, ty, value) => {
                let mut parts = show_whole(out, ty, structs, value);
                parts.reverse();
                open.append(&mut parts);
            }
        }
    }
}

/// Writes the start of a value and gives the rest.
fn show_whole<'a>(
    out: &mut String,
    ty: &'a Type,
    structs: &'a [StructDef],
    value: &'a Value,
) -> Vec<Shown<'a>> {
    let mut parts = Vec::new();
    let _ = match (value, ty) {
        (Value::Int(x), _) => {
            let number = ty
                .int()
                .map_or_else(|| Integer::from(*x), |int| int.value(*x));
            write!(out, "{number}")
        }
        (Value::Wide(x), _) => write!(out, "{}", x.value),
        (Value::Bool(b), _) => write!(out, "{b}"),
        (Value::Array(items), Type::Array(elem, _)) => {
            for (at, item) in items.iter().enumerate() {
                parts.push(Shown::Text(if at > 0 { ", " } else { "" }));
                parts.push(Shown::Value(None, elem, item));
            }
            parts.push(Shown::Text("]"));
            write!(out, "[")
        }
        (Value::Struct(values), Type::Struct(id)) if structs[*id].is_enum() => {
            let def = &structs[*id];
            let Some(Value::Int(tag)) = values.first() else {
                return parts;
            };
            let Some(variant) = def.variants.get(tag.as_u64() as usize) else {
                return parts;
            };
            for (at, field) in variant.fields.clone().enumerate() {
                parts.push(Shown::Text(if at > 0 { ", " } else { "(" }));
                parts.push(Shown::Value(None, &def.fields[field].1, &values[field]));
            }
            parts.push(Shown::Text(if variant.fields.is_empty() {
                ""
            } else {
                ")"
            }));
            write!(out, "{}::{}", def.name, variant.name)
        }
        (Value::Struct(values), Type::Struct(id)) if structs[*id].fixed_bytes().is_some() => {
            let content = match values.first() {
                Some(Value::Array(items)) => &items[..],
                _ => &[],
            };
            let byte = |item: &Value| match item {
                Value::Int(x) => Some(x.as_u64() as u8),
                _ => None,
            };
            out.push_str(&bytes_str(
                &content.iter().filter_map(byte).collect::<Vec<_>>(),
            ));
            Ok(())
        }
        (Value::Struct(values), Type::Struct(id)) => {
            let def = &structs[*id];
            let fields = def.fields.iter().zip(&def.labels).zip(values.iter());
            for (at, (((name, ty), label), value)) in fields.enumerate() {
                parts.push(Shown::Text(if at > 0 { ", " } else { " " }));
                parts.push(Shown::Text(name));
                parts.push(Shown::Text(": "));
                parts.push(Shown::Value(*label, ty, value));
            }
            parts.push(Shown::Text(" }"));
            write!(out, "{} {{", def.name)
        }
        (other, _) => write!(out, "{other:?}"),
    };
    parts
}

/// The identifier of the choice of inputs that `Sampler` makes from a byte stream.
pub const UNIFORM_V1: &str = "uniform-v1";

const MAX_INPUT_WORDS: u64 = 1 << 16;

/// Independent uniform choices of the inputs of a property, with replacement.
#[derive(Debug)]
pub struct Sampler<'p> {
    program: &'p ir::Program,
    params: &'p [(String, Type)],
}

impl<'p> Sampler<'p> {
    /// Fails with the first parameter whose type has no uniform choice or is too large to draw.
    pub fn new(
        program: &'p ir::Program,
        params: &'p [(String, Type)],
    ) -> Result<Self, &'p (String, Type)> {
        let refused = (params.iter()).find(|(_, ty)| sampled_words(ty, program).is_none());
        refused.map_or(Ok(Self { program, params }), Err)
    }

    /// Attempts `requested` tuples made from the bytes that `fill` gives, until one fails.
    pub fn sample<E>(
        &self,
        requested: u64,
        mut fill: impl FnMut(&mut [u8]),
        mut run: impl FnMut(&[Value]) -> Result<Case, E>,
    ) -> Coverage<E> {
        let (mut attempted, mut excluded, mut completed) = (0, 0, 0);
        let end = loop {
            if attempted == requested {
                break if completed == 0 {
                    End::NoAdmissibleSample
                } else {
                    End::Sampled
                };
            }
            let input: Vec<_> = (self.params.iter())
                .map(|(_, ty)| self.draw(ty, &mut fill))
                .collect();
            attempted += 1;
            match run(&input) {
                Ok(Case::Completed) => completed += 1,
                Ok(Case::Excluded) => excluded += 1,
                Err(error) => break End::Stopped { input, error },
            }
        };
        Coverage {
            attempted,
            excluded,
            completed,
            end,
        }
    }

    fn draw(&self, ty: &Type, fill: &mut impl FnMut(&mut [u8])) -> Value {
        fold(
            ty,
            |ty| self.draw_whole(ty, fill),
            |whole, items| whole(items.into()),
        )
    }

    fn draw_whole<'t>(
        &'t self,
        ty: &'t Type,
        fill: &mut impl FnMut(&mut [u8]),
    ) -> Nested<&'t Type, fn(Items) -> Value, Value> {
        Nested::Leaf(match ty {
            Type::U(bits) | Type::I(bits) => {
                let int = ty.int().expect("an integer type");
                let index = draw_index(U256::mask(bits.width()), fill);
                Value::Int(int.wrap(int.min().wrapping_add(index)))
            }
            Type::Bool => Value::Bool(!draw_index(U256::ONE, fill).is_zero()),
            &Type::Wide(int) => {
                let index = draw_wide(&(&int.max() - &int.min()), fill);
                Value::Wide(Wide {
                    value: &int.min() + &index,
                    words: int.words(),
                })
            }
            Type::Field(id) => {
                let field = &self.program.fields[*id];
                match &field.modulus {
                    Modulus::Word(word) => {
                        Value::Int(draw_index(word.m.wrapping_sub(U256::ONE), fill))
                    }
                    Modulus::Wide { m, .. } => Value::Wide(Wide {
                        value: draw_wide(&(m - &Integer::from(1)), fill),
                        words: field.words(),
                    }),
                }
            }
            Type::Array(elem, len) => {
                return Nested::Node(Value::Array, (0..*len).map(|_| &**elem).collect());
            }
            Type::Struct(id) => {
                let structs = &self.program.structs;
                match alternatives(ty, structs) {
                    Some(count) => alternative(draw_index(U256::from_u64(count as u64 - 1), fill)),
                    None => {
                        let fields = structs[*id].fields.iter().map(|(_, ty)| ty);
                        return Nested::Node(Value::Struct, fields.collect());
                    }
                }
            }
            Type::Bytes | Type::Unit | Type::Param(_) => {
                unreachable!("`Sampler::new` refuses `{ty}`")
            }
        })
    }
}

fn sampled_words(ty: &Type, program: &ir::Program) -> Option<u64> {
    enum Next<'a> {
        Type(&'a Type),
        /// The end of the element of an array of this length.
        Elements(u64),
    }
    let mut words = 0u64;
    let mut around = Vec::new();
    let mut open = vec![Next::Type(ty)];
    while let Some(next) = open.pop() {
        let more = match next {
            Next::Elements(len) => {
                let elem = std::mem::replace(&mut words, around.pop()?);
                elem.checked_mul(len)?.max(1)
            }
            Next::Type(ty) => match ty {
                Type::U(_) | Type::I(_) | Type::Bool => 1,
                Type::Wide(int) => int.words(),
                Type::Field(id) => program.fields[*id].words(),
                Type::Array(elem, len) => {
                    around.push(std::mem::take(&mut words));
                    open.extend([Next::Elements(*len), Next::Type(elem)]);
                    0
                }
                Type::Struct(_) if alternatives(ty, &program.structs).is_some() => 2,
                Type::Struct(id)
                    if !program.structs[*id].is_checked()
                        && !program.structs[*id].distinct
                        && !program.structs[*id].opaque
                        && !program.structs[*id].has_one_label() =>
                {
                    let fields = program.structs[*id].fields.iter();
                    open.extend(fields.map(|(_, ty)| Next::Type(ty)));
                    1
                }
                Type::Struct(_) | Type::Bytes | Type::Unit | Type::Param(_) => return None,
            },
        };
        words = (words.checked_add(more)).filter(|&words| words <= MAX_INPUT_WORDS)?;
    }
    Some(words)
}

fn draw_index(last: U256, fill: &mut impl FnMut(&mut [u8])) -> U256 {
    let bits = last.bit_len();
    let mut buffer = [0; 32];
    let bytes = &mut buffer[..bits.div_ceil(8) as usize];
    loop {
        fill(bytes);
        let drawn = (bytes.iter()).fold(U256::ZERO, |high, byte| {
            high.wrapping_shl(8).or_bits(U256::from_u64((*byte).into()))
        });
        let index = drawn.truncate(bits);
        if index <= last {
            return index;
        }
    }
}

fn draw_wide(last: &Integer, fill: &mut impl FnMut(&mut [u8])) -> Integer {
    let bits = last.bit_len();
    let mut bytes = vec![0; bits.div_ceil(8) as usize];
    let spare = bytes.len() as u32 * 8 - bits as u32;
    loop {
        fill(&mut bytes);
        if let Some(first) = bytes.first_mut() {
            *first &= 0xff >> spare;
        }
        let index = Integer::from_be_bytes(&bytes);
        if index <= *last {
            return index;
        }
    }
}

fn advance_field(value: &mut Value, modulus: &Modulus) -> bool {
    match (value, modulus) {
        (Value::Int(x), Modulus::Word(word)) => {
            let next = x.wrapping_add(U256::ONE);
            let is_last = next == word.m;
            *x = if is_last { U256::ZERO } else { next };
            !is_last
        }
        (Value::Wide(x), Modulus::Wide { m, .. }) => {
            let next = &x.value + &Integer::from(1);
            let is_last = next == *m;
            x.value = if is_last { Integer::from(0) } else { next };
            !is_last
        }
        _ => false,
    }
}

fn advance(value: &mut Value, ty: &Type, program: &ir::Program) -> bool {
    if let Type::Field(id) = ty {
        return advance_field(value, &program.fields[*id].modulus);
    }
    if let (Value::Wide(x), &Type::Wide(int)) = (&mut *value, ty) {
        let next = &x.value + &Integer::from(1);
        let is_last = !int.contains(&next);
        x.value = if is_last { int.min() } else { next };
        return !is_last;
    }
    match (value, ty.int()) {
        (Value::Struct(fields), _) => {
            let (Some(Value::Int(tag)), Some(count)) =
                (fields.first_mut(), alternatives(ty, &program.structs))
            else {
                return false;
            };
            let next = tag.wrapping_add(U256::ONE);
            let ends = next == U256::from_u64(count as u64);
            *tag = if ends { U256::ZERO } else { next };
            !ends
        }
        (Value::Bool(b), _) => {
            *b = !*b;
            *b
        }
        (Value::Int(x), Some(int)) => {
            *x = int.wrap(x.wrapping_add(U256::ONE));
            *x != int.min()
        }
        _ => false,
    }
}
