use std::fmt::Write;

use crate::integer::Integer;
use crate::ir::{self, Modulus};
use crate::nested::{Nested, fold};
use crate::pretty::bytes_str;
use crate::types::{FieldDef, Label, StructDef, Type, inside_out};
use crate::u256::U256;
use crate::value::{Items, Value};
use crate::wide::Wide;

/// The input tuples of a property, ordered with the last input varying fastest.
#[derive(Debug)]
pub struct Domain<'p> {
    program: &'p ir::Program,
    params: &'p [(String, Type)],
}

#[derive(Debug, Clone)]
struct Choice<'p> {
    ty: &'p Type,
    value: Value,
    number: Integer,
    last: Integer,
}

fn number_range(ty: &Type, program: &ir::Program) -> [Integer; 2] {
    let below = |count: Integer| [Integer::ZERO, &count - &Integer::from(1)];
    match ty {
        Type::Bool => below(2.into()),
        Type::Field(id) => below(program.fields[*id].modulus()),
        Type::Struct(id) => below((program.structs[*id].variants.len() as u64).into()),
        &Type::Wide(int) => [int.min(), int.max()],
        _ => {
            let int = ty.int().expect("a scalar");
            [int.min(), int.max()].map(|end| int.value(end))
        }
    }
}

fn scalar_from_number(ty: &Type, program: &ir::Program, number: &Integer) -> Value {
    let words = match ty {
        Type::Bool => return Value::Bool(!number.is_zero()),
        Type::Wide(int) => Some(int.words()),
        Type::Field(id) => Some(&program.fields[*id])
            .filter(|field| field.is_wide())
            .map(FieldDef::words),
        _ => None,
    };
    if let Some(words) = words {
        let value = number.clone();
        return Value::Wide(Wide { value, words });
    }
    let word = match ty.int() {
        Some(int) => int.word(number),
        None => number.to_u256(),
    };
    Value::Int(word.expect("a number of the type"))
}

fn number_of_scalar(ty: &Type, value: &Value) -> Integer {
    match value {
        Value::Bool(b) => u64::from(*b).into(),
        Value::Int(x) => (ty.int()).map_or_else(|| Integer::from(*x), |int| int.value(*x)),
        Value::Wide(x) => x.value.clone(),
        _ => unreachable!("`{value:?}` is no scalar"),
    }
}

fn towards_zero(number: &Integer, step: &Integer) -> Integer {
    if number.is_negative() {
        (number + step).min(Integer::ZERO)
    } else {
        (number - step).max(Integer::ZERO)
    }
}

enum Part<'a> {
    Chosen(&'a Type),
    Zero(&'a Type),
    Index(Value),
}

fn build_value<'a>(
    ty: &'a Type,
    program: &'a ir::Program,
    mut choose: impl FnMut(&'a Type) -> Value,
) -> Value {
    let whole: [fn(Items) -> Value; 2] = [Value::Array, Value::Struct];
    let open = |part| {
        let (ty, is_chosen) = match part {
            Part::Index(index) => return Nested::Leaf(index),
            Part::Chosen(ty) => (ty, true),
            Part::Zero(ty) => (ty, false),
        };
        let part = if is_chosen { Part::Chosen } else { Part::Zero };
        match ty {
            Type::Array(elem, len) => {
                Nested::Node(whole[0], (0..*len).map(|_| part(elem)).collect())
            }
            Type::Struct(id) => {
                let def = &program.structs[*id];
                let fields = def.fields.iter().map(|(_, ty)| ty);
                if !is_chosen || !def.is_enum() {
                    return Nested::Node(whole[1], fields.map(part).collect());
                }
                let index = choose(ty);
                let Value::Int(variant) = index else {
                    unreachable!("the index of a variant is a word")
                };
                let payload = &def.variants[variant.as_u64() as usize].fields;
                let mut parts = vec![Part::Index(index)];
                parts.extend(fields.enumerate().skip(1).map(|(at, ty)| {
                    if payload.contains(&at) {
                        Part::Chosen(ty)
                    } else {
                        Part::Zero(ty)
                    }
                }));
                Nested::Node(whole[1], parts)
            }
            _ if is_chosen => Nested::Leaf(choose(ty)),
            _ => Nested::Leaf(scalar_from_number(ty, program, &Integer::ZERO)),
        }
    };
    fold(Part::Chosen(ty), open, |whole, items| whole(items.into()))
}

fn value_from_choices<'p>(
    ty: &'p Type,
    program: &'p ir::Program,
    choices: &mut Vec<Choice<'p>>,
) -> Value {
    let mut made = 0;
    build_value(ty, program, |ty| {
        if made == choices.len() {
            let [number, last] = number_range(ty, program);
            choices.push(Choice {
                ty,
                value: scalar_from_number(ty, program, &number),
                number,
                last,
            });
        }
        made += 1;
        choices[made - 1].value.clone()
    })
}

fn advance_choices(choices: &mut Vec<Choice>, program: &ir::Program) -> bool {
    while let Some(choice) = choices.last_mut() {
        if choice.number < choice.last {
            choice.number = &choice.number + &1.into();
            choice.value = scalar_from_number(choice.ty, program, &choice.number);
            return true;
        }
        choices.pop();
    }
    false
}

fn innermost_and_lengths(ty: &Type) -> (&Type, Vec<u64>) {
    let mut lens = Vec::new();
    let mut elem = ty;
    while let Type::Array(inner, len) = elem {
        lens.push(*len);
        elem = inner;
    }
    (elem, lens)
}

fn count_tuples(
    fields: &[(String, Type)],
    program: &ir::Program,
    structs: &[Option<u128>],
) -> Option<u128> {
    let mut counts = fields.iter().map(|(_, ty)| {
        let (elem, lens) = innermost_and_lengths(ty);
        let one = match elem {
            Type::Struct(id) => structs[*id],
            Type::Array(..) | Type::Bytes | Type::Unit | Type::Param(_) => None,
            scalar => {
                let [first, last] = number_range(scalar, program);
                let count = &(&last - &first) + &1.into();
                count.to_u256().and_then(U256::to_u128)
            }
        };
        lens.into_iter().rev().fold(one, |count, len| match len {
            0 => Some(1),
            _ => count?.checked_pow(len.try_into().ok()?),
        })
    });
    counts.try_fold(1u128, |product, count| product.checked_mul(count?))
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

/// The `where` clause in the function that a property is checked as, if it has one.
pub fn filter(property: &ir::FuncDef) -> Option<&ir::Expr> {
    match property.body.stmts.first() {
        Some(ir::Stmt::If { cond, .. }) if property.ret == Type::Bool => Some(cond),
        _ => None,
    }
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
    /// Fails with the first parameter whose type has no enumeration or is too large to make.
    pub fn new(
        program: &'p ir::Program,
        params: &'p [(String, Type)],
    ) -> Result<Self, &'p (String, Type)> {
        first_refused(program, params, true).map_or(Ok(Self { program, params }), Err)
    }

    /// The number of input tuples, if it is below 2^128.
    pub fn size(&self) -> Option<u128> {
        let structs = &self.program.structs;
        let mut counts = vec![None; structs.len()];
        for id in inside_out(structs) {
            let def = &structs[id];
            counts[id] = if def.is_enum() {
                let mut variants = def.variants.iter();
                variants.try_fold(0u128, |sum, variant| {
                    let payload = &def.fields[variant.fields.clone()];
                    sum.checked_add(count_tuples(payload, self.program, &counts)?)
                })
            } else {
                count_tuples(&def.fields, self.program, &counts)
            };
        }
        count_tuples(self.params, self.program, &counts)
    }

    /// The first and the last value of each input, in declaration order. No label hides a part of
    /// them, since they follow from the type.
    pub fn bounds(&self) -> impl Iterator<Item = [String; 2]> {
        let program = self.program;
        self.params.iter().map(|(_, ty)| {
            [0, 1].map(|end| {
                let value = build_value(ty, program, |ty| {
                    scalar_from_number(ty, program, &number_range(ty, program)[end])
                });
                let mut out = String::new();
                show(&mut out, None, ty, &program.structs, &value, None);
                out
            })
        })
    }

    /// Attempts the tuples in order until one fails, `max_cases` were attempted or none is left.
    pub fn enumerate<E>(
        &self,
        max_cases: u64,
        mut run: impl FnMut(&[Value]) -> Result<Case, E>,
    ) -> Coverage<E> {
        let mut choices = vec![Vec::new(); self.params.len()];
        let mut input: Vec<_> = (self.params.iter().zip(&mut choices))
            .map(|((_, ty), choices)| value_from_choices(ty, self.program, choices))
            .collect();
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
            if !self.advance(&mut choices, &mut input) {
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

    fn advance(&self, choices: &mut [Vec<Choice<'p>>], input: &mut [Value]) -> bool {
        let params = self.params.iter().zip(choices).zip(input);
        params.rev().any(|(((_, ty), choices), value)| {
            let has_next = advance_choices(choices, self.program);
            *value = value_from_choices(ty, self.program, choices);
            has_next
        })
    }
}

fn holding_secrets(structs: &[StructDef]) -> Vec<bool> {
    let mut holding = vec![false; structs.len()];
    for id in inside_out(structs) {
        let def = &structs[id];
        let mut fields = def.fields.iter();
        holding[id] = def.labels.contains(&Some(Label::Secret))
            || fields.any(|(_, ty)| holds_secret(ty, &holding));
    }
    holding
}

fn holds_secret(ty: &Type, holding: &[bool]) -> bool {
    matches!(ty.innermost(), Type::Struct(id) if holding[*id])
}

/// Whether an input or a part of one is labelled `secret`.
pub fn takes_secret(
    params: &[(String, Type)],
    labels: &[Option<Label>],
    structs: &[StructDef],
) -> bool {
    let holding = holding_secrets(structs);
    labels.contains(&Some(Label::Secret)) || params.iter().any(|(_, ty)| holds_secret(ty, &holding))
}

/// Names each input with its value, as in `x = 11, b = true`, or with `<secret>` in place of
/// every value labelled `secret`. This covers an enum with a secret in a payload, since its
/// variant has the same label (E10).
pub fn describe(
    params: &[(String, Type)],
    labels: &[Option<Label>],
    structs: &[StructDef],
    input: &[Value],
) -> String {
    let labels = labels.iter().copied().chain(std::iter::repeat(None));
    let holding = holding_secrets(structs);
    let mut out = String::new();
    for (at, (((name, ty), value), label)) in params.iter().zip(input).zip(labels).enumerate() {
        out.push_str(if at > 0 { ", " } else { "" });
        out.push_str(name);
        out.push_str(" = ");
        show(&mut out, label, ty, structs, value, Some(&holding));
    }
    out
}

enum Shown<'a> {
    Text(&'a str),
    Value(Option<Label>, &'a Type, &'a Value),
}

fn show(
    out: &mut String,
    label: Option<Label>,
    ty: &Type,
    structs: &[StructDef],
    value: &Value,
    hidden: Option<&[bool]>,
) {
    let is_hidden = |label, ty: &Type| {
        hidden.is_some_and(|holding| {
            let has_one_label = matches!(ty, Type::Struct(id) if structs[*id].has_one_label());
            label == Some(Label::Secret) || has_one_label && holds_secret(ty, holding)
        })
    };
    let mut open = vec![Shown::Value(label, ty, value)];
    while let Some(next) = open.pop() {
        match next {
            Shown::Text(text) => out.push_str(text),
            Shown::Value(label, ty, _) if is_hidden(label, ty) => out.push_str("<secret>"),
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
        (Value::Int(_) | Value::Wide(_), _) => write!(out, "{}", number_of_scalar(ty, value)),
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

/// The most inputs that `Sampler::shrink` tries.
pub const SHRINK_RUNS: u32 = 512;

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
        first_refused(program, params, false).map_or(Ok(Self { program, params }), Err)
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

    /// Moves the scalars of a failing input towards 0, one at a time, while it `fails`. Gives none
    /// if no smaller input does.
    pub fn shrink(
        &self,
        input: &[Value],
        mut fails: impl FnMut(&[Value]) -> bool,
    ) -> Option<Vec<Value>> {
        let mut smaller = input.to_vec();
        let mut numbers: Vec<_> = (self.scalars(&mut smaller).into_iter())
            .map(|(ty, value)| number_of_scalar(ty, value))
            .collect();
        let (mut runs, mut has_changed) = (0, true);
        'rounds: while std::mem::take(&mut has_changed) {
            for (at, number) in numbers.iter_mut().enumerate() {
                let bits = number.bit_len();
                for power in (0..=bits).rev() {
                    let next = towards_zero(number, &Integer::power_of_two(power));
                    let was_tried = next.is_zero() && power < bits;
                    if was_tried || next == *number {
                        continue;
                    }
                    if runs == SHRINK_RUNS {
                        break 'rounds;
                    }
                    runs += 1;
                    self.set_scalar(&mut smaller, at, &next);
                    if fails(&smaller) {
                        *number = next;
                        has_changed = true;
                    } else {
                        self.set_scalar(&mut smaller, at, number);
                    }
                }
            }
        }
        (smaller != input).then_some(smaller)
    }

    fn set_scalar(&self, input: &mut [Value], at: usize, number: &Integer) {
        let (ty, value) = self.scalars(input).swap_remove(at);
        *value = scalar_from_number(ty, self.program, number);
    }

    fn scalars<'v>(&self, input: &'v mut [Value]) -> Vec<(&'p Type, &'v mut Value)> {
        let types = self.params.iter().map(|(_, ty)| ty);
        let mut open: Vec<_> = types.zip(input).rev().collect();
        let mut scalars = Vec::new();
        while let Some(part) = open.pop() {
            match part {
                (Type::Array(elem, _), Value::Array(items)) => {
                    open.extend(items.iter_mut().rev().map(|item| (&**elem, item)));
                }
                (Type::Struct(id), Value::Struct(values)) => {
                    let types = self.program.structs[*id].fields.iter().map(|(_, ty)| ty);
                    open.extend(types.zip(values.iter_mut()).rev());
                }
                scalar => scalars.push(scalar),
            }
        }
        scalars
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

fn first_refused<'p>(
    program: &ir::Program,
    params: &'p [(String, Type)],
    takes_payloads: bool,
) -> Option<&'p (String, Type)> {
    let mut words = vec![None; program.structs.len()];
    for id in inside_out(&program.structs) {
        words[id] = struct_words(id, program, &words, takes_payloads);
    }
    let mut params = params.iter();
    params.find(|(_, ty)| input_words(ty, program, &words).is_none())
}

fn input_words(ty: &Type, program: &ir::Program, structs: &[Option<u64>]) -> Option<u64> {
    let (elem, lens) = innermost_and_lengths(ty);
    let words = match elem {
        Type::U(_) | Type::I(_) | Type::Bool => 1,
        Type::Wide(int) => int.words(),
        Type::Field(id) => program.fields[*id].words(),
        Type::Struct(id) => structs[*id]?,
        Type::Array(..) | Type::Bytes | Type::Unit | Type::Param(_) => return None,
    };
    let fits = |words: &u64| *words <= MAX_INPUT_WORDS;
    (lens.iter().rev()).try_fold(Some(words).filter(fits)?, |words, len| {
        Some(words.checked_mul(*len)?.max(1)).filter(fits)
    })
}

fn struct_words(
    id: usize,
    program: &ir::Program,
    structs: &[Option<u64>],
    takes_payloads: bool,
) -> Option<u64> {
    let def = &program.structs[id];
    if alternatives(&Type::Struct(id), &program.structs).is_some() {
        return Some(2);
    }
    let has_payload = def.is_enum() && !takes_payloads;
    if has_payload || def.is_checked() || def.distinct || def.opaque || def.vector().is_some() {
        return None;
    }
    def.fields.iter().try_fold(1, |sum, (_, ty)| {
        Some(sum + input_words(ty, program, structs)?).filter(|sum| *sum <= MAX_INPUT_WORDS)
    })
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
