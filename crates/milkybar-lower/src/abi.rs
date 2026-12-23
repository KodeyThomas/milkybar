use std::collections::BTreeMap;
use std::fmt;

use milkybar_lang::integer::Integer;
use milkybar_lang::ir;
use milkybar_lang::types::{StructDef, Type};
use milkybar_lang::u256::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_lang::wide::{Wide, WideInt};
use milkybar_vm::RevertOrigin;
use milkybar_vm::u256::U256 as VmU256;

use crate::RejectTag;
use crate::error::{LowerError, LowerErrorKind};
use crate::layout::{
    WORD_BYTES, ceil_words, decode_int, encode_int, fixed_byte_array_len, pack_bytes,
};
use crate::runtime::word_slots;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryShape {
    bytes_arg_words: BTreeMap<String, u64>,
    bytes_result_words: Option<u64>,
}

impl EntryShape {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_bytes_arg(mut self, name: &str, message_words: u64) -> Self {
        self.bytes_arg_words.insert(name.to_string(), message_words);
        self
    }

    pub fn with_bytes_result(mut self, capacity_words: u64) -> Self {
        self.bytes_result_words = Some(capacity_words);
        self
    }

    pub fn bytes_arg_words(&self) -> &BTreeMap<String, u64> {
        &self.bytes_arg_words
    }

    pub fn bytes_result_words(&self) -> Option<u64> {
        self.bytes_result_words
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgLayout {
    Scalar {
        ty: Type,
    },
    /// The words of an integer in two's complement, most significant first.
    Wide {
        int: WideInt,
    },
    FixedBytes {
        len: u64,
        packed_words: u64,
    },
    Bytes {
        message_words: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResultLayout {
    Unit,
    Scalar {
        ty: Type,
    },
    /// The bytes of an integer in two's complement, most significant first.
    Wide {
        int: WideInt,
    },
    FixedBytes {
        len: u64,
        packed_words: u64,
    },
    ByteStruct {
        name: String,
        fields: Vec<(String, u64)>,
        len: u64,
        packed_words: u64,
    },
    Bytes {
        capacity_words: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgSpec {
    pub name: String,
    pub ty: Type,
    pub layout: ArgLayout,
    pub first_word: u16,
    pub words: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultSpec {
    pub ty: Type,
    pub layout: ResultLayout,
    pub stack_words: u16,
}

impl ResultSpec {
    pub fn wire_type(&self) -> Type {
        match self.layout {
            ResultLayout::ByteStruct { len, .. } => {
                Type::Array(Box::new(Type::U(milkybar_lang::Bits::B8)), len)
            }
            _ => self.ty.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub symbol: String,
    pub function_index: usize,
    pub source_function: usize,
    pub nargs: u16,
    pub nrets: u16,
    pub args: Vec<ArgSpec>,
    pub result: ResultSpec,
    pub rejection_tags: Vec<RejectTag>,
    pub artifact_hash: [u8; 32],
}

impl Manifest {
    pub fn rejection_tag(&self, origin: RevertOrigin, word: VmU256) -> Option<&RejectTag> {
        let tag = word.as_u64()?;
        self.rejection_tags.iter().find(|t| t.matches(origin, tag))
    }

    pub fn rejection_tag_from_output(
        &self,
        origin: RevertOrigin,
        output: &[u8],
    ) -> Option<&RejectTag> {
        if output.len() as u64 != WORD_BYTES {
            return None;
        }
        self.rejection_tag(origin, VmU256::from_be_slice(output))
    }

    pub fn encode_args(&self, args: &[Value]) -> Result<Vec<VmU256>, EncodeError> {
        if args.len() != self.args.len() {
            return Err(EncodeError::Arity {
                expected: self.args.len(),
                found: args.len(),
            });
        }
        let mut words = Vec::with_capacity(self.nargs as usize);
        for (index, (spec, value)) in self.args.iter().zip(args).enumerate() {
            match &spec.layout {
                ArgLayout::Scalar { ty } => {
                    words.push(encode_scalar(ty, value, index, &spec.name)?);
                }
                ArgLayout::Wide { int } => {
                    let Value::Wide(wide) = value else {
                        return Err(EncodeError::ArgumentType {
                            index,
                            name: spec.name.clone(),
                            expected: Type::Wide(*int),
                            found: value_kind(value),
                        });
                    };
                    if !int.contains(&wide.value) {
                        return Err(EncodeError::OutOfRange {
                            index,
                            name: spec.name.clone(),
                            ty: Type::Wide(*int),
                        });
                    }
                    let slots = word_slots(&wide.value, int.words());
                    words.extend(slots.iter().rev().map(|word| VmU256(word.limbs)));
                }
                ArgLayout::FixedBytes { len, packed_words } => {
                    let bytes = fixed_bytes_from_value(value, *len, index, &spec.name)?;
                    debug_assert_eq!(ceil_words(bytes.len() as u64), *packed_words);
                    words.extend(pack_bytes(&bytes));
                }
                ArgLayout::Bytes { message_words } => {
                    let Value::Bytes(bytes) = value else {
                        return Err(EncodeError::ArgumentType {
                            index,
                            name: spec.name.clone(),
                            expected: Type::Bytes,
                            found: value_kind(value),
                        });
                    };
                    let got_words = ceil_words(bytes.len() as u64);
                    if got_words != *message_words {
                        return Err(EncodeError::BytesWordCount {
                            index,
                            name: spec.name.clone(),
                            expected_words: *message_words,
                            got_words,
                        });
                    }
                    words.extend(pack_bytes(bytes));
                    words.push(VmU256::from_u64(bytes.len() as u64));
                }
            }
        }
        if words.len() != self.nargs as usize {
            return Err(EncodeError::WordCount {
                expected: self.nargs as usize,
                got: words.len(),
            });
        }
        Ok(words)
    }

    pub fn decode_result(&self, output: &[u8]) -> Result<Value, DecodeError> {
        match &self.result.layout {
            ResultLayout::Unit => {
                if output.is_empty() {
                    Ok(Value::Unit)
                } else {
                    Err(DecodeError::OutputLength {
                        expected: 0,
                        found: output.len(),
                    })
                }
            }
            ResultLayout::Scalar { ty } => {
                if output.len() as u64 != WORD_BYTES {
                    return Err(DecodeError::OutputLength {
                        expected: WORD_BYTES,
                        found: output.len(),
                    });
                }
                decode_scalar(ty, VmU256::from_be_slice(output))
            }
            ResultLayout::Wide { int } => {
                let expected = int.words() * WORD_BYTES;
                if output.len() as u64 != expected {
                    return Err(DecodeError::OutputLength {
                        expected,
                        found: output.len(),
                    });
                }
                Ok(Value::Wide(Wide {
                    value: int.wrap(Integer::from_be_bytes(output)),
                    words: int.words(),
                }))
            }
            ResultLayout::FixedBytes { len, .. } => {
                if output.len() as u64 != *len {
                    return Err(DecodeError::OutputLength {
                        expected: *len,
                        found: output.len(),
                    });
                }
                Ok(byte_array(output))
            }
            ResultLayout::ByteStruct { fields, len, .. } => {
                if output.len() as u64 != *len {
                    return Err(DecodeError::OutputLength {
                        expected: *len,
                        found: output.len(),
                    });
                }
                let mut rest = output;
                let fields = fields.iter().map(|(_, n)| {
                    let (head, tail) = rest.split_at(*n as usize);
                    rest = tail;
                    byte_array(head)
                });
                Ok(Value::Struct(fields.collect()))
            }
            ResultLayout::Bytes { capacity_words } => {
                let max_bytes = capacity_words.saturating_mul(WORD_BYTES);
                if output.len() as u64 > max_bytes {
                    return Err(DecodeError::OutputTooLong {
                        max_bytes,
                        found: output.len(),
                    });
                }
                Ok(Value::Bytes(output.to_vec()))
            }
        }
    }
}

fn byte_array(bytes: &[u8]) -> Value {
    Value::Array(
        bytes
            .iter()
            .map(|byte| Value::Int(LangU256::from_u64(u64::from(*byte))))
            .collect(),
    )
}

fn value_kind(value: &Value) -> &'static str {
    match value {
        Value::Int(_) | Value::Wide(_) => "int",
        Value::Bool(_) => "bool",
        Value::Bytes(_) => "bytes",
        Value::Unit => "unit",
        Value::Array(_) => "array",
        Value::Struct(_) => "struct",
    }
}

fn encode_scalar(
    ty: &Type,
    value: &Value,
    index: usize,
    name: &str,
) -> Result<VmU256, EncodeError> {
    match (ty.int(), value) {
        (Some(int), Value::Int(v)) => {
            if !int.contains(*v) {
                return Err(EncodeError::OutOfRange {
                    index,
                    name: name.to_string(),
                    ty: ty.clone(),
                });
            }
            Ok(encode_int(int, *v))
        }
        (None, Value::Bool(b)) if *ty == Type::Bool => Ok(VmU256::from_u64(u64::from(*b))),
        _ => Err(EncodeError::ArgumentType {
            index,
            name: name.to_string(),
            expected: ty.clone(),
            found: value_kind(value),
        }),
    }
}

fn fixed_bytes_from_value(
    value: &Value,
    len: u64,
    index: usize,
    name: &str,
) -> Result<Vec<u8>, EncodeError> {
    let Value::Array(items) = value else {
        return Err(EncodeError::ArgumentType {
            index,
            name: name.to_string(),
            expected: Type::Array(Box::new(Type::U(milkybar_lang::Bits::B8)), len),
            found: value_kind(value),
        });
    };
    if items.len() as u64 != len {
        return Err(EncodeError::ArrayLength {
            index,
            name: name.to_string(),
            expected: len,
            found: items.len(),
        });
    }
    let mut bytes = Vec::with_capacity(items.len());
    for item in items {
        let Value::Int(v) = item else {
            return Err(EncodeError::ArgumentType {
                index,
                name: name.to_string(),
                expected: Type::U(milkybar_lang::Bits::B8),
                found: value_kind(item),
            });
        };
        if !milkybar_lang::Bits::B8.contains(*v) {
            return Err(EncodeError::OutOfRange {
                index,
                name: name.to_string(),
                ty: Type::U(milkybar_lang::Bits::B8),
            });
        }
        bytes.push((v.limbs[0] & 0xFF) as u8);
    }
    Ok(bytes)
}

fn decode_scalar(ty: &Type, word: VmU256) -> Result<Value, DecodeError> {
    if let Some(int) = ty.int() {
        return decode_int(int, word)
            .map(Value::Int)
            .ok_or_else(|| DecodeError::OutOfRange { ty: ty.clone() });
    }
    match ty {
        Type::Bool => {
            if word == VmU256::from_u64(0) {
                Ok(Value::Bool(false))
            } else if word == VmU256::from_u64(1) {
                Ok(Value::Bool(true))
            } else {
                Err(DecodeError::OutOfRange { ty: ty.clone() })
            }
        }
        _ => Err(DecodeError::OutOfRange { ty: ty.clone() }),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EncodeError {
    Arity {
        expected: usize,
        found: usize,
    },
    ArgumentType {
        index: usize,
        name: String,
        expected: Type,
        found: &'static str,
    },
    ArrayLength {
        index: usize,
        name: String,
        expected: u64,
        found: usize,
    },
    OutOfRange {
        index: usize,
        name: String,
        ty: Type,
    },
    BytesWordCount {
        index: usize,
        name: String,
        expected_words: u64,
        got_words: u64,
    },
    WordCount {
        expected: usize,
        got: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Arity { expected, found } => {
                write!(f, "expected {expected} arguments, found {found}")
            }
            Self::ArgumentType {
                index,
                name,
                expected,
                found,
            } => write!(
                f,
                "argument {index} (`{name}`): expected `{expected}`, found {found}"
            ),
            Self::ArrayLength {
                index,
                name,
                expected,
                found,
            } => write!(
                f,
                "argument {index} (`{name}`): expected {expected} elements, found {found}"
            ),
            Self::OutOfRange { index, name, ty } => {
                write!(f, "argument {index} (`{name}`): value does not fit `{ty}`")
            }
            Self::BytesWordCount {
                index,
                name,
                expected_words,
                got_words,
            } => write!(
                f,
                "argument {index} (`{name}`): entry is lowered for {expected_words} message words, input needs {got_words}"
            ),
            Self::WordCount { expected, got } => {
                write!(f, "encoded {got} words; manifest declares {expected}")
            }
        }
    }
}

impl std::error::Error for EncodeError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    OutputLength { expected: u64, found: usize },
    OutputTooLong { max_bytes: u64, found: usize },
    OutOfRange { ty: Type },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutputLength { expected, found } => {
                write!(f, "expected {expected} output bytes, found {found}")
            }
            Self::OutputTooLong { max_bytes, found } => {
                write!(f, "output is {found} bytes; entry capacity is {max_bytes}")
            }
            Self::OutOfRange { ty } => {
                write!(f, "result word does not inhabit `{ty}`")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Clone, Debug)]
pub(crate) struct EntryPlan {
    pub params: Vec<EntryParamPlan>,
    pub nargs: u16,
    pub result: EntryResultPlan,
}

#[derive(Clone, Debug)]
pub(crate) struct EntryParamPlan {
    pub name: String,
    pub ty: Type,
    pub layout: ArgLayout,
    pub first_word: u16,
    pub words: u16,
}

#[derive(Clone, Debug)]
pub(crate) enum EntryResultPlan {
    Unit,
    Scalar {
        ty: Type,
    },
    Wide {
        int: WideInt,
    },
    FixedBytes {
        ty: Type,
        len: u64,
        packed_words: u64,
    },
    ByteStruct {
        ty: Type,
        name: String,
        fields: Vec<(String, u64)>,
        len: u64,
        packed_words: u64,
    },
    Bytes {
        ty: Type,
        capacity_words: u64,
    },
}

impl EntryResultPlan {
    pub fn stack_words(&self) -> u64 {
        match self {
            Self::Unit => 0,
            Self::Scalar { .. } => 1,
            Self::Wide { int } => int.words(),
            Self::FixedBytes { packed_words, .. } | Self::ByteStruct { packed_words, .. } => {
                *packed_words
            }
            Self::Bytes { capacity_words, .. } => capacity_words.saturating_add(1),
        }
    }

    pub fn ret_type(&self) -> Type {
        match self {
            Self::Unit => Type::Unit,
            Self::Wide { int } => Type::Wide(*int),
            Self::Scalar { ty }
            | Self::FixedBytes { ty, .. }
            | Self::ByteStruct { ty, .. }
            | Self::Bytes { ty, .. } => ty.clone(),
        }
    }

    pub fn layout(&self) -> ResultLayout {
        match self {
            Self::Unit => ResultLayout::Unit,
            Self::Scalar { ty } => ResultLayout::Scalar { ty: ty.clone() },
            Self::Wide { int } => ResultLayout::Wide { int: *int },
            Self::FixedBytes {
                len, packed_words, ..
            } => ResultLayout::FixedBytes {
                len: *len,
                packed_words: *packed_words,
            },
            Self::ByteStruct {
                name,
                fields,
                len,
                packed_words,
                ..
            } => ResultLayout::ByteStruct {
                name: name.clone(),
                fields: fields.clone(),
                len: *len,
                packed_words: *packed_words,
            },
            Self::Bytes { capacity_words, .. } => ResultLayout::Bytes {
                capacity_words: *capacity_words,
            },
        }
    }
}

impl EntryPlan {
    pub fn manifest(
        &self,
        symbol: &str,
        function_index: usize,
        source_function: usize,
        rejection_tags: Vec<RejectTag>,
        artifact_hash: [u8; 32],
    ) -> Manifest {
        let args = self
            .params
            .iter()
            .map(|param| ArgSpec {
                name: param.name.clone(),
                ty: param.ty.clone(),
                layout: param.layout.clone(),
                first_word: param.first_word,
                words: param.words,
            })
            .collect();
        Manifest {
            symbol: symbol.to_string(),
            function_index,
            source_function,
            nargs: self.nargs,
            nrets: 0,
            args,
            result: ResultSpec {
                ty: self.result.ret_type(),
                layout: self.result.layout(),
                stack_words: self.result.stack_words() as u16,
            },
            rejection_tags,
            artifact_hash,
        }
    }
}

pub(crate) fn is_entry_scalar(ty: &Type) -> bool {
    matches!(ty, Type::U(_) | Type::I(_) | Type::Bool)
}

fn byte_struct(ty: &Type, structs: &[StructDef]) -> Option<(String, Vec<(String, u64)>)> {
    let Type::Struct(id) = ty else {
        return None;
    };
    let def = structs.get(*id).filter(|def| !def.opaque)?;
    let fields = def
        .fields
        .iter()
        .map(|(name, ty)| Some((name.clone(), fixed_byte_array_len(ty)?)))
        .collect::<Option<_>>()?;
    Some((def.name.clone(), fields))
}

pub(crate) fn entry_plan(
    func: &ir::FuncDef,
    structs: &[StructDef],
    shape: &EntryShape,
) -> Result<EntryPlan, Vec<LowerError>> {
    let mut errors = Vec::new();
    let bytes_params: Vec<&str> = func
        .params
        .iter()
        .filter(|(_, ty)| *ty == Type::Bytes)
        .map(|(name, _)| name.as_str())
        .collect();
    for key in shape.bytes_arg_words.keys() {
        if !bytes_params.contains(&key.as_str()) {
            errors.push(LowerError {
                span: func.span,
                kind: LowerErrorKind::InvalidEntryShape(format!(
                    "`{key}` is not a `bytes` parameter of entry `{}`",
                    func.name
                )),
            });
        }
    }
    if shape.bytes_result_words.is_some() && func.ret != Type::Bytes {
        errors.push(LowerError {
            span: func.span,
            kind: LowerErrorKind::InvalidEntryShape(format!(
                "bytes_result_words is set, but entry `{}` does not return `bytes`",
                func.name
            )),
        });
    }

    let mut params = Vec::with_capacity(func.params.len());
    let mut next_word: u64 = 0;
    let mut nargs_ok = true;
    for (name, ty) in &func.params {
        let layout = match ty {
            Type::Bytes => {
                if let Some(&message_words) = shape.bytes_arg_words.get(name) {
                    let words = message_words.saturating_add(1);
                    if words > u64::from(u16::MAX) {
                        errors.push(LowerError {
                            span: func.span,
                            kind: LowerErrorKind::EntryWordsTooLarge {
                                what: "parameter",
                                words,
                            },
                        });
                        nargs_ok = false;
                        continue;
                    }
                    ArgLayout::Bytes { message_words }
                } else {
                    errors.push(LowerError {
                        span: func.span,
                        kind: LowerErrorKind::MissingEntryCapacity(format!("parameter `{name}`")),
                    });
                    nargs_ok = false;
                    continue;
                }
            }
            _ if fixed_byte_array_len(ty).is_some() => {
                let len = fixed_byte_array_len(ty).expect("checked above");
                let packed_words = ceil_words(len);
                if packed_words > u64::from(u16::MAX) {
                    errors.push(LowerError {
                        span: func.span,
                        kind: LowerErrorKind::EntryWordsTooLarge {
                            what: "parameter",
                            words: packed_words,
                        },
                    });
                    nargs_ok = false;
                    continue;
                }
                ArgLayout::FixedBytes { len, packed_words }
            }
            _ if is_entry_scalar(ty) => ArgLayout::Scalar { ty: ty.clone() },
            Type::Wide(int) => ArgLayout::Wide { int: *int },
            _ => {
                errors.push(LowerError {
                    span: func.span,
                    kind: LowerErrorKind::UnsupportedType {
                        what: "parameter type",
                        ty: ty.clone(),
                    },
                });
                nargs_ok = false;
                continue;
            }
        };
        let words = match &layout {
            ArgLayout::Scalar { .. } => 1,
            ArgLayout::Wide { int } => int.words(),
            ArgLayout::FixedBytes { packed_words, .. } => *packed_words,
            ArgLayout::Bytes { message_words } => message_words.saturating_add(1),
        };
        let Some(first_word) = next_word.checked_add(words) else {
            errors.push(LowerError {
                span: func.span,
                kind: LowerErrorKind::EntryWordsTooLarge {
                    what: "parameter list",
                    words: u64::MAX,
                },
            });
            nargs_ok = false;
            continue;
        };
        if first_word > u64::from(u16::MAX) {
            errors.push(LowerError {
                span: func.span,
                kind: LowerErrorKind::EntryWordsTooLarge {
                    what: "parameter list",
                    words: first_word,
                },
            });
            nargs_ok = false;
            continue;
        }
        params.push(EntryParamPlan {
            name: name.clone(),
            ty: ty.clone(),
            layout,
            first_word: next_word as u16,
            words: words as u16,
        });
        next_word = first_word;
    }

    let byte_struct = byte_struct(&func.ret, structs);
    let result = match &func.ret {
        Type::Unit => Some(EntryResultPlan::Unit),
        _ if is_entry_scalar(&func.ret) => Some(EntryResultPlan::Scalar {
            ty: func.ret.clone(),
        }),
        Type::Wide(int) => Some(EntryResultPlan::Wide { int: *int }),
        _ if fixed_byte_array_len(&func.ret).is_some() || byte_struct.is_some() => {
            let len = match &byte_struct {
                Some((_, fields)) => fields
                    .iter()
                    .try_fold(0u64, |sum, (_, len)| sum.checked_add(*len)),
                None => fixed_byte_array_len(&func.ret),
            };
            let packed_words = len.map_or(u64::MAX, ceil_words);
            if packed_words > u64::from(u16::MAX) {
                errors.push(LowerError {
                    span: func.span,
                    kind: LowerErrorKind::EntryWordsTooLarge {
                        what: "result",
                        words: packed_words,
                    },
                });
                None
            } else {
                let ty = func.ret.clone();
                let len = len.expect("a summed length fits its packed words");
                Some(match byte_struct {
                    Some((name, fields)) => EntryResultPlan::ByteStruct {
                        ty,
                        name,
                        fields,
                        len,
                        packed_words,
                    },
                    None => EntryResultPlan::FixedBytes {
                        ty,
                        len,
                        packed_words,
                    },
                })
            }
        }
        Type::Bytes => {
            if let Some(capacity_words) = shape.bytes_result_words {
                let stack_words = capacity_words.saturating_add(1);
                if stack_words > u64::from(u16::MAX) {
                    errors.push(LowerError {
                        span: func.span,
                        kind: LowerErrorKind::EntryWordsTooLarge {
                            what: "result",
                            words: stack_words,
                        },
                    });
                    None
                } else {
                    Some(EntryResultPlan::Bytes {
                        ty: func.ret.clone(),
                        capacity_words,
                    })
                }
            } else {
                errors.push(LowerError {
                    span: func.span,
                    kind: LowerErrorKind::MissingEntryCapacity("result".to_string()),
                });
                None
            }
        }
        _ => {
            errors.push(LowerError {
                span: func.span,
                kind: LowerErrorKind::UnsupportedType {
                    what: "return type",
                    ty: func.ret.clone(),
                },
            });
            None
        }
    };

    if !errors.is_empty() {
        return Err(errors);
    }
    let result = result.expect("no errors implies a resolved result");
    if !nargs_ok {
        return Err(errors);
    }
    Ok(EntryPlan {
        params,
        nargs: next_word as u16,
        result,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use milkybar_lang::preview;

    fn compile(source: &str) -> ir::Program {
        let loaded = preview::check("main.mb", |_| Some(source.to_string()));
        loaded.checked.expect("the source checks").program
    }

    #[test]
    fn entry_fixed_bytes_word_limit_boundary() {
        let max_len = u64::from(u16::MAX) * 32;
        let at_source = format!("fn f(a: [u8; {max_len}]) -> u8 {{ return a[0]; }}");
        let at_program = compile(&at_source);
        let at_func = at_program
            .funcs
            .iter()
            .find(|func| func.name == "f")
            .expect("entry function");
        let plan = entry_plan(at_func, &at_program.structs, &EntryShape::new())
            .expect("u16::MAX packed entry words are within the limit");
        assert_eq!(plan.nargs, u16::MAX);
        assert!(matches!(
            plan.params[0].layout,
            ArgLayout::FixedBytes { packed_words, .. } if packed_words == u64::from(u16::MAX)
        ));

        let over_len = max_len + 1;
        let over_source = format!("fn f(a: [u8; {over_len}]) -> u8 {{ return a[0]; }}");
        let over_program = compile(&over_source);
        let over_func = over_program
            .funcs
            .iter()
            .find(|func| func.name == "f")
            .expect("entry function");
        let errors = entry_plan(over_func, &over_program.structs, &EntryShape::new())
            .expect_err("u16::MAX + 1 packed entry words must be rejected");
        assert!(errors.iter().any(|error| matches!(
            error.kind,
            LowerErrorKind::EntryWordsTooLarge { what: "parameter", words }
                if words == u64::from(u16::MAX) + 1
        )));
    }
}
