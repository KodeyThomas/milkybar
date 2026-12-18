//! Entry ABI: shapes, the manifest, and argument/result codecs.
//!
//! Arguments are big-endian words, `arg_0` deepest: a scalar is one word,
//! `[u8; N]` is packed words, and `bytes` is its packed message words then a
//! length word. `bytes` word counts are fixed per lowering by [`EntryShape`].

use std::collections::BTreeMap;
use std::fmt;

use milkybar_lang::ir;
use milkybar_lang::types::Type;
use milkybar_lang::u256::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_vm::u256::U256 as VmU256;

use crate::error::{LowerError, LowerErrorKind};
use crate::{RejectTag, fixed_byte_array_len, is_scalar};

pub(crate) fn ceil_words(len: u64) -> u64 {
    len.div_ceil(32)
}

/// Word capacities for `bytes` entry parameters (exactly `ceil(len / 32)`
/// message words) and the `bytes` result (at most `32 * r` bytes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryShape {
    bytes_arg_words: BTreeMap<String, u64>,
    bytes_result_words: Option<u64>,
}

impl EntryShape {
    pub fn new() -> EntryShape {
        EntryShape::default()
    }

    pub fn with_bytes_arg(mut self, name: &str, message_words: u64) -> EntryShape {
        self.bytes_arg_words.insert(name.to_string(), message_words);
        self
    }

    pub fn with_bytes_result(mut self, capacity_words: u64) -> EntryShape {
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

/// How one entry parameter is encoded in the initial stack words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgLayout {
    Scalar {
        ty: Type,
    },
    /// `ceil(len / 32)` packed words, zero padded at the end.
    FixedBytes {
        len: u64,
        packed_words: u64,
    },
    /// Packed message words, then the length word on top.
    Bytes {
        message_words: u64,
    },
}

/// How the wrapper returns the entry result over `RETURN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResultLayout {
    Unit,
    Scalar { ty: Type },
    FixedBytes { len: u64, packed_words: u64 },
    Bytes { capacity_words: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArgSpec {
    pub name: String,
    pub ty: Type,
    pub layout: ArgLayout,
    /// Index of this parameter's first stack word.
    pub first_word: u16,
    /// Total stack words consumed by this parameter.
    pub words: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultSpec {
    pub ty: Type,
    pub layout: ResultLayout,
    /// Words the source entry returns to the wrapper.
    pub stack_words: u16,
}

/// Entry binding, argument/result layout and rejection tags of an artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub symbol: String,
    /// VM function index of the synthetic top-level entry wrapper.
    pub function_index: usize,
    /// VM function index of the lowered source entry.
    pub source_function: usize,
    pub nargs: u16,
    /// Always 0: results leave through `RETURN`.
    pub nrets: u16,
    pub args: Vec<ArgSpec>,
    pub result: ResultSpec,
    pub rejection_tags: Vec<RejectTag>,
    pub artifact_hash: [u8; 32],
}

impl Manifest {
    /// Resolve a 32-byte rejection tag word to its source site.
    pub fn rejection_tag(&self, word: VmU256) -> Option<&RejectTag> {
        let tag = word.as_u64()?;
        self.rejection_tags.iter().find(|t| t.tag == tag)
    }

    /// Resolve `REVERT` output that is exactly one tag word.
    pub fn rejection_tag_from_output(&self, output: &[u8]) -> Option<&RejectTag> {
        if output.len() != 32 {
            return None;
        }
        self.rejection_tag(VmU256::from_be_slice(output))
    }

    /// Encode typed source values into the entry's initial stack words.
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

    /// Decode `RETURN` output bytes into a typed source value.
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
                if output.len() != 32 {
                    return Err(DecodeError::OutputLength {
                        expected: 32,
                        found: output.len(),
                    });
                }
                decode_scalar(ty, VmU256::from_be_slice(output))
            }
            ResultLayout::FixedBytes { len, .. } => {
                if output.len() as u64 != *len {
                    return Err(DecodeError::OutputLength {
                        expected: *len,
                        found: output.len(),
                    });
                }
                Ok(Value::Array(
                    output
                        .iter()
                        .map(|byte| Value::Int(LangU256::from_u64(u64::from(*byte))))
                        .collect(),
                ))
            }
            ResultLayout::Bytes { capacity_words } => {
                let max_bytes = capacity_words.saturating_mul(32);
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

fn pack_bytes(bytes: &[u8]) -> Vec<VmU256> {
    bytes
        .chunks(32)
        .map(|chunk| {
            let mut buf = [0u8; 32];
            buf[..chunk.len()].copy_from_slice(chunk);
            VmU256::from_be_slice(&buf)
        })
        .collect()
}

fn value_kind(value: &Value) -> &'static str {
    match value {
        Value::Int(_) => "int",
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
    match (ty, value) {
        (Type::U(bits), Value::Int(v)) => {
            let checked = v.truncate(bits.width());
            if checked != *v {
                return Err(EncodeError::OutOfRange {
                    index,
                    name: name.to_string(),
                    ty: ty.clone(),
                });
            }
            Ok(VmU256(v.limbs))
        }
        (Type::Bool, Value::Bool(b)) => Ok(VmU256::from_u64(u64::from(*b))),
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
        if v.truncate(8) != *v {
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
    match ty {
        Type::U(bits) => {
            let value = LangU256 { limbs: word.0 };
            if value.truncate(bits.width()) != value {
                return Err(DecodeError::OutOfRange { ty: ty.clone() });
            }
            Ok(Value::Int(value))
        }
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
            EncodeError::Arity { expected, found } => {
                write!(f, "expected {expected} arguments, found {found}")
            }
            EncodeError::ArgumentType {
                index,
                name,
                expected,
                found,
            } => write!(
                f,
                "argument {index} (`{name}`): expected `{expected}`, found {found}"
            ),
            EncodeError::ArrayLength {
                index,
                name,
                expected,
                found,
            } => write!(
                f,
                "argument {index} (`{name}`): expected {expected} elements, found {found}"
            ),
            EncodeError::OutOfRange { index, name, ty } => {
                write!(f, "argument {index} (`{name}`): value does not fit `{ty}`")
            }
            EncodeError::BytesWordCount {
                index,
                name,
                expected_words,
                got_words,
            } => write!(
                f,
                "argument {index} (`{name}`): entry is lowered for {expected_words} message words, input needs {got_words}"
            ),
            EncodeError::WordCount { expected, got } => {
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
            DecodeError::OutputLength { expected, found } => {
                write!(f, "expected {expected} output bytes, found {found}")
            }
            DecodeError::OutputTooLong { max_bytes, found } => {
                write!(f, "output is {found} bytes; entry capacity is {max_bytes}")
            }
            DecodeError::OutOfRange { ty } => {
                write!(f, "result word does not inhabit `{ty}`")
            }
        }
    }
}

impl std::error::Error for DecodeError {}

#[derive(Clone, Debug)]
pub(crate) struct EntryPlan {
    pub params: Vec<ArgSpec>,
    pub nargs: u16,
    pub result: ResultSpec,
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
        Manifest {
            symbol: symbol.to_string(),
            function_index,
            source_function,
            nargs: self.nargs,
            nrets: 0,
            args: self.params.clone(),
            result: self.result.clone(),
            rejection_tags,
            artifact_hash,
        }
    }
}

/// Checks the entry's signature against `shape`. Errors carry the function
/// span: the IR keeps no per-parameter spans.
pub(crate) fn entry_plan(
    func: &ir::FuncDef,
    shape: &EntryShape,
) -> Result<EntryPlan, Vec<LowerError>> {
    let mut errors = Vec::new();
    let mut err = |kind| errors.push(LowerError::new(func.span, kind));
    for key in shape.bytes_arg_words.keys() {
        if !func
            .params
            .iter()
            .any(|(name, ty)| name == key && *ty == Type::Bytes)
        {
            err(LowerErrorKind::InvalidEntryShape(format!(
                "`{key}` is not a `bytes` parameter of entry `{}`",
                func.name
            )));
        }
    }
    if shape.bytes_result_words.is_some() && func.ret != Type::Bytes {
        err(LowerErrorKind::InvalidEntryShape(format!(
            "bytes_result_words is set, but entry `{}` does not return `bytes`",
            func.name
        )));
    }
    let too_large = |what, words| LowerErrorKind::EntryWordsTooLarge { what, words };
    let max = u64::from(u16::MAX);

    let mut params = Vec::with_capacity(func.params.len());
    let mut next_word: u64 = 0;
    for (name, ty) in &func.params {
        let layout = if *ty == Type::Bytes {
            let Some(&message_words) = shape.bytes_arg_words.get(name) else {
                err(LowerErrorKind::MissingEntryCapacity(format!(
                    "parameter `{name}`"
                )));
                continue;
            };
            ArgLayout::Bytes { message_words }
        } else if let Some(len) = fixed_byte_array_len(ty) {
            ArgLayout::FixedBytes {
                len,
                packed_words: ceil_words(len),
            }
        } else if is_scalar(ty) {
            ArgLayout::Scalar { ty: ty.clone() }
        } else {
            err(LowerErrorKind::UnsupportedType {
                what: "parameter type",
                ty: ty.clone(),
            });
            continue;
        };
        let words = match &layout {
            ArgLayout::Scalar { .. } => 1,
            ArgLayout::FixedBytes { packed_words, .. } => *packed_words,
            ArgLayout::Bytes { message_words } => message_words.saturating_add(1),
        };
        if words > max {
            err(too_large("parameter", words));
            continue;
        }
        let end = next_word.saturating_add(words);
        if end > max {
            err(too_large("parameter list", end));
            continue;
        }
        params.push(ArgSpec {
            name: name.clone(),
            ty: ty.clone(),
            layout,
            first_word: next_word as u16,
            words: words as u16,
        });
        next_word = end;
    }

    let layout = if func.ret == Type::Unit {
        Some(ResultLayout::Unit)
    } else if is_scalar(&func.ret) {
        Some(ResultLayout::Scalar {
            ty: func.ret.clone(),
        })
    } else if let Some(len) = fixed_byte_array_len(&func.ret) {
        Some(ResultLayout::FixedBytes {
            len,
            packed_words: ceil_words(len),
        })
    } else if func.ret == Type::Bytes {
        match shape.bytes_result_words {
            Some(capacity_words) => Some(ResultLayout::Bytes { capacity_words }),
            None => {
                err(LowerErrorKind::MissingEntryCapacity("result".to_string()));
                None
            }
        }
    } else {
        err(LowerErrorKind::UnsupportedType {
            what: "return type",
            ty: func.ret.clone(),
        });
        None
    };
    let stack_words = layout.as_ref().map(ResultLayout::stack_words);
    if let Some(words) = stack_words.filter(|w| *w > max) {
        err(too_large("result", words));
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(EntryPlan {
        params,
        nargs: next_word as u16,
        result: ResultSpec {
            ty: func.ret.clone(),
            layout: layout.expect("no errors"),
            stack_words: stack_words.expect("no errors") as u16,
        },
    })
}

impl ResultLayout {
    pub(crate) fn stack_words(&self) -> u64 {
        match self {
            ResultLayout::Unit => 0,
            ResultLayout::Scalar { .. } => 1,
            ResultLayout::FixedBytes { packed_words, .. } => *packed_words,
            ResultLayout::Bytes { capacity_words } => capacity_words.saturating_add(1),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use milkybar_lang::compile;

    #[test]
    fn entry_fixed_bytes_word_limit_boundary() {
        let max_len = u64::from(u16::MAX) * 32;
        let at_source = format!("fn f(a: [u8; {max_len}]) -> u8 {{ return a[0]; }}");
        let at_program = compile(&at_source).expect("boundary entry compiles");
        let at_func = at_program
            .funcs
            .iter()
            .find(|func| func.name == "f")
            .expect("entry function");
        let plan = entry_plan(at_func, &EntryShape::new())
            .expect("u16::MAX packed entry words are within the limit");
        assert_eq!(plan.nargs, u16::MAX);
        assert!(matches!(
            plan.params[0].layout,
            ArgLayout::FixedBytes { packed_words, .. } if packed_words == u64::from(u16::MAX)
        ));

        let over_len = max_len + 1;
        let over_source = format!("fn f(a: [u8; {over_len}]) -> u8 {{ return a[0]; }}");
        let over_program = compile(&over_source).expect("over-boundary entry compiles");
        let over_func = over_program
            .funcs
            .iter()
            .find(|func| func.name == "f")
            .expect("entry function");
        let errors = entry_plan(over_func, &EntryShape::new())
            .expect_err("u16::MAX + 1 packed entry words must be rejected");
        assert!(errors.iter().any(|error| matches!(
            error.kind,
            LowerErrorKind::EntryWordsTooLarge { what: "parameter", words }
                if words == u64::from(u16::MAX) + 1
        )));
    }
}
