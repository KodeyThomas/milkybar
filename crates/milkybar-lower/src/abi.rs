//! Typed entry ABI: shapes, the entry manifest, and argument/result codecs.
//!
//! The VM initial stack carries words only. An entry parameter is encoded as
//! a sequence of big-endian 32-byte words in the order a caller pushes them
//! (`arg_0` deepest): scalars take one word, fixed byte arrays take packed
//! 32-byte words in memory order, and `bytes` takes `ceil(len / 32)` packed
//! message words followed by one length word. A `bytes` parameter's word
//! count depends on the input length, while a VM function's declared `nargs`
//! is static, so lowering is specialized to the message-word count declared
//! in [`EntryShape`]; [`Manifest::encode_args`] rejects an input whose word
//! count does not match that declaration.
//!
//! A result may also be a struct whose fields are all fixed byte arrays (WS14
//! M7). It is flattened in field order, so its bytes, words and gas are those of
//! a `[u8; N]` result of the summed length, and only the decoded value differs.

use std::collections::BTreeMap;
use std::fmt;

use milkybar_lang::ir;
use milkybar_lang::types::{StructDef, Type};
use milkybar_lang::u256::U256 as LangU256;
use milkybar_lang::value::Value;
use milkybar_vm::RevertOrigin;
use milkybar_vm::u256::U256 as VmU256;

use crate::error::{LowerError, LowerErrorKind};
use crate::{RejectTag, fixed_byte_array_len};

pub(crate) fn ceil_words(len: u64) -> u64 {
    len.div_ceil(32)
}

/// Declared word capacities for `bytes` entry parameters and results.
///
/// A `bytes` parameter lowered with `message_words = k` can serve every input
/// with `ceil(len / 32) == k`; its entry function consumes `k + 1` stack
/// words (message words followed by the length word). A `bytes` result with
/// `capacity_words = r` can return values up to `32 * r` bytes; the source
/// function returns `r` packed words plus a length word, and the wrapper
/// emits `RETURN(offset, length)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryShape {
    bytes_arg_words: BTreeMap<String, u64>,
    bytes_result_words: Option<u64>,
    bytes_capacity_words: u64,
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

    /// Raises the program-wide `bytes` capacity `K` to at least `words`, for
    /// programs that concatenate computed values beyond what their literals
    /// bound. A value that still outgrows `K` traps; it is never truncated.
    pub fn with_bytes_capacity(mut self, words: u64) -> EntryShape {
        self.bytes_capacity_words = words;
        self
    }

    pub fn bytes_capacity_words(&self) -> u64 {
        self.bytes_capacity_words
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
    /// One word; the typed value must fit its width (or be `bool`).
    Scalar { ty: Type },
    /// `packed_words = ceil(len / 32)` packed words in memory order, zero
    /// padded in the final word's low bytes.
    FixedBytes { len: u64, packed_words: u64 },
    /// `message_words` packed message words followed by one length word on
    /// top. The manifest's `nargs` is the sum over all parameters.
    Bytes { message_words: u64 },
}

/// How the wrapper returns the entry result over `RETURN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResultLayout {
    Unit,
    Scalar {
        ty: Type,
    },
    FixedBytes {
        len: u64,
        packed_words: u64,
    },
    /// A struct of fixed byte arrays, returned as the `len` bytes of its fields
    /// in order, exactly as a `[u8; len]` result.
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
    /// Index of this parameter's first stack word.
    pub first_word: u16,
    /// Total stack words consumed by this parameter.
    pub words: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultSpec {
    pub ty: Type,
    pub layout: ResultLayout,
    /// Words the source entry returns to the wrapper over `RET` (the wrapper
    /// itself declares `nrets == 0` and returns output bytes via `RETURN`).
    pub stack_words: u16,
}

impl ResultSpec {
    /// The result type as it crosses the ABI: `[u8; len]` for a struct of byte
    /// arrays, whose struct id means nothing outside its program; `ty` otherwise.
    pub fn wire_type(&self) -> Type {
        match self.layout {
            ResultLayout::ByteStruct { len, .. } => {
                Type::Array(Box::new(Type::U(milkybar_lang::Bits::B8)), len)
            }
            _ => self.ty.clone(),
        }
    }
}

/// Entry selection, argument/result layout and rejection-tag reporting for
/// one lowered artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub symbol: String,
    /// VM function index of the synthetic top-level entry wrapper.
    pub function_index: usize,
    /// VM function index of the lowered source entry.
    pub source_function: usize,
    pub nargs: u16,
    /// Always 0: `vm-isa-1` requires a manifest-selected top-level entry to
    /// return no stack words; results leave through `RETURN`.
    pub nrets: u16,
    pub args: Vec<ArgSpec>,
    pub result: ResultSpec,
    pub rejection_tags: Vec<RejectTag>,
    pub artifact_hash: [u8; 32],
}

impl Manifest {
    /// Resolve a 32-byte rejection tag word, reverted at `origin`, to its source site.
    pub fn rejection_tag(&self, origin: RevertOrigin, word: VmU256) -> Option<&RejectTag> {
        let tag = word.as_u64()?;
        self.rejection_tags.iter().find(|t| t.matches(origin, tag))
    }

    /// Resolve `REVERT` output bytes at `origin` to a rejection tag when the output is one
    /// 32-byte tag word.
    pub fn rejection_tag_from_output(
        &self,
        origin: RevertOrigin,
        output: &[u8],
    ) -> Option<&RejectTag> {
        if output.len() != 32 {
            return None;
        }
        self.rejection_tag(origin, VmU256::from_be_slice(output))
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

fn byte_array(bytes: &[u8]) -> Value {
    Value::Array(
        bytes
            .iter()
            .map(|byte| Value::Int(LangU256::from_u64(u64::from(*byte))))
            .collect(),
    )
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

// ---- lowering plans -------------------------------------------------------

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
            EntryResultPlan::Unit => 0,
            EntryResultPlan::Scalar { .. } => 1,
            EntryResultPlan::FixedBytes { packed_words, .. }
            | EntryResultPlan::ByteStruct { packed_words, .. } => *packed_words,
            EntryResultPlan::Bytes { capacity_words, .. } => capacity_words.saturating_add(1),
        }
    }

    pub fn ret_type(&self) -> Type {
        match self {
            EntryResultPlan::Unit => Type::Unit,
            EntryResultPlan::Scalar { ty }
            | EntryResultPlan::FixedBytes { ty, .. }
            | EntryResultPlan::ByteStruct { ty, .. }
            | EntryResultPlan::Bytes { ty, .. } => ty.clone(),
        }
    }

    pub fn layout(&self) -> ResultLayout {
        match self {
            EntryResultPlan::Unit => ResultLayout::Unit,
            EntryResultPlan::Scalar { ty } => ResultLayout::Scalar { ty: ty.clone() },
            EntryResultPlan::FixedBytes {
                len, packed_words, ..
            } => ResultLayout::FixedBytes {
                len: *len,
                packed_words: *packed_words,
            },
            EntryResultPlan::ByteStruct {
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
            EntryResultPlan::Bytes { capacity_words, .. } => ResultLayout::Bytes {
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

/// The scalars the entry ABI carries: integers and `bool`. A field-typed entry
/// parameter would need a canonical check at the boundary (WS16 §4.4), so it is
/// rejected, like a field result; an entry converts with `F::from_u256` and
/// `to_u256` instead.
fn is_entry_scalar(ty: &Type) -> bool {
    matches!(ty, Type::U(_) | Type::Bool)
}

/// The name and `(field, length)` list of a struct whose every field is a
/// fixed byte array, the one struct an entry may return.
fn byte_struct(ty: &Type, structs: &[StructDef]) -> Option<(String, Vec<(String, u64)>)> {
    let Type::Struct(id) = ty else {
        return None;
    };
    let def = structs.get(*id)?;
    let fields = def
        .fields
        .iter()
        .map(|(name, ty)| Some((name.clone(), fixed_byte_array_len(ty)?)))
        .collect::<Option<_>>()?;
    Some((def.name.clone(), fields))
}

/// Check the selected entry's signature and shape, returning its lowering
/// plan. Signature errors are reported at the function span because the IR
/// does not keep per-parameter spans.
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
            Type::Bytes => match shape.bytes_arg_words.get(name) {
                Some(&message_words) => {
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
                }
                None => {
                    errors.push(LowerError {
                        span: func.span,
                        kind: LowerErrorKind::MissingEntryCapacity(format!("parameter `{name}`")),
                    });
                    nargs_ok = false;
                    continue;
                }
            },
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
        Type::Bytes => match shape.bytes_result_words {
            Some(capacity_words) => {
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
            }
            None => {
                errors.push(LowerError {
                    span: func.span,
                    kind: LowerErrorKind::MissingEntryCapacity("result".to_string()),
                });
                None
            }
        },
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
        let plan = entry_plan(at_func, &at_program.structs, &EntryShape::new())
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
        let errors = entry_plan(over_func, &over_program.structs, &EntryShape::new())
            .expect_err("u16::MAX + 1 packed entry words must be rejected");
        assert!(errors.iter().any(|error| matches!(
            error.kind,
            LowerErrorKind::EntryWordsTooLarge { what: "parameter", words }
                if words == u64::from(u16::MAX) + 1
        )));
    }
}
