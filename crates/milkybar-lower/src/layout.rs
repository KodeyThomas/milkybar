use milkybar_lang::IntType;
use milkybar_lang::types::{Bits, StructDef, Type};
use milkybar_lang::u256::U256 as LangU256;
use milkybar_vm::u256::U256 as VmU256;

pub const WORD_BYTES: u64 = 32;

pub(crate) const WORD_BITS: u32 = 8 * WORD_BYTES as u32;

pub const MAX_LAYOUT_WORDS: u64 = u64::MAX / WORD_BYTES;

pub fn ceil_words(bytes: u64) -> u64 {
    bytes.div_ceil(WORD_BYTES)
}

pub(crate) fn encode_int(int: IntType, value: LangU256) -> VmU256 {
    VmU256(int.wrap(value).limbs)
}

pub(crate) fn decode_int(int: IntType, word: VmU256) -> Option<LangU256> {
    let value = LangU256 { limbs: word.0 };
    int.contains(value).then_some(value)
}

pub(crate) fn pack_bytes(bytes: &[u8]) -> impl Iterator<Item = VmU256> {
    bytes.chunks(WORD_BYTES as usize).map(|chunk| {
        let mut word = [0u8; WORD_BYTES as usize];
        word[..chunk.len()].copy_from_slice(chunk);
        VmU256::from_be_slice(&word)
    })
}

pub(crate) fn is_scalar(ty: &Type) -> bool {
    matches!(ty, Type::U(_) | Type::I(_) | Type::Bool | Type::Field(_))
}

pub(crate) fn fixed_byte_array_len(ty: &Type) -> Option<u64> {
    match ty {
        Type::Array(elem, len) if **elem == Type::U(Bits::B8) => Some(*len),
        _ => None,
    }
}

fn flat_words(ty: &Type, structs: &[StructDef]) -> Option<u64> {
    match ty {
        Type::Struct(id) => (structs.get(*id)?.fields.iter()).try_fold(0u64, |sum, (_, field)| {
            sum.checked_add(flat_words(field, structs)?)
        }),
        Type::Array(elem, len) => flat_words(elem, structs)?.checked_mul(*len),
        _ if is_scalar(ty) => Some(1),
        _ => None,
    }
}

pub(crate) fn aggregate_words(ty: &Type, structs: &[StructDef]) -> Option<u64> {
    if is_scalar(ty) {
        None
    } else {
        flat_words(ty, structs)
    }
}

pub(crate) fn field_layout(structs: &[StructDef], id: usize, field: usize) -> Option<(u64, &Type)> {
    let fields = &structs.get(id)?.fields;
    let offset = fields[..field].iter().try_fold(0u64, |sum, (_, ty)| {
        sum.checked_add(flat_words(ty, structs)?)
    })?;
    Some((offset, &fields.get(field)?.1))
}
