use milkybar_lang::IntType;
use milkybar_lang::ir;
use milkybar_lang::types::{Bits, FieldDef, StructDef, Type};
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

pub(crate) fn fixed_byte_array_len(ty: &Type) -> Option<u64> {
    match ty {
        Type::Array(elem, len) if **elem == Type::U(Bits::B8) => Some(*len),
        _ => None,
    }
}

/// How the values of a program lie in memory.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layout<'a> {
    pub structs: &'a [StructDef],
    pub fields: &'a [FieldDef],
}

impl<'a> Layout<'a> {
    pub fn of(program: &'a ir::Program) -> Self {
        Self {
            structs: &program.structs,
            fields: &program.fields,
        }
    }

    /// The number of words in an integer or a field value that takes more than one.
    pub fn wide_words(self, ty: &Type) -> Option<u64> {
        match ty {
            Type::Wide(int) => Some(int.words()),
            Type::Field(id) => (self.fields.get(*id))
                .filter(|field| field.is_wide())
                .map(FieldDef::words),
            _ => None,
        }
    }

    pub fn is_scalar(self, ty: &Type) -> bool {
        match ty {
            Type::U(_) | Type::I(_) | Type::Bool => true,
            Type::Field(_) => self.wide_words(ty).is_none(),
            _ => false,
        }
    }

    fn flat_words(self, ty: &Type) -> Option<u64> {
        enum Next<'a> {
            Type(&'a Type),
            /// The end of the element of an array of this length.
            Elements(u64),
        }
        if self.is_scalar(ty) {
            return Some(1);
        }
        let mut words = 0u64;
        let mut around = Vec::new();
        let mut open = vec![Next::Type(ty)];
        while let Some(next) = open.pop() {
            let more = match next {
                Next::Elements(len) => {
                    std::mem::replace(&mut words, around.pop()?).checked_mul(len)?
                }
                Next::Type(Type::Struct(id)) => {
                    let fields = self.structs.get(*id)?.fields.iter();
                    open.extend(fields.map(|(_, field)| Next::Type(field)));
                    0
                }
                Next::Type(Type::Array(elem, len)) => {
                    around.push(std::mem::take(&mut words));
                    open.extend([Next::Elements(*len), Next::Type(elem)]);
                    0
                }
                Next::Type(ty) if self.is_scalar(ty) => 1,
                Next::Type(ty) => self.wide_words(ty)?,
            };
            words = words.checked_add(more)?;
        }
        Some(words)
    }

    pub fn aggregate_words(self, ty: &Type) -> Option<u64> {
        if self.is_scalar(ty) {
            None
        } else {
            self.flat_words(ty)
        }
    }

    pub fn field(self, id: usize, field: usize) -> Option<(u64, &'a Type)> {
        let fields = &self.structs.get(id)?.fields;
        let offset = fields[..field]
            .iter()
            .try_fold(0u64, |sum, (_, ty)| sum.checked_add(self.flat_words(ty)?))?;
        Some((offset, &fields.get(field)?.1))
    }
}
