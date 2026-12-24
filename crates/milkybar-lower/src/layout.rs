use milkybar_lang::IntType;
use milkybar_lang::ir;
use milkybar_lang::types::{Bits, FieldDef, StructDef, Type, inside_out};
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
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Layout<'a> {
    pub structs: &'a [StructDef],
    pub fields: &'a [FieldDef],
    words: &'a [Option<u64>],
}

/// The words of a value of each structure, or none for one that has no layout or too many.
pub(crate) fn struct_words(program: &ir::Program) -> Vec<Option<u64>> {
    let mut words = vec![None; program.structs.len()];
    for id in inside_out(&program.structs) {
        let layout = Layout::of(program, &words);
        let mut fields = program.structs[id].fields.iter();
        words[id] = fields.try_fold(0u64, |sum, (_, ty)| sum.checked_add(layout.flat_words(ty)?));
    }
    words
}

/// The number of words in an integer or a field value that takes more than one.
pub(crate) fn wide_words(fields: &[FieldDef], ty: &Type) -> Option<u64> {
    match ty {
        Type::Wide(int) => Some(int.words()),
        Type::Field(id) => (fields.get(*id))
            .filter(|field| field.is_wide())
            .map(FieldDef::words),
        _ => None,
    }
}

impl<'a> Layout<'a> {
    /// `words` is what `struct_words` gives for `program`.
    pub fn of(program: &'a ir::Program, words: &'a [Option<u64>]) -> Self {
        Self {
            structs: &program.structs,
            fields: &program.fields,
            words,
        }
    }

    pub fn wide_words(self, ty: &Type) -> Option<u64> {
        wide_words(self.fields, ty)
    }

    pub fn is_scalar(self, ty: &Type) -> bool {
        match ty {
            Type::U(_) | Type::I(_) | Type::Bool => true,
            Type::Field(_) => self.wide_words(ty).is_none(),
            _ => false,
        }
    }

    fn flat_words(self, ty: &Type) -> Option<u64> {
        let mut lens = Vec::new();
        let mut elem = ty;
        while let Type::Array(inner, len) = elem {
            lens.push(*len);
            elem = inner;
        }
        let words = match elem {
            Type::Struct(id) => self.words.get(*id).copied().flatten()?,
            _ if self.is_scalar(elem) => 1,
            _ => self.wide_words(elem)?,
        };
        (lens.iter().rev()).try_fold(words, |words, len| words.checked_mul(*len))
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

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use milkybar_lang::preview;

    use super::*;

    #[test]
    fn the_words_of_a_wide_structure_are_counted_until_they_do_not_fit() {
        let mut source = String::from("struct S0 { x: u8 }\n");
        for level in 1..=64 {
            let held = level - 1;
            writeln!(source, "struct S{level} {{ a: S{held}, b: S{held} }}").unwrap();
        }
        source +=
            "fn f(a: S63, b: S64, c: [S63; 1], d: [S63; 2], e: [[S63; 2]; 0], g: [[S63; 0]; 2]) {}";
        let loaded = preview::check("main.mb", |_| Some(source.clone()));
        let program = loaded.checked.expect("the source checks").program;
        let words = struct_words(&program);
        let layout = Layout::of(&program, &words);
        let f = program.function("f").expect("the function");
        let found: Vec<_> = (f.params.iter())
            .map(|(_, ty)| layout.aggregate_words(ty))
            .collect();
        let most = Some(1 << 63);
        assert_eq!(found, [most, None, most, None, None, Some(0)]);
    }
}
