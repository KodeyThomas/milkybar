use std::fmt;

use crate::integer::Integer;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ring {
    Residue,
    Binary,
}

/// An opaque type of the library that a message holds as the integer it stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    ring: Ring,
    modulus: Integer,
}

impl Ring {
    const ALL: [Self; 2] = [Self::Residue, Self::Binary];

    fn declaration(self) -> &'static str {
        match self {
            Self::Residue => "std/residue.mb::Residue",
            Self::Binary => "std/binary.mb::Binary",
        }
    }

    fn word(self) -> &'static str {
        match self {
            Self::Residue => "residue",
            Self::Binary => "binary",
        }
    }
}

impl Element {
    pub(crate) fn is_declaration(name: &str) -> bool {
        Ring::ALL.iter().any(|ring| name == ring.declaration())
    }

    pub fn of_type(name: &str) -> Option<Self> {
        Ring::ALL.into_iter().find_map(|ring| {
            let argument = name.strip_prefix(ring.declaration())?.strip_prefix('<')?;
            Self::new(ring, argument.strip_suffix('>')?, 10)
        })
    }

    pub fn parse(text: &str) -> Option<Self> {
        Ring::ALL.into_iter().find_map(|ring| {
            let digits = text.strip_prefix(ring.word())?.strip_prefix("-0x")?;
            Self::new(ring, digits, 16)
        })
    }

    fn new(ring: Ring, digits: &str, radix: u32) -> Option<Self> {
        let modulus = Integer::parse(digits, radix).filter(|modulus| modulus.bit_len() > 1)?;
        Some(Self { ring, modulus })
    }

    pub fn largest_value(&self) -> Integer {
        let bound = match self.ring {
            Ring::Residue => &self.modulus,
            Ring::Binary => &Integer::power_of_two(self.modulus.bit_len() - 1),
        };
        bound - &1.into()
    }

    pub fn encoded_len(&self) -> usize {
        self.largest_value().bit_len().div_ceil(8) as usize
    }
}

impl fmt::Display for Element {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.ring.word(), self.modulus.to_hex())
    }
}
