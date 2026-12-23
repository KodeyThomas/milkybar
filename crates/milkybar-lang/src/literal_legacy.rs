//! Compares `literal::integer` with the lexer of implementation modules, which it replaces.

use std::fs;
use std::path::Path;

use crate::codes;
use crate::int::IntType;
use crate::integer::Integer;
use crate::span::{Diagnostic, Span};
use crate::{lexer, literal};

/// What the parser made of `lexer::integer`: its value, or the first of its errors.
fn integer(literal: &str) -> Result<(Integer, Option<IntType>), Diagnostic> {
    lexer::integer(literal).map_err(|errors| errors.into_iter().next().expect("an error"))
}

#[derive(Default)]
struct Compared {
    values: u64,
    errors: u64,
}

impl Compared {
    fn text(&mut self, text: &str) {
        let legacy = integer(text);
        assert_eq!(literal::integer(text), legacy, "{text}");
        match legacy {
            Ok(_) => self.values += 1,
            Err(_) => self.errors += 1,
        }
    }

    fn report(&self, what: &str) {
        println!(
            "{what}: {} values and {} errors are the same",
            self.values, self.errors
        );
        assert!(self.values > 0 && self.errors > 0, "{what}");
    }
}

const LETTERS: [&str; 20] = [
    "0", "1", "2", "9", "a", "b", "f", "x", "X", "B", "_", "u", "i", "8", "6", "4", "g", "z", ".",
    "é",
];

#[test]
fn every_text_of_up_to_five_letters_is_the_same() {
    let mut compared = Compared::default();
    let mut texts = vec![String::new()];
    for _ in 0..5 {
        texts = (texts.iter())
            .flat_map(|text| LETTERS.map(|letter| format!("{text}{letter}")))
            .collect();
        texts.retain(|text| text.starts_with(|c: char| c.is_ascii_digit()));
        texts.iter().for_each(|text| compared.text(text));
    }
    compared.report("up to five letters");
}

#[test]
fn every_base_with_every_suffix_is_the_same() {
    let names = [
        "", "u8", "u16", "u32", "u64", "u128", "u256", "i8", "i16", "i32", "i64", "i128", "i256",
        "u", "i", "u0", "u08", "u7", "u9", "u512", "u2560", "U8", "I8", "usize", "isize", "f32",
        "u8x", "x", "g", "uu8", "u8u8", "_u8", "u_8", "u8_", " u8", "u8 ", "é", "u8é",
    ];
    let digits = [
        "",
        "_",
        "0",
        "1",
        "10",
        "0101",
        "1_0",
        "1__0",
        "_1",
        "1_",
        "2",
        "9",
        "7f",
        "7F",
        "abc",
        "ABC",
        "1e5",
        "300",
        "18446744073709551615",
        "18446744073709551616",
        "é",
    ];
    let mut compared = Compared::default();
    for base in ["", "0x", "0X", "0b", "0B", "00x", "0_x", "0xx", "0bb"] {
        for digits in digits {
            for name in names {
                compared.text(&format!("{base}{digits}{name}"));
            }
        }
    }
    compared.report("bases, digits and suffixes");
}

#[test]
fn a_literal_around_the_widest_integer_is_the_same() {
    let mut compared = Compared::default();
    for bits in [
        1, 63, 64, 65, 255, 256, 257, 4095, 4096, 4097, 65_535, 65_536, 65_537,
    ] {
        let power = Integer::power_of_two(bits);
        let below = &power - &Integer::from(1);
        for value in [below, power] {
            let binary: String = (0..value.bit_len())
                .rev()
                .map(|bit| if value.bit(bit) { '1' } else { '0' })
                .collect();
            for text in [value.to_string(), value.to_hex(), format!("0b{binary}")] {
                for suffix in ["", "_", "u256", "u9"] {
                    compared.text(&format!("{text}{suffix}"));
                }
            }
        }
    }
    compared.report("around the widest integer");
}

#[test]
fn a_random_long_text_is_the_same() {
    let mut compared = Compared::default();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut below = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 32) as usize % n
    };
    for _ in 0..200_000 {
        let mut text = ["", "0x", "0b"][below(3)].to_string();
        let letters = [LETTERS.len(), 11, 2][below(3)];
        for _ in 0..=below(90) {
            text.push_str(LETTERS[below(letters)]);
        }
        text.push_str(["", "u8", "i256", "u7"][below(4)]);
        compared.text(&text);
    }
    compared.report("random texts");
}

#[test]
fn every_number_of_the_repository_is_the_same() {
    fn visit(directory: &Path, files: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, files);
            } else if (path.extension()).is_some_and(|e| e == "mb" || e == "rs" || e == "md") {
                files.push(path);
            }
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for directory in ["crates", "docs", "examples", "lib"] {
        visit(&root.join(directory), &mut files);
    }
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut compared = Compared::default();
    for file in &files {
        let text = String::from_utf8_lossy(&fs::read(file).unwrap()).into_owned();
        for word in text.split(|c: char| !part(c)) {
            if word.starts_with(|c: char| c.is_ascii_digit()) {
                compared.text(word);
            }
        }
    }
    compared.report(&format!(
        "words that start with a digit in {} files",
        files.len()
    ));
}

/// The tests of `literal.rs`, which read here with the lexer.
#[rustfmt::skip]
mod tests {
    use super::*;

    fn assert_error(literal: &str, message: &str, start: usize, end: usize) {
        let error = integer(literal).unwrap_err();
        let found = (error.code, error.message.as_str(), error.span);
        let expected = (codes::BAD_INT_LITERAL, message, Span::new(start, end));
        assert_eq!(found, expected, "{literal}");
    }

    #[test]
    fn every_digit_of_each_base_has_its_value() {
        for (literal, value) in [
            ("0", 0u64),
            ("9876543210", 9_876_543_210),
            ("007", 7),
            ("18446744073709551615", u64::MAX),
            ("0x0", 0),
            ("0x0123456789abcdef", 0x0123_4567_89ab_cdef),
            ("0xABCDEF", 0xab_cdef),
            ("0XaBcDeF", 0xab_cdef),
            ("0b0", 0),
            ("0b10", 2),
            ("0B0110", 6),
        ] {
            assert_eq!(
                integer(literal),
                Ok((Integer::from(value), None)),
                "{literal}"
            );
        }
    }

    /// The scanner refuses a separator that is not between two digits.
    #[test]
    fn a_separator_has_no_value() {
        for (literal, value) in [
            ("1_000", 1000u64),
            ("0xf_f", 255),
            ("0b1_0_1", 5),
            ("1__0", 10),
            ("1_", 1),
            ("0x_1", 1),
        ] {
            assert_eq!(
                integer(literal),
                Ok((Integer::from(value), None)),
                "{literal}"
            );
        }
    }

    #[test]
    fn a_literal_of_each_base_takes_each_suffix_without_a_check_of_its_range() {
        for (name, signed, width) in [
            ("u8", false, 8),
            ("u16", false, 16),
            ("u32", false, 32),
            ("u64", false, 64),
            ("u128", false, 128),
            ("u256", false, 256),
            ("i8", true, 8),
            ("i16", true, 16),
            ("i32", true, 32),
            ("i64", true, 64),
            ("i128", true, 128),
            ("i256", true, 256),
        ] {
            for (digits, value) in [("300", 300u64), ("0x1ff", 511), ("0b11", 3), ("1_0", 10)] {
                let literal = format!("{digits}{name}");
                let (found, suffix) = integer(&literal).unwrap();
                let suffix = suffix.unwrap();
                assert_eq!(found, Integer::from(value), "{literal}");
                assert_eq!(
                    (suffix.signed, suffix.width()),
                    (signed, width),
                    "{literal}"
                );
            }
        }
    }

    #[test]
    fn a_literal_without_a_digit_of_its_base_has_an_error_over_its_digits() {
        for (literal, base, end) in [
            ("0x", 16, 2),
            ("0X", 16, 2),
            ("0x_", 16, 3),
            ("0xu8", 16, 2),
            ("0xzz", 16, 2),
            ("0b", 2, 2),
            ("0B", 2, 2),
            ("0b_", 2, 3),
            ("0bu8", 2, 2),
            ("0b2", 2, 3),
            ("0b102", 2, 5),
            ("0b1f", 2, 4),
            ("0b1_2u8", 2, 5),
            ("12ab", 10, 4),
            ("1e5", 10, 3),
            ("9_fu8", 10, 3),
        ] {
            let message = format!("invalid digits in an integer literal of base {base}");
            assert_error(literal, &message, 0, end);
        }
    }

    #[test]
    fn an_unknown_suffix_has_an_error_over_the_suffix() {
        for (literal, suffix, start) in [
            ("1u9", "u9", 1),
            ("1u", "u", 1),
            ("1U8", "U8", 1),
            ("1x", "x", 1),
            ("1u08", "u08", 1),
            ("1u8x", "u8x", 1),
            ("1usize", "usize", 1),
            ("1_000u512", "u512", 5),
            ("0xffg", "g", 4),
            ("0b1i7", "i7", 3),
        ] {
            let message = format!("invalid integer suffix `{suffix}`");
            assert_error(literal, &message, start, literal.len());
        }
    }

    #[test]
    fn bad_digits_hide_an_unknown_suffix() {
        for (literal, base, end) in [("0b12u9", 2, 4), ("0xg", 16, 2), ("12abz", 10, 4)] {
            let message = format!("invalid digits in an integer literal of base {base}");
            assert_error(literal, &message, 0, end);
        }
    }

    #[test]
    fn a_literal_has_at_most_the_bits_of_the_widest_integer() {
        let above = Integer::power_of_two(65_536);
        let widest = &above - &Integer::from(1);
        for (fits, exceeds) in [
            (widest.to_string(), above.to_string()),
            (
                format!("0x{}", "f".repeat(16_384)),
                format!("0x1{}", "0".repeat(16_384)),
            ),
            (
                format!("0b{}", "1".repeat(65_536)),
                format!("0b1{}", "0".repeat(65_536)),
            ),
        ] {
            assert_eq!(integer(&fits), Ok((widest.clone(), None)));
            let (value, suffix) = integer(&format!("{fits}u256")).unwrap();
            assert_eq!(
                (value, suffix.map(IntType::name)),
                (widest.clone(), Some("u256"))
            );
            for suffix in ["", "u256", "u9"] {
                let message = "integer literal needs more than 65536 bits";
                assert_error(&format!("{exceeds}{suffix}"), message, 0, exceeds.len());
            }
        }
        let padded = format!("0x{}1", "0".repeat(20_000));
        assert_eq!(integer(&padded), Ok((Integer::from(1), None)));
    }
}
