use crate::codes;
use crate::int::IntType;
use crate::integer::Integer;
use crate::span::{Diagnostic, Span};
use crate::wide::MAX_INTEGER_BITS;

/// The value and the suffix of an integer literal, or its first error with a place in `literal`.
pub(crate) fn integer(literal: &str) -> Result<(Integer, Option<IntType>), Diagnostic> {
    let (radix, prefix) = match literal.as_bytes() {
        [b'0', b'x' | b'X', ..] => (16, 2),
        [b'0', b'b' | b'B', ..] => (2, 2),
        _ => (10, 0),
    };
    let error = |message: String, start: usize, end: usize| {
        Diagnostic::error(codes::BAD_INT_LITERAL, message, Span::new(start, end))
    };
    let (digits, rest) = split(&literal[prefix..], |c| c == '_' || c.is_ascii_hexdigit());
    let end = prefix + digits.len();
    let digits: String = digits.chars().filter(|&c| c != '_').collect();
    let value = Integer::parse(&digits, radix).ok_or_else(|| {
        let message = if !digits.is_empty() && digits.chars().all(|c| c.is_digit(radix)) {
            format!("integer literal needs more than {MAX_INTEGER_BITS} bits")
        } else {
            format!("invalid digits in an integer literal of base {radix}")
        };
        error(message, 0, end)
    })?;
    let (suffix, _) = split(rest, |c| c.is_ascii_alphanumeric());
    if suffix.is_empty() {
        return Ok((value, None));
    }
    let ty = IntType::from_name(suffix).ok_or_else(|| {
        let message = format!("invalid integer suffix `{suffix}`");
        error(message, end, end + suffix.len())
    })?;
    Ok((value, Some(ty)))
}

/// `text` split before the first character that is not in the class `belongs`.
fn split(text: &str, belongs: impl Fn(char) -> bool) -> (&str, &str) {
    let at = text.find(|c: char| !belongs(c)).unwrap_or(text.len());
    text.split_at(at)
}

#[cfg(test)]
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
