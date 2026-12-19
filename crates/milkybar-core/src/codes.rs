//! The diagnostic code registry: one entry per code, read by `milkybar explain`.
//!
//! A code is a prefix letter and four digits. The prefix names the layer:
//! `M` the protocol language (lexer, parser, analyzer, runtime), `L` the
//! implementation language (`milkybar-lang`), `V` the VM. A code, once given
//! out, keeps its meaning; retire it rather than reuse it.

/// One registered code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Code {
    /// The code itself, such as `M0001`.
    pub code: &'static str,
    /// A one-line summary.
    pub title: &'static str,
    /// What triggers the diagnostic and how to fix it.
    pub explanation: &'static str,
}

/// The prefixes and the layer each one names.
pub const PREFIXES: &[(char, &str)] = &[
    ('M', "protocol language"),
    ('L', "implementation language"),
    ('V', "VM"),
];

/// Ranges set aside for a workstream, inclusive, with their owner.
/// `L0400`–`L0419` are WS14's secrecy codes, still defined in `milkybar-lang`'s
/// `codes.rs` until they move here.
pub const RESERVED: &[(&str, &str, &str)] = &[("L0400", "L0459", "WS14, WS16 and WS17")];

pub const INT_OVERFLOW: &str = "M0001";
pub const UNTERMINATED_STRING: &str = "M0002";
pub const UNKNOWN_ESCAPE: &str = "M0003";
pub const UNEXPECTED_CHAR: &str = "M0004";

/// Every registered code, sorted.
pub const REGISTRY: &[Code] = &[
    Code {
        code: INT_OVERFLOW,
        title: "integer literal overflows u64",
        explanation: "An integer literal in a protocol must fit in 64 bits (at most \
18446744073709551615). Write a smaller literal, or build a large value from smaller \
ones with arithmetic.",
    },
    Code {
        code: UNTERMINATED_STRING,
        title: "unterminated string literal",
        explanation: "A string literal opened with `\"` has no closing `\"` on the same \
line. Strings cannot span lines; close the string, or write a line break as `\\n`.",
    },
    Code {
        code: UNKNOWN_ESCAPE,
        title: "unknown escape sequence",
        explanation: "Inside a string literal, `\\` starts an escape. The escapes are \
`\\\"`, `\\\\`, `\\n` and `\\t`; any other character after `\\` is an error. Write a \
literal backslash as `\\\\`.",
    },
    Code {
        code: UNEXPECTED_CHAR,
        title: "unexpected character",
        explanation: "The lexer met a character that starts no token of the protocol \
language, such as `@`, `$` or a lone `!`. Remove it; a lone `!` is often a mistyped `!=`.",
    },
];

/// The entry for `code`, matched without regard to case.
pub fn lookup(code: &str) -> Option<&'static Code> {
    REGISTRY.iter().find(|c| c.code.eq_ignore_ascii_case(code))
}

/// The reservation covering `code`, as `(first, last, owner)`.
pub fn reservation(code: &str) -> Option<&'static (&'static str, &'static str, &'static str)> {
    let code = code.to_ascii_uppercase();
    RESERVED.iter().find(|(first, last, _)| {
        code.len() == first.len() && code.as_str() >= *first && code.as_str() <= *last
    })
}

/// Whether `code` is a prefix letter from [`PREFIXES`] and four digits.
pub fn is_well_formed(code: &str) -> bool {
    let mut chars = code.chars();
    chars
        .next()
        .is_some_and(|p| PREFIXES.iter().any(|(q, _)| *q == p))
        && code.len() == 5
        && chars.all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_sorted_unique_and_well_formed() {
        assert!(REGISTRY.windows(2).all(|w| w[0].code < w[1].code));
        for c in REGISTRY {
            assert!(is_well_formed(c.code), "{}", c.code);
            assert!(reservation(c.code).is_none(), "{} is reserved", c.code);
            assert!(!c.title.is_empty() && !c.explanation.is_empty());
        }
    }

    #[test]
    fn lookup_and_reservations() {
        assert_eq!(lookup("m0002").map(|c| c.code), Some(UNTERMINATED_STRING));
        assert!(lookup("M9999").is_none());
        assert!(reservation("L0401").is_some());
        assert!(reservation("l0459").is_some());
        assert!(reservation("L0460").is_none());
        assert!(!is_well_formed("X0001") && !is_well_formed("M001") && !is_well_formed("M00a1"));
    }
}
