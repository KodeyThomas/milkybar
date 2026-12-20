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
pub const BAD_BYTE_LITERAL: &str = "M0220";
pub const BYTES_WIDTH: &str = "M0221";
pub const BYTES_MISMATCH: &str = "M0222";
pub const BAD_SLICE: &str = "M0223";
pub const WIDE_DRAW: &str = "M0224";
pub const BAD_STATE: &str = "M0225";
pub const BAD_SET: &str = "M0226";
pub const COUNTER_OP: &str = "M0227";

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
    Code {
        code: BAD_BYTE_LITERAL,
        title: "invalid byte literal",
        explanation: "A byte literal is `b\"...\"` or `0x` followed by hex digits, and has \
at least one byte. Inside `b\"...\"` write printable ASCII or the escapes `\\\\`, \
`\\\"`, `\\n`, `\\t` and `\\xNN`. A hex literal has an even number of digits, two \
per byte: write `0x0a`, not `0xa`.",
    },
    Code {
        code: BYTES_WIDTH,
        title: "byte-string width out of range",
        explanation: "`Bytes<N>` takes a constant width `N` with `1 <= N <= 65536`. `Bytes` \
alone is `Bytes<32>`.",
    },
    Code {
        code: BYTES_MISMATCH,
        title: "byte-string width or type mismatch",
        explanation: "Byte strings of different widths are different types: there is no \
implicit padding or truncation. `==` and `!=` compare equal widths, and `++` joins two \
byte strings into one whose width is the sum (at most 65536). Slice or concatenate to \
reach the width you need.",
    },
    Code {
        code: BAD_SLICE,
        title: "invalid slice",
        explanation: "A slice `b[i..j]` takes a byte string and constant integer bounds \
with `0 <= i < j <= N`, where `N` is the width of `b`. The result is `Bytes<j - i>`. \
Run-time indices are not part of the language.",
    },
    Code {
        code: WIDE_DRAW,
        title: "random draw wider than 64 bytes",
        explanation: "`random(Bytes<N>)` takes the first `N` bytes of one 64-byte random \
draw, so `N` is at most 64. Draw several values and join them with `++` for a wider one.",
    },
    Code {
        code: BAD_STATE,
        title: "invalid state binding",
        explanation: "`state` marks a role-level `secret` or `public` binding whose value \
persists across the role's sessions and that `set` may assign. It is not allowed on a \
`nonce` or `let`, in a step, or on a value another role imports with `knows`, and a step \
binding may not reuse its name.",
    },
    Code {
        code: BAD_SET,
        title: "invalid set",
        explanation: "`set NAME = EXPR;` assigns a `state` binding of the role whose block \
it is in, with a value of the binding's type and a label it allows (a `state public` \
binding takes only public values). A block sets a binding at most once.",
    },
    Code {
        code: COUNTER_OP,
        title: "invalid Counter operation",
        explanation: "A `Counter` is an integer below 2^64. It allows `+ 1`, `==`, `!=`, \
`<`, `<=`, `>`, `>=` and `be_bytes(c)` (its 8 big-endian bytes) and nothing else; the \
orderings take only `Counter`s. An integer literal is a `Counter` where one is expected. \
`+ 1` on 2^64 - 1 aborts the role.",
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
