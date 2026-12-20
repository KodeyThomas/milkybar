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
pub const RESERVED: &[(&str, &str, &str)] = &[
    ("M0211", "M0219", "WS20 part a"),
    ("L0400", "L0459", "WS14, WS16 and WS17"),
];

pub const INT_OVERFLOW: &str = "M0001";
pub const UNTERMINATED_STRING: &str = "M0002";
pub const UNKNOWN_ESCAPE: &str = "M0003";
pub const UNEXPECTED_CHAR: &str = "M0004";
// WS20 part a (`crates/milkybar-core/README.md`, "Primitives"), `M0200`-`M0219`.
pub const DEFAULT_GROUP: &str = "M0200";
pub const NO_GROUP_VALUE: &str = "M0201";
pub const UNKNOWN_SCHEME: &str = "M0202";
pub const DECL_NAME: &str = "M0203";
pub const ONE_HASH: &str = "M0204";
pub const PSK_DECL: &str = "M0205";
pub const PRIM_TYPE: &str = "M0206";
pub const NONCE_REUSE: &str = "M0207";
pub const PRIM_OP: &str = "M0208";
pub const PRIM_ARG: &str = "M0209";
pub const PRIM_ANNOTATION: &str = "M0210";
pub const BAD_BYTE_LITERAL: &str = "M0220";
pub const BYTES_WIDTH: &str = "M0221";
pub const BYTES_MISMATCH: &str = "M0222";
pub const BAD_SLICE: &str = "M0223";
pub const WIDE_DRAW: &str = "M0224";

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
        code: DEFAULT_GROUP,
        title: "no `group` line: Ristretto255 + SHA-256 by default",
        explanation: "A protocol with no `group` line and no WS20 declaration (`hash`, `mac`, \
`kdf`, `aead`, `sig`, `kem`, `psk`) still means Ristretto255 with SHA-256, as it always has. \
The default is going away (WS20 part a, phase N): write `group G = Ristretto255;`, an exact \
alias of it. Only `milkybar check` reports this warning; no verdict depends on it.",
    },
    Code {
        code: NO_GROUP_VALUE,
        title: "a protocol with no group has no `Scalar` or `Point`",
        explanation: "A protocol with a WS20 declaration and no `group` line has no group: \
`Scalar` and `Point` values, integer literals, `*` on points, `inv` and `hash_scalar` do not \
exist in it, and it hashes in its own domain. Add `group G = Ristretto255;` (or another \
profile) if it needs group arithmetic.",
    },
    Code {
        code: UNKNOWN_SCHEME,
        title: "unknown scheme for a declaration",
        explanation: "Each declaration kind accepts a fixed set of schemes: `hash` `sha256`; \
`mac` `hmac_sha256`; `kdf` `hkdf_sha256`; `aead` `chacha20_poly1305`; `sig` `ed25519`, \
`bip340` or `ecdsa_secp256k1`; `kem` `dhkem_x25519_hkdf_sha256` or `ml_kem_512/768/1024`. \
Name one of them.",
    },
    Code {
        code: DECL_NAME,
        title: "declaration name is taken",
        explanation: "A declaration's name shares one namespace with roles, group generators, \
`fn` helpers and the other declarations, so `S.pk` can never mean a role's variable. Rename \
the declaration or the thing it collides with; reserved words cannot be declaration names.",
    },
    Code {
        code: ONE_HASH,
        title: "a protocol has one hash",
        explanation: "`hash(..)`, `hash_scalar(..)` and `H.hash(..)` all use the protocol's one \
hash function. Declare at most one `hash`, and with a `group` line name the hash its `hash` \
clause names.",
    },
    Code {
        code: PSK_DECL,
        title: "invalid `psk` declaration",
        explanation: "`psk NAME: TYPE shared R1, R2..;` needs a declared key type (such as \
`E.Key`), at least two distinct existing roles, a name no other psk uses, and a name free in \
every sharing role.",
    },
    Code {
        code: PRIM_TYPE,
        title: "unknown or undrawable declared type",
        explanation: "A declared type is `NAME.Type` for a type of that declaration's kind. \
`random` draws only keys, nonces, PRKs, secret keys and KEM coins, never a ciphertext, a tag, a \
public key or a signature.",
    },
    Code {
        code: NONCE_REUSE,
        title: "an AEAD nonce encrypts twice in one block",
        explanation: "One nonce under one key must encrypt once: ChaCha20-Poly1305 under a \
reused nonce reuses its keystream and its Poly1305 key. The attack engine's theory does not \
model that, so goals that depend on the key become UNKNOWN. Draw a fresh `random(E.Nonce)` \
for each encryption.",
    },
    Code {
        code: PRIM_OP,
        title: "unknown operation or wrong arity",
        explanation: "Operations are `NAME.op(args)` from the declaration's kind: `mac`, \
`extract`/`expand`, `enc`/`dec`, `pk`/`sign`/`verify`, `pk`/`encaps`/`key`/`decaps`, `hash`, \
each with its own number of arguments.",
    },
    Code {
        code: PRIM_ARG,
        title: "operation argument of the wrong type",
        explanation: "Each operation's arguments have fixed types: a key of the declaration's \
own `Key` type, its `Nonce`, its `Ct`, and payload items (`Scalar`, `Point`, `Bytes` or a \
declared value). A string literal is accepted only where the operation takes a label.",
    },
    Code {
        code: PRIM_ANNOTATION,
        title: "`dec` or `expand` needs a typed binding",
        explanation: "`E.dec(..)` and `K.expand(..)` produce the type their binding declares, \
so each must be the whole right-hand side of a binding with a type annotation, such as \
`let m: Bytes = E.dec(k, n, \"ad\", c);`, and the type must be one the operation can produce.",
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
