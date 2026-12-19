//! Diagnostic codes. Each one's entry, read by `milkybar explain`, is in the
//! registry in `milkybar-core` (`milkybar_core::codes`), which this crate does
//! not depend on; a `milkybar-cli` test checks that every code in [`ALL`] has
//! one. `L00xx` is the lexer, `L01xx` the parser, `L02xx` the checker, and
//! `L0400`–`L0419` the secrecy block of the WS14 design (README,
//! "Secrets (WS14 design)", §7).

/// An unterminated string literal or block comment.
pub const UNTERMINATED: &str = "L0001";
/// A character that starts no token.
pub const UNEXPECTED_CHAR: &str = "L0002";
/// An integer literal that overflows `u256`, or has an invalid suffix.
pub const BAD_INT_LITERAL: &str = "L0003";
/// An invalid escape, or a non-ASCII character, in a string literal.
pub const BAD_ESCAPE: &str = "L0004";
/// A syntax error.
pub const SYNTAX: &str = "L0101";
/// Nesting deeper than the parser allows.
pub const TOO_DEEP: &str = "L0102";
/// A name defined twice in one scope, struct, parameter list or literal.
pub const DUPLICATE: &str = "L0201";
/// A definition that redefines a built-in.
pub const BUILTIN_REDEFINED: &str = "L0202";
/// An unknown variable, constant, function, type, struct or field.
pub const UNKNOWN_NAME: &str = "L0203";
/// A value of the wrong type for its operator, call, index or context.
pub const TYPE_MISMATCH: &str = "L0204";
/// A literal or constant that does not fit its type, or a constant index or shift out of range.
pub const OUT_OF_RANGE: &str = "L0205";
/// An expression a constant cannot use, or one too large to fold.
pub const NOT_CONSTANT: &str = "L0206";
/// A call with the wrong number of arguments.
pub const ARITY: &str = "L0207";
/// A struct literal without every field.
pub const MISSING_FIELDS: &str = "L0208";
/// A function that does not return a value on every path.
pub const MISSING_RETURN: &str = "L0209";
/// A recursive function or struct.
pub const RECURSION: &str = "L0210";
/// An assignment to a variable not declared `let mut`.
pub const IMMUTABLE: &str = "L0211";
/// An expression statement that is not a call.
pub const NO_EFFECT: &str = "L0212";
/// An empty array literal without a type annotation.
pub const CANNOT_INFER: &str = "L0213";
/// A secret `if` condition, loop bound or left operand of `&&`/`||`.
pub const SECRET_BRANCH: &str = "L0401";
/// A secret argument reaches a sink in a callee.
pub const SECRET_IN_CALLEE: &str = "L0402";
/// A secret array or `bytes` index, or slice bound.
pub const SECRET_INDEX: &str = "L0403";
/// A secret operand of `/` or `%`.
pub const SECRET_DIVISION: &str = "L0404";
/// A secret shift amount, or a secret operand of `<`, `<=`, `>` or `>=`.
pub const SECRET_SHIFT_OR_ORDER: &str = "L0405";
/// `==` or `!=` on secret `bytes`.
pub const SECRET_BYTES_EQ: &str = "L0406";
/// A secret scalar of a `_VT` precompile, or a secret modulus or descriptor.
pub const SECRET_PRECOMPILE: &str = "L0407";
/// `assert` on a secret.
pub const SECRET_ASSERT: &str = "L0408";
/// A secret in a `public` result, field, binding or parameter.
pub const SECRET_TO_PUBLIC: &str = "L0409";
/// `declassify` without a non-empty string-literal reason.
pub const DECLASSIFY_REASON: &str = "L0410";
/// A qualifier where none can apply: on `()`, twice on one type, or outside a
/// `let`, parameter, result or field type.
pub const QUALIFIER: &str = "L0411";
/// (warning) `declassify` of a value that is already public.
pub const DECLASSIFY_PUBLIC: &str = "L0412";

/// Every code above.
pub const ALL: &[&str] = &[
    UNTERMINATED,
    UNEXPECTED_CHAR,
    BAD_INT_LITERAL,
    BAD_ESCAPE,
    SYNTAX,
    TOO_DEEP,
    DUPLICATE,
    BUILTIN_REDEFINED,
    UNKNOWN_NAME,
    TYPE_MISMATCH,
    OUT_OF_RANGE,
    NOT_CONSTANT,
    ARITY,
    MISSING_FIELDS,
    MISSING_RETURN,
    RECURSION,
    IMMUTABLE,
    NO_EFFECT,
    CANNOT_INFER,
    SECRET_BRANCH,
    SECRET_IN_CALLEE,
    SECRET_INDEX,
    SECRET_DIVISION,
    SECRET_SHIFT_OR_ORDER,
    SECRET_BYTES_EQ,
    SECRET_PRECOMPILE,
    SECRET_ASSERT,
    SECRET_TO_PUBLIC,
    DECLASSIFY_REASON,
    QUALIFIER,
    DECLASSIFY_PUBLIC,
];
