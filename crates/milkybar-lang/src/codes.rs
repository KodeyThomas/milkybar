//! Diagnostic codes. Each one's entry, read by `milkybar explain`, is in the
//! registry in `milkybar-core` (`milkybar_core::codes`), which this crate does
//! not depend on; a `milkybar-cli` test checks that every code in [`ALL`] has
//! one. `L0400`–`L0419` is the secrecy block of the WS14 design (README,
//! "Secrets (WS14 design)", §7).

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
