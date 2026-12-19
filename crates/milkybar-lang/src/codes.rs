//! Diagnostic codes. They live here until WS19's error-code registry in
//! `milkybar-core` takes them over. `L0400`–`L0419` is the secrecy block of the
//! WS14 design (README, "Secrets (WS14 design)", §7), and `L0420`–`L0439` the
//! arithmetic block of the WS16 design (§7 there).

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

/// A checked `+ - *` that overflows in a constant expression.
pub const CONST_OVERFLOW: &str = "L0420";
/// A narrowing `as` of a constant that does not fit.
pub const CONST_CAST_OVERFLOW: &str = "L0421";
/// (warning) A wrapping operator that the bounds prove can never wrap.
pub const NEEDLESS_WRAP: &str = "L0428";
