//! Diagnostic codes. Each one's entry, read by `milkybar explain`, is in the
//! registry in `milkybar-core` (`milkybar_core::codes`), which this crate does
//! not depend on; a `milkybar-cli` test checks that every code in [`ALL`] has
//! one. `L0400`–`L0419` is the secrecy block of the WS14 design (README,
//! "Secrets (WS14 design)", §7), `L0420`–`L0439` the block of the WS16 design
//! (README, "Arithmetic (WS16 design)", §7), and `L0440`–`L0459` the modules
//! block of the WS17 design ("Modules (WS17 design)", §8).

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
/// A field mixed with an integer or with another field (WS16).
pub const FIELD_MISMATCH: &str = "L0423";
/// An operator or conversion that fields do not have: `<`, `%`, bit operators, shifts, wrapping
/// operators, `~` or `as`.
pub const FIELD_OPERATOR: &str = "L0424";
/// A field literal or constant not below the modulus.
pub const FIELD_LITERAL: &str = "L0425";
/// An invalid `field` declaration: a non-constant, even, too small or unproven modulus, or no
/// non-residue below 2^16.
pub const FIELD_DECL: &str = "L0426";
/// A secret divisor of a field `/`, or a secret argument of `inv`: the zero test is a branch.
pub const SECRET_FIELD_ZERO: &str = "L0427";
/// An import that does not resolve: no such file, or a relative import where only `std/` does.
pub const IMPORT_NOT_FOUND: &str = "L0440";
/// An import cycle; a note gives the chain.
pub const IMPORT_CYCLE: &str = "L0441";
/// An import path that is empty, absolute, not `.mb`, or leaves `std/`.
pub const IMPORT_PATH: &str = "L0442";
/// An alias that clashes with another alias or an item, or an `import` after another item.
pub const IMPORT_ALIAS: &str = "L0443";
/// A path that names no item.
pub const UNRESOLVED_PATH: &str = "L0444";
/// A private item used from another module.
pub const PRIVATE_ITEM: &str = "L0445";
/// A private type in a `pub` item's signature.
pub const PRIVATE_IN_PUBLIC: &str = "L0446";
/// `pub` on a `test` block, a local or an `import`.
pub const PUB_MISPLACED: &str = "L0447";
/// A legacy file of a transitional bundle sees one name from two other files of its line.
pub const LEGACY_AMBIGUOUS: &str = "L0448";
/// An entry that names a function of an imported module.
pub const IMPORTED_ENTRY: &str = "L0449";
/// (warning) An import whose alias is never used.
pub const UNUSED_IMPORT: &str = "L0450";
/// (warning) A private item of an imported module that no `pub` item, `test` block or root item
/// reaches.
pub const UNUSED_ITEM: &str = "L0451";
/// (warning) The same file text loaded as two modules through different paths.
pub const DUPLICATE_MODULE: &str = "L0452";

/// A checked `+ - *` that overflows in a constant expression.
pub const CONST_OVERFLOW: &str = "L0420";
/// A narrowing `as` of a constant that does not fit.
pub const CONST_CAST_OVERFLOW: &str = "L0421";
/// An overflow check that the bounds do not prove, on a secret operand (WS16 §3, WS14).
pub const SECRET_CHECKED: &str = "L0422";
/// (warning) A wrapping operator that the bounds prove can never wrap.
pub const NEEDLESS_WRAP: &str = "L0428";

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
    FIELD_MISMATCH,
    FIELD_OPERATOR,
    FIELD_LITERAL,
    FIELD_DECL,
    SECRET_FIELD_ZERO,
    IMPORT_NOT_FOUND,
    IMPORT_CYCLE,
    IMPORT_PATH,
    IMPORT_ALIAS,
    UNRESOLVED_PATH,
    PRIVATE_ITEM,
    PRIVATE_IN_PUBLIC,
    PUB_MISPLACED,
    LEGACY_AMBIGUOUS,
    IMPORTED_ENTRY,
    DUPLICATE_MODULE,
    CONST_OVERFLOW,
    CONST_CAST_OVERFLOW,
    SECRET_CHECKED,
    NEEDLESS_WRAP,
];
