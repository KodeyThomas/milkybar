//! Diagnostic codes. They live here until WS19's error-code registry in
//! `milkybar-core` takes them over. `L0400`–`L0419` is the secrecy block of the
//! WS14 design (README, "Secrets (WS14 design)", §7).

/// `declassify` without a non-empty string-literal reason.
pub const DECLASSIFY_REASON: &str = "L0410";
/// A qualifier where none can apply: on `()`, twice on one type, or outside a
/// `let`, parameter, result or field type.
pub const QUALIFIER: &str = "L0411";
