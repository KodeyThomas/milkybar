//! The secrecy findings a generated program may still have (WS14 M8, lead decision 2026-12-19):
//! a secret reaching a library function that is not yet constant-time. `milkybar compile` reports
//! a hit at one of these sites as a warning and refuses every other secrecy error.
//!
//! This list may only shrink. Follow-up (b) removes its entries: the generator's scalar product
//! through `smul(..).v`, a constant-time secp256k1 point addition, and `bool as u256` (WS14
//! decision 12) for a `Bool` stored in state.

use milkybar_lang::Diagnostic;
use milkybar_lang::codes::{SECRET_BRANCH, SECRET_IN_CALLEE};

use crate::Generated;

/// The library functions a secret reaches through a branch or a division from a generated call:
/// `mulmod(.., MBG_Q)`'s reference arm (`mulmod_ref`), which the summary cannot rule out, and
/// secp256k1's point arithmetic, which branches on the identity and on doubling.
pub const LIBRARY_GAPS: &[&str] = &["mulmod_ref", "padd", "pdbl", "pneg", "point_eq", "pto_prim"];

/// Whether secrecy diagnostic `d` of [`Generated::program`] is a known gap: an L0402 at a
/// generated call into one of [`LIBRARY_GAPS`] (`mulmod_ref` only through `mulmod(.., MBG_Q)`), or
/// an L0401 at the branch that stores a secret `fn` macro temporary `Bool` in state.
pub fn known_gap(g: &Generated, d: &Diagnostic) -> bool {
    let program = g.program();
    let prelude = g.backend.prelude().len();
    if d.span.start < prelude {
        return false;
    }
    let line = program
        .lines()
        .nth(d.span.line_col(&program).0 - 1)
        .unwrap_or("")
        .trim();
    match d.code {
        Some(SECRET_IN_CALLEE) => LIBRARY_GAPS.iter().any(|f| {
            d.message.ends_with(&format!(" in `{f}`"))
                && (*f != "mulmod_ref" || line.contains(", MBG_Q)"))
        }),
        Some(SECRET_BRANCH) => {
            line.starts_with("if st.h_fn_") && line.ends_with("] = 1u8; }") && !line.contains("&&")
        }
        _ => false,
    }
}
