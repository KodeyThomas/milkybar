//! The secrecy findings a generated program may still have (WS14 M8, lead decision 2026-12-19).
//! `milkybar compile` reports a hit at one of these sites as a warning and refuses every other
//! secrecy error.
//!
//! This list may only shrink. The library sites are closed: the generator's scalar product goes
//! through `smul(..).v`, and secp256k1's affine point arithmetic is branch-free. What remains is
//! the branch storing a secret `Bool` in state, until `bool as u256` (WS14 decision 12) lets the
//! generator store it as a byte without one.

use milkybar_lang::Diagnostic;
use milkybar_lang::codes::SECRET_BRANCH;

use crate::Generated;

/// Whether secrecy diagnostic `d` of [`Generated::program`] is a known gap: an L0401 at the
/// branch that stores a secret `fn` macro temporary `Bool` in state.
pub fn known_gap(g: &Generated, d: &Diagnostic) -> bool {
    let program = g.program();
    if d.code != Some(SECRET_BRANCH) || d.span.start < g.backend.prelude().len() {
        return false;
    }
    let line = program
        .lines()
        .nth(d.span.line_col(&program).0 - 1)
        .unwrap_or("")
        .trim();
    line.starts_with("if st.h_fn_") && line.ends_with("] = 1u8; }") && !line.contains("&&")
}
