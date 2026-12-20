//! The secrecy findings a generated program may still have (WS14 M8, lead decision 2026-12-19).
//! `milkybar compile` reports a hit at one of these sites as a warning and refuses every other
//! secrecy error.
//!
//! This list may only shrink, and it is empty. The library sites are closed: the generator's
//! scalar product goes through `smul(..).v`, and secp256k1's affine point arithmetic is
//! branch-free. The last gap, the branch storing a secret `Bool` in state, went with
//! `bool as u8` (WS14 decision 12).

use milkybar_lang::Diagnostic;

use crate::Generated;

/// Whether secrecy diagnostic `d` of [`Generated::program`] is a known gap. None is.
pub fn known_gap(_g: &Generated, _d: &Diagnostic) -> bool {
    false
}
