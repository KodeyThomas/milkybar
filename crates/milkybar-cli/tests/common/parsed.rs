//! What the comparisons with the legacy frontend took from its parser and from the converter, for
//! as long as both exist.

use milkybar_convert::{expression, print};
use milkybar_core::ast::Protocol;
use milkybar_core::{lexer, parser};

use crate::meaning::{Legacy, findings};

pub fn legacy(source: String) -> Legacy {
    match parser::parse_str(&source) {
        Ok(protocol) => Legacy::new(source, protocol),
        Err(errors) => {
            let errors = findings(&source, &errors);
            Legacy::refused(source, errors)
        }
    }
}

/// An expression as the converter prints it, and any other text word by word.
#[allow(dead_code)]
pub fn printed(text: &str) -> String {
    let holder = format!("protocol P {{ verify {{ assert {text}; }} }}");
    let parsed = (lexer::lex(&holder).ok()).and_then(|tokens| parser::parse_raw(&tokens).ok());
    (parsed.iter().flat_map(|p| &p.verifies))
        .flat_map(|verify| &verify.asserts)
        .find_map(|assert| expression(&assert.expr).ok())
        .unwrap_or_else(|| text.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Whether the converter prints both protocols the same, or nothing if it does not print one.
#[allow(dead_code)]
pub fn same_print(legacy: &Protocol, input: &Protocol) -> Option<bool> {
    Some(print(legacy).ok()? == print(input).ok()?)
}
