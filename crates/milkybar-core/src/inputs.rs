//! The protocols of the unit tests.

use crate::ast::{self, Protocol};
use crate::span::{self, Diagnostic};
use crate::{group, parser};

#[path = "../tests/common/inputs.rs"]
mod saved;

pub use saved::{recorded, saved_tree};

/// For the tests of the parser itself.
pub fn parse_str(source: &str) -> Result<Protocol, Vec<Diagnostic>> {
    parser::parse_str(recorded(source))
}
