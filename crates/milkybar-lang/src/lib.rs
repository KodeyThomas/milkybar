//! Implementation-tier front end: `compile` (lex, parse, check) to typed IR, `pretty`, and the
//! reference interpreter.

pub mod ast;
pub mod check;
pub mod interpret;
pub mod ir;
pub mod lexer;
pub mod parser;
pub mod pretty;
pub mod span;
pub mod token;
pub mod types;
pub mod u256;
pub mod value;

pub use check::check;
pub use interpret::{
    CallFailure, InterpOptions, Outcome, TestOutcome, TrapKind, call_function, run_tests,
};
pub use pretty::pretty_program;
pub use span::{Diagnostic, Severity, Span};
pub use types::{Bits, Type};
pub use u256::U256;

/// Lex, parse, and type-check a source string into a typed IR program.
pub fn compile(source: &str) -> Result<ir::Program, Vec<Diagnostic>> {
    let tokens = lexer::lex(source)?;
    let ast = parser::parse(&tokens)?;
    check::check(&ast)
}
