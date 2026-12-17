//! Milkybar implementation-tier front end (VM-independent).
//!
//! Pipeline: `compile` (lex -> parse -> check) produces a typed structured
//! IR; `pretty` renders it; `interpret` runs the reference interpreter over
//! `test` blocks. No bytecode codegen lives in this crate — that belongs to
//! the future compiled pipeline (`design/vm-isa-spec.md`), whose lowering
//! contract is documented in `design/lang-subset.md`.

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
