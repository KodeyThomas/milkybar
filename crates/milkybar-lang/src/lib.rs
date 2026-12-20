//! Implementation-tier front end: `compile` (lex, parse, check) to typed IR, `pretty`, and the
//! reference interpreter.

pub mod ast;
pub mod audit;
pub mod bounds;
pub mod check;
pub mod codes;
pub mod field;
pub mod interpret;
pub mod ir;
pub mod lexer;
pub mod module;
pub mod parser;
pub mod pretty;
pub mod secrecy;
pub mod span;
pub mod stdlib;
pub mod token;
pub mod types;
pub mod u256;
pub mod value;

pub use check::check;
pub use interpret::{
    CallFailure, InterpOptions, Outcome, TestOutcome, TrapKind, call_function, run_tests,
};
pub use module::{Loaded, compile_bundle, compile_root};
pub use pretty::pretty_program;
pub use span::{Diagnostic, Severity, SourceMap, Span};
pub use types::{Bits, Label, Type};
pub use u256::U256;

/// The built-in `target_isa() -> u16`: the `vm-isa` version the program is
/// compiled for. The interpreter reads it from [`InterpOptions::isa`] and the
/// lowering folds it to a constant; a program cannot define the name.
pub const TARGET_ISA: &str = "target_isa";

/// The built-in `declassify(e, "reason")`: the value of `e`, made public. It
/// is the identity at run time; a program cannot define the name.
pub const DECLASSIFY: &str = "declassify";

/// Lex, parse, and type-check a source string into a typed IR program. Its `std/` imports
/// resolve to the embedded `lib/lang`; any other import is L0440.
pub fn compile(source: &str) -> Result<ir::Program, Vec<Diagnostic>> {
    compile_root(module::SOURCE, |path| match path {
        module::SOURCE => Some(source.to_string()),
        _ => module::std_file(path),
    })
    .program
}
