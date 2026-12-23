pub mod ast;
pub mod audit;
pub mod bounds;
pub mod check;
pub mod codes;
pub mod constant;
pub mod contract;
pub mod draws;
pub mod events;
pub mod field;
pub mod int;
pub mod integer;
pub mod interpret;
pub mod ir;
pub mod lexer;
mod limbs;
#[cfg(test)]
mod literal;
#[cfg(test)]
mod literal_legacy;
pub mod module;
pub mod parser;
pub mod pretty;
pub mod preview;
pub mod property;
pub mod secrecy;
pub mod span;
pub mod stdlib;
pub mod token;
pub mod types;
pub mod u256;
pub mod value;
pub mod visit;
pub mod wide;

pub use check::check;
pub use int::IntType;
pub use interpret::{
    CallFailure, InterpOptions, OpenCalls, Outcome, TestOutcome, TrapKind, call_function, run_tests,
};
pub use module::{Loaded, compile_bundle, compile_root, compile_within};
pub use pretty::{
    pretty_const, pretty_expr, pretty_labelled_type, pretty_place, pretty_program, pretty_type,
};
pub use span::{Diagnostic, Severity, SourceMap, Span};
pub use types::{Bits, Label, Type};
pub use u256::U256;
pub use wide::{Wide, WideInt};

pub const TARGET_ISA: &str = "target_isa";

pub const DECLASSIFY: &str = "declassify";

pub const REINTERPRET: &str = "$reinterpret";

pub const LEN: &str = "len";

pub const CHECKED: &str = "Checked";

/// The operator that joins two `Bytes<N>`, which the checker reads as a call of this name.
pub const JOIN: &str = "++";

pub const HASH: &str = "$hash";

pub const HASH_SCALAR: &str = "$hash_scalar";

/// A call of this name around a byte literal is a string literal among the operands of a primitive.
pub const TEXT: &str = "$text";

pub const BE_BYTES: &str = "$be_bytes";

/// The field of a `Bytes<N>` that holds its bytes, which no source can name.
pub const CONTENT: &str = "<bytes>";

/// `Bytes` in a linked program, also where a module declares another type of that name.
pub const STD_BYTES: &str = "std::Bytes";

pub(crate) const BYTES: &str = "Bytes";

pub(crate) const USIZE: &str = "usize";

pub(crate) const UINT: &str = "UInt";

pub(crate) const INT: &str = "Int";

/// The implementing type inside a `trait` or an `impl`.
pub(crate) const SELF: &str = "Self";

pub(crate) const RESULT: &str = "result";

pub const VALUE: &str = "value";

pub(crate) const VARIANT: &str = "<variant>";

pub(crate) const LENGTH: &str = "<length>";

pub(crate) const ITEMS: &str = "<items>";

pub(crate) const OPTION: &str = "Option";

pub(crate) const STD_OPTION: &str = "std::Option";

pub fn compile(source: &str) -> Result<ir::Program, Vec<Diagnostic>> {
    compile_root(module::SOURCE, |path| match path {
        module::SOURCE => Some(source.to_string()),
        _ => module::std_file(path),
    })
    .program
}
