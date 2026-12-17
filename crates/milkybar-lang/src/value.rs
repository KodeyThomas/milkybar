//! Runtime values for the reference interpreter.

use crate::ir::ConstValue;
use crate::types::{StructDef, Type};
use crate::u256::U256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// An integer already masked to its declared width.
    Int(U256),
    Bool(bool),
    Bytes(Vec<u8>),
    Unit,
    Array(Vec<Value>),
    Struct(Vec<Value>),
}

impl Value {
    /// Memory footprint in 32-byte words: the reference accounting unit.
    ///
    /// Every value occupies at least one slot, and an aggregate additionally
    /// carries its payload (`bytes` rounds its length up to whole words,
    /// arrays and structs sum their elements). The slot is what makes
    /// `[b""; N]` cost `N + 1` words even though the payload is empty, so no
    /// program can allocate an unbounded number of elements for free.
    pub fn words(&self) -> u64 {
        match self {
            Value::Int(_) | Value::Bool(_) | Value::Unit => 1,
            Value::Bytes(b) => 1 + b.len().div_ceil(32) as u64,
            Value::Array(items) => 1 + items.iter().map(Value::words).sum::<u64>(),
            Value::Struct(fields) => 1 + fields.iter().map(Value::words).sum::<u64>(),
        }
    }

    /// Whether copying this value allocates aggregate storage.
    pub fn is_aggregate(&self) -> bool {
        matches!(self, Value::Bytes(_) | Value::Array(_) | Value::Struct(_))
    }
}

/// Convert a compile-time constant to a runtime value, masking integers to
/// their declared width.
pub fn const_to_value(cv: &ConstValue, ty: &Type, structs: &[StructDef]) -> Value {
    match (cv, ty) {
        (ConstValue::Int(x, _), Type::U(b)) => Value::Int(x.truncate(b.width())),
        (ConstValue::Bool(b), Type::Bool) => Value::Bool(*b),
        (ConstValue::Bytes(b), Type::Bytes) => Value::Bytes(b.clone()),
        (ConstValue::Unit, Type::Unit) => Value::Unit,
        (ConstValue::Array(items), Type::Array(elem, _)) => Value::Array(
            items
                .iter()
                .map(|i| const_to_value(i, elem, structs))
                .collect(),
        ),
        (ConstValue::Struct(items), Type::Struct(id)) => Value::Struct(
            items
                .iter()
                .zip(&structs[*id].fields)
                .map(|(i, (_, t))| const_to_value(i, t, structs))
                .collect(),
        ),
        // Unreachable for well-typed programs (the checker validates shapes).
        _ => Value::Unit,
    }
}
