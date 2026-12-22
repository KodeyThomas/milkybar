use crate::ir::ConstValue;
use crate::types::{StructDef, Type};
use crate::u256::U256;
use crate::wide::Wide;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(U256),
    /// An integer or a field value of more than 256 bits.
    Wide(Wide),
    Bool(bool),
    Bytes(Vec<u8>),
    Unit,
    Array(Vec<Self>),
    Struct(Vec<Self>),
}

pub(crate) fn bytes_words(len: usize) -> u64 {
    1 + len.div_ceil(32) as u64
}

impl Value {
    pub fn words(&self) -> u64 {
        match self {
            Self::Int(_) | Self::Bool(_) | Self::Unit => 1,
            Self::Wide(wide) => wide.words,
            Self::Bytes(b) => bytes_words(b.len()),
            Self::Array(items) => 1 + items.iter().map(Self::words).sum::<u64>(),
            Self::Struct(fields) => 1 + fields.iter().map(Self::words).sum::<u64>(),
        }
    }

    pub fn is_aggregate(&self) -> bool {
        matches!(
            self,
            Self::Wide(_) | Self::Bytes(_) | Self::Array(_) | Self::Struct(_)
        )
    }
}

pub fn const_to_value(cv: &ConstValue, ty: &Type, structs: &[StructDef]) -> Value {
    match (cv, ty) {
        (ConstValue::Int(x, _), Type::U(_) | Type::I(_)) => Value::Int(*x),
        (ConstValue::Field(x, _), Type::Field(_)) => Value::Int(*x),
        (ConstValue::Wide(x, _), Type::Wide(_)) | (ConstValue::WideField(x, _), Type::Field(_)) => {
            Value::Wide(x.clone())
        }
        (ConstValue::Bool(b), Type::Bool) => Value::Bool(*b),
        (ConstValue::Bytes(b), Type::Bytes) => Value::Bytes(b.clone()),
        (ConstValue::Unit, Type::Unit) => Value::Unit,
        (ConstValue::Array(items), Type::Array(elem, _)) => Value::Array(
            items
                .iter()
                .map(|i| const_to_value(i, elem, structs))
                .collect(),
        ),
        (ConstValue::Struct(_, items), Type::Struct(id)) => Value::Struct(
            items
                .iter()
                .zip(&structs[*id].fields)
                .map(|(i, (_, t))| const_to_value(i, t, structs))
                .collect(),
        ),
        _ => Value::Unit,
    }
}
