use std::fmt;
use std::ops::{Deref, DerefMut};

use crate::ir::ConstValue;
use crate::nested::{Nested, fold};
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
    Array(Items),
    Struct(Items),
}

/// The elements of an array or the fields of a structure. They can nest more levels than the stack
/// holds calls, so nothing here calls itself for each level.
#[derive(Default, Eq)]
pub struct Items(Vec<Value>);

impl Items {
    pub fn into_vec(mut self) -> Vec<Value> {
        std::mem::take(&mut self.0)
    }

    fn words(&self) -> u64 {
        let mut words = 0;
        let mut open = vec![self];
        while let Some(items) = open.pop() {
            words += 1;
            for item in &items.0 {
                match item.items() {
                    Some(items) => open.push(items),
                    None => words += item.words(),
                }
            }
        }
        words
    }
}

impl From<Vec<Value>> for Items {
    fn from(items: Vec<Value>) -> Self {
        Self(items)
    }
}

impl FromIterator<Value> for Items {
    fn from_iter<I: IntoIterator<Item = Value>>(items: I) -> Self {
        Self(items.into_iter().collect())
    }
}

impl IntoIterator for Items {
    type Item = Value;
    type IntoIter = std::vec::IntoIter<Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_vec().into_iter()
    }
}

impl<'a> IntoIterator for &'a Items {
    type Item = &'a Value;
    type IntoIter = std::slice::Iter<'a, Value>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl Deref for Items {
    type Target = Vec<Value>;

    fn deref(&self) -> &Vec<Value> {
        &self.0
    }
}

impl DerefMut for Items {
    fn deref_mut(&mut self) -> &mut Vec<Value> {
        &mut self.0
    }
}

impl fmt::Debug for Items {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Clone for Items {
    fn clone(&self) -> Self {
        let whole: [fn(Self) -> Value; 2] = [Value::Array, Value::Struct];
        let copied = |item| {
            fold(
                item,
                |value: &Value| match value {
                    Value::Array(items) => Nested::Node(whole[0], items.iter().collect()),
                    Value::Struct(items) => Nested::Node(whole[1], items.iter().collect()),
                    other => Nested::Leaf(other.clone()),
                },
                |whole, items| whole(Self(items)),
            )
        };
        Self(self.0.iter().map(copied).collect())
    }
}

impl PartialEq for Items {
    fn eq(&self, other: &Self) -> bool {
        let mut open = vec![(self, other)];
        while let Some((a, b)) = open.pop() {
            if a.0.len() != b.0.len() {
                return false;
            }
            for pair in a.0.iter().zip(&b.0) {
                match pair {
                    (Value::Array(a), Value::Array(b)) | (Value::Struct(a), Value::Struct(b)) => {
                        open.push((a, b));
                    }
                    (a, b) if a != b => return false,
                    _ => {}
                }
            }
        }
        true
    }
}

impl Drop for Items {
    fn drop(&mut self) {
        let mut open = Vec::new();
        let mut items = std::mem::take(&mut self.0);
        loop {
            for item in &mut items {
                if let Value::Array(inner) | Value::Struct(inner) = item
                    && !inner.0.is_empty()
                {
                    open.push(std::mem::take(&mut inner.0));
                }
            }
            let Some(next) = open.pop() else {
                return;
            };
            items = next;
        }
    }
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
            Self::Array(items) | Self::Struct(items) => items.words(),
        }
    }

    fn items(&self) -> Option<&Items> {
        match self {
            Self::Array(items) | Self::Struct(items) => Some(items),
            _ => None,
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
