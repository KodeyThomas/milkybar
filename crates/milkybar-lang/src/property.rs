use crate::int::IntType;
use crate::types::Type;
use crate::u256::U256;
use crate::value::Value;

/// The input tuples of a property, ordered with the last input varying fastest.
#[derive(Debug)]
pub struct Domain<'p> {
    params: &'p [(String, Type)],
    first: Vec<Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    Completed,
    Excluded,
}

impl Case {
    /// Reads the result of a property's function, or gives none for any other value.
    pub fn from_result(result: &Value) -> Option<Self> {
        match result {
            Value::Unit | Value::Bool(true) => Some(Self::Completed),
            Value::Bool(false) => Some(Self::Excluded),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Coverage<E> {
    pub attempted: u64,
    pub excluded: u64,
    pub completed: u64,
    pub end: End<E>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum End<E> {
    Exhaustive,
    /// No input is left and every one was excluded.
    Empty,
    CaseLimit,
    Stopped {
        input: Vec<Value>,
        error: E,
    },
}

impl<'p> Domain<'p> {
    /// Fails with the first parameter whose type has no enumeration.
    pub fn new(params: &'p [(String, Type)]) -> Result<Self, &'p (String, Type)> {
        let first = |param: &'p (String, Type)| match param.1 {
            Type::Bool => Ok(Value::Bool(false)),
            _ => (param.1.int()).map_or(Err(param), |int| Ok(Value::Int(int.min()))),
        };
        Ok(Self {
            params,
            first: params.iter().map(first).collect::<Result<_, _>>()?,
        })
    }

    /// The number of input tuples, if it is below 2^128.
    pub fn size(&self) -> Option<u128> {
        self.params.iter().try_fold(1u128, |size, (_, ty)| {
            let width = ty.int().map_or(1, IntType::width);
            size.checked_mul(1u128.checked_shl(width)?)
        })
    }

    /// Attempts the tuples in order until one fails, `max_cases` were attempted or none is left.
    pub fn enumerate<E>(
        &self,
        max_cases: u64,
        mut run: impl FnMut(&[Value]) -> Result<Case, E>,
    ) -> Coverage<E> {
        let mut input = self.first.clone();
        let (mut attempted, mut excluded, mut completed) = (0, 0, 0);
        let end = loop {
            if attempted == max_cases {
                break End::CaseLimit;
            }
            attempted += 1;
            match run(&input) {
                Ok(Case::Completed) => completed += 1,
                Ok(Case::Excluded) => excluded += 1,
                Err(error) => break End::Stopped { input, error },
            }
            if !self.advance(&mut input) {
                break if completed == 0 {
                    End::Empty
                } else {
                    End::Exhaustive
                };
            }
        };
        Coverage {
            attempted,
            excluded,
            completed,
            end,
        }
    }

    fn advance(&self, input: &mut [Value]) -> bool {
        (input.iter_mut().zip(self.params).rev()).any(|(value, (_, ty))| advance(value, ty))
    }
}

/// Names each input with its value, as in `x = 11, b = true`.
pub fn describe(params: &[(String, Type)], input: &[Value]) -> String {
    let values: Vec<_> = (params.iter().zip(input))
        .map(|((name, ty), value)| match (value, ty.int()) {
            (Value::Int(x), Some(int)) => format!("{name} = {}", int.value(*x)),
            (Value::Bool(b), _) => format!("{name} = {b}"),
            (other, _) => format!("{name} = {other:?}"),
        })
        .collect();
    values.join(", ")
}

fn advance(value: &mut Value, ty: &Type) -> bool {
    match (value, ty.int()) {
        (Value::Bool(b), _) => {
            *b = !*b;
            *b
        }
        (Value::Int(x), Some(int)) => {
            *x = int.wrap(x.wrapping_add(U256::ONE));
            *x != int.min()
        }
        _ => false,
    }
}
