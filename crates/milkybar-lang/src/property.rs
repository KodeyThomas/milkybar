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

#[derive(Debug, PartialEq, Eq)]
pub struct Enumeration<E> {
    pub attempted: u64,
    pub completed: u64,
    pub end: End<E>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum End<E> {
    Exhaustive,
    CaseLimit,
    Stopped { input: Vec<Value>, error: E },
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

    /// Runs the tuples in order until one fails, `max_cases` have run or none is left.
    pub fn enumerate<E>(
        &self,
        max_cases: u64,
        mut run: impl FnMut(&[Value]) -> Result<(), E>,
    ) -> Enumeration<E> {
        let mut input = self.first.clone();
        let mut completed = 0;
        let (attempted, end) = loop {
            if completed == max_cases {
                break (completed, End::CaseLimit);
            }
            if let Err(error) = run(&input) {
                break (completed + 1, End::Stopped { input, error });
            }
            completed += 1;
            if !self.advance(&mut input) {
                break (completed, End::Exhaustive);
            }
        };
        Enumeration {
            attempted,
            completed,
            end,
        }
    }

    fn advance(&self, input: &mut [Value]) -> bool {
        (input.iter_mut().zip(self.params).rev()).any(|(value, (_, ty))| advance(value, ty))
    }

    pub fn describe(&self, input: &[Value]) -> String {
        let values: Vec<_> = (self.params.iter().zip(input))
            .map(|((name, ty), value)| match (value, ty.int()) {
                (Value::Int(x), Some(int)) => format!("{name} = {}", int.value(*x)),
                (Value::Bool(b), _) => format!("{name} = {b}"),
                (other, _) => format!("{name} = {other:?}"),
            })
            .collect();
        values.join(", ")
    }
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
