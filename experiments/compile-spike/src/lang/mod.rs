//! Toy implementation language: front end and shared runtime types.

pub mod ast;
pub mod check;
pub mod lexer;
pub mod parser;
pub mod u256;

use crate::lang::u256::U256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trap {
    OutOfFuel,
    OutOfBounds,
    DivideByZero,
    StackUnderflow,
    StackOverflow,
    CallDepth,
    InvalidBytecode(String),
    MemoryOutOfBounds,
    OutOfGas,
    BadJump,
    NoReturn,
    TrapOpcode,
    Overflow,
}

impl Trap {
    pub fn class(&self) -> &'static str {
        match self {
            Trap::OutOfFuel => "OutOfFuel",
            Trap::OutOfBounds => "OutOfBounds",
            Trap::DivideByZero => "DivideByZero",
            Trap::StackUnderflow => "StackUnderflow",
            Trap::StackOverflow => "StackOverflow",
            Trap::CallDepth => "CallDepth",
            Trap::InvalidBytecode(_) => "InvalidBytecode",
            Trap::MemoryOutOfBounds => "MemoryOutOfBounds",
            Trap::OutOfGas => "OutOfGas",
            Trap::BadJump => "BadJump",
            Trap::NoReturn => "NoReturn",
            Trap::TrapOpcode => "TrapOpcode",
            Trap::Overflow => "Overflow",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    U8(u8),
    U32(u32),
    U64(u64),
    U256(U256),
    Bool(bool),
    A8(Vec<u8>),
    A32(Vec<u32>),
    A64(Vec<u64>),
    A256(Vec<U256>),
}

impl Val {
    pub fn zero(ty: &crate::lang::ast::Ty) -> Val {
        use crate::lang::ast::Ty;
        match ty {
            Ty::U8 => Val::U8(0),
            Ty::U32 => Val::U32(0),
            Ty::U64 => Val::U64(0),
            Ty::U256 => Val::U256(U256::ZERO),
            Ty::Bool => Val::Bool(false),
            Ty::Arr(s, n) => match s {
                crate::lang::ast::Scalar::U8 => Val::A8(vec![0; *n]),
                crate::lang::ast::Scalar::U32 => Val::A32(vec![0; *n]),
                crate::lang::ast::Scalar::U64 => Val::A64(vec![0; *n]),
                crate::lang::ast::Scalar::U256 => Val::A256(vec![U256::ZERO; *n]),
            },
        }
    }

    pub fn as_u256(&self) -> Option<U256> {
        match self {
            Val::U8(v) => Some(U256::from_u64(*v as u64)),
            Val::U32(v) => Some(U256::from_u64(*v as u64)),
            Val::U64(v) => Some(U256::from_u64(*v)),
            Val::U256(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_index(&self, len: usize) -> Result<usize, Trap> {
        let v = self.as_u256().ok_or(Trap::OutOfBounds)?;
        if v.0[1] != 0 || v.0[2] != 0 || v.0[3] != 0 || v.0[0] >= len as u64 {
            return Err(Trap::OutOfBounds);
        }
        Ok(v.0[0] as usize)
    }
}

pub struct ExecResult {
    pub val: Val,
    pub fuel_used: u64,
}
