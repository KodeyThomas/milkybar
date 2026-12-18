//! `vm-isa-2` precompiles, `XOP op mode` (`README.md`, sections 2 to 7). Each
//! pops `dst` then its input offsets (the descriptor last), reads every input
//! before writing the 32-byte result at `dst`, and pushes a status word.
//! Invalid operands give status 0 and a zero result, never a trap.

mod field;

use crate::gas::{G_F_ADD, G_F_EXP, G_F_MUL, G_F_SQRT, G_F_SQRT_STEP};
use crate::opcode::Info;
use crate::u256::U256;
use field::Field;

pub const F_ADD: u8 = 0x01;
pub const F_SUB: u8 = 0x02;
pub const F_NEG: u8 = 0x03;
pub const F_MUL: u8 = 0x04;
pub const F_SQR: u8 = 0x05;
pub const F_INV: u8 = 0x06;
pub const F_POW: u8 = 0x07;
pub const F_SQRT: u8 = 0x08;

/// `mode` for a field op at 256 bits: width 0, shape 0.
pub const FIELD_256: u8 = 0;

/// The most input slots any op reads.
pub const MAX_INPUTS: usize = 3;

/// Input slots (descriptor included) and static gas of an assigned pair.
fn spec(op: u8, mode: u8) -> Option<(usize, u64)> {
    match (op, mode) {
        (F_ADD | F_SUB, FIELD_256) => Some((3, G_F_ADD)),
        (F_NEG, FIELD_256) => Some((2, G_F_ADD)),
        (F_MUL, FIELD_256) => Some((3, G_F_MUL)),
        (F_SQR, FIELD_256) => Some((2, G_F_MUL)),
        (F_INV, FIELD_256) => Some((2, G_F_EXP)),
        (F_POW, FIELD_256) => Some((3, G_F_EXP)),
        (F_SQRT, FIELD_256) => Some((3, G_F_SQRT)),
        _ => None,
    }
}

/// `XOP op mode` as an instruction: pops `dst` and the inputs, pushes the
/// status. `None` when the pair names no precompile.
pub fn info(op: u8, mode: u8) -> Option<Info> {
    spec(op, mode).map(|(inputs, gas)| Info {
        len: 3,
        gas,
        stack: Some((inputs as u64 + 1, 1)),
    })
}

/// Input slots of an assigned pair.
pub fn inputs(op: u8, mode: u8) -> Option<usize> {
    spec(op, mode).map(|(inputs, _)| inputs)
}

/// Gas beyond the static price, a function of the public descriptor only:
/// `16 s^2` for `F_SQRT`, where `2^s` is the largest power dividing `m - 1`.
pub fn dynamic_gas(op: u8, words: &[U256]) -> u64 {
    match (op, words.last().copied().and_then(Field::new)) {
        (F_SQRT, Some(f)) => G_F_SQRT_STEP * u64::from(f.two_adicity()).pow(2),
        _ => 0,
    }
}

/// Runs an assigned field op on its input words, the modulus last. Returns
/// the result and the status; any invalid operand gives `(0, false)`.
pub fn run(op: u8, words: &[U256]) -> (U256, bool) {
    let (&m, xs) = words.split_last().expect("a descriptor");
    let Some(f) = Field::new(m) else {
        return (U256::ZERO, false);
    };
    // Every input is an element except `F_POW`'s exponent, which is any word.
    let elements = if op == F_POW { &xs[..1] } else { xs };
    let mut ok = elements
        .iter()
        .fold(u64::MAX, |ok, x| ok & f.canonical(x.0));
    let (a, b) = (xs[0].0, xs.get(1).map_or([0; 4], |x| x.0));
    let r = match op {
        F_ADD => f.add(a, b),
        F_SUB => f.sub(a, b),
        F_NEG => f.neg(a),
        F_MUL => f.mul(a, b),
        F_SQR => f.mul(a, a),
        F_INV => {
            let (r, unit) = f.inv(a);
            ok &= unit;
            r
        }
        F_POW => f.pow(a, b),
        F_SQRT => {
            let (r, found) = f.sqrt(a, b);
            ok &= found;
            r
        }
        _ => unreachable!("unassigned precompile {op:#04x}"),
    };
    (U256(r.map(|l| l & ok)), ok & 1 == 1)
}
