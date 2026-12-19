//! `vm-isa-2` precompiles, `XOP op mode` (`README.md`, sections 2 to 7). Each
//! pops `dst` (unless it has no output) then its input offsets (the descriptor
//! last), reads every input before writing its result at `dst`, and pushes a
//! status word. An operand is a run of 32-byte slots: one per field element,
//! one per coordinate of a point, three for a curve descriptor. Invalid
//! operands give status 0 and a zero result, never a trap.

mod curve;
mod field;

use crate::gas::{
    G_EC_ADD_SW, G_EC_ADD_TE, G_EC_DBL_SW, G_EC_DBL_TE, G_EC_EQ, G_EC_NEG, G_EC_ON_CURVE,
    G_EC_SMUL_SW, G_EC_SMUL_TE, G_EC_SMUL_VT_SW, G_EC_SMUL_VT_TE, G_EC_TO_AFFINE, G_EC_V_SW,
    G_EC_V_TE, G_F_ADD, G_F_EXP, G_F_MUL, G_F_SQRT, G_F_SQRT_STEP,
};
use crate::opcode::Info;
use crate::u256::U256;
pub use curve::Shape;
use field::Field;

pub const F_ADD: u8 = 0x01;
pub const F_SUB: u8 = 0x02;
pub const F_NEG: u8 = 0x03;
pub const F_MUL: u8 = 0x04;
pub const F_SQR: u8 = 0x05;
pub const F_INV: u8 = 0x06;
pub const F_POW: u8 = 0x07;
pub const F_SQRT: u8 = 0x08;
pub const EC_ADD: u8 = 0x10;
pub const EC_DBL: u8 = 0x11;
pub const EC_NEG: u8 = 0x12;
pub const EC_EQ: u8 = 0x13;
pub const EC_ON_CURVE: u8 = 0x14;
pub const EC_TO_AFFINE: u8 = 0x15;
pub const EC_SMUL: u8 = 0x20;
pub const EC_SMUL_VT: u8 = 0x21;

/// `mode` for a field op at 256 bits: width 0, shape 0.
pub const FIELD_256: u8 = 0;
/// `mode` for a short Weierstrass curve op at 256 bits: width 0, shape 1.
pub const SW_256: u8 = 1 << 2;
/// `mode` for a twisted Edwards curve op at 256 bits: width 0, shape 2.
pub const TE_256: u8 = 2 << 2;

/// The most operands (descriptor included) any op reads.
pub const MAX_OPERANDS: usize = 3;
/// The most input slots any op reads: two Edwards points and a descriptor.
pub const MAX_INPUT_SLOTS: usize = 11;
/// The most output slots any op writes: an Edwards point.
pub const MAX_OUTPUT_SLOTS: usize = 4;

/// Where an op's operands live: the slots of its output at `dst` (0 when it
/// has none and pops no `dst`) and of each input, in pop order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub output: usize,
    pub inputs: &'static [usize],
}

impl Layout {
    /// Stack words the op pops: `dst` if it has an output, then one offset per input.
    pub fn pops(&self) -> usize {
        usize::from(self.output > 0) + self.inputs.len()
    }

    pub fn input_slots(&self) -> usize {
        self.inputs.iter().sum()
    }
}

const fn layout(output: usize, inputs: &'static [usize]) -> Layout {
    Layout { output, inputs }
}

/// Layout and static gas of an assigned pair. A group op's price includes the
/// worst-case validation `V` of its shape's descriptor (`README.md`, section 6).
fn spec(op: u8, mode: u8) -> Option<(Layout, u64)> {
    const F1: Layout = layout(1, &[1, 1]);
    const F2: Layout = layout(1, &[1, 1, 1]);
    let curve = |sw, te| match mode {
        SW_256 => Some(sw),
        TE_256 => Some(te),
        _ => None,
    };
    const SW1: Layout = layout(3, &[3, 3]);
    const TE1: Layout = layout(4, &[4, 3]);
    match (op, mode) {
        (F_ADD | F_SUB, FIELD_256) => Some((F2, G_F_ADD)),
        (F_NEG, FIELD_256) => Some((F1, G_F_ADD)),
        (F_MUL, FIELD_256) => Some((F2, G_F_MUL)),
        (F_SQR, FIELD_256) => Some((F1, G_F_MUL)),
        (F_INV, FIELD_256) => Some((F1, G_F_EXP)),
        (F_POW, FIELD_256) => Some((F2, G_F_EXP)),
        (F_SQRT, FIELD_256) => Some((F2, G_F_SQRT)),
        (EC_ADD, _) => curve(
            (layout(3, &[3, 3, 3]), G_EC_ADD_SW),
            (layout(4, &[4, 4, 3]), G_EC_ADD_TE),
        ),
        (EC_DBL, _) => curve((SW1, G_EC_DBL_SW), (TE1, G_EC_DBL_TE)),
        (EC_NEG, _) => curve((SW1, G_EC_NEG), (TE1, G_EC_NEG)),
        (EC_EQ, _) => curve(
            (layout(0, &[3, 3, 3]), G_EC_EQ + G_EC_V_SW),
            (layout(0, &[4, 4, 3]), G_EC_EQ + G_EC_V_TE),
        ),
        (EC_ON_CURVE, _) => curve(
            (layout(0, &[3, 3]), G_EC_ON_CURVE + G_EC_V_SW),
            (layout(0, &[4, 3]), G_EC_ON_CURVE + G_EC_V_TE),
        ),
        (EC_TO_AFFINE, _) => curve(
            (SW1, G_EC_TO_AFFINE + G_EC_V_SW),
            (TE1, G_EC_TO_AFFINE + G_EC_V_TE),
        ),
        (EC_SMUL, _) => curve(
            (layout(3, &[1, 3, 3]), G_EC_SMUL_SW + G_EC_V_SW),
            (layout(4, &[1, 4, 3]), G_EC_SMUL_TE + G_EC_V_TE),
        ),
        (EC_SMUL_VT, _) => curve(
            (layout(3, &[1, 3, 3]), G_EC_SMUL_VT_SW + G_EC_V_SW),
            (layout(4, &[1, 4, 3]), G_EC_SMUL_VT_TE + G_EC_V_TE),
        ),
        _ => None,
    }
}

/// `XOP op mode` as an instruction: pops `dst` and the inputs, pushes the
/// status. `None` when the pair names no precompile.
pub fn info(op: u8, mode: u8) -> Option<Info> {
    spec(op, mode).map(|(layout, gas)| Info {
        len: 3,
        gas,
        stack: Some((layout.pops() as u64, 1)),
    })
}

/// Operand layout of an assigned pair.
pub fn operands(op: u8, mode: u8) -> Option<Layout> {
    spec(op, mode).map(|(layout, _)| layout)
}

/// Input operands of an assigned pair.
pub fn inputs(op: u8, mode: u8) -> Option<usize> {
    operands(op, mode).map(|layout| layout.inputs.len())
}

/// The `digest` of an op's `Event::Precompile`: 0 for a constant-time op;
/// for `EC_SMUL_VT` the first 8 bytes of SHA-256 over the scalar (the first
/// input slot), so a trace differs whenever a variable-time op's scalar does.
pub fn digest(op: u8, words: &[U256]) -> u64 {
    match (op, words.first()) {
        (EC_SMUL_VT, Some(k)) => {
            let h = crate::sha256::digest(&k.to_be_bytes());
            u64::from_be_bytes(h[..8].try_into().expect("8 bytes"))
        }
        _ => 0,
    }
}

/// Gas beyond the static price, a function of the public descriptor only:
/// `16 s^2` for `F_SQRT`, where `2^s` is the largest power dividing `m - 1`.
pub fn dynamic_gas(op: u8, words: &[U256]) -> u64 {
    match words.last().copied().and_then(Field::new) {
        Some(f) if op == F_SQRT => G_F_SQRT_STEP * u64::from(f.two_adicity()).pow(2),
        _ => 0,
    }
}

/// Runs an assigned op on its input slots, in pop order (the descriptor
/// last). Returns the output slots (unused ones zero) and the status; any
/// invalid operand gives zeros and `false`.
pub fn run_op(op: u8, mode: u8, words: &[U256]) -> ([U256; MAX_OUTPUT_SLOTS], bool) {
    match mode {
        SW_256 => curve::run(op, Shape::Weierstrass, words),
        TE_256 => curve::run(op, Shape::Edwards, words),
        _ => {
            let (r, ok) = run(op, words);
            ([r, U256::ZERO, U256::ZERO, U256::ZERO], ok)
        }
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
