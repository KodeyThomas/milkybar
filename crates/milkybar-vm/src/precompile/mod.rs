//! `vm-isa-2` precompiles, `XOP op mode` (`README.md`, sections 2 to 7). Each
//! pops `dst` (unless it has no output) then its input offsets (the descriptor
//! last), reads every input before writing its result at `dst`, and pushes a
//! status word. An operand is a run of 32-byte slots: one per field element,
//! one per coordinate of a point, three for a curve descriptor. `EC_MSM*` also
//! pops a term count `n` (a value) before the descriptor, and its scalars and
//! points are runs of `n` such operands. Invalid operands give status 0 and a
//! zero result, never a trap. The hash ops (`SHA256_BLOCK`, `SHA512_BLOCK`,
//! `KECCAK_F1600`) pop only their state's and block's offsets, update the
//! state in place and push nothing: they have no failure.

mod curve;
mod field;
mod hash;

use crate::gas::{
    G_EC_ADD_SW, G_EC_ADD_TE, G_EC_DBL_SW, G_EC_DBL_TE, G_EC_EQ, G_EC_MSM_SW, G_EC_MSM_TE,
    G_EC_MSM_VT_SW, G_EC_MSM_VT_TE, G_EC_NEG, G_EC_ON_CURVE, G_EC_SMUL_SW, G_EC_SMUL_TE,
    G_EC_SMUL_VT_SW, G_EC_SMUL_VT_TE, G_EC_TO_AFFINE, G_EC_V_SW, G_EC_V_TE, G_F_ADD, G_F_EXP,
    G_F_MUL, G_F_SQRT, G_F_SQRT_STEP, G_KECCAK_F1600, G_SHA256_BLOCK, G_SHA512_BLOCK,
};
use crate::opcode::Info;
use crate::u256::U256;
pub use curve::Shape;
use field::Field;

macro_rules! xops {
    ($($variant:ident: $name:ident = $byte:literal;)*) => {
        $(pub const $name: u8 = $byte;)*

        /// Every precompile `op` byte, from the same table as the constants, so a `match` on it
        /// needs no wildcard arm (`crates/milkybar-symvm`, section 4.9). Whether a `mode` pairs
        /// with it is [`info`]. API only: the interpreter still dispatches on the byte.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum XopOp {
            $($variant,)*
        }

        impl XopOp {
            /// The precompile an `op` byte names, under any `mode`.
            pub fn decode(op: u8) -> Option<XopOp> {
                match op {
                    $($byte => Some(XopOp::$variant),)*
                    _ => None,
                }
            }

            /// The `op` byte: `XopOp::decode(op.byte()) == Some(op)`.
            pub fn byte(self) -> u8 {
                match self {
                    $(XopOp::$variant => $byte,)*
                }
            }
        }
    };
}

xops! {
    FAdd:        F_ADD        = 0x01;
    FSub:        F_SUB        = 0x02;
    FNeg:        F_NEG        = 0x03;
    FMul:        F_MUL        = 0x04;
    FSqr:        F_SQR        = 0x05;
    FInv:        F_INV        = 0x06;
    FPow:        F_POW        = 0x07;
    FSqrt:       F_SQRT       = 0x08;
    EcAdd:       EC_ADD       = 0x10;
    EcDbl:       EC_DBL       = 0x11;
    EcNeg:       EC_NEG       = 0x12;
    EcEq:        EC_EQ        = 0x13;
    EcOnCurve:   EC_ON_CURVE  = 0x14;
    EcToAffine:  EC_TO_AFFINE = 0x15;
    EcSmul:      EC_SMUL      = 0x20;
    EcSmulVt:    EC_SMUL_VT   = 0x21;
    EcMsm:       EC_MSM       = 0x22;
    EcMsmVt:     EC_MSM_VT    = 0x23;
    Sha256Block: SHA256_BLOCK = 0x30;
    Sha512Block: SHA512_BLOCK = 0x31;
    KeccakF1600: KECCAK_F1600 = 0x32;
}

/// `mode` for a field op at 256 bits: width 0, shape 0.
pub const FIELD_256: u8 = 0;
/// `mode` for a short Weierstrass curve op at 256 bits: width 0, shape 1.
pub const SW_256: u8 = 1 << 2;
/// `mode` for a twisted Edwards curve op at 256 bits: width 0, shape 2.
pub const TE_256: u8 = 2 << 2;

/// The most operands (descriptor included) any op reads.
pub const MAX_OPERANDS: usize = 3;
/// The most input slots a fixed-size op reads: a Keccak state. `EC_MSM*`
/// reads up to `5 * MAX_TERMS + 3`.
pub const MAX_INPUT_SLOTS: usize = 25;
/// The most terms an `EC_MSM*` takes; `n` outside `1..=MAX_TERMS` gives status 0.
pub const MAX_TERMS: u64 = 256;
/// The most output slots any op writes: an Edwards point.
pub const MAX_OUTPUT_SLOTS: usize = 4;

/// Where an op's operands live: the slots of its output at `dst` (0 when it
/// has none and pops no `dst`) and of each input, in pop order. With `terms`
/// (`EC_MSM*`) the first two inputs hold that many slots per term, and the
/// term count `n` is popped after them, before the descriptor. With
/// `in_place` (the hash ops) there is no `dst`: the output overwrites the
/// first input, and no status is pushed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub output: usize,
    pub inputs: &'static [usize],
    pub terms: bool,
    pub in_place: bool,
}

impl Layout {
    /// Stack words the op pops: `dst` if it has an output, one offset per
    /// input, and `n` for a multi-term op.
    pub fn pops(&self) -> usize {
        usize::from(self.output > 0 && !self.in_place) + self.inputs.len() + usize::from(self.terms)
    }

    /// Stack words the op pushes: the status, except for an in-place op.
    pub fn pushes(&self) -> usize {
        usize::from(!self.in_place)
    }

    /// Input slots for `n` terms (ignored by a fixed-size op).
    pub fn input_slots(&self, n: usize) -> usize {
        self.slots(n).iter().sum()
    }

    /// Each input's slots for `n` terms.
    pub fn slots(&self, n: usize) -> [usize; MAX_OPERANDS] {
        let mut out = [0; MAX_OPERANDS];
        for (i, (o, &s)) in out.iter_mut().zip(self.inputs).enumerate() {
            *o = if self.terms && i < 2 { s * n } else { s };
        }
        out
    }
}

const fn layout(output: usize, inputs: &'static [usize]) -> Layout {
    Layout {
        output,
        inputs,
        terms: false,
        in_place: false,
    }
}

const fn in_place(output: usize, inputs: &'static [usize]) -> Layout {
    Layout {
        in_place: true,
        ..layout(output, inputs)
    }
}

/// The term count of a multi-term op's popped `n`: 0 when out of range.
pub fn terms(n: U256) -> usize {
    n.as_u64()
        .filter(|n| (1..=MAX_TERMS).contains(n))
        .map_or(0, |n| n as usize)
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
    const MSM_SW: Layout = Layout {
        terms: true,
        ..layout(3, &[1, 3, 3])
    };
    const MSM_TE: Layout = Layout {
        terms: true,
        ..layout(4, &[1, 4, 3])
    };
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
        // The static price covers one term; `dynamic_gas` charges the rest.
        (EC_MSM, _) => curve(
            (MSM_SW, G_EC_SMUL_SW + G_EC_V_SW),
            (MSM_TE, G_EC_SMUL_TE + G_EC_V_TE),
        ),
        (EC_MSM_VT, _) => curve(
            (MSM_SW, G_EC_SMUL_VT_SW + G_EC_V_SW),
            (MSM_TE, G_EC_SMUL_VT_TE + G_EC_V_TE),
        ),
        (SHA256_BLOCK, 0) => Some((in_place(8, &[8, 16]), G_SHA256_BLOCK)),
        (SHA512_BLOCK, 0) => Some((in_place(8, &[8, 16]), G_SHA512_BLOCK)),
        (KECCAK_F1600, 0) => Some((in_place(25, &[25]), G_KECCAK_F1600)),
        _ => None,
    }
}

/// `XOP op mode` as an instruction: pops `dst` and the inputs, pushes the
/// status. `None` when the pair names no precompile.
pub fn info(op: u8, mode: u8) -> Option<Info> {
    spec(op, mode).map(|(layout, gas)| Info {
        len: 3,
        gas,
        stack: Some((layout.pops() as u64, layout.pushes() as u64)),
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
/// for `EC_SMUL_VT` and `EC_MSM_VT` the first 8 bytes of SHA-256 over the
/// `n` scalars (the first `n` input slots), so a trace differs whenever a
/// variable-time op's scalars do.
pub fn digest(op: u8, n: usize, words: &[U256]) -> u64 {
    let scalars = match op {
        EC_SMUL_VT => &words[..1],
        EC_MSM_VT => &words[..n],
        _ => return 0,
    };
    let bytes: Vec<u8> = scalars.iter().flat_map(|k| k.to_be_bytes()).collect();
    let h = crate::sha256::digest(&bytes);
    u64::from_be_bytes(h[..8].try_into().expect("8 bytes"))
}

/// Gas beyond the static price, a function of public operands only: `16 s^2`
/// for `F_SQRT`, where `2^s` is the largest power dividing `m - 1`, and the
/// per-term price for each `EC_MSM*` term after the first.
pub fn dynamic_gas(op: u8, mode: u8, n: usize, words: &[U256]) -> u64 {
    let extra = n.saturating_sub(1) as u64;
    match (op, mode) {
        (EC_MSM, SW_256) => extra * G_EC_MSM_SW,
        (EC_MSM, _) => extra * G_EC_MSM_TE,
        (EC_MSM_VT, SW_256) => extra * G_EC_MSM_VT_SW,
        (EC_MSM_VT, _) => extra * G_EC_MSM_VT_TE,
        (F_SQRT, _) => words
            .last()
            .copied()
            .and_then(Field::new)
            .map_or(0, |f| G_F_SQRT_STEP * u64::from(f.two_adicity()).pow(2)),
        _ => 0,
    }
}

/// Runs a hash op on its input slots (the state, then any block) and returns
/// the new state's slots.
pub fn run_hash(op: u8, words: &[U256]) -> Vec<U256> {
    hash::run(op, words)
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
