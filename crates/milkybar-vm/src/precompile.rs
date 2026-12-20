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

use crate::gas::{
    G_EC_ADD_SW, G_EC_ADD_TE, G_EC_DBL_SW, G_EC_DBL_TE, G_EC_EQ, G_EC_MSM_SW, G_EC_MSM_TE,
    G_EC_MSM_VT_SW, G_EC_MSM_VT_TE, G_EC_NEG, G_EC_ON_CURVE, G_EC_SMUL_SW, G_EC_SMUL_TE,
    G_EC_SMUL_VT_SW, G_EC_SMUL_VT_TE, G_EC_TO_AFFINE, G_EC_V_SW, G_EC_V_TE, G_F_ADD, G_F_EXP,
    G_F_MUL, G_F_SQRT, G_F_SQRT_STEP, G_KECCAK_F1600, G_SHA256_BLOCK, G_SHA512_BLOCK,
};
use crate::opcode::Info;
use crate::u256::U256;
pub use milkybar_xop::{
    EC_ADD, EC_DBL, EC_EQ, EC_MSM, EC_MSM_VT, EC_NEG, EC_ON_CURVE, EC_SMUL, EC_SMUL_VT,
    EC_TO_AFFINE, F_ADD, F_INV, F_MUL, F_NEG, F_POW, F_SQR, F_SQRT, F_SUB, FIELD_256, KECCAK_F1600,
    MAX_INPUT_SLOTS, MAX_OPERANDS, MAX_OUTPUT_SLOTS, MAX_TERMS, SHA256_BLOCK, SHA512_BLOCK, SW_256,
    Shape, TE_256, XopOp, run, run_hash, run_op, terms,
};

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
            .and_then(milkybar_xop::two_adicity)
            .map_or(0, |s| G_F_SQRT_STEP * u64::from(s).pow(2)),
        _ => 0,
    }
}
