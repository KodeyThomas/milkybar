mod curve;
mod field;
mod hash;

use std::fmt;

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

        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum XopOp {
            $($variant,)*
        }

        impl XopOp {
            pub fn decode(op: u8) -> Option<XopOp> {
                match op {
                    $($byte => Some(XopOp::$variant),)*
                    _ => None,
                }
            }

            pub fn byte(self) -> u8 {
                match self {
                    $(XopOp::$variant => $byte,)*
                }
            }
        }

        impl fmt::Display for XopOp {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant => stringify!($name),)*
                })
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

pub const FIELD_256: u8 = 0;
pub const SW_256: u8 = 1 << 2;
pub const TE_256: u8 = 2 << 2;

pub const MAX_OPERANDS: usize = 3;
pub const MAX_INPUT_SLOTS: usize = 25;
pub const MAX_TERMS: u64 = 256;
pub const MAX_OUTPUT_SLOTS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub output: usize,
    pub inputs: &'static [usize],
    pub terms: bool,
    pub in_place: bool,
}

impl Layout {
    pub fn pops(&self) -> usize {
        usize::from(self.output > 0 && !self.in_place) + self.inputs.len() + usize::from(self.terms)
    }

    pub fn pushes(&self) -> usize {
        usize::from(!self.in_place)
    }

    pub fn input_slots(&self, n: usize) -> usize {
        self.slots(n).iter().sum()
    }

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

pub fn terms(n: U256) -> usize {
    n.as_u64()
        .filter(|n| (1..=MAX_TERMS).contains(n))
        .map_or(0, |n| n as usize)
}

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

pub fn info(op: u8, mode: u8) -> Option<Info> {
    spec(op, mode).map(|(layout, gas)| Info {
        len: 3,
        gas,
        stack: Some((layout.pops() as u64, layout.pushes() as u64)),
    })
}

pub fn operands(op: u8, mode: u8) -> Option<Layout> {
    spec(op, mode).map(|(layout, _)| layout)
}

pub fn inputs(op: u8, mode: u8) -> Option<usize> {
    operands(op, mode).map(|layout| layout.inputs.len())
}

pub fn digest(op: u8, n: usize, words: &[U256]) -> u64 {
    let scalars = match op {
        EC_SMUL_VT => &words[..1],
        EC_MSM_VT => &words[..n],
        _ => return 0,
    };
    let bytes: Vec<u8> = scalars
        .iter()
        .flat_map(super::u256::U256::to_be_bytes)
        .collect();
    let h = crate::sha256::digest(&bytes);
    u64::from_be_bytes(h[..8].try_into().expect("8 bytes"))
}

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

pub fn run_hash(op: u8, words: &[U256]) -> Vec<U256> {
    hash::run(op, words)
}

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

pub fn run(op: u8, words: &[U256]) -> (U256, bool) {
    let (&m, xs) = words.split_last().expect("a descriptor");
    let Some(f) = Field::new(m) else {
        return (U256::ZERO, false);
    };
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
