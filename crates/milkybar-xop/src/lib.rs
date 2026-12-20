//! The `vm-isa-2` precompile math (`crates/milkybar-vm/README.md`, sections 2
//! to 7): the field ops `F_*`, the curve ops `EC_*` with scalar
//! multiplication and MSM, and the hash compressions, over 256-bit words.
//! `milkybar-vm` runs them as `XOP op mode` and prices them; the
//! `milkybar-lang` interpreter can call the same code. No dependencies, so
//! both crates may depend on it.

mod curve;
mod field;
mod hash;
pub mod sha256;
pub mod u256;

pub use curve::Shape;
use field::Field;
use u256::U256;

macro_rules! xops {
    ($($variant:ident: $name:ident = $byte:literal;)*) => {
        $(pub const $name: u8 = $byte;)*

        /// Every precompile `op` byte, from the same table as the constants, so a `match` on it
        /// needs no wildcard arm (`crates/milkybar-symvm`, section 4.9). Whether a `mode` pairs
        /// with it is `milkybar_vm::precompile::info`. API only: the interpreter still dispatches on the byte.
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

/// The term count of a multi-term op's popped `n`: 0 when out of range.
pub fn terms(n: U256) -> usize {
    n.as_u64()
        .filter(|n| (1..=MAX_TERMS).contains(n))
        .map_or(0, |n| n as usize)
}

/// For `F_SQRT`'s dynamic gas: `s` where `2^s` is the largest power of two
/// dividing `m - 1`, or `None` when `m` is not a valid modulus.
pub fn two_adicity(m: U256) -> Option<u32> {
    Field::new(m).map(|f| f.two_adicity())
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
