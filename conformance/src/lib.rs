//! Byte-oriented conformance-oracle interface for Milkybar primitive libraries. `Err` is always a
//! declared rejection, never a resource failure. The library has no dependencies.

use core::fmt;

/// A normal declared rejection from an oracle operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleError {
    /// Input bytes are not a canonical encoding of the expected type.
    InvalidEncoding,
    /// A 32-byte field element or scalar is outside its canonical range.
    InvalidScalar,
    /// A point encoding is not canonical or not on the curve.
    InvalidPoint,
    /// A multiplicative inverse was requested for zero.
    NotInvertible,
    /// The requested operation does not exist for this curve/scheme.
    Unsupported,
}

impl fmt::Display for OracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            OracleError::InvalidEncoding => "invalid canonical encoding",
            OracleError::InvalidScalar => "value outside canonical scalar/field range",
            OracleError::InvalidPoint => "invalid point encoding",
            OracleError::NotInvertible => "zero is not invertible",
            OracleError::Unsupported => "unsupported operation",
        };
        f.write_str(text)
    }
}

impl std::error::Error for OracleError {}

/// Curve selector for field, scalar and point operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    Secp256k1,
    Ed25519,
}

/// Modular arithmetic operation. `Add`, `Sub` and `Mul` use `b`; `Neg` and
/// `Inv` ignore `b` (callers pass `None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArithOp {
    Add,
    Sub,
    Mul,
    Neg,
    Inv,
}

/// Signature scheme selector for `public_key`, `sign` and `verify`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigScheme {
    /// secp256k1 ECDSA over SHA-256, strict DER signatures, deterministic
    /// RFC 6979 signing.
    Secp256k1EcdsaSha256,
    /// BIP-340 Schnorr over secp256k1 (x-only public keys, arbitrary-length
    /// messages; 32-byte messages in Taproot use).
    Secp256k1Bip340,
    /// RFC 8032 Ed25519 (32-byte seeds/public keys, arbitrary messages).
    Ed25519,
}

/// Shared by reference oracles and library adapters. Canonical encodings:
/// * Keccak state: lanes in order `x + 5*y`, each little-endian (FIPS 202 / XKCP).
/// * secp256k1: 32-byte big-endian field/scalar values; points `00` (infinity) or SEC1
///   `04 || x || y`, with 33-byte compressed also accepted by `point_decode`.
/// * Ed25519: 32-byte little-endian field/scalar values; points in canonical 32-byte form.
/// * Signatures: strict-DER ECDSA (RFC 6979, low-S emitted), BIP-340 x-only `r || s`,
///   RFC 8032 Ed25519 `R || S`.
pub trait ConformanceOracle {
    /// Keccak-f[1600] permutation on a 200-byte state.
    fn keccak_f(&self, state: &mut [u8; 200]);

    /// SHA3-256 (FIPS 202: suffix `06`, rate 136 bytes).
    fn sha3_256(&self, msg: &[u8]) -> [u8; 32];

    /// Keccak-256 (original Keccak padding: suffix `01`, rate 136 bytes).
    fn keccak_256(&self, msg: &[u8]) -> [u8; 32];

    /// SHAKE256 with `out_len` output bytes (FIPS 202: suffix `1f`).
    fn shake256(&self, msg: &[u8], out_len: usize) -> Vec<u8>;

    /// Field arithmetic modulo `p` (secp256k1 `p`, Ed25519 `2^255 - 19`).
    /// Inputs must be canonical; outputs are canonical. `Inv` rejects zero.
    fn field_op(
        &self,
        curve: Curve,
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError>;

    /// Scalar arithmetic modulo the group order (`n` for secp256k1, `L` for
    /// Ed25519). Inputs must be canonical; outputs are canonical. `Inv`
    /// rejects zero.
    fn scalar_op(
        &self,
        curve: Curve,
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError>;

    /// Add two points in canonical representation and return the canonical
    /// representation (including the identity representation on cancellation).
    fn point_add(&self, curve: Curve, a: &[u8], b: &[u8]) -> Result<Vec<u8>, OracleError>;

    /// Multiply a point by a canonical scalar. A zero scalar or the identity
    /// input yields the identity representation.
    fn point_mul(
        &self,
        curve: Curve,
        scalar: &[u8; 32],
        point: &[u8],
    ) -> Result<Vec<u8>, OracleError>;

    /// Encode a canonical point. For secp256k1 `compressed` selects 33-byte
    /// compressed vs 65-byte uncompressed SEC1 (infinity is always `00`); for
    /// Ed25519 the only canonical form is the 32-byte compressed encoding.
    fn point_encode(
        &self,
        curve: Curve,
        point: &[u8],
        compressed: bool,
    ) -> Result<Vec<u8>, OracleError>;

    /// Decode a canonical encoding and return the canonical point
    /// representation. Rejects non-canonical, off-curve, wrong-length and
    /// invalid-subgroup encodings as documented per curve.
    fn point_decode(&self, curve: Curve, bytes: &[u8]) -> Result<Vec<u8>, OracleError>;

    /// Derive the public key encoding for `scheme` from the secret key:
    /// 32-byte secp256k1 scalar (big-endian) for ECDSA (returns 33-byte
    /// compressed SEC1) or BIP-340 (returns 32-byte x-only key), or 32-byte
    /// Ed25519 seed (returns 32-byte public key).
    fn public_key(&self, scheme: SigScheme, secret: &[u8]) -> Result<Vec<u8>, OracleError>;

    /// Sign `msg`. `aux` is `None` except for BIP-340, where it is the 32-byte
    /// auxiliary randomness required by the vector interface. ECDSA and
    /// Ed25519 signatures are deterministic; BIP-340 uses `aux` (all-zero when
    /// supplied as 32 zero bytes, never omitted silently).
    fn sign(
        &self,
        scheme: SigScheme,
        secret: &[u8],
        msg: &[u8],
        aux: Option<&[u8]>,
    ) -> Result<Vec<u8>, OracleError>;

    /// Verify a signature under the scheme's declared encoding and policy:
    /// strict DER ECDSA (accepting valid high-S), BIP-340 Schnorr (x-only key,
    /// arbitrary-length message), and Ed25519 strict verification (canonical point
    /// encodings, `S < L`, torsion-free non-identity public key and `R`, plus
    /// the RFC 8032 verification equation). A malformed input is `false`.
    fn verify(&self, scheme: SigScheme, public: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}
