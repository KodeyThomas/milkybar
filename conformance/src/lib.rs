//! Uniform conformance-oracle interface for Milkybar primitive libraries.
//!
//! This crate is the language-independent conformance floor. It defines the
//! byte-oriented trait that a reference oracle (and, later, every Milkybar
//! user library adapter) exposes, plus the vector-facing contract documented in
//! `design/conformance-tiers.md`.
//!
//! The reference oracle implementation lives in the integration-test/example
//! support module and uses well-known audited crates as **dev-dependencies
//! only**; the library itself has no dependencies.
//!
//! # Canonical representations
//!
//! * `keccak_f`: the state is 25 64-bit lanes in the order `x + 5*y` for
//!   `x, y in 0..5`; each lane is encoded little-endian in its 8 bytes, so byte
//!   offset `8*(x + 5*y)` is the least-significant byte of lane `(x, y)`.
//!   This is the FIPS 202/XKCP byte order.
//! * secp256k1 field elements and scalars are 32-byte big-endian canonical
//!   values, field elements in `[0, p)` and scalars in `[0, n)`. A point is
//!   either the single byte `00` (the point at infinity, canonical identity
//!   form) or the 65-byte uncompressed SEC1 encoding `04 || x || y` with
//!   canonical coordinates. `point_decode` also accepts canonical 33-byte
//!   compressed SEC1 encodings; `point_encode` emits 33 bytes when compressed
//!   and 65 bytes otherwise (and `00` for infinity).
//! * Ed25519 field elements are 32-byte little-endian canonical values in
//!   `[0, 2^255 - 19)`; scalars are 32-byte little-endian canonical values in
//!   `[0, L)`. Points use the canonical 32-byte compressed Edwards encoding
//!   (including `01 00...00` for the identity); `point_decode` rejects every
//!   non-canonical encoding. `point_encode` always returns that 32-byte form.
//! * Signature encodings: `Secp256k1EcdsaSha256` uses strict DER signatures
//!   (signing emits low-S: deterministic RFC 6979 with low-S normalisation;
//!   the verify policy accepts both low-S and high-S valid ECDSA signatures)
//!   and canonical SEC1 compressed or uncompressed public keys; `sign` is
//!   deterministic RFC 6979. `Secp256k1Bip340` uses 32-byte x-only public keys,
//!   arbitrary-length messages (32 bytes in Taproot use; the official vectors
//!   include 0/1/17/100-byte messages) and 64-byte `r || s` signatures with
//!   the BIP-340 signing rule (32-byte auxiliary randomness). `Ed25519` uses 32-byte seeds/public
//!   keys, arbitrary-length messages and 64-byte `R || S` signatures with
//!   RFC 8032 deterministic signing and the strict verification policy
//!   described on [`ConformanceOracle::verify`].
//!
//! All `Err` results are normal declared rejections (malformed input, value
//! outside the canonical range, non-invertible zero, wrong length) and never
//! stand in for resource failure or partial execution.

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

/// Uniform byte-oriented interface shared by reference oracles and library
/// adapters. See the module documentation for canonical encodings.
pub trait ConformanceOracle {
    /// Keccak-f[1600] permutation on a 200-byte state (lane order/endianness
    /// described on the module).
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
