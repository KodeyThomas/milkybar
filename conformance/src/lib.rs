use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleError {
    InvalidEncoding,
    InvalidScalar,
    InvalidPoint,
    NotInvertible,
    Unsupported,
}

impl fmt::Display for OracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidEncoding => "invalid canonical encoding",
            Self::InvalidScalar => "value outside canonical scalar/field range",
            Self::InvalidPoint => "invalid point encoding",
            Self::NotInvertible => "zero is not invertible",
            Self::Unsupported => "unsupported operation",
        };
        f.write_str(text)
    }
}

impl std::error::Error for OracleError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    Secp256k1,
    Ed25519,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArithOp {
    Add,
    Sub,
    Mul,
    Neg,
    Inv,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigScheme {
    Secp256k1EcdsaSha256,
    Secp256k1Bip340,
    Ed25519,
}

pub trait ConformanceOracle {
    fn keccak_f(&self, state: &mut [u8; 200]);

    fn sha3_256(&self, msg: &[u8]) -> [u8; 32];

    fn keccak_256(&self, msg: &[u8]) -> [u8; 32];

    fn shake256(&self, msg: &[u8], out_len: usize) -> Vec<u8>;

    fn field_op(
        &self,
        curve: Curve,
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError>;

    fn scalar_op(
        &self,
        curve: Curve,
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError>;

    fn point_add(&self, curve: Curve, a: &[u8], b: &[u8]) -> Result<Vec<u8>, OracleError>;

    fn point_mul(
        &self,
        curve: Curve,
        scalar: &[u8; 32],
        point: &[u8],
    ) -> Result<Vec<u8>, OracleError>;

    fn point_encode(
        &self,
        curve: Curve,
        point: &[u8],
        compressed: bool,
    ) -> Result<Vec<u8>, OracleError>;

    fn point_decode(&self, curve: Curve, bytes: &[u8]) -> Result<Vec<u8>, OracleError>;

    fn public_key(&self, scheme: SigScheme, secret: &[u8]) -> Result<Vec<u8>, OracleError>;

    fn sign(
        &self,
        scheme: SigScheme,
        secret: &[u8],
        msg: &[u8],
        aux: Option<&[u8]>,
    ) -> Result<Vec<u8>, OracleError>;

    fn verify(&self, scheme: SigScheme, public: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}
