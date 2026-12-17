//! Independent reference oracle built only from audited crates used as
//! dev-dependencies: `sha3`/`keccak` for Keccak, `k256` for secp256k1,
//! `ed25519-dalek`/`curve25519-dalek` for Ed25519, and `crypto-bigint` for the
//! Ed25519 base field.

use crypto_bigint::{
    Encoding, U256, impl_modulus,
    modular::constant_mod::{Residue, ResidueParams},
};
use curve25519_dalek::{
    edwards::{CompressedEdwardsY, EdwardsPoint},
    scalar::Scalar as EdScalar,
};
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use k256::{
    FieldBytes, ProjectivePoint, PublicKey, Scalar as K256Scalar,
    ecdsa::{
        Signature as EcdsaSignature, SigningKey as EcdsaSigningKey,
        VerifyingKey as EcdsaVerifyingKey,
    },
    elliptic_curve::{PrimeField, group::Group, sec1::ToEncodedPoint},
    schnorr::{
        Signature as SchnorrSignature, SigningKey as SchnorrSigningKey,
        VerifyingKey as SchnorrVerifyingKey,
    },
};
use milkybar_conformance::{ArithOp, ConformanceOracle, Curve, OracleError, SigScheme};
use sha3::{
    Digest, Keccak256, Sha3_256, Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

impl_modulus!(
    Ed25519FieldModulus,
    U256,
    "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed"
);
type EdFieldResidue = Residue<Ed25519FieldModulus, { Ed25519FieldModulus::LIMBS }>;

const ED25519_P_BE: U256 =
    U256::from_be_hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");

fn array32(bytes: &[u8]) -> Result<[u8; 32], OracleError> {
    bytes.try_into().map_err(|_| OracleError::InvalidEncoding)
}

fn canonical_secp_point(bytes: &[u8]) -> Result<Option<PublicKey>, OracleError> {
    if bytes == [0u8] {
        return Ok(None);
    }
    let valid_shape = match bytes.len() {
        33 => bytes[0] == 0x02 || bytes[0] == 0x03,
        65 => bytes[0] == 0x04,
        _ => false,
    };
    if !valid_shape {
        return Err(OracleError::InvalidPoint);
    }
    let key = PublicKey::from_sec1_bytes(bytes).map_err(|_| OracleError::InvalidPoint)?;
    Ok(Some(key))
}

fn secp_point_to_canonical(key: &PublicKey) -> Vec<u8> {
    key.to_encoded_point(false).as_bytes().to_vec()
}

fn secp_projective_to_canonical(point: &ProjectivePoint) -> Vec<u8> {
    if bool::from(point.is_identity()) {
        vec![0u8]
    } else {
        point
            .to_affine()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }
}

fn secp_parse_field(bytes: &[u8; 32]) -> Result<k256::FieldElement, OracleError> {
    let fb = FieldBytes::from(*bytes);
    Option::from(k256::FieldElement::from_bytes(&fb)).ok_or(OracleError::InvalidScalar)
}

fn secp_parse_scalar(bytes: &[u8; 32]) -> Result<K256Scalar, OracleError> {
    let fb = FieldBytes::from(*bytes);
    Option::from(K256Scalar::from_repr(fb)).ok_or(OracleError::InvalidScalar)
}

fn ed_decode_point(bytes: &[u8]) -> Result<(EdwardsPoint, [u8; 32]), OracleError> {
    let arr = array32(bytes).map_err(|_| OracleError::InvalidPoint)?;
    let mut y = arr;
    y[31] &= 0x7f;
    let p_le: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    if y.iter().rev().cmp(p_le.iter().rev()) != std::cmp::Ordering::Less {
        return Err(OracleError::InvalidPoint);
    }
    let compressed = CompressedEdwardsY(arr);
    let point = compressed.decompress().ok_or(OracleError::InvalidPoint)?;
    if point.compress().to_bytes() != arr {
        return Err(OracleError::InvalidPoint);
    }
    Ok((point, arr))
}

fn ed_canonical_point(bytes: &[u8]) -> Result<EdwardsPoint, OracleError> {
    ed_decode_point(bytes).map(|(point, _)| point)
}

fn ed_scalar_bytes(bytes: &[u8; 32]) -> Result<EdScalar, OracleError> {
    Option::from(EdScalar::from_canonical_bytes(*bytes)).ok_or(OracleError::InvalidScalar)
}

fn ed_field_parse(bytes: &[u8; 32]) -> Result<EdFieldResidue, OracleError> {
    let value = U256::from_le_slice(bytes);
    if value >= ED25519_P_BE {
        return Err(OracleError::InvalidScalar);
    }
    Ok(EdFieldResidue::new(&value))
}

fn ed_field_bytes(residue: &EdFieldResidue) -> [u8; 32] {
    residue.retrieve().to_le_bytes()
}

fn ed25519_verify_strict(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != 32 || sig.len() != 64 {
        return false;
    }
    let pk_arr: [u8; 32] = match pk.try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let pk_point = match ed_canonical_point(&pk_arr).ok() {
        Some(v) => v,
        None => return false,
    };
    if pk_point.is_small_order() || !pk_point.is_torsion_free() {
        return false;
    }
    let r_arr: [u8; 32] = match sig[..32].try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let s_arr: [u8; 32] = match sig[32..].try_into() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let r_point = match ed_canonical_point(&r_arr).ok() {
        Some(v) => v,
        None => return false,
    };
    if r_point.is_small_order() || !r_point.is_torsion_free() {
        return false;
    }
    if Option::<EdScalar>::from(EdScalar::from_canonical_bytes(s_arr)).is_none() {
        return false;
    }
    let verifying = match EdVerifyingKey::from_bytes(&pk_arr) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let signature = match EdSignature::from_slice(sig) {
        Ok(v) => v,
        Err(_) => return false,
    };
    verifying.verify_strict(msg, &signature).is_ok()
}

/// The concrete reference oracle.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReferenceOracle;

impl ConformanceOracle for ReferenceOracle {
    fn keccak_f(&self, state: &mut [u8; 200]) {
        let mut lanes = [0u64; 25];
        for (i, lane) in lanes.iter_mut().enumerate() {
            let chunk = &state[i * 8..(i + 1) * 8];
            *lane = u64::from_le_bytes(chunk.try_into().expect("8-byte lane"));
        }
        keccak::f1600(&mut lanes);
        for (i, lane) in lanes.iter().enumerate() {
            state[i * 8..(i + 1) * 8].copy_from_slice(&lane.to_le_bytes());
        }
    }

    fn sha3_256(&self, msg: &[u8]) -> [u8; 32] {
        let digest = Sha3_256::digest(msg);
        digest.into()
    }

    fn keccak_256(&self, msg: &[u8]) -> [u8; 32] {
        let digest = Keccak256::digest(msg);
        digest.into()
    }

    fn shake256(&self, msg: &[u8], out_len: usize) -> Vec<u8> {
        let mut hasher = Shake256::default();
        hasher.update(msg);
        let mut reader = hasher.finalize_xof();
        let mut out = vec![0u8; out_len];
        reader.read(&mut out);
        out
    }

    fn field_op(
        &self,
        curve: Curve,
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError> {
        match curve {
            Curve::Secp256k1 => {
                let a = secp_parse_field(a)?;
                let result = match op {
                    ArithOp::Add => {
                        let b = secp_parse_field(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a + b
                    }
                    ArithOp::Sub => {
                        let b = secp_parse_field(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a - b
                    }
                    ArithOp::Mul => {
                        let b = secp_parse_field(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a * b
                    }
                    ArithOp::Neg => -a,
                    ArithOp::Inv => Option::from(a.invert()).ok_or(OracleError::NotInvertible)?,
                };
                let bytes = result.to_bytes();
                Ok(bytes.into())
            }
            Curve::Ed25519 => {
                let a = ed_field_parse(a)?;
                let result = match op {
                    ArithOp::Add => {
                        let b = ed_field_parse(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a + b
                    }
                    ArithOp::Sub => {
                        let b = ed_field_parse(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a - b
                    }
                    ArithOp::Mul => {
                        let b = ed_field_parse(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a * b
                    }
                    ArithOp::Neg => -a,
                    ArithOp::Inv => {
                        if a.retrieve() == U256::ZERO {
                            return Err(OracleError::NotInvertible);
                        }
                        let (inverse, _) = a.invert();
                        inverse
                    }
                };
                Ok(ed_field_bytes(&result))
            }
        }
    }

    fn scalar_op(
        &self,
        curve: Curve,
        op: ArithOp,
        a: &[u8; 32],
        b: Option<&[u8; 32]>,
    ) -> Result<[u8; 32], OracleError> {
        match curve {
            Curve::Secp256k1 => {
                let a = secp_parse_scalar(a)?;
                let result = match op {
                    ArithOp::Add => {
                        let b = secp_parse_scalar(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a.add(&b)
                    }
                    ArithOp::Sub => {
                        let b = secp_parse_scalar(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a.sub(&b)
                    }
                    ArithOp::Mul => {
                        let b = secp_parse_scalar(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a.mul(&b)
                    }
                    ArithOp::Neg => a.negate(),
                    ArithOp::Inv => {
                        if bool::from(a.is_zero()) {
                            return Err(OracleError::NotInvertible);
                        }
                        Option::from(a.invert()).ok_or(OracleError::NotInvertible)?
                    }
                };
                Ok(result.to_bytes().into())
            }
            Curve::Ed25519 => {
                let a = ed_scalar_bytes(a)?;
                let result = match op {
                    ArithOp::Add => {
                        let b = ed_scalar_bytes(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a + b
                    }
                    ArithOp::Sub => {
                        let b = ed_scalar_bytes(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a - b
                    }
                    ArithOp::Mul => {
                        let b = ed_scalar_bytes(b.ok_or(OracleError::InvalidEncoding)?)?;
                        a * b
                    }
                    ArithOp::Neg => -a,
                    ArithOp::Inv => {
                        if a == EdScalar::ZERO {
                            return Err(OracleError::NotInvertible);
                        }
                        a.invert()
                    }
                };
                Ok(result.to_bytes())
            }
        }
    }

    fn point_add(&self, curve: Curve, a: &[u8], b: &[u8]) -> Result<Vec<u8>, OracleError> {
        match curve {
            Curve::Secp256k1 => {
                let pa = canonical_secp_point(a)?;
                let pb = canonical_secp_point(b)?;
                let pa_proj = pa
                    .map(|k| ProjectivePoint::from(*k.as_affine()))
                    .unwrap_or(ProjectivePoint::IDENTITY);
                let pb_proj = pb
                    .map(|k| ProjectivePoint::from(*k.as_affine()))
                    .unwrap_or(ProjectivePoint::IDENTITY);
                Ok(secp_projective_to_canonical(&(pa_proj + pb_proj)))
            }
            Curve::Ed25519 => {
                let pa = ed_canonical_point(a)?;
                let pb = ed_canonical_point(b)?;
                Ok((pa + pb).compress().to_bytes().to_vec())
            }
        }
    }

    fn point_mul(
        &self,
        curve: Curve,
        scalar: &[u8; 32],
        point: &[u8],
    ) -> Result<Vec<u8>, OracleError> {
        match curve {
            Curve::Secp256k1 => {
                let k = secp_parse_scalar(scalar)?;
                let p = canonical_secp_point(point)?;
                let p = p
                    .map(|k| ProjectivePoint::from(*k.as_affine()))
                    .unwrap_or(ProjectivePoint::IDENTITY);
                Ok(secp_projective_to_canonical(&(p * k)))
            }
            Curve::Ed25519 => {
                let k = ed_scalar_bytes(scalar)?;
                let p = ed_canonical_point(point)?;
                Ok((p * k).compress().to_bytes().to_vec())
            }
        }
    }

    fn point_encode(
        &self,
        curve: Curve,
        point: &[u8],
        compressed: bool,
    ) -> Result<Vec<u8>, OracleError> {
        match curve {
            Curve::Secp256k1 => {
                let p = canonical_secp_point(point)?;
                Ok(match p {
                    None => vec![0u8],
                    Some(key) => key.to_encoded_point(compressed).as_bytes().to_vec(),
                })
            }
            Curve::Ed25519 => {
                let p = ed_canonical_point(point)?;
                Ok(p.compress().to_bytes().to_vec())
            }
        }
    }

    fn point_decode(&self, curve: Curve, bytes: &[u8]) -> Result<Vec<u8>, OracleError> {
        match curve {
            Curve::Secp256k1 => match canonical_secp_point(bytes)? {
                None => Ok(vec![0u8]),
                Some(key) => Ok(secp_point_to_canonical(&key)),
            },
            Curve::Ed25519 => {
                let (_, canonical) = ed_decode_point(bytes)?;
                Ok(canonical.to_vec())
            }
        }
    }

    fn public_key(&self, scheme: SigScheme, secret: &[u8]) -> Result<Vec<u8>, OracleError> {
        match scheme {
            SigScheme::Secp256k1EcdsaSha256 => {
                let secret = array32(secret)?;
                let signing = EcdsaSigningKey::from_bytes(&FieldBytes::from(secret))
                    .map_err(|_| OracleError::InvalidScalar)?;
                Ok(signing
                    .verifying_key()
                    .to_encoded_point(true)
                    .as_bytes()
                    .to_vec())
            }
            SigScheme::Secp256k1Bip340 => {
                let secret = array32(secret)?;
                let signing = SchnorrSigningKey::from_bytes(&secret)
                    .map_err(|_| OracleError::InvalidScalar)?;
                Ok(signing.verifying_key().to_bytes().to_vec())
            }
            SigScheme::Ed25519 => {
                let secret = array32(secret)?;
                let signing = EdSigningKey::from_bytes(&secret);
                Ok(signing.verifying_key().to_bytes().to_vec())
            }
        }
    }

    fn sign(
        &self,
        scheme: SigScheme,
        secret: &[u8],
        msg: &[u8],
        aux: Option<&[u8]>,
    ) -> Result<Vec<u8>, OracleError> {
        match scheme {
            SigScheme::Secp256k1EcdsaSha256 => {
                let secret = array32(secret)?;
                let signing = EcdsaSigningKey::from_bytes(&FieldBytes::from(secret))
                    .map_err(|_| OracleError::InvalidScalar)?;
                let signature: EcdsaSignature = signing.sign(msg);
                Ok(signature.to_der().as_bytes().to_vec())
            }
            SigScheme::Secp256k1Bip340 => {
                let secret = array32(secret)?;
                let aux = aux.ok_or(OracleError::InvalidEncoding)?;
                let aux = array32(aux)?;
                let signing = SchnorrSigningKey::from_bytes(&secret)
                    .map_err(|_| OracleError::InvalidScalar)?;
                let signature = signing
                    .sign_raw(msg, &aux)
                    .map_err(|_| OracleError::InvalidEncoding)?;
                Ok(signature.to_bytes().to_vec())
            }
            SigScheme::Ed25519 => {
                let secret = array32(secret)?;
                let signing = EdSigningKey::from_bytes(&secret);
                if aux.is_some() {
                    return Err(OracleError::InvalidEncoding);
                }
                Ok(signing.sign(msg).to_bytes().to_vec())
            }
        }
    }

    fn verify(&self, scheme: SigScheme, public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        match scheme {
            SigScheme::Secp256k1EcdsaSha256 => {
                let Ok(key) = EcdsaVerifyingKey::from_sec1_bytes(public) else {
                    return false;
                };
                let Ok(signature) = EcdsaSignature::from_der(sig) else {
                    return false;
                };
                // Declared policy accepts both low-S and high-S valid ECDSA
                // signatures (Wycheproof marks both valid); k256's verifier
                // enforces low-S, so normalise high-S first (equivalent
                // verification equation with the same x-coordinate).
                let signature = signature.normalize_s().unwrap_or(signature);
                use k256::ecdsa::signature::Verifier as _;
                key.verify(msg, &signature).is_ok()
            }
            SigScheme::Secp256k1Bip340 => {
                if sig.len() != 64 {
                    return false;
                }
                let Ok(key) = SchnorrVerifyingKey::from_bytes(public) else {
                    return false;
                };
                let Ok(signature) = SchnorrSignature::try_from(sig) else {
                    return false;
                };
                key.verify_raw(msg, &signature).is_ok()
            }
            SigScheme::Ed25519 => ed25519_verify_strict(public, msg, sig),
        }
    }
}
