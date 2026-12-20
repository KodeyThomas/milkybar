//! Pinned intrinsic bodies: the binding check of `README.md` §4.4 step 1, with the function hash
//! of `crates/milkybar-vm/README.md` R7 and the pins of R11 check 3.
//!
//! Each [`Pin`] row names a declared meaning, the group whose protocols call it, the `lib/lang`
//! function that implements it and that function's `function_hash` at `vm-isa-2`, schedule 2.
//! [`bind`] accepts a call only when the VM's hash of the called function, the manifest's
//! `body_sha256` for it and the pin all agree, so a changed library never inherits an old
//! meaning. `tests/pins.rs` checks every row against the bodies the lowering emits; after a
//! deliberate library change,
//!
//! ```text
//! cargo test --release -p milkybar-symvm --test pins -- --ignored --nocapture
//! ```
//!
//! prints the table with the new hashes, and the reviewer sees the pin diff.
//!
//! The rows are the library functions of §1.4 that the generated code calls, less the group
//! operations (§4.3), scalar arithmetic (§9 decision 4) and the generated `mbp_*` helpers. A
//! meaning id is the row's family and function name; the lifter's rule for each id, with its
//! layout and reference meaning, is in `src/lift/intrinsic.rs` (M8b).

use std::fmt;

use milkybar_vm::VerifiedArtifact;

use Group::{Ristretto255 as R, Secp256k1 as S};

/// A declared meaning: its id and version, for example `hash.mb_hash_bytes` version 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Meaning {
    pub id: &'static str,
    pub version: u16,
}

impl fmt::Display for Meaning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.id, self.version)
    }
}

/// The group a protocol's generated code runs over: it decides which `lib/lang` bundle the code
/// is appended to, so the same meaning has one body per group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    Ristretto255,
    Secp256k1,
}

/// One intrinsic row's pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub meaning: Meaning,
    pub group: Group,
    /// The `lib/lang` file that defines the function.
    pub file: &'static str,
    pub function: &'static str,
    /// The function's `VerifiedArtifact::function_hash`.
    pub body_sha256: [u8; 32],
}

/// Why a call was not bound to its meaning; the lift is `UNKNOWN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindError {
    /// No pin for this meaning and group.
    Unpinned { meaning: Meaning, group: Group },
    /// The manifest names a function the artifact does not have.
    FunctionOutOfRange { function: usize },
    /// The artifact has no function hashes (`vm-isa-1`).
    NoFunctionHash { function: usize },
    /// The manifest gives no `body_sha256` for the function.
    NoManifestHash { function: usize },
    /// The manifest's `body_sha256` is not the VM's hash of the function.
    ManifestMismatch { function: usize },
    /// The function's body is not the pinned one.
    PinMismatch { function: usize, meaning: Meaning },
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unpinned { meaning, group } => write!(f, "no pin for {meaning} over {group:?}"),
            Self::FunctionOutOfRange { function } => write!(f, "no function {function}"),
            Self::NoFunctionHash { function } => {
                write!(f, "function {function} has no function hash")
            }
            Self::NoManifestHash { function } => {
                write!(f, "the manifest has no body hash for function {function}")
            }
            Self::ManifestMismatch { function } => {
                write!(
                    f,
                    "the manifest's body hash of function {function} is not the VM's"
                )
            }
            Self::PinMismatch { function, meaning } => {
                write!(
                    f,
                    "function {function} is not the body pinned for {meaning}"
                )
            }
        }
    }
}

impl std::error::Error for BindError {}

/// The pin of `meaning` over `group`, if any.
pub fn pin(meaning: Meaning, group: Group) -> Option<&'static Pin> {
    PINS.iter()
        .find(|p| p.meaning == meaning && p.group == group)
}

/// Binds a call of `function` in `artifact` to `meaning` over `group` (§4.4 step 1): the VM's
/// `function_hash` of the function, the manifest's `body_sha256` for it and the pin must be
/// equal. Fails closed on anything missing.
pub fn bind(
    artifact: &VerifiedArtifact,
    function: usize,
    manifest_body_sha256: Option<[u8; 32]>,
    meaning: Meaning,
    group: Group,
) -> Result<&'static Pin, BindError> {
    let pin = pin(meaning, group).ok_or(BindError::Unpinned { meaning, group })?;
    if function >= artifact.funcs().len() {
        return Err(BindError::FunctionOutOfRange { function });
    }
    let vm = artifact
        .function_hash(function)
        .ok_or(BindError::NoFunctionHash { function })?;
    let manifest = manifest_body_sha256.ok_or(BindError::NoManifestHash { function })?;
    if manifest != vm {
        return Err(BindError::ManifestMismatch { function });
    }
    if vm != pin.body_sha256 {
        return Err(BindError::PinMismatch { function, meaning });
    }
    Ok(pin)
}

const fn digit(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("a pin is lowercase hex"),
    }
}

/// A 32-byte hash from 64 hex digits, checked when the table compiles.
const fn h(hex: &str) -> [u8; 32] {
    let hex = hex.as_bytes();
    assert!(hex.len() == 64, "a pin is 64 hex digits");
    let mut out = [0; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = digit(hex[2 * i]) << 4 | digit(hex[2 * i + 1]);
        i += 1;
    }
    out
}

const fn row(
    id: &'static str,
    group: Group,
    file: &'static str,
    function: &'static str,
    hash: &str,
) -> Pin {
    Pin {
        meaning: Meaning { id, version: 1 },
        group,
        file,
        function,
        body_sha256: h(hash),
    }
}

/// Every pinned row. Generated by the command in the module documentation; edit only the row
/// set by hand.
#[rustfmt::skip]
pub const PINS: &[Pin] = &[
    row("codec.to_le32", R, "ed25519.mb", "to_le32", "b2cea56de6767d62efa08f64133bbf9a17dee30f8960816f690a52d13e775ead"),
    row("codec.from_le32", R, "ed25519.mb", "from_le32", "4fe2658e5cdff0d6635bed3febddc4df2c21ea33da663531331c38ce5975f08d"),
    row("codec.identity", R, "ed25519.mb", "identity", "3c6001a34afd46e1f07774b8c8a6903b5352f6a7033e3c12108504f956051beb"),
    row("codec.mbg_scalar_encode", R, "mb_ristretto255.mb", "mbg_scalar_encode", "d97d65f295ff79a45ef9db4497045586afb332a5086c01b67c82445617fb6297"),
    row("codec.mbg_scalar_from32", R, "mb_ristretto255.mb", "mbg_scalar_from32", "d544d3254a1b769fcd79824693d2805dd9726aa0e4111f7c5d4bc2f0f7ab1a08"),
    row("codec.mbg_encode", R, "mb_ristretto255.mb", "mbg_encode", "5d317281ea5050690aa6f62a8b189bce5417e8f32590fbf27c30a3d230297d0f"),
    row("codec.mbg_decode", R, "mb_ristretto255.mb", "mbg_decode", "1be554b46ec0236a746618ea7c14fe7a8b25b4d28ac52810b0d7a28267cd0c77"),
    row("codec.mbg_wire_bytes", R, "mb_ristretto255.mb", "mbg_wire_bytes", "4d33160397bd4bea98eb4fd150d6f3299eb3b7e92644ae173ae03f6df64b297b"),
    row("codec.mb_scalar_decode", R, "mb_protocol.mb", "mb_scalar_decode", "612c1b0c90a6cd3203bf666b26aed6a70148349bff6bba71e34120f881097fc9"),
    row("hash.mb_hash_bytes", R, "mb_protocol.mb", "mb_hash_bytes", "7e5a4949162ea3177b45c3587979b12d138751fb84f7bff6c2c1b429df42b086"),
    row("hash.mb_hash_scalar", R, "mb_protocol.mb", "mb_hash_scalar", "6a5cc184090f97426d135c2e7512d01516aa4c91b161c61ee952154b7c9391e7"),
    row("hash.mb_item_scalar", R, "mb_protocol.mb", "mb_item_scalar", "3063932dbd6c9bd04f3173763ba5e8168d69835925b3ac3a397d936f62c2a2dc"),
    row("hash.mb_item_bytes", R, "mb_protocol.mb", "mb_item_bytes", "39bc5be90076de1afea72b7f8b6fd826599706f7437a26618b10c9728dd3fd3b"),
    row("hash.mbg_item_point", R, "mb_ristretto255.mb", "mbg_item_point", "b7fbf02042f024c90b5635264898e3ee00036cf67b760e7e7c1c0df6b9ff8c23"),
    row("hash.mb_bytes32", R, "mb_protocol.mb", "mb_bytes32", "5e98ddd7da8c91683d4356acb278c6020583842ae121f5d3b104bfe95f721829"),
    row("draw.mb_scalar_from_wide", R, "mb_protocol.mb", "mb_scalar_from_wide", "5f65e0bfe9b65345349621df7a57f521bff4f96662bc94a0993347097cdf146e"),
    row("group.mbg_eq", R, "mb_ristretto255.mb", "mbg_eq", "7a9bc40dcbbb938bb08eb3aa4d8d1387e85454f95a5a3c1140e66a2b99e014cf"),
    row("hash.sha256_msg", R, "sha256.mb", "sha256_msg", "fa18296147f06d871c7debd0e5b25c2bf2bc3ecb070c95ebea2b818814b6352d"),
    row("mac.hmac_sha256", R, "hmac_sha256.mb", "std/hmac_sha256.mb::mac", "d4c9e7e4cc840ad734268fd82a06f881e0daa79404ad06f3375a9e4d12f322a9"),
    row("kdf.hkdf_sha256_extract", R, "hkdf_sha256.mb", "std/hkdf_sha256.mb::extract", "4a037ecd9bb3f3ab5424467ae895928be1d9e13790a6c96078149be938517ae0"),
    row("kdf.hkdf_sha256_expand", R, "hkdf_sha256.mb", "std/hkdf_sha256.mb::expand", "1c26211625238242ca8f3f58bfe0a537a57264394a72565e27a6dcb9df1a0dd5"),
    row("aead.chacha20_poly1305_enc", R, "chacha20_poly1305.mb", "std/chacha20_poly1305.mb::enc", "a1a0a12507dee3ebc238bb6e035c1cd2c2611654605a7e9c9ae331caef9606a9"),
    row("aead.chacha20_poly1305_dec", R, "chacha20_poly1305.mb", "std/chacha20_poly1305.mb::dec", "3d2db53fda4e3a1f81c7ad5c52023449389f72ba1db34e5b2ba535035c853c0f"),
    row("codec.to_be32", S, "secp256k1.mb", "to_be32", "fdc0b9439416af9cdc6938e54f11808af6990e18d7c0dd07de977be2aca70391"),
    row("codec.from_be32", S, "secp256k1.mb", "from_be32", "125d887d4846730092dedf2cda997b1a91a5a948b128878892ed0731baa5c670"),
    row("codec.mbg_scalar_encode", S, "mb_secp256k1.mb", "mbg_scalar_encode", "138ddc0b043f6ba83d313f7fe22006511134504f86b9a0fc3626c845e950f2d9"),
    row("codec.mbg_scalar_from32", S, "mb_secp256k1.mb", "mbg_scalar_from32", "80b98c64026ac71d475e39c1c4a7c45b722be6cd33baabfc07cd061855705bae"),
    row("codec.mbg_encode", S, "mb_secp256k1.mb", "mbg_encode", "d16624ef8284086b7b51ba94b6101d4f1790b9425e5f25f03b09dfbe2f8385de"),
    row("codec.mbg_decode", S, "mb_secp256k1.mb", "mbg_decode", "9e0084e38bad293ef3b64159c11d127a9b33a8724832c7313e12227c61edc0f4"),
    row("codec.mbg_encodable", S, "mb_secp256k1.mb", "mbg_encodable", "b3029a412adf3dfeef2c2b85910a6140d9dcd14aae509796a9b0e68caad3e77d"),
    row("codec.mbg_wire_bytes", S, "mb_secp256k1.mb", "mbg_wire_bytes", "e7f521afec3dadc2a3b0e2a538fded97e9829751cb841cea5907613dd75128db"),
    row("codec.mb_scalar_decode", S, "mb_protocol.mb", "mb_scalar_decode", "18d67b2a6af56471a431e1779a691c3b42cb16683b82e0822f6342dc3050b532"),
    row("hash.mb_hash_bytes", S, "mb_protocol.mb", "mb_hash_bytes", "0a5dedf09279269bafca9aac5b35e2523e058ad94a1411ffa2f56bce87ba3c25"),
    row("hash.mb_hash_scalar", S, "mb_protocol.mb", "mb_hash_scalar", "23ae1c4ec7a67f63bba058efce82755d9432a81289c69aca9bead4369f385f10"),
    row("hash.mb_item_scalar", S, "mb_protocol.mb", "mb_item_scalar", "87208beef16796ffa73a0d48738bf4074772bc701a193fe206dde673b442a9af"),
    row("hash.mb_item_bytes", S, "mb_protocol.mb", "mb_item_bytes", "39bc5be90076de1afea72b7f8b6fd826599706f7437a26618b10c9728dd3fd3b"),
    row("hash.mbg_item_point", S, "mb_secp256k1.mb", "mbg_item_point", "d889ee0fc51b51acd26b36abec1900ff2be23e509e47217def187718c568f6ee"),
    row("hash.mb_bytes32", S, "mb_protocol.mb", "mb_bytes32", "5e98ddd7da8c91683d4356acb278c6020583842ae121f5d3b104bfe95f721829"),
    row("draw.mb_scalar_from_wide", S, "mb_protocol.mb", "mb_scalar_from_wide", "40d8bcedcf285928bd33c0eee51c8d6ac90b66e6970241f28d5fa0700e6a3235"),
];
