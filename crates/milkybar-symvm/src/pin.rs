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

impl Pin {
    /// The function's name in a lowered artifact: generated code imports the `lib/lang` module
    /// (WS17 M7(d)), so a copy pasted into the root, or another module's, never matches.
    pub fn lowered_name(&self) -> String {
        format!("std/{}::{}", self.file, self.function)
    }
}

/// Why a call was not bound to its meaning; the lift is `UNKNOWN`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindError {
    /// No pin for this meaning and group.
    Unpinned { meaning: Meaning, group: Group },
    /// The manifest names a function the artifact does not have.
    FunctionOutOfRange { function: usize },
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
    let vm = artifact.function_hash(function);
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
    row("codec.mb_scalar_decode", R, "mb_ristretto255.mb", "mb_scalar_decode", "612c1b0c90a6cd3203bf666b26aed6a70148349bff6bba71e34120f881097fc9"),
    row("hash.mb_hash_bytes", R, "mb_ristretto255.mb", "mb_hash_bytes", "c278a0d6f8bbdccf5ae778055e4858ea698b58f34a990ecde2993cd247fb3e58"),
    row("hash.mb_hash_scalar", R, "mb_ristretto255.mb", "mb_hash_scalar", "e257f3d6b8630f39a27a3fad975cd5e56792ab6405308eaa8ed148b7914e350e"),
    row("hash.mb_item_scalar", R, "mb_ristretto255.mb", "mb_item_scalar", "7786082484eb7a6f4005ae3181cb8d623e6609befc65dc73c1f4c5da59f17af3"),
    row("hash.mb_item_bytes", R, "mb_wire.mb", "mb_item_bytes", "d039de1b9a91f2361ccea25d911d62d333e556c0d12e9d51b9467d9047723cf2"),
    row("hash.mbg_item_point", R, "mb_ristretto255.mb", "mbg_item_point", "2f094a1227ddb91d9885240b7690c8b2db65999ac085090abe217feb916a7956"),
    row("hash.mb_bytes32", R, "mb_wire.mb", "mb_bytes32", "5e98ddd7da8c91683d4356acb278c6020583842ae121f5d3b104bfe95f721829"),
    row("draw.mb_scalar_from_wide", R, "mb_ristretto255.mb", "mb_scalar_from_wide", "d094a2f64821f088c3dfb96b1807c7eae4719159ad15c0e53d33f7c3bf94a4be"),
    row("group.mbg_eq", R, "mb_ristretto255.mb", "mbg_eq", "7a9bc40dcbbb938bb08eb3aa4d8d1387e85454f95a5a3c1140e66a2b99e014cf"),
    row("codec.to_be32", S, "secp256k1.mb", "to_be32", "fdc0b9439416af9cdc6938e54f11808af6990e18d7c0dd07de977be2aca70391"),
    row("codec.from_be32", S, "secp256k1.mb", "from_be32", "125d887d4846730092dedf2cda997b1a91a5a948b128878892ed0731baa5c670"),
    row("codec.mbg_scalar_encode", S, "mb_secp256k1.mb", "mbg_scalar_encode", "138ddc0b043f6ba83d313f7fe22006511134504f86b9a0fc3626c845e950f2d9"),
    row("codec.mbg_scalar_from32", S, "mb_secp256k1.mb", "mbg_scalar_from32", "80b98c64026ac71d475e39c1c4a7c45b722be6cd33baabfc07cd061855705bae"),
    row("codec.mbg_encode", S, "mb_secp256k1.mb", "mbg_encode", "d16624ef8284086b7b51ba94b6101d4f1790b9425e5f25f03b09dfbe2f8385de"),
    row("codec.mbg_decode", S, "mb_secp256k1.mb", "mbg_decode", "bb338f7df3369fe6759fd55f8f6659ccf6c4d48d7ea37de76ce005c6ba4f8088"),
    row("codec.mbg_encodable", S, "mb_secp256k1.mb", "mbg_encodable", "b3029a412adf3dfeef2c2b85910a6140d9dcd14aae509796a9b0e68caad3e77d"),
    row("codec.mbg_wire_bytes", S, "mb_secp256k1.mb", "mbg_wire_bytes", "e7f521afec3dadc2a3b0e2a538fded97e9829751cb841cea5907613dd75128db"),
    row("codec.mb_scalar_decode", S, "mb_secp256k1.mb", "mb_scalar_decode", "18d67b2a6af56471a431e1779a691c3b42cb16683b82e0822f6342dc3050b532"),
    row("hash.mb_hash_bytes", S, "mb_secp256k1.mb", "mb_hash_bytes", "b6a1c0722d64aa90d46e4885e12468690d30894e84cb0702a5b011e028f40db4"),
    row("hash.mb_hash_scalar", S, "mb_secp256k1.mb", "mb_hash_scalar", "4b2a5916c445601633022180243ab3e9a81d6452bf81d34eef0790825c1a9e04"),
    row("hash.mb_item_scalar", S, "mb_secp256k1.mb", "mb_item_scalar", "1766e58cfae3e4a96147449347e3030a32666884177322772d4c94158a103532"),
    row("hash.mb_item_bytes", S, "mb_wire.mb", "mb_item_bytes", "d039de1b9a91f2361ccea25d911d62d333e556c0d12e9d51b9467d9047723cf2"),
    row("hash.mbg_item_point", S, "mb_secp256k1.mb", "mbg_item_point", "fa8a394ee66d472edb9e0a51295e3856cbaf9918bd539493082a92742054d4fd"),
    row("hash.mb_bytes32", S, "mb_wire.mb", "mb_bytes32", "5e98ddd7da8c91683d4356acb278c6020583842ae121f5d3b104bfe95f721829"),
    row("draw.mb_scalar_from_wide", S, "mb_secp256k1.mb", "mb_scalar_from_wide", "c622007b8cbcf15fcc5cdf3d0d8f6dd217531292f4b0e21e015ab689b40ec916"),
    row("group.mbg_eq", S, "mb_secp256k1.mb", "mbg_eq", "dcd32db670cfac938aabc240c5faaae49a05e18d2e0dce4154e0b942c1f65618"),
    row("group.mbg_add", S, "mb_secp256k1.mb", "mbg_add", "7df2f632a483d67595e7a185d9e1323d6783898f39b8a8467289b1ab2a2b2118"),
    row("group.mbg_neg", S, "mb_secp256k1.mb", "mbg_neg", "0954b7dc983b646ea472f84ddec712b09859a33f3d1636950503fa0329ec139e"),
    row("group.mbg_mul", S, "mb_secp256k1.mb", "mbg_mul", "25f42ee8ea616ff7db8dd2a48e59bcd483d355e2c3a98a782840d5c73613d061"),
];
