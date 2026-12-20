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
//! operations (§4.3), scalar arithmetic (§9 decision 4) and the generated `mbp_*` helpers. Until
//! M8b gives each row its layout and reference meaning, a meaning id is the row's family and
//! function name; M8b may rename ids and add rows, and re-pins with the command above.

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
    row("codec.to_le32", R, "ed25519.mb", "to_le32", "b9d2a65301d8e3f96b279293900fef32532cc9bf2e1342c0844cf5dc8b30055e"),
    row("codec.from_le32", R, "ed25519.mb", "from_le32", "4fe2658e5cdff0d6635bed3febddc4df2c21ea33da663531331c38ce5975f08d"),
    row("codec.identity", R, "ed25519.mb", "identity", "3c6001a34afd46e1f07774b8c8a6903b5352f6a7033e3c12108504f956051beb"),
    row("codec.mbg_scalar_encode", R, "mb_ristretto255.mb", "mbg_scalar_encode", "fd14f8a7f17d6c5ff7f3f7cd9f0ab82b597b723a9ff309435942f8606e951ee4"),
    row("codec.mbg_scalar_from32", R, "mb_ristretto255.mb", "mbg_scalar_from32", "d544d3254a1b769fcd79824693d2805dd9726aa0e4111f7c5d4bc2f0f7ab1a08"),
    row("codec.mbg_encode", R, "mb_ristretto255.mb", "mbg_encode", "dde7f305b398f0293c2a4eab2d86d621e302d3460dc141148f978eb357c7cc84"),
    row("codec.mbg_decode", R, "mb_ristretto255.mb", "mbg_decode", "c03bda9953061a2ffc8bf0c528668482306a04ea7696f2b10179a659c0dcd815"),
    row("codec.mbg_wire_bytes", R, "mb_ristretto255.mb", "mbg_wire_bytes", "2504d31d0b2274a3633a0a8f56d10276e3552ab7f0d48cc13710113abb05bb34"),
    row("codec.mb_scalar_decode", R, "mb_protocol.mb", "mb_scalar_decode", "612c1b0c90a6cd3203bf666b26aed6a70148349bff6bba71e34120f881097fc9"),
    row("hash.mb_hash_bytes", R, "mb_protocol.mb", "mb_hash_bytes", "27834997fcc16594c5a8de45e576be746de2ac9f1526a114366846d0e48b971d"),
    row("hash.mb_hash_scalar", R, "mb_protocol.mb", "mb_hash_scalar", "abd93e10fce2258564b9269062f222f5470f41f456937e19477005a7c9b2050f"),
    row("hash.mb_item_scalar", R, "mb_protocol.mb", "mb_item_scalar", "0a30a59c8ae0b75d060fd6dc1a723525d4a94e026fd2bd7843694e21518af80d"),
    row("hash.mb_item_bytes", R, "mb_protocol.mb", "mb_item_bytes", "f2bfcb2facc883883c93551b609fd6bd3c6c2d218e401e2ded2ca322d726cabd"),
    row("hash.mbg_item_point", R, "mb_ristretto255.mb", "mbg_item_point", "4800b1887f5afd970cbe3229e50fe1f6faf065bbde3b95567b177cada0aee0a7"),
    row("hash.mb_bytes32", R, "mb_protocol.mb", "mb_bytes32", "25c57378ad035346a5f33f89d4dae5bfa50529a30066f60654778c59550a9a2e"),
    row("draw.mb_scalar_from_wide", R, "mb_protocol.mb", "mb_scalar_from_wide", "f34584349dbf8864310f631e6172b12ae0de9be251bc84772fb26ef8ccfa0891"),
    row("group.mbg_eq", R, "mb_ristretto255.mb", "mbg_eq", "7a9bc40dcbbb938bb08eb3aa4d8d1387e85454f95a5a3c1140e66a2b99e014cf"),
    row("codec.to_be32", S, "secp256k1.mb", "to_be32", "5dab68d956c6dc6a97df177643b1aa8ea22f33e43ff668f8c55ad237ca085c15"),
    row("codec.from_be32", S, "secp256k1.mb", "from_be32", "125d887d4846730092dedf2cda997b1a91a5a948b128878892ed0731baa5c670"),
    row("codec.mbg_scalar_encode", S, "mb_secp256k1.mb", "mbg_scalar_encode", "35947f335ef85470def880c164ecbbe17183657a696b3d7b897192506f6133cf"),
    row("codec.mbg_scalar_from32", S, "mb_secp256k1.mb", "mbg_scalar_from32", "80b98c64026ac71d475e39c1c4a7c45b722be6cd33baabfc07cd061855705bae"),
    row("codec.mbg_encode", S, "mb_secp256k1.mb", "mbg_encode", "a0979e7a309d26a72244dbefea4569dd1c6ae0fe9f3adfcaadf40e64140896a6"),
    row("codec.mbg_decode", S, "mb_secp256k1.mb", "mbg_decode", "e2ac9b5cb9ba36f93365198bbf25a4beb485c5f1217045507a102317b3bc9e16"),
    row("codec.mbg_encodable", S, "mb_secp256k1.mb", "mbg_encodable", "b3029a412adf3dfeef2c2b85910a6140d9dcd14aae509796a9b0e68caad3e77d"),
    row("codec.mbg_wire_bytes", S, "mb_secp256k1.mb", "mbg_wire_bytes", "5d396af5ce50ca333b4fa7ab33120f49c011af635c46e05cb9fb8ac161bb8aa6"),
    row("codec.mb_scalar_decode", S, "mb_protocol.mb", "mb_scalar_decode", "18d67b2a6af56471a431e1779a691c3b42cb16683b82e0822f6342dc3050b532"),
    row("hash.mb_hash_bytes", S, "mb_protocol.mb", "mb_hash_bytes", "31cecdb5cc593a83371753896c30938a584913aaf8070b8ddc891febb5218d4f"),
    row("hash.mb_hash_scalar", S, "mb_protocol.mb", "mb_hash_scalar", "ad242336e4eb4152477c79136ff815ee574517ef7c9553fb44c316eea7accc40"),
    row("hash.mb_item_scalar", S, "mb_protocol.mb", "mb_item_scalar", "7ece0afc88047cea25bbd17f058bd8523fd3227f43b48910b86b811eb7f4db5c"),
    row("hash.mb_item_bytes", S, "mb_protocol.mb", "mb_item_bytes", "f2bfcb2facc883883c93551b609fd6bd3c6c2d218e401e2ded2ca322d726cabd"),
    row("hash.mbg_item_point", S, "mb_secp256k1.mb", "mbg_item_point", "86be9a70100823bdf7f03af45f565d105a28f8fc878f1e18b8a7ab27372eb5af"),
    row("hash.mb_bytes32", S, "mb_protocol.mb", "mb_bytes32", "25c57378ad035346a5f33f89d4dae5bfa50529a30066f60654778c59550a9a2e"),
    row("draw.mb_scalar_from_wide", S, "mb_protocol.mb", "mb_scalar_from_wide", "a7679f215809c44a393fd984d010f9270f7d166474de714432d18c857cca6e94"),
];
