use std::fmt;

use milkybar_vm::VerifiedArtifact;

use Group::{Ristretto255 as R, Secp256k1 as S};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    Ristretto255,
    Secp256k1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pin {
    pub meaning: Meaning,
    pub group: Group,
    pub file: &'static str,
    pub function: &'static str,
    pub body_sha256: [u8; 32],
}

impl Pin {
    pub fn lowered_name(&self) -> String {
        format!("std/{}::{}", self.file, self.function)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindError {
    Unpinned { meaning: Meaning, group: Group },
    FunctionOutOfRange { function: usize },
    NoManifestHash { function: usize },
    ManifestMismatch { function: usize },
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

pub fn pin(meaning: Meaning, group: Group) -> Option<&'static Pin> {
    PINS.iter()
        .find(|p| p.meaning == meaning && p.group == group)
}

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

#[rustfmt::skip]
pub const PINS: &[Pin] = &[
    row("codec.to_le32", R, "ed25519.mb", "to_le32", "b2cea56de6767d62efa08f64133bbf9a17dee30f8960816f690a52d13e775ead"),
    row("codec.from_le32", R, "ed25519.mb", "from_le32", "4fe2658e5cdff0d6635bed3febddc4df2c21ea33da663531331c38ce5975f08d"),
    row("codec.identity", R, "ed25519.mb", "identity", "3c6001a34afd46e1f07774b8c8a6903b5352f6a7033e3c12108504f956051beb"),
    row("codec.mbg_scalar_encode", R, "mb_ristretto255.mb", "mbg_scalar_encode", "d97d65f295ff79a45ef9db4497045586afb332a5086c01b67c82445617fb6297"),
    row("codec.mbg_scalar_from32", R, "mb_ristretto255.mb", "mbg_scalar_from32", "d544d3254a1b769fcd79824693d2805dd9726aa0e4111f7c5d4bc2f0f7ab1a08"),
    row("codec.mbg_encode", R, "mb_ristretto255.mb", "mbg_encode", "5d317281ea5050690aa6f62a8b189bce5417e8f32590fbf27c30a3d230297d0f"),
    row("codec.mbg_decode", R, "mb_ristretto255.mb", "mbg_decode", "424aa7e32ce2e8065ce97ca38631db456202d27a747356e8d08effbd4d470831"),
    row("codec.mbg_wire_bytes", R, "mb_ristretto255.mb", "mbg_wire_bytes", "4d33160397bd4bea98eb4fd150d6f3299eb3b7e92644ae173ae03f6df64b297b"),
    row("codec.mb_scalar_decode", R, "mb_ristretto255.mb", "mb_scalar_decode", "612c1b0c90a6cd3203bf666b26aed6a70148349bff6bba71e34120f881097fc9"),
    row("hash.mb_hash_bytes", R, "mb_ristretto255.mb", "mb_hash_bytes", "9bfe18163f51289610114edce6cf857833a95c0afe3425075a245f4346110a4a"),
    row("hash.mb_hash_scalar", R, "mb_ristretto255.mb", "mb_hash_scalar", "a0e7a1c655a8c735e93f1587014ab67782e3220d677545186b411fae00d67b86"),
    row("hash.mb_item_scalar", R, "mb_ristretto255.mb", "mb_item_scalar", "7786082484eb7a6f4005ae3181cb8d623e6609befc65dc73c1f4c5da59f17af3"),
    row("hash.mb_item_bytes", R, "mb_wire.mb", "mb_item_bytes", "d039de1b9a91f2361ccea25d911d62d333e556c0d12e9d51b9467d9047723cf2"),
    row("hash.mbg_item_point", R, "mb_ristretto255.mb", "mbg_item_point", "2f094a1227ddb91d9885240b7690c8b2db65999ac085090abe217feb916a7956"),
    row("hash.mb_bytes32", R, "mb_wire.mb", "mb_bytes32", "5e98ddd7da8c91683d4356acb278c6020583842ae121f5d3b104bfe95f721829"),
    row("hash.sha256_msg", R, "sha256.mb", "sha256_msg", "53042fdc422f4cb80e277597c87a1bd1c372a4132a65a32a5b0eebd4d2a65340"),
    row("draw.mb_scalar_from_wide", R, "mb_ristretto255.mb", "mb_scalar_from_wide", "d094a2f64821f088c3dfb96b1807c7eae4719159ad15c0e53d33f7c3bf94a4be"),
    row("group.mbg_eq", R, "mb_ristretto255.mb", "mbg_eq", "7a9bc40dcbbb938bb08eb3aa4d8d1387e85454f95a5a3c1140e66a2b99e014cf"),
    row("codec.store_scalar", R, "groups/ristretto255.mb", "store_scalar", "8da81c2e65a886c1fd129e8296c733533a011834e4f2c59e2bbab799c3e08430"),
    row("codec.load_scalar", R, "groups/ristretto255.mb", "load_scalar", "05f2984b7254f70baaa75b86d0cc0364ed2dfdf05c7e90b298d14176bfb0579e"),
    row("codec.decode_scalar", R, "groups/ristretto255.mb", "decode_scalar", "813651a1b0c05a9b91fb8bd529e502958b80357f48e8d69793e2b46680d723ad"),
    row("hash.digest_scalar", R, "groups/ristretto255.mb", "digest_scalar", "d5e78f2e8368c9ad3c2c6f064aa01fb6058d3e5513e3cef205a57c8bd968d571"),
    row("draw.draw", R, "groups/ristretto255.mb", "draw", "c21cc3b68fd1df194b8257121a8319242af5c68ba992bc1109b09f4d6174e018"),
    row("codec.to_be32", S, "secp256k1.mb", "to_be32", "fdc0b9439416af9cdc6938e54f11808af6990e18d7c0dd07de977be2aca70391"),
    row("codec.from_be32", S, "secp256k1.mb", "from_be32", "125d887d4846730092dedf2cda997b1a91a5a948b128878892ed0731baa5c670"),
    row("codec.mbg_scalar_encode", S, "mb_secp256k1.mb", "mbg_scalar_encode", "138ddc0b043f6ba83d313f7fe22006511134504f86b9a0fc3626c845e950f2d9"),
    row("codec.mbg_scalar_from32", S, "mb_secp256k1.mb", "mbg_scalar_from32", "80b98c64026ac71d475e39c1c4a7c45b722be6cd33baabfc07cd061855705bae"),
    row("codec.mbg_encode", S, "mb_secp256k1.mb", "mbg_encode", "336790d38d5bdc5334289bc89490af2c16c61dd182ca5134722d12f872154bf2"),
    row("codec.mbg_decode", S, "mb_secp256k1.mb", "mbg_decode", "4b2e14b6e0c9125c11da9f0a81056611d16b53cd4dbde1fa29194f134dfc9aef"),
    row("codec.mbg_encodable", S, "mb_secp256k1.mb", "mbg_encodable", "b3029a412adf3dfeef2c2b85910a6140d9dcd14aae509796a9b0e68caad3e77d"),
    row("codec.mbg_wire_bytes", S, "mb_secp256k1.mb", "mbg_wire_bytes", "e7f521afec3dadc2a3b0e2a538fded97e9829751cb841cea5907613dd75128db"),
    row("codec.mb_scalar_decode", S, "mb_secp256k1.mb", "mb_scalar_decode", "18d67b2a6af56471a431e1779a691c3b42cb16683b82e0822f6342dc3050b532"),
    row("hash.mb_hash_bytes", S, "mb_secp256k1.mb", "mb_hash_bytes", "f596b48b5c56695576be57bccf2e6e30f9e0cc1cdd74903219414d5a12a67537"),
    row("hash.mb_hash_scalar", S, "mb_secp256k1.mb", "mb_hash_scalar", "8d28b29f2a818af3fd068e2dac9c40a516b4b3381abe0258db2463b894f0634a"),
    row("hash.mb_item_scalar", S, "mb_secp256k1.mb", "mb_item_scalar", "1766e58cfae3e4a96147449347e3030a32666884177322772d4c94158a103532"),
    row("hash.mb_item_bytes", S, "mb_wire.mb", "mb_item_bytes", "d039de1b9a91f2361ccea25d911d62d333e556c0d12e9d51b9467d9047723cf2"),
    row("hash.mbg_item_point", S, "mb_secp256k1.mb", "mbg_item_point", "d0def3ba1842eb9eb16c8753c300cd8f7d1463236161bdf14ff48c75826962d9"),
    row("hash.mb_bytes32", S, "mb_wire.mb", "mb_bytes32", "5e98ddd7da8c91683d4356acb278c6020583842ae121f5d3b104bfe95f721829"),
    row("draw.mb_scalar_from_wide", S, "mb_secp256k1.mb", "mb_scalar_from_wide", "c622007b8cbcf15fcc5cdf3d0d8f6dd217531292f4b0e21e015ab689b40ec916"),
    row("group.mbg_eq", S, "mb_secp256k1.mb", "mbg_eq", "dcd32db670cfac938aabc240c5faaae49a05e18d2e0dce4154e0b942c1f65618"),
    row("group.mbg_add", S, "mb_secp256k1.mb", "mbg_add", "7df2f632a483d67595e7a185d9e1323d6783898f39b8a8467289b1ab2a2b2118"),
    row("group.mbg_neg", S, "mb_secp256k1.mb", "mbg_neg", "0954b7dc983b646ea472f84ddec712b09859a33f3d1636950503fa0329ec139e"),
    row("group.mbg_mul", S, "mb_secp256k1.mb", "mbg_mul", "25f42ee8ea616ff7db8dd2a48e59bcd483d355e2c3a98a782840d5c73613d061"),
    row("codec.store_scalar", S, "groups/secp256k1.mb", "store_scalar", "f16cb0c34793103399d760274d4c7025599286686a9e76e00b6ffc1331283012"),
    row("codec.load_scalar", S, "groups/secp256k1.mb", "load_scalar", "d02a44e08edeafaf15647e8e3358e56e3095591e5ec01e09d137ed692822bea0"),
    row("codec.decode_scalar", S, "groups/secp256k1.mb", "decode_scalar", "bce07ffd26831b8ae9510b762d20b032089509e1ce3c9eac5e0e69002e94d977"),
    row("hash.digest_scalar", S, "groups/secp256k1.mb", "digest_scalar", "abf7d1c4697313391834a8e217911cd6c19802c8098e8da75cf0891b57693771"),
    row("draw.draw", S, "groups/secp256k1.mb", "draw", "4f3e3f59b54f9378a972d6551908d18f64c3c230b87ab7ac67dc669d0fabb6c2"),
    row("group.scale", S, "groups/secp256k1.mb", "scale", "e7a922226b100cbf89874b66db7e9ae2ff44c7c220cd4afc284687d8f58c5d66"),
];
