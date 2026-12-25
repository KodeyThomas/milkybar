pub mod artifact;
pub mod debug;
pub mod drive;
pub mod encoding;
pub mod events;
mod labels;
pub mod manifest;
pub mod plan;
pub mod schemes;

use std::borrow::Cow;

use milkybar_core::group::Profile;
use milkybar_core::span::Span;
use milkybar_lang::U256;
use milkybar_lang::preview;
use milkybar_lower::RejectTag;

use crate::drive::Rejection;

pub use labels::{Label, Origin};

pub const DRAW_LEN: usize = 64;

/// How many bytes of an entry's `rand` a draw takes that reads `len` bytes: the whole slots of
/// `DRAW_LEN` bytes that hold them.
pub fn slots_len(len: usize) -> usize {
    len.next_multiple_of(DRAW_LEN)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Backend {
    pub profile: Profile,
    pub(crate) adapter: &'static str,
    library: (&'static str, &'static str),
    point: &'static str,
    base: &'static str,
    point_state_len: usize,
    point_len: usize,
    encodes_identity: bool,
    scalar_encoding: &'static str,
    point_encoding: &'static str,
    pub scalar_draw: &'static str,
    shape: &'static str,
    curve: &'static str,
    affine: &'static str,
}

pub static RISTRETTO255: Backend = Backend {
    profile: Profile::LEGACY,
    adapter: "std/mb_ristretto255.mb",
    library: ("std/ed25519.mb", "ed"),
    point: "ed::EPoint",
    base: "ed::B",
    point_state_len: 128,
    point_len: 32,
    encodes_identity: true,
    scalar_encoding: "scalar-le32",
    point_encoding: "point-ristretto255",
    scalar_draw: "wide-reduce-le64",
    shape: "twisted-edwards",
    curve: "[ed::L, ed::ED_DESC.p, ed::ED_DESC.a, ed::ED_DESC.b]",
    affine: "[ed::fe_mul(p.x, ed::fe_inv(p.z)), ed::fe_mul(p.y, ed::fe_inv(p.z))]",
};

pub static NOGROUP: Backend = Backend {
    profile: Profile::NONE,
    adapter: "std/mb_ristretto255.mb",
    library: ("std/ed25519.mb", "ed"),
    point: "ed::EPoint",
    base: "ed::B",
    point_state_len: 128,
    point_len: 32,
    encodes_identity: true,
    scalar_encoding: "scalar-le32",
    point_encoding: "point-ristretto255",
    scalar_draw: "wide-reduce-le64",
    shape: "twisted-edwards",
    curve: "[ed::L, ed::ED_DESC.p, ed::ED_DESC.a, ed::ED_DESC.b]",
    affine: "[ed::fe_mul(p.x, ed::fe_inv(p.z)), ed::fe_mul(p.y, ed::fe_inv(p.z))]",
};

pub static SECP256K1: Backend = Backend {
    profile: Profile::SECP256K1,
    adapter: "std/mb_secp256k1.mb",
    library: ("std/secp256k1.mb", "secp"),
    point: "secp::Point",
    base: "secp::G",
    point_state_len: 65,
    point_len: 33,
    encodes_identity: false,
    scalar_encoding: "scalar-be32",
    point_encoding: "point-sec1-compressed",
    scalar_draw: "wide-reduce-be48",
    shape: "short-weierstrass",
    curve: "[secp::N, secp::SECP_DESC.p, secp::SECP_DESC.a, secp::SECP_DESC.b]",
    affine: "[p.x, p.y]",
};

impl Backend {
    pub fn of_curve(curve: Option<preview::Curve>) -> &'static Self {
        match curve {
            Some(preview::Curve::Ristretto255) => &RISTRETTO255,
            Some(preview::Curve::Secp256k1) => &SECP256K1,
            None => &NOGROUP,
        }
    }

    pub(crate) fn imports(&self) -> String {
        let (path, alias) = self.library;
        format!(
            "import \"{}\" as g;\nimport \"{path}\" as {alias};\n\n",
            self.adapter
        )
    }

    pub fn encoding(&self, ty: Ty) -> Cow<'static, str> {
        match ty {
            Ty::Scalar => self.scalar_encoding.into(),
            Ty::Point => self.point_encoding.into(),
            Ty::Bytes(n) => format!("bytes{n}").into(),
            Ty::Bool => "bool-u8".into(),
            Ty::Counter => "u64-be".into(),
        }
    }

    pub fn wire_len(&self, ty: Ty) -> usize {
        match ty {
            Ty::Point => self.point_len,
            Ty::Bool => 1,
            Ty::Counter => 8,
            Ty::Bytes(n) => n,
            Ty::Scalar => 32,
        }
    }

    pub fn state_len(&self, ty: Ty) -> usize {
        match ty {
            Ty::Point => self.point_state_len,
            t => self.wire_len(t),
        }
    }

    fn domain_len(&self) -> usize {
        let ids = self.profile.domain_ids();
        11 + ids.map_or(0, |ids| ids.iter().map(|id| 4 + id.len()).sum())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Scalar,
    Point,
    Bytes(usize),
    Bool,
    Counter,
}

impl Ty {
    pub fn decode(self) -> Option<&'static str> {
        match self {
            Self::Scalar => Some("mb_scalar_decode"),
            Self::Point => Some("mbg_decode"),
            Self::Bytes(_) | Self::Bool | Self::Counter => None,
        }
    }

    pub const BYTES: Self = Self::Bytes(32);

    pub fn name(self) -> Cow<'static, str> {
        match self {
            Self::Scalar => "Scalar".into(),
            Self::Point => "Point".into(),
            Self::Bytes(n) => milkybar_core::ast::bytes_type(n as u64).into(),
            Self::Bool => "Bool".into(),
            Self::Counter => "Counter".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Var {
    pub name: String,
    pub ty: Ty,
    pub offset: usize,
    pub persistent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    Setup(usize),
    Step { step: String, index: usize },
    Verify,
}

impl EntryKind {
    pub fn symbol(&self, role: &str) -> String {
        match self {
            Self::Setup(0) => format!("{role}_setup"),
            Self::Setup(n) => format!("{role}_setup_{n}"),
            Self::Step { step, index } => format!("{role}_step_{step}_{index}"),
            Self::Verify => format!("{role}_verify"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub message: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub symbol: String,
    pub kind: EntryKind,
    pub takes_state: bool,
    pub inbox: Vec<Slot>,
    pub inbox_len: usize,
    pub outbox: Vec<Slot>,
    pub outbox_len: usize,
    pub draws: Vec<usize>,
    pub on_demand: Option<usize>,
}

impl Entry {
    /// The arguments of an entry that does not draw on demand.
    pub fn args<'a>(&self, state: &'a [u8], inbox: &'a [u8], rand: &'a [u8]) -> Vec<&'a [u8]> {
        let state = self.takes_state.then_some(state);
        let others = [inbox, rand].into_iter().filter(|bytes| !bytes.is_empty());
        state.into_iter().chain(others).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub state: Vec<Var>,
    pub state_len: usize,
    pub labels: Vec<Label>,
    pub entries: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Channel {
    Wire {
        step: String,
        reveal: bool,
        wire: usize,
    },
    Known,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub from: String,
    pub to: String,
    pub var: String,
    pub ty: Ty,
    pub channel: Channel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draw {
    pub role: String,
    pub var: String,
    pub step: Option<String>,
    pub ty: Ty,
    pub len: usize,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Primitive {
    pub name: String,
    pub kind: &'static str,
    pub scheme: String,
    pub module: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Psk {
    pub name: String,
    pub ty: Ty,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalVerify {
    pub symbol: String,
    pub roles: Vec<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertKind {
    Protocol,
    Decode(usize),
    Encode(Option<usize>),
    Decrypt,
    Draw(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertSite {
    pub entry: String,
    /// The function that rejects with `tag`: the entry, or one that it calls to encode an operand
    /// of a hash, to compute with a primitive or to increment a `Counter`.
    pub function: String,
    pub tag: u64,
    pub span: Span,
    pub kind: AssertKind,
    pub secret: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generator {
    pub name: String,
    pub index: usize,
    pub affine: [U256; 2],
    pub encoding: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Curve {
    pub order: U256,
    pub shape: &'static str,
    pub descriptor: [U256; 3],
    pub generators: Vec<Generator>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threat {
    pub sessions: Vec<(String, u32)>,
    pub network: Option<String>,
    pub passive: bool,
    pub corrupt: Vec<String>,
    pub leaks: Vec<Leak>,
    pub interleave: bool,
    pub rom_programmable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leak {
    pub owner: String,
    pub var: String,
    pub after_step: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Goal {
    pub kind: &'static str,
    pub roles: Vec<String>,
    pub vars: Vec<String>,
    pub injective: bool,
    pub forward: bool,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Call {
    pub role: usize,
    pub entry: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generated {
    pub protocol: String,
    pub roles: Vec<Role>,
    pub messages: Vec<Message>,
    pub draws: Vec<Draw>,
    pub schedule: Vec<Call>,
    pub global_verify: Option<GlobalVerify>,
    pub asserts: Vec<AssertSite>,
    pub bytes_capacity: u64,
    pub backend: &'static Backend,
    pub curve: Curve,
    pub threat: Option<Threat>,
    pub goals: Vec<Goal>,
    pub primitives: Vec<Primitive>,
    pub psks: Vec<Psk>,
}

impl Generated {
    pub fn sessions(&self) -> usize {
        self.threat
            .as_ref()
            .and_then(|t| t.sessions.iter().map(|(_, n)| *n as usize).max())
            .unwrap_or(1)
    }

    /// The assertions of an entry, or of the global check, in the order in which it makes them.
    pub fn asserts_of(&self, entry: &str) -> impl Iterator<Item = &AssertSite> {
        self.asserts.iter().filter(move |a| a.entry == entry)
    }

    /// The assertion at which `entry` stopped with this tag.
    pub fn rejected(&self, entry: &str, tag: &RejectTag) -> Option<&AssertSite> {
        self.asserts_of(entry)
            .find(|site| site.function == tag.function && site.tag == tag.tag)
    }

    /// The assertion at which `entry` stopped.
    pub fn site(&self, entry: &str, rejection: &Rejection) -> Option<&AssertSite> {
        match rejection {
            Rejection::Tag(tag) => self.rejected(entry, tag),
            Rejection::At(span) => (self.asserts_of(entry))
                .find(|site| (site.span.start, site.span.end) == (span.start, span.end)),
        }
    }
}
