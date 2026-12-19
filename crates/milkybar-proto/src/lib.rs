//! Protocol to implementation-language source: each role becomes a set of pure entry functions
//! `(state, inbox, randomness) -> (state, outbox)` over the `lib/lang` protocol bundle. See the
//! crate README for the entry ABI, encodings and the list of rejected constructs.

pub mod artifact;
pub mod drive;
mod emit;
mod generate;
pub mod manifest;

use std::sync::OnceLock;

use milkybar_core::group::{Domain, Profile};
use milkybar_core::span::Span;

pub use generate::generate;

/// Bytes of `rand` each `random(...)` takes: a slot of 64, of which `random(Scalar)` reduces the
/// group's wide length (64 bytes for Ristretto255, the first 48 for secp256k1) and
/// `random(Bytes)` takes the first 32.
pub const DRAW_LEN: usize = 64;

macro_rules! libs {
    ($($name:literal),*) => {
        &[$(($name, include_str!(concat!("../../../lib/lang/", $name)))),*]
    };
}

/// What the generated code needs from a group profile: its `lib/lang` bundle, whose adapter
/// (`mb_ristretto255.mb` or `mb_secp256k1.mb`) defines the `mbg_*` names the code calls, and the
/// point type's code and encodings.
#[derive(Debug, PartialEq, Eq)]
pub struct Backend {
    pub profile: Profile,
    /// The bundle the generated code is appended to, in include order.
    pub libraries: &'static [(&'static str, &'static str)],
    /// The adapter's point type, its standard generator and its identity, as code.
    point: &'static str,
    base: &'static str,
    identity: &'static str,
    /// The point's coordinates kept in state, each a 32-byte word written by `word.0` and read by
    /// `word.1`, then its one-byte flag field, if it has one.
    coords: &'static [&'static str],
    flag: Option<&'static str>,
    word: (&'static str, &'static str),
    /// Bytes of a point's wire encoding; whether every point has one.
    point_len: usize,
    encodes_identity: bool,
    scalar_encoding: &'static str,
    point_encoding: &'static str,
    /// How a draw becomes a `Scalar`.
    pub scalar_draw: &'static str,
}

pub static RISTRETTO255: Backend = Backend {
    profile: Profile::LEGACY,
    libraries: libs!(
        "prims.mb",
        "ed25519.mb",
        "sha256.mb",
        "sha512.mb",
        "ristretto255.mb",
        "mb_ristretto255.mb",
        "mb_protocol.mb"
    ),
    point: "EPoint",
    base: "B",
    identity: "identity()",
    coords: &["x", "y", "z", "t"],
    flag: None,
    word: ("to_le32", "from_le32"),
    point_len: 32,
    encodes_identity: true,
    scalar_encoding: "scalar-le32",
    point_encoding: "point-ristretto255",
    scalar_draw: "wide-reduce-le64",
};

pub static SECP256K1: Backend = Backend {
    profile: Profile::SECP256K1,
    libraries: libs!(
        "prims.mb",
        "secp256k1.mb",
        "sha256.mb",
        "mb_secp256k1.mb",
        "mb_protocol.mb"
    ),
    point: "Point",
    base: "G",
    identity: "INF",
    coords: &["x", "y"],
    flag: Some("inf"),
    word: ("to_be32", "from_be32"),
    point_len: 33,
    encodes_identity: false,
    scalar_encoding: "scalar-be32",
    point_encoding: "point-sec1-compressed",
    scalar_draw: "wide-reduce-be48",
};

impl Backend {
    /// The backend of a profile, if the generator supports it.
    pub fn of(profile: Profile) -> Option<&'static Backend> {
        [&RISTRETTO255, &SECP256K1]
            .into_iter()
            .find(|b| b.profile == profile)
    }

    /// The library bundle with its `test` blocks removed (they open with `test "` and close with
    /// `}` in column 0, as `scripts/check-lower-libs.sh` assumes).
    pub fn prelude(&'static self) -> &'static str {
        static PRELUDES: [OnceLock<String>; 2] = [OnceLock::new(), OnceLock::new()];
        let slot = usize::from(!std::ptr::eq(self, &RISTRETTO255));
        PRELUDES[slot].get_or_init(|| {
            let mut out = String::new();
            for (name, text) in self.libraries {
                out.push_str(&format!("// ---- lib/lang/{name} ----\n"));
                let mut skip = false;
                for line in text.lines() {
                    skip |= line.starts_with("test \"");
                    if !skip {
                        out.push_str(line);
                        out.push('\n');
                    }
                    skip &= line != "}";
                }
            }
            out
        })
    }

    /// The manifest's name for [`Backend::wire_len`]'s encoding.
    pub fn encoding(&self, ty: Ty) -> &'static str {
        match ty {
            Ty::Scalar => self.scalar_encoding,
            Ty::Point => self.point_encoding,
            Ty::Bytes => "bytes32",
            Ty::Bool => "bool-u8",
        }
    }

    /// Bytes on the wire: a canonical scalar, a point encoding, raw bytes, `0`/`1`.
    pub fn wire_len(&self, ty: Ty) -> usize {
        match ty {
            Ty::Point => self.point_len,
            Ty::Bool => 1,
            _ => 32,
        }
    }

    /// Bytes in serialised state: as on the wire, except a point keeps its coordinates (and
    /// flag), so loading state never re-decodes a point.
    pub fn state_len(&self, ty: Ty) -> usize {
        match ty {
            Ty::Point => 32 * self.coords.len() + usize::from(self.flag.is_some()),
            t => self.wire_len(t),
        }
    }

    /// Bytes of the `hash` domain prefix (`milkybar-v1`, or `milkybar-v2` and the three ids).
    fn domain_len(&self) -> usize {
        let p = self.profile;
        let ids = [
            p.group.spec().name,
            p.encoding.spec().name,
            p.hash.spec().name,
        ];
        match p.domain() {
            Domain::V1 => 11,
            Domain::V2 => 11 + ids.iter().map(|id| 4 + id.len()).sum::<usize>(),
        }
    }

    fn lang(&self, ty: Ty) -> &'static str {
        match ty {
            Ty::Scalar => "u256",
            Ty::Point => self.point,
            Ty::Bytes => "[u8; 32]",
            Ty::Bool => "bool",
        }
    }
}

/// The legacy profile's prelude, [`RISTRETTO255`]'s.
pub fn prelude() -> &'static str {
    RISTRETTO255.prelude()
}

/// A protocol value type and its encodings. Every `Bytes` value is a 32-byte digest or draw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Scalar,
    Point,
    Bytes,
    Bool,
}

impl Ty {
    pub fn name(self) -> &'static str {
        match self {
            Ty::Scalar => "Scalar",
            Ty::Point => "Point",
            Ty::Bytes => "Bytes",
            Ty::Bool => "Bool",
        }
    }
}

/// A variable in a role's state or in a message layout, at a byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Var {
    pub name: String,
    pub ty: Ty,
    pub offset: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    /// The `n`th role-level segment: bindings and `knows` imports run between two blocking points
    /// of the runtime's role-level resolution.
    Setup(usize),
    /// The `index`th entry of this role in step `step`.
    Step { step: String, index: usize },
    /// Every `verify <role>` assertion, in declaration order.
    Verify,
}

/// One message slot of an entry's inbox or outbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// Index into [`Generated::messages`].
    pub message: usize,
    /// Byte offset in the inbox argument, or in the outbox (which follows the state in the result).
    pub offset: usize,
}

/// A generated entry: `symbol(state?, msgs?, rand?) -> [u8; S + outbox]`, or `-> ()` for `Verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub symbol: String,
    pub kind: EntryKind,
    /// False only for the first setup entry, which starts from the zero state.
    pub takes_state: bool,
    pub inbox: Vec<Slot>,
    pub inbox_len: usize,
    pub outbox: Vec<Slot>,
    pub outbox_len: usize,
    /// Indices into [`Generated::draws`], in this entry's consumption order; each takes 64 bytes.
    pub draws: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    pub state: Vec<Var>,
    pub state_len: usize,
    pub entries: Vec<Entry>,
}

/// Where a message comes from: a protocol send (index `wire` in the runtime's wire order) or a
/// role-level `knows Owner.var` import, which the owner's setup entry exports.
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

/// One `random(...)` call, in the runtime's evaluation order; `role.var` is the runtime's draw
/// label (`step` is `None` at role level).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draw {
    pub role: String,
    pub var: String,
    pub step: Option<String>,
    pub ty: Ty,
    /// Bytes the runtime draws, at the start of the 64-byte slot: the group's wide length for a
    /// `Scalar` (64 for Ristretto255, 48 for secp256k1), 32 for `Bytes`.
    pub len: usize,
}

/// A global `verify { ... }` block: `symbol(state of each listed role) -> ()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalVerify {
    pub symbol: String,
    pub roles: Vec<usize>,
}

/// What a generated `assert` stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssertKind {
    /// A protocol `assert` at this span.
    Protocol,
    /// A malformed incoming encoding of this message (non-canonical scalar, invalid point, bool
    /// other than `0`/`1`); the span is the protocol `send` or `knows` statement.
    Decode(usize),
    /// A point with no encoding (the secp256k1 identity) that the role would send, as this
    /// message (the span is the `send` or `knows` statement), or hash (`None`; the span is the
    /// hashed argument).
    Encode(Option<usize>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertSite {
    /// 1-based line in [`Generated::source`].
    pub line: usize,
    pub span: Span,
    pub kind: AssertKind,
}

/// Lines `first..=last` (1-based) of [`Generated::source`] implement the protocol code at `span`:
/// a binding, an `assert`, a message's send or receive, or an `inv` call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceRange {
    pub first: usize,
    pub last: usize,
    pub span: Span,
}

/// A role in the host's call order.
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
    /// Every role entry in an order that delivers each message before it is read.
    pub schedule: Vec<Call>,
    pub global_verify: Option<GlobalVerify>,
    pub asserts: Vec<AssertSite>,
    /// The generated code alone; [`Generated::program`] prepends the library prelude.
    pub source: String,
    /// The protocol span of each generated line range, in line order without overlaps.
    pub source_map: Vec<SourceRange>,
    /// Words of `bytes` capacity the lowering needs: the longest hash input, which the program
    /// builds by concatenating computed values (see the `milkybar-lower` README).
    pub bytes_capacity: u64,
    pub backend: &'static Backend,
}

impl Generated {
    /// The complete, self-contained implementation-language program.
    pub fn program(&self) -> String {
        format!("{}{}", self.backend.prelude(), self.source)
    }

    /// The protocol assertion behind a rejection at `line` of [`Generated::program`].
    pub fn assert_at(&self, program_line: usize) -> Option<&AssertSite> {
        let line = program_line.checked_sub(self.backend.prelude().lines().count())?;
        self.asserts.iter().find(|a| a.line == line)
    }

    /// The protocol span that `line` of [`Generated::program`] implements, if any.
    pub fn span_at(&self, program_line: usize) -> Option<Span> {
        let line = program_line.checked_sub(self.backend.prelude().lines().count())?;
        let at = self.source_map.partition_point(|r| r.last < line);
        self.source_map
            .get(at)
            .filter(|r| r.first <= line)
            .map(|r| r.span)
    }
}
