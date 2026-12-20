//! Protocol to implementation-language source: each role becomes a set of pure entry functions
//! `(state, inbox, randomness) -> (state, outbox)` over the `lib/lang` protocol bundle. See the
//! crate README for the entry ABI, encodings and the list of rejected constructs.

pub mod artifact;
pub mod drive;
mod emit;
pub mod gaps;
mod generate;
mod labels;
pub mod manifest;
pub mod schemes;

use std::borrow::Cow;

use milkybar_core::group::Profile;
use milkybar_core::span::Span;
use milkybar_lang::U256;

pub use generate::generate;
pub use labels::{Label, Origin};

/// Bytes of `rand` each `random(...)` takes: a slot of 64, of which `random(Scalar)` reduces the
/// group's wide length (64 bytes for Ristretto255, the first 48 for secp256k1) and
/// `random(Bytes<n>)` takes the first `n`, at most 64.
pub const DRAW_LEN: usize = 64;

/// What the generated code needs from a group profile: the `lib/lang` modules it imports and the
/// point type's code and encodings. The code imports the group adapter (`mb_ristretto255.mb` or
/// `mb_secp256k1.mb`) as `g`, which defines the `mbg_*` and `mb_*` names it calls, the curve
/// library under its usual alias, for the point type and the scalar arithmetic, and
/// `mb_wire.mb` as `wire` where it frames bytes itself.
#[derive(Debug, PartialEq, Eq)]
pub struct Backend {
    pub profile: Profile,
    /// The `std/` path of the group adapter.
    pub(crate) adapter: &'static str,
    /// The `std/` path of the curve library, and its alias.
    library: (&'static str, &'static str),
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
    /// The curve's shape, and code for `[order, p, a, b|d]` (the precompile descriptor).
    shape: &'static str,
    curve: &'static str,
    /// Code for the affine `[x, y]` of point `p`.
    affine: &'static str,
    /// Code for the `hash` domain, when it is not the adapter's `mbg_domain()`.
    domain: Option<&'static str>,
}

pub static RISTRETTO255: Backend = Backend {
    profile: Profile::LEGACY,
    adapter: "std/mb_ristretto255.mb",
    library: ("std/ed25519.mb", "ed"),
    point: "ed::EPoint",
    base: "ed::B",
    identity: "ed::identity()",
    coords: &["x", "y", "z", "t"],
    flag: None,
    word: ("ed::to_le32", "ed::from_le32"),
    point_len: 32,
    encodes_identity: true,
    scalar_encoding: "scalar-le32",
    point_encoding: "point-ristretto255",
    scalar_draw: "wide-reduce-le64",
    shape: "twisted-edwards",
    curve: "[ed::L, ed::ED_DESC.p, ed::ED_DESC.a, ed::ED_DESC.b]",
    affine: "[ed::fe_mul(p.x, ed::fe_inv(p.z)), ed::fe_mul(p.y, ed::fe_inv(p.z))]",
    domain: None,
};

/// A protocol with no group (WS20 part a, phase W): it has no `Scalar` or `Point`, so it runs
/// on the Ristretto255 adapter, whose group code it never calls, and hashes in its own domain,
/// `milkybar-v2 || id("none") || id("none") || id(hash)`.
pub static NOGROUP: Backend = Backend {
    profile: Profile::NONE,
    adapter: "std/mb_ristretto255.mb",
    library: ("std/ed25519.mb", "ed"),
    point: "ed::EPoint",
    base: "ed::B",
    identity: "ed::identity()",
    coords: &["x", "y", "z", "t"],
    flag: None,
    word: ("ed::to_le32", "ed::from_le32"),
    point_len: 32,
    encodes_identity: true,
    scalar_encoding: "scalar-le32",
    point_encoding: "point-ristretto255",
    scalar_draw: "wide-reduce-le64",
    shape: "twisted-edwards",
    curve: "[ed::L, ed::ED_DESC.p, ed::ED_DESC.a, ed::ED_DESC.b]",
    affine: "[ed::fe_mul(p.x, ed::fe_inv(p.z)), ed::fe_mul(p.y, ed::fe_inv(p.z))]",
    domain: Some(
        "b\"milkybar-v2\" + wire::mb_id(b\"none\") + wire::mb_id(b\"none\") + wire::mb_id(b\"sha256\")",
    ),
};

pub static SECP256K1: Backend = Backend {
    profile: Profile::SECP256K1,
    adapter: "std/mb_secp256k1.mb",
    library: ("std/secp256k1.mb", "secp"),
    point: "secp::Point",
    base: "secp::G",
    identity: "secp::INF",
    coords: &["x", "y"],
    flag: Some("inf"),
    word: ("secp::to_be32", "secp::from_be32"),
    point_len: 33,
    encodes_identity: false,
    scalar_encoding: "scalar-be32",
    point_encoding: "point-sec1-compressed",
    scalar_draw: "wide-reduce-be48",
    shape: "short-weierstrass",
    curve: "[secp::N, secp::SECP_DESC.p, secp::SECP_DESC.a, secp::SECP_DESC.b]",
    affine: "[p.x, p.y]",
    domain: None,
};

impl Backend {
    /// The backend of a profile, if the generator supports it.
    pub fn of(profile: Profile) -> Option<&'static Backend> {
        [&RISTRETTO255, &SECP256K1, &NOGROUP]
            .into_iter()
            .find(|b| b.profile == profile)
    }

    /// The `import` lines, and a blank line, of code that calls `mb_wire.mb` or not. The adapter comes
    /// first, so the modules flatten in the same order either way: its own imports (the curve
    /// library among them, and `mb_wire.mb`), then the adapter.
    pub fn imports(&self, wire: bool) -> String {
        let (path, alias) = self.library;
        let mut out = format!(
            "import \"{}\" as g;\nimport \"{path}\" as {alias};\n",
            self.adapter
        );
        if wire {
            out.push_str("import \"std/mb_wire.mb\" as wire;\n");
        }
        out + "\n"
    }

    /// `name` of the curve library, as code.
    fn lib(&self, name: &str) -> String {
        format!("{}::{name}", self.library.1)
    }

    /// The manifest's name for [`Backend::wire_len`]'s encoding.
    pub fn encoding(&self, ty: Ty) -> Cow<'static, str> {
        match ty {
            Ty::Scalar => self.scalar_encoding.into(),
            Ty::Point => self.point_encoding.into(),
            Ty::Bytes(n) => format!("bytes{n}").into(),
            Ty::Bool => "bool-u8".into(),
            Ty::Counter => "u64-be".into(),
        }
    }

    /// Bytes on the wire: a canonical scalar, a point encoding, raw bytes, `0`/`1`.
    pub fn wire_len(&self, ty: Ty) -> usize {
        match ty {
            Ty::Point => self.point_len,
            Ty::Bool => 1,
            Ty::Counter => 8,
            Ty::Bytes(n) => n,
            Ty::Scalar => 32,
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
        let ids = self.profile.domain_ids();
        11 + ids.map_or(0, |ids| ids.iter().map(|id| 4 + id.len()).sum())
    }

    fn lang(&self, ty: Ty) -> Cow<'static, str> {
        match ty {
            Ty::Scalar => "u256".into(),
            Ty::Point => self.point.into(),
            Ty::Bytes(n) => format!("[u8; {n}]").into(),
            Ty::Bool => "bool".into(),
            Ty::Counter => "u64".into(),
        }
    }
}

/// A protocol value type and its encodings. `Bytes(n)` is `Bytes<n>`, `[u8; n]` in the code and
/// `n` raw bytes on the wire; `Bytes` is `Bytes(32)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Scalar,
    Point,
    Bytes(usize),
    Bool,
    /// `Counter`: `u64` in the code, 8 bytes big-endian on the wire and in state.
    Counter,
}

impl Ty {
    /// The adapter function that decodes a received value, if it has one (`Bytes` are taken
    /// raw and a `Bool` is checked inline).
    pub fn decode(self) -> Option<&'static str> {
        match self {
            Ty::Scalar => Some("mb_scalar_decode"),
            Ty::Point => Some("mbg_decode"),
            Ty::Bytes(_) | Ty::Bool | Ty::Counter => None,
        }
    }

    /// `Bytes`, a 32-byte digest or draw.
    pub const BYTES: Ty = Ty::Bytes(32);

    pub fn name(self) -> Cow<'static, str> {
        match self {
            Ty::Scalar => "Scalar".into(),
            Ty::Point => "Point".into(),
            Ty::Bytes(n) => milkybar_core::ast::bytes_type(n as u64).into(),
            Ty::Bool => "Bool".into(),
            Ty::Counter => "Counter".into(),
        }
    }
}

/// A variable in a role's state or in a message layout, at a byte offset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Var {
    pub name: String,
    pub ty: Ty,
    pub offset: usize,
    /// A `state` binding, kept from session to session (WS20 part b): the host loads it from
    /// the role's store into each entry's state and stores it from each entry's result.
    pub persistent: bool,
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
    /// The label of each [`Role::state`] variable.
    pub labels: Vec<Label>,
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
    /// `Scalar` (64 for Ristretto255, 48 for secp256k1), `n` for `Bytes<n>`.
    pub len: usize,
}

/// A primitive declaration (WS20 part a): `kind name = scheme;`, and the `std/` module the code
/// imports for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Primitive {
    pub name: String,
    pub kind: &'static str,
    pub scheme: String,
    pub module: String,
}

/// A `psk`: drawn by the first of `roles` in its setup and imported by the others, off the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Psk {
    pub name: String,
    pub ty: Ty,
    pub roles: Vec<String>,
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
    /// A failed `E.dec`: a tag that does not verify, or a plaintext of another type than the
    /// binding's annotation; or a `Q.key` or `Q.decaps` whose Diffie-Hellman output is all zero
    /// (the span is the binding).
    Decrypt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertSite {
    /// 1-based line in [`Generated::source`].
    pub line: usize,
    pub span: Span,
    pub kind: AssertKind,
    /// A protocol `assert` that reads a secret of its role (see [`Label::secret`]).
    pub secret: bool,
}

/// Lines `first..=last` (1-based) of [`Generated::source`] implement the protocol code at `span`:
/// a binding, an `assert`, a message's send or receive, or an `inv` call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceRange {
    pub first: usize,
    pub last: usize,
    pub span: Span,
}

/// A declared generator: its `group` line's position, affine coordinates and wire encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Generator {
    pub name: String,
    pub index: usize,
    pub affine: [U256; 2],
    pub encoding: Vec<u8>,
}

/// The group as the artifact computes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Curve {
    pub order: U256,
    /// `twisted-edwards` (`ax^2 + y^2 = 1 + dx^2y^2`) or `short-weierstrass` (`y^2 = x^3 + ax + b`).
    pub shape: &'static str,
    /// `[p, a, b|d]`.
    pub descriptor: [U256; 3],
    pub generators: Vec<Generator>,
}

/// A `threat` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Threat {
    pub sessions: Vec<(String, u32)>,
    pub network: Option<String>,
    pub passive: bool,
    pub corrupt: Vec<String>,
    pub leaks: Vec<Leak>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Leak {
    pub owner: String,
    pub var: String,
    pub after_step: Option<String>,
}

/// A security goal: its kind (`secrecy`, `agreement`, `soundness`, `zero_knowledge`, `never`),
/// the roles and variables it names, in declaration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Goal {
    pub kind: &'static str,
    pub roles: Vec<String>,
    pub vars: Vec<String>,
    pub injective: bool,
    pub forward: bool,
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
    /// The `import` lines of the program: the backend's ([`Backend::imports`]), then one per
    /// primitive declaration (WS20 part a), then a blank line.
    pub imports: String,
    /// `lib/lang` files the program needs that are not yet importable (a `sig` scheme's adapter
    /// and the libraries under it), tests and imports stripped, after the imports; empty
    /// without any.
    pub libraries: String,
    /// The generated code alone; [`Generated::program`] prepends the imports and the libraries.
    pub source: String,
    /// The protocol span of each generated line range, in line order without overlaps.
    pub source_map: Vec<SourceRange>,
    /// Words of `bytes` capacity the lowering needs: the longest hash input, which the program
    /// builds by concatenating computed values (see the `milkybar-lower` README).
    pub bytes_capacity: u64,
    pub backend: &'static Backend,
    pub curve: Curve,
    pub threat: Option<Threat>,
    pub goals: Vec<Goal>,
    pub primitives: Vec<Primitive>,
    pub psks: Vec<Psk>,
}

impl Generated {
    /// Sessions per run: the largest per-role count of the `threat` block, 1 without one.
    pub fn sessions(&self) -> usize {
        self.threat
            .as_ref()
            .and_then(|t| t.sessions.iter().map(|(_, n)| *n as usize).max())
            .unwrap_or(1)
    }

    /// The implementation-language program: a root module that imports the `lib/lang` modules
    /// it uses, then any library not yet importable.
    pub fn program(&self) -> String {
        format!("{}{}{}", self.imports, self.libraries, self.source)
    }

    /// Lines of [`Generated::program`] before [`Generated::source`].
    pub fn preamble_lines(&self) -> usize {
        self.imports.lines().count() + self.libraries.lines().count()
    }

    /// The line of [`Generated::program`] for line `line` of [`Generated::source`].
    pub fn program_line(&self, line: usize) -> usize {
        self.preamble_lines() + line
    }

    /// Bytes of [`Generated::program`] before [`Generated::source`].
    pub fn preamble_len(&self) -> usize {
        self.imports.len() + self.libraries.len()
    }

    /// The protocol assertion behind a rejection at `line` of [`Generated::program`].
    pub fn assert_at(&self, program_line: usize) -> Option<&AssertSite> {
        let line = program_line.checked_sub(self.preamble_lines())?;
        self.asserts.iter().find(|a| a.line == line)
    }

    /// The protocol span that `line` of [`Generated::program`] implements, if any.
    pub fn span_at(&self, program_line: usize) -> Option<Span> {
        let line = program_line.checked_sub(self.preamble_lines())?;
        let at = self.source_map.partition_point(|r| r.last < line);
        self.source_map
            .get(at)
            .filter(|r| r.first <= line)
            .map(|r| r.span)
    }
}

/// The 1-based line of `program` ([`Generated::program`]) where `span` starts, or 0 in a module
/// it imports, whose offsets follow the root's (`milkybar_lang::SourceMap`).
pub fn program_line(program: &str, span: milkybar_lang::Span) -> usize {
    match span.start <= program.len() {
        true => span.line_col(program).0,
        false => 0,
    }
}
