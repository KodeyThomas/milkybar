//! Protocol to implementation-language source: each role becomes a set of pure entry functions
//! `(state, inbox, randomness) -> (state, outbox)` over the `lib/lang` protocol bundle. See the
//! crate README for the entry ABI, encodings and the list of rejected constructs.

pub mod artifact;
pub mod drive;
mod emit;
mod generate;
pub mod manifest;

use std::sync::OnceLock;

use milkybar_core::span::Span;

pub use generate::generate;

/// The `lib/lang` bundle the generated code is appended to, in include order.
pub const LIBRARIES: [(&str, &str); 6] = [
    ("ed25519.mb", include_str!("../../../lib/lang/ed25519.mb")),
    ("sha256.mb", include_str!("../../../lib/lang/sha256.mb")),
    ("sha512.mb", include_str!("../../../lib/lang/sha512.mb")),
    (
        "ristretto255.mb",
        include_str!("../../../lib/lang/ristretto255.mb"),
    ),
    (
        "mb_ristretto255.mb",
        include_str!("../../../lib/lang/mb_ristretto255.mb"),
    ),
    (
        "mb_protocol.mb",
        include_str!("../../../lib/lang/mb_protocol.mb"),
    ),
];

/// Bytes of `rand` each `random(...)` takes: dalek's `Scalar::random` reduces 64 bytes.
pub const DRAW_LEN: usize = 64;

/// The library bundle with its `test` blocks removed (they open with `test "` and close with `}`
/// in column 0, as `scripts/check-lower-libs.sh` assumes).
pub fn prelude() -> &'static str {
    static PRELUDE: OnceLock<String> = OnceLock::new();
    PRELUDE.get_or_init(|| {
        let mut out = String::new();
        for (name, text) in LIBRARIES {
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

    /// The manifest's name for [`Ty::wire_len`]'s encoding.
    pub fn encoding(self) -> &'static str {
        match self {
            Ty::Scalar => "scalar-le32",
            Ty::Point => "point-ristretto255",
            Ty::Bytes => "bytes32",
            Ty::Bool => "bool-u8",
        }
    }

    /// Bytes on the wire: canonical scalar LE, Ristretto encoding, raw bytes, `0`/`1`.
    pub fn wire_len(self) -> usize {
        match self {
            Ty::Bool => 1,
            _ => 32,
        }
    }

    /// Bytes in serialised state: as on the wire, except a point keeps its extended coordinates
    /// `x, y, z, t` (each 32 bytes LE), so loading state never re-decodes a point.
    pub fn state_len(self) -> usize {
        match self {
            Ty::Point => 128,
            t => t.wire_len(),
        }
    }

    fn lang(self) -> &'static str {
        match self {
            Ty::Scalar => "u256",
            Ty::Point => "EPoint",
            Ty::Bytes => "[u8; 32]",
            Ty::Bool => "bool",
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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertSite {
    /// 1-based line in [`Generated::source`].
    pub line: usize,
    pub span: Span,
    pub kind: AssertKind,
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
    /// Words of `bytes` capacity the lowering needs: the longest hash input, which the program
    /// builds by concatenating computed values (see the `milkybar-lower` README).
    pub bytes_capacity: u64,
}

impl Generated {
    /// The complete, self-contained implementation-language program.
    pub fn program(&self) -> String {
        format!("{}{}", prelude(), self.source)
    }

    /// The protocol assertion behind a rejection at `line` of [`Generated::program`].
    pub fn assert_at(&self, program_line: usize) -> Option<&AssertSite> {
        let line = program_line.checked_sub(prelude().lines().count())?;
        self.asserts.iter().find(|a| a.line == line)
    }
}
