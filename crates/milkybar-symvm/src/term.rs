//! Terms and tags (README, section 4.2): the node arena of one lift, each node with its concrete
//! value, and the tag every stack word and memory byte carries.

use milkybar_vm::U256;

use crate::group::Point;

/// An index into [`Lift::nodes`](crate::Lift::nodes).
pub type NodeId = u32;

/// One SSA node over the entry's inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// The `i`-th [`Input`](crate::Input).
    Input(u32),
    /// The `i`-th declared generator.
    Generator(u32),
    Identity,
    /// A scalar constant, reduced mod the group order.
    Const(U256),
    Add(NodeId, NodeId),
    Sub(NodeId, NodeId),
    Neg(NodeId),
    Mul(NodeId, NodeId),
    /// The interned inverse atom; 0 for 0, as the precompile gives.
    Inv(NodeId),
    Pow(NodeId, u32),
    PointAdd(NodeId, NodeId),
    PointDbl(NodeId),
    PointNeg(NodeId),
    /// `Σ kᵢ·Pᵢ` over (scalar, point) pairs.
    Msm(Vec<(NodeId, NodeId)>),
    /// Bool nodes. `Eq` of two points is group equality: on Ristretto255, of the elements the
    /// representatives stand for.
    Eq(NodeId, NodeId),
    Not(NodeId),
    NonZero(NodeId),
    /// Intrinsic nodes (section 4.4). A bytes constant.
    Bytes(Vec<u8>),
    /// `len` bytes of a bytes node from `offset`.
    Slice(NodeId, u32, u32),
    /// Bytes: coordinate `k` of a point node, or (`k = 0`) a scalar or word node, in a codec.
    Encode(Codec, NodeId, u8),
    /// The value a bytes node holds in a codec: a word, a scalar (0 if not
    /// [`Valid`](Node::Valid)) or a point.
    Decode(Codec, NodeId),
    /// Bool: the bytes node is a canonical encoding in the codec.
    Valid(Codec, NodeId),
    /// Bytes: one hash payload item, `kind || LE32(len) || v`, of a scalar (kind 1, in the
    /// scalar codec), a point (2, in the wire codec) or a bytes node (3).
    Item(u8, NodeId),
    /// The 32-byte digest `hash(tag, payload)`: `SHA-256(domain || item(0, tag) || payload)`,
    /// over a tag and the payload's parts in order.
    Hash(NodeId, Vec<NodeId>),
    /// `hash_scalar(tag, payload)`: digests 1 and 2 of the same framing, reduced as [`Wide`].
    ///
    /// [`Wide`]: Node::Wide
    HashScalar(NodeId, Vec<NodeId>),
    /// A scalar from 64 bytes, by the group's wide reduction (`random(Scalar)`).
    Wide(NodeId),
    /// A WS20 scheme applied to bytes nodes (section 4.8).
    App(Fun, Vec<NodeId>),
    /// Bytes: its parts, concatenated.
    Cat(Vec<NodeId>),
}

/// The function of an [`App`](Node::App) node, over bytes arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Fun {
    /// The 32-byte SHA-256 digest of one argument.
    Sha256,
    /// HMAC-SHA-256 `(key, msg)`, which is also HKDF-Extract `(salt, ikm)`.
    Hmac,
    /// HKDF-SHA-256-Expand `(prk, info)` to this many bytes.
    Expand(u32),
    /// ChaCha20-Poly1305 encryption `(key, nonce, ad, m)`: the ciphertext, then the tag.
    Seal,
    /// Bool: decryption `(key, nonce, ad, c)` verifies.
    Opens,
    /// Decryption's plaintext, where it verifies; `Seal`'s `m` when `c` is a `Seal` under the
    /// same key, nonce and ad.
    Open,
}

/// Byte order of a word codec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endian {
    Le,
    Be,
}

/// How a value is held as bytes: the meanings of the codec intrinsics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Codec {
    /// A word as 32 bytes (`to_le32`, `from_le32`, `to_be32`, `from_be32`).
    Word(Endian),
    /// A scalar in the group's encoding (`mbg_scalar_encode`, `mb_scalar_decode`).
    Scalar,
    /// A point in the group's wire encoding (`mbg_encode`, `mbg_decode`).
    Point,
    /// A point as its projective coordinates, each a [`Word`](Codec::Word), as a role's state
    /// holds it.
    Coords(Endian),
}

/// A node's concrete value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    Scalar(U256),
    Point(Point),
    Bool(bool),
    Bytes(Vec<u8>),
    /// A word that is neither a scalar nor a Bool, such as a decoded coordinate.
    Word(U256),
}

impl Val {
    /// The word a node of one slot occupies.
    pub(crate) fn word(&self) -> Option<U256> {
        match self {
            Val::Scalar(v) | Val::Word(v) => Some(*v),
            Val::Bool(b) => Some(U256::from_u64((*b).into())),
            Val::Point(_) | Val::Bytes(_) => None,
        }
    }
}

/// A word's tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tag {
    /// Derived from immediates and other `Clear` words only.
    Clear,
    /// A value no rule models, made at this pc.
    Opaque(u32),
    /// A scalar or Bool node.
    Whole(NodeId),
    /// Coordinate `k` of a point node.
    Coord(NodeId, u8),
    /// Byte `i` of a bytes node, as a word (one word per byte, as `[u8; N]` lowers).
    Byte(NodeId, u32),
    /// A partial `EQ`/`AND` chain over the byte parts of two bytes nodes.
    Chain(u32),
    /// A word of 32 differently tagged bytes, as memory held them.
    Mixed(u32),
}

impl Tag {
    /// A word whose value is below 256, so its high 31 bytes are clear.
    pub(crate) fn small(self, nodes: &[(Node, Val)]) -> bool {
        match self {
            Tag::Byte(..) | Tag::Chain(_) => true,
            Tag::Whole(n) => matches!(nodes[n as usize].1, Val::Bool(_)),
            _ => false,
        }
    }
}

/// A memory byte's tag: byte `byte` (big-endian, 0 to 31) of a word tagged `word`. Memory
/// never holds a `Mixed` word: storing one writes its bytes' tags.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ByteTag {
    pub word: Tag,
    pub byte: u8,
}

impl ByteTag {
    pub const CLEAR: ByteTag = ByteTag {
        word: Tag::Clear,
        byte: 0,
    };
}

/// An `EQ` of byte `i` of `a` and byte `i + delta` of `b` for each covered `i`, so far.
#[derive(Clone, Debug)]
pub(crate) struct Chain {
    pub(crate) a: NodeId,
    pub(crate) b: NodeId,
    pub(crate) delta: i64,
    pub(crate) covered: Vec<bool>,
}
