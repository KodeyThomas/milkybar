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
    /// Bool nodes.
    Eq(NodeId, NodeId),
    Not(NodeId),
    NonZero(NodeId),
}

/// A node's concrete value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    Scalar(U256),
    Point(Point),
    Bool(bool),
    Bytes(Vec<u8>),
}

impl Val {
    /// The word a node of one slot occupies.
    pub(crate) fn word(&self) -> Option<U256> {
        match self {
            Val::Scalar(v) => Some(*v),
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

/// An `EQ` of byte `i` of `a` and of `b` for each covered `i`, so far.
#[derive(Clone, Debug)]
pub(crate) struct Chain {
    pub(crate) a: NodeId,
    pub(crate) b: NodeId,
    pub(crate) covered: Vec<bool>,
}
