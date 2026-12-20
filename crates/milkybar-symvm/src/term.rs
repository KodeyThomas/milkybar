use milkybar_vm::U256;

use crate::group::Point;

pub type NodeId = u32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Input(u32),
    Generator(u32),
    Identity,
    Const(U256),
    Add(NodeId, NodeId),
    Sub(NodeId, NodeId),
    Neg(NodeId),
    Mul(NodeId, NodeId),
    Inv(NodeId),
    Pow(NodeId, u32),
    PointAdd(NodeId, NodeId),
    PointDbl(NodeId),
    PointNeg(NodeId),
    Msm(Vec<(NodeId, NodeId)>),
    Eq(NodeId, NodeId),
    Not(NodeId),
    NonZero(NodeId),
    Bytes(Vec<u8>),
    Slice(NodeId, u32, u32),
    Encode(Codec, NodeId, u8),
    Decode(Codec, NodeId),
    Valid(Codec, NodeId),
    Item(u8, NodeId),
    Hash(NodeId, Vec<NodeId>),
    HashScalar(NodeId, Vec<NodeId>),
    Wide(NodeId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endian {
    Le,
    Be,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Codec {
    Word(Endian),
    Scalar,
    Point,
    Coords(Endian),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Val {
    Scalar(U256),
    Point(Point),
    Bool(bool),
    Bytes(Vec<u8>),
    Word(U256),
}

impl Val {
    pub(crate) fn word(&self) -> Option<U256> {
        match self {
            Self::Scalar(v) | Self::Word(v) => Some(*v),
            Self::Bool(b) => Some(U256::from_u64((*b).into())),
            Self::Point(_) | Self::Bytes(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tag {
    Clear,
    Opaque(u32),
    Whole(NodeId),
    Coord(NodeId, u8),
    Byte(NodeId, u32),
    Chain(u32),
    LitChain(u32),
    Mixed(u32),
}

impl Tag {
    pub(crate) fn small(self, nodes: &[(Node, Val)]) -> bool {
        match self {
            Self::Byte(..) | Self::Chain(_) => true,
            Self::Whole(n) => matches!(nodes[n as usize].1, Val::Bool(_)),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ByteTag {
    pub word: Tag,
    pub byte: u8,
}

impl ByteTag {
    pub const CLEAR: Self = Self {
        word: Tag::Clear,
        byte: 0,
    };
}

#[derive(Clone, Debug)]
pub(crate) struct Chain {
    pub(crate) a: NodeId,
    pub(crate) b: NodeId,
    pub(crate) off: u32,
    pub(crate) covered: Vec<bool>,
}

#[derive(Clone, Debug)]
pub(crate) struct LitChain {
    pub(crate) a: NodeId,
    pub(crate) bytes: std::collections::BTreeMap<u32, u8>,
    pub(crate) left: bool,
}
