//! The intrinsic binding (README, section 4.4). A `CALL` of a function the manifest names as
//! an intrinsic is bound with [`pin::bind`]; any [`BindError`](pin::BindError) is `UNKNOWN`.
//! A bound body then runs concretely, untagged, and its results are tagged with the meaning's
//! node over the argument nodes, once that meaning, evaluated on the concrete arguments, equals
//! what the body returned. Arguments that are not whole nodes of the declared kinds are
//! `UNKNOWN`, and so is a body that ends the execution (`RETURN`, `STOP`, `REVERT`, `TRAP`).
//! Arguments that are all `Clear` give `Clear` results: the body is a pinned function of them
//! alone. A pinned row this crate has no meaning for is stepped through.

use milkybar_vm::U256;

use super::{Lifter, Reason};
use crate::pin::{self, Meaning};
use crate::term::{ByteTag, Codec, Endian, Node, NodeId, Tag, Val};

/// A library function the manifest names as the body of a declared meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intrinsic {
    /// The function's index in the artifact.
    pub function: usize,
    pub meaning: Meaning,
    /// The manifest's `body_sha256` for the function.
    pub body_sha256: Option<[u8; 32]>,
}

/// What a bound body lifts to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// A word to its 32 bytes, one word a byte.
    ToBytes(Codec),
    /// 32 bytes, one word a byte, to the word.
    FromBytes(Codec),
    /// A point to its wire bytes, one word a byte.
    EncodePoint,
    /// `bytes` to `{ ok, point }`.
    DecodePoint,
    /// `bytes` to `{ ok, scalar }`.
    DecodeScalar,
    /// `[u8; N]` to `bytes` of the same bytes (`mb_bytes32`, `mbg_wire_bytes`).
    Copy,
    /// A hash payload item of this kind, as `bytes`.
    Item(u8),
    /// `(tag, payload)` to the digest, one word a byte, or to the scalar.
    Hash { scalar: bool },
    /// 64 bytes, one word a byte, to a scalar.
    Wide,
    /// Two points to their group equality.
    PointEq,
    /// Whether a point has a wire encoding (`!p.inf` on secp256k1).
    EncodablePoint,
    /// Two points to their sum (secp256k1 library wrapper).
    PointAdd,
    /// One point to its negation (secp256k1 library wrapper).
    PointNeg,
    /// `(scalar, point)` to their scalar product (secp256k1 library wrapper).
    PointMul,
}

impl Rule {
    /// The rule of `meaning` over `group`; `None` for a row without one.
    pub(crate) fn of(meaning: Meaning, group: pin::Group) -> Option<Rule> {
        use pin::Group::{Ristretto255 as R, Secp256k1 as S};
        if meaning.version != 1 {
            return None;
        }
        Some(match (meaning.id, group) {
            ("codec.to_le32", R) => Rule::ToBytes(Codec::Word(Endian::Le)),
            ("codec.to_be32", S) => Rule::ToBytes(Codec::Word(Endian::Be)),
            ("codec.from_le32", R) => Rule::FromBytes(Codec::Word(Endian::Le)),
            ("codec.from_be32", S) => Rule::FromBytes(Codec::Word(Endian::Be)),
            ("codec.mbg_scalar_encode", _) => Rule::ToBytes(Codec::Scalar),
            ("codec.mbg_scalar_from32", _) => Rule::FromBytes(Codec::Scalar),
            ("codec.mbg_encode", _) => Rule::EncodePoint,
            ("codec.mbg_decode", _) => Rule::DecodePoint,
            ("codec.mbg_encodable", S) => Rule::EncodablePoint,
            ("codec.mb_scalar_decode", _) => Rule::DecodeScalar,
            ("codec.mbg_wire_bytes" | "hash.mb_bytes32", _) => Rule::Copy,
            ("hash.mb_item_scalar", _) => Rule::Item(1),
            ("hash.mbg_item_point", _) => Rule::Item(2),
            ("hash.mb_item_bytes", _) => Rule::Item(3),
            ("hash.mb_hash_bytes", _) => Rule::Hash { scalar: false },
            ("hash.mb_hash_scalar", _) => Rule::Hash { scalar: true },
            ("draw.mb_scalar_from_wide", _) => Rule::Wide,
            ("group.mbg_eq", _) => Rule::PointEq,
            ("group.mbg_add", S) => Rule::PointAdd,
            ("group.mbg_neg", S) => Rule::PointNeg,
            ("group.mbg_mul", S) => Rule::PointMul,
            _ => return None,
        })
    }
}

/// A bound call whose body is running: its arguments, read at the `CALL`.
pub(crate) struct Call {
    /// The frame count while the body's own frame is on top.
    pub(crate) depth: usize,
    pub(crate) pc: u32,
    /// `None` when every argument is `Clear`.
    pub(crate) rule: Option<Rule>,
    pub(crate) tags: Vec<Tag>,
    pub(crate) words: Vec<U256>,
    /// The `MARGS` buffer.
    pub(crate) data_tags: Vec<ByteTag>,
    pub(crate) data: Vec<u8>,
    pub(crate) nrets: usize,
}

/// A byte's source: byte `i` of a bytes node, or `None` for a `Clear` byte.
type Source = Option<(NodeId, u32)>;

/// A `bytes` argument: its bytes' sources and its concrete bytes.
type Block<'c> = (Vec<Source>, &'c [u8]);

/// The 32-byte big-endian length word of a `bytes` block.
fn len_word(n: usize) -> [u8; 32] {
    U256::from_u64(n as u64).to_be_bytes()
}

/// A word codec's bytes of `w`.
fn word_bytes(e: Endian, w: U256) -> [u8; 32] {
    let mut b = w.to_be_bytes();
    if e == Endian::Le {
        b.reverse();
    }
    b
}

fn bytes_word(e: Endian, b: &[u8]) -> U256 {
    let mut b = b.to_vec();
    if e == Endian::Le {
        b.reverse();
    }
    U256::from_be_slice(&b)
}

impl Lifter<'_> {
    fn endian(&self, c: Codec) -> Endian {
        match c {
            Codec::Word(e) | Codec::Coords(e) => e,
            _ => self.group.endian(),
        }
    }

    fn bytes_val(&self, n: NodeId) -> Option<&[u8]> {
        match self.val(n) {
            Val::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// The sources of bytes held one a word.
    fn word_sources(tags: &[Tag]) -> Result<Vec<Source>, Reason> {
        tags.iter()
            .map(|t| match t {
                Tag::Clear => Ok(None),
                Tag::Byte(n, i) => Ok(Some((*n, *i))),
                _ => Err(Reason::IntrinsicArgument),
            })
            .collect()
    }

    /// The sources of packed bytes, as memory holds them.
    fn mem_sources(tags: &[ByteTag]) -> Result<Vec<Source>, Reason> {
        tags.iter()
            .map(|b| match (b.word, b.byte) {
                (Tag::Clear, _) => Ok(None),
                (Tag::Byte(n, i), 31) => Ok(Some((n, i))),
                _ => Err(Reason::IntrinsicArgument),
            })
            .collect()
    }

    /// A byte string as parts: each maximal run of consecutive bytes of one node is that node
    /// or a slice of it, and each run of `Clear` bytes a constant. Each part's value must be
    /// the concrete bytes.
    fn parts(&mut self, src: &[Source], data: &[u8]) -> Result<Vec<NodeId>, Reason> {
        let mut parts = Vec::new();
        let mut at = 0;
        while at < src.len() {
            let start = at;
            at += 1;
            let next = |s: Source| s.map(|(n, i)| (n, i + 1));
            while at < src.len()
                && match src[start] {
                    None => src[at].is_none(),
                    Some(_) => src[at] == next(src[at - 1]),
                }
            {
                at += 1;
            }
            let run = &data[start..at];
            let part = match src[start] {
                None => self.node(Node::Bytes(run.to_vec()), Val::Bytes(run.to_vec())),
                Some((n, o)) => {
                    let whole = self.bytes_val(n).ok_or(Reason::IntrinsicArgument)?;
                    let range = o as usize..o as usize + run.len();
                    if whole.get(range.clone()) != Some(run) {
                        return Err(Reason::Mismatch);
                    }
                    if range == (0..whole.len()) {
                        n
                    } else {
                        let len = run.len() as u32;
                        self.node(Node::Slice(n, o, len), Val::Bytes(run.to_vec()))
                    }
                }
            };
            parts.push(part);
        }
        Ok(parts)
    }

    /// A byte string that is one node (or one constant).
    fn whole(&mut self, src: &[Source], data: &[u8]) -> Result<NodeId, Reason> {
        match self.parts(src, data)?[..] {
            [] => Ok(self.node(Node::Bytes(Vec::new()), Val::Bytes(Vec::new()))),
            [n] => Ok(n),
            _ => Err(Reason::IntrinsicArgument),
        }
    }

    /// The `n` `bytes` blocks of a `MARGS` buffer: each a `Clear` length word, then its data.
    fn blocks(call: &Call, n: usize) -> Result<Vec<Block<'_>>, Reason> {
        let mut out = Vec::with_capacity(n);
        let mut at = 0usize;
        for _ in 0..n {
            let word = call
                .data
                .get(at..at + 32)
                .ok_or(Reason::IntrinsicArgument)?;
            if call.data_tags[at..at + 32]
                .iter()
                .any(|b| b.word != Tag::Clear)
            {
                return Err(Reason::SymbolicAddress);
            }
            let len = U256::from_be_slice(word)
                .as_u64()
                .ok_or(Reason::IntrinsicArgument)?;
            let range = at + 32..(at + 32).saturating_add(len as usize);
            let data = call
                .data
                .get(range.clone())
                .ok_or(Reason::IntrinsicArgument)?;
            out.push((Self::mem_sources(&call.data_tags[range.clone()])?, data));
            at = range.end;
        }
        match at == call.data.len() {
            true => Ok(out),
            false => Err(Reason::IntrinsicArgument),
        }
    }

    /// The concrete bytes of words that each hold one.
    fn word_data(words: &[U256]) -> Result<Vec<u8>, Reason> {
        words
            .iter()
            .map(|w| {
                w.as_u64()
                    .and_then(|b| u8::try_from(b).ok())
                    .ok_or(Reason::IntrinsicArgument)
            })
            .collect()
    }

    /// A scalar argument word: a scalar node or a canonical constant.
    fn scalar_arg(&mut self, tag: Tag, word: U256) -> Result<NodeId, Reason> {
        self.scalar(tag, word)?.ok_or(Reason::IntrinsicArgument)
    }

    /// A node of one slot (scalar, word or Bool) or coordinate `k` of a point.
    fn word_part(&self, tag: Tag) -> Result<(NodeId, u8), Reason> {
        match tag {
            Tag::Whole(n) => Ok((n, 0)),
            Tag::Coord(n, k) => Ok((n, k)),
            _ => Err(Reason::IntrinsicArgument),
        }
    }

    /// A library point operand (`mbg_encode`, `mbg_item_point`, `mbg_eq`): on Ristretto255 the
    /// same extended coordinates as [`Self::point`]; on secp256k1 affine `(x, y, inf)`.
    fn lib_point(&mut self, tags: &[Tag], words: &[U256]) -> Result<NodeId, Reason> {
        if tags.iter().all(|&t| t == Tag::Clear) {
            let p = self.group.lib_point(words).ok_or(Reason::ConstantPoint)?;
            if p == self.group.identity() {
                return Ok(self.node(Node::Identity, Val::Point(p)));
            }
            let i = (self.group.generators().iter())
                .position(|&g| g == p)
                .ok_or(Reason::ConstantPoint)?;
            return Ok(self.node(Node::Generator(i as u32), Val::Point(p)));
        }
        match tags[0] {
            Tag::Coord(n, 0)
                if matches!(self.val(n), Val::Point(_))
                    && self.group.lib_point(words) == Some(self.point_val(n))
                    && (tags.iter().zip(0..)).all(|(&t, k)| {
                        t == Tag::Coord(n, k) || (k == 2 && self.is_point_inf(t, n))
                    }) =>
            {
                Ok(n)
            }
            _ => self.stored(tags, words).ok_or(Reason::SplitPoint),
        }
    }

    /// Whether `t` is the Bool node `n == Identity` (secp256k1's `p.inf` slot).
    fn is_point_inf(&self, t: Tag, p: NodeId) -> bool {
        let Tag::Whole(b) = t else { return false };
        match self.nodes[b as usize].0 {
            Node::Eq(a, c) => {
                (a == p && matches!(self.nodes[c as usize].0, Node::Identity))
                    || (c == p && matches!(self.nodes[a as usize].0, Node::Identity))
            }
            _ => false,
        }
    }

    /// Tags of bytes returned one a word.
    fn byte_words(n: NodeId, len: usize) -> Vec<Tag> {
        (0..len as u32).map(|i| Tag::Byte(n, i)).collect()
    }

    /// Tags of a returned `bytes` block: a `Clear` length word, then the data.
    fn block(n: NodeId, len: usize) -> Vec<ByteTag> {
        let data = (0..len as u32).map(|i| ByteTag {
            word: Tag::Byte(n, i),
            byte: 31,
        });
        [ByteTag::CLEAR; 32].into_iter().chain(data).collect()
    }

    /// A bytes node made by a meaning, checked against what the body returned.
    fn made_bytes(&mut self, node: Node, bytes: Vec<u8>, got: &[u8]) -> Result<NodeId, Reason> {
        match bytes == got {
            true => Ok(self.node(node, Val::Bytes(bytes))),
            false => Err(Reason::Mismatch),
        }
    }

    /// The tags of a bound call's results (its `nrets` words and its returned `bytes`), from
    /// its meaning on the arguments, checked against what the body returned.
    pub(crate) fn intrinsic(
        &mut self,
        call: &Call,
        rets: &[U256],
        returned: &[u8],
    ) -> Result<(Vec<Tag>, Vec<ByteTag>), Reason> {
        let Some(rule) = call.rule else {
            return Ok((
                vec![Tag::Clear; call.nrets],
                vec![ByteTag::CLEAR; returned.len()],
            ));
        };
        let g = self.group;
        let as_bytes = |r: &[U256]| Self::word_data(r).map_err(|_| Reason::Mismatch);
        Ok(match rule {
            Rule::ToBytes(c) => {
                let (n, k) = self.word_part(call.tags[0])?;
                if c == Codec::Scalar {
                    self.scalar_arg(call.tags[0], call.words[0])?;
                }
                let bytes = word_bytes(self.endian(c), call.words[0]).to_vec();
                let e = self.made_bytes(Node::Encode(c, n, k), bytes, &as_bytes(rets)?)?;
                (Self::byte_words(e, 32), Vec::new())
            }
            Rule::FromBytes(c) => {
                let data = Self::word_data(&call.words)?;
                let b = self.whole(&Self::word_sources(&call.tags)?, &data)?;
                let e = self.endian(c);
                let v = bytes_word(e, &data);
                if rets != [v] {
                    return Err(Reason::Mismatch);
                }
                let tag = match self.nodes[b as usize].0 {
                    // `from(to(x)) = x` whatever `x` is.
                    Node::Encode(c2, n, k) if self.endian(c2) == e && c2 != Codec::Point => {
                        match self.val(n) {
                            Val::Point(_) => Tag::Coord(n, k),
                            _ => Tag::Whole(n),
                        }
                    }
                    // A scalar decoding holds on the path where the bytes are canonical.
                    _ if c == Codec::Scalar && v < g.order() => {
                        let ok = self.node(Node::Valid(Codec::Scalar, b), Val::Bool(true));
                        self.guards.push((ok, true));
                        Tag::Whole(self.node(Node::Decode(c, b), Val::Scalar(v)))
                    }
                    _ => {
                        let c = Codec::Word(e);
                        Tag::Whole(self.node(Node::Decode(c, b), Val::Word(v)))
                    }
                };
                (vec![tag], Vec::new())
            }
            Rule::EncodePoint => {
                let p = self.lib_point(&call.tags, &call.words)?;
                let bytes = g
                    .encode(self.point_val(p))
                    .ok_or(Reason::IntrinsicArgument)?;
                let e = self.made_bytes(
                    Node::Encode(Codec::Point, p, 0),
                    bytes.clone(),
                    &as_bytes(rets)?,
                )?;
                (Self::byte_words(e, bytes.len()), Vec::new())
            }
            Rule::DecodePoint => {
                let [(src, data)] = &Self::blocks(call, 1)?[..] else {
                    unreachable!("one block")
                };
                let b = self.whole(src, data)?;
                let valid = g.decodes(data).ok_or(Reason::IntrinsicArgument)?;
                if rets.first() != Some(&U256::from_u64(valid.into())) {
                    return Err(Reason::Mismatch);
                }
                let ok = self.node(Node::Valid(Codec::Point, b), Val::Bool(valid));
                let coords = match valid {
                    true => {
                        let p = g.lib_point(&rets[1..]).ok_or(Reason::Mismatch)?;
                        if g.encode(p).as_deref() != Some(*data) {
                            return Err(Reason::Mismatch);
                        }
                        let n = self.node(Node::Decode(Codec::Point, b), Val::Point(p));
                        if g.prime_order() {
                            self.lib_point_tags(n, p)
                        } else {
                            (0..g.coords() as u8).map(|k| Tag::Coord(n, k)).collect()
                        }
                    }
                    false => vec![Tag::Opaque(call.pc); g.coords()],
                };
                ([vec![Tag::Whole(ok)], coords].concat(), Vec::new())
            }
            Rule::DecodeScalar => {
                let [(src, data)] = &Self::blocks(call, 1)?[..] else {
                    unreachable!("one block")
                };
                let b = self.whole(src, data)?;
                let v = (data.len() == 32)
                    .then(|| bytes_word(g.endian(), data))
                    .filter(|v| *v < g.order());
                let want = [U256::from_u64(v.is_some().into()), v.unwrap_or_default()];
                if rets != want {
                    return Err(Reason::Mismatch);
                }
                let ok = self.node(Node::Valid(Codec::Scalar, b), Val::Bool(v.is_some()));
                let s = self.node(Node::Decode(Codec::Scalar, b), Val::Scalar(want[1]));
                (vec![Tag::Whole(ok), Tag::Whole(s)], Vec::new())
            }
            Rule::Copy => {
                let data = Self::word_data(&call.words)?;
                Self::word_sources(&call.tags)?;
                if returned != [&len_word(data.len())[..], &data].concat() {
                    return Err(Reason::Mismatch);
                }
                let tags = call.tags.iter().map(|&t| match t {
                    Tag::Clear => ByteTag::CLEAR,
                    t => ByteTag { word: t, byte: 31 },
                });
                (
                    Vec::new(),
                    [ByteTag::CLEAR; 32].into_iter().chain(tags).collect(),
                )
            }
            Rule::Item(kind) => {
                let (of, inner) = match kind {
                    1 => {
                        let k = self.scalar_arg(call.tags[0], call.words[0])?;
                        (k, word_bytes(g.endian(), call.words[0]).to_vec())
                    }
                    2 => {
                        let p = self.lib_point(&call.tags, &call.words)?;
                        let e = g
                            .encode(self.point_val(p))
                            .ok_or(Reason::IntrinsicArgument)?;
                        (p, e)
                    }
                    _ => {
                        let [(src, data)] = &Self::blocks(call, 1)?[..] else {
                            unreachable!("one block")
                        };
                        let parts = self.parts(src, data)?;
                        let of = match parts[..] {
                            [] => self.node(Node::Bytes(Vec::new()), Val::Bytes(Vec::new())),
                            [n] => n,
                            _ => self.node(Node::Concat(parts), Val::Bytes(data.to_vec())),
                        };
                        (of, data.to_vec())
                    }
                };
                let item = [&[kind][..], &(inner.len() as u32).to_le_bytes(), &inner].concat();
                let got = returned.get(32..).ok_or(Reason::Mismatch)?;
                if returned[..32] != len_word(got.len()) {
                    return Err(Reason::Mismatch);
                }
                let len = item.len();
                let n = self.made_bytes(Node::Item(kind, of), item, got)?;
                (Vec::new(), Self::block(n, len))
            }
            Rule::Hash { scalar } => {
                let blocks = Self::blocks(call, 2)?;
                let [(tag_src, tag), (src, payload)] = &blocks[..] else {
                    unreachable!("two blocks")
                };
                if tag_src.iter().any(Option::is_some) {
                    return Err(Reason::IntrinsicArgument);
                }
                let t = self.node(Node::Bytes(tag.to_vec()), Val::Bytes(tag.to_vec()));
                let parts = self.parts(src, payload)?;
                let digest = |counter: u8| {
                    let framed = [
                        &g.domain()[..],
                        &[counter],
                        &(tag.len() as u32).to_le_bytes(),
                        tag,
                        payload,
                    ]
                    .concat();
                    crate::meaning::sha256(&framed)
                };
                if scalar {
                    let wide: [u8; 64] = [digest(1), digest(2)].concat().try_into().expect("64");
                    let v = g.wide(&wide);
                    if rets != [v] {
                        return Err(Reason::Mismatch);
                    }
                    let n = self.node(Node::HashScalar(t, parts), Val::Scalar(v));
                    (vec![Tag::Whole(n)], Vec::new())
                } else {
                    let d = digest(0).to_vec();
                    let n = self.made_bytes(Node::Hash(t, parts), d, &as_bytes(rets)?)?;
                    (Self::byte_words(n, 32), Vec::new())
                }
            }
            Rule::Wide => {
                let data = Self::word_data(&call.words)?;
                let b = self.whole(&Self::word_sources(&call.tags)?, &data)?;
                let v = g.wide(&data[..].try_into().map_err(|_| Reason::IntrinsicArgument)?);
                if rets != [v] {
                    return Err(Reason::Mismatch);
                }
                (
                    vec![Tag::Whole(self.node(Node::Wide(b), Val::Scalar(v)))],
                    Vec::new(),
                )
            }
            Rule::PointEq => {
                let c = g.coords();
                let a = self.lib_point(&call.tags[..c], &call.words[..c])?;
                let b = self.lib_point(&call.tags[c..], &call.words[c..])?;
                let eq = match g.prime_order() {
                    true => self.point_val(a) == self.point_val(b),
                    false => {
                        let enc = |me: &Self, n| g.encode(me.point_val(n));
                        enc(self, a).ok_or(Reason::IntrinsicArgument)?
                            == enc(self, b).ok_or(Reason::IntrinsicArgument)?
                    }
                };
                if rets != [U256::from_u64(eq.into())] {
                    return Err(Reason::Mismatch);
                }
                (
                    vec![Tag::Whole(self.node(Node::Eq(a, b), Val::Bool(eq)))],
                    Vec::new(),
                )
            }
            Rule::EncodablePoint => {
                let p = self.lib_point(&call.tags, &call.words)?;
                let ok = g.encode(self.point_val(p)).is_some();
                if rets != [U256::from_u64(ok.into())] {
                    return Err(Reason::Mismatch);
                }
                let id = self.node(Node::Identity, Val::Point(g.identity()));
                let is_id = self.node(Node::Eq(p, id), Val::Bool(!ok));
                let enc = self.node(Node::Not(is_id), Val::Bool(ok));
                (vec![Tag::Whole(enc)], Vec::new())
            }
            Rule::PointAdd => {
                let c = g.coords();
                let a = self.lib_point(&call.tags[..c], &call.words[..c])?;
                let b = self.lib_point(&call.tags[c..], &call.words[c..])?;
                let p = self.point_val(a) + self.point_val(b);
                if g.lib_point(rets) != Some(p) {
                    return Err(Reason::Mismatch);
                }
                let n = self.node(Node::PointAdd(a, b), Val::Point(p));
                (self.lib_point_tags(n, p), Vec::new())
            }
            Rule::PointNeg => {
                let a = self.lib_point(&call.tags, &call.words)?;
                let p = -self.point_val(a);
                if g.lib_point(rets) != Some(p) {
                    return Err(Reason::Mismatch);
                }
                let n = self.node(Node::PointNeg(a), Val::Point(p));
                (self.lib_point_tags(n, p), Vec::new())
            }
            Rule::PointMul => {
                let c = g.coords();
                let k = self.scalar_arg(call.tags[0], call.words[0])?;
                let a = self.lib_point(&call.tags[1..1 + c], &call.words[1..1 + c])?;
                let p = self.point_val(a) * call.words[0];
                if g.lib_point(rets) != Some(p) {
                    return Err(Reason::Mismatch);
                }
                let n = self.node(Node::Msm(vec![(k, a)]), Val::Point(p));
                (self.lib_point_tags(n, p), Vec::new())
            }
        })
    }

    /// The tags of a secp256k1 library point `[x, y, inf]`: coordinates 0 and 1, and `p == id`
    /// for the `inf` Bool slot so `if p.inf` branches remain modelled.
    fn lib_point_tags(&mut self, n: NodeId, p: crate::group::Point) -> Vec<Tag> {
        let g = self.group;
        let id = self.node(Node::Identity, Val::Point(g.identity()));
        let inf = self.node(Node::Eq(n, id), Val::Bool(p == g.identity()));
        vec![Tag::Coord(n, 0), Tag::Coord(n, 1), Tag::Whole(inf)]
    }
}

#[cfg(test)]
mod tests {
    use milkybar_vm::asm::Program;
    use milkybar_vm::opcode::{Isa, STOP};
    use milkybar_vm::profile::Profile;

    use super::*;

    fn artifact() -> milkybar_vm::VerifiedArtifact {
        let p = Profile {
            gas_schedule_id: 2,
            ..Profile::researcher(1_000_000)
        };
        let mut prog = Program::with_isa(Isa::V2);
        prog.func(0, 0).op(STOP);
        prog.build(&p, Some(0)).expect("verifies")
    }

    fn call(rule: Rule, tags: Vec<Tag>, words: Vec<U256>) -> Call {
        Call {
            depth: 2,
            pc: 9,
            rule: Some(rule),
            tags,
            words,
            data_tags: Vec::new(),
            data: Vec::new(),
            nrets: 0,
        }
    }

    fn le(w: U256) -> Vec<U256> {
        (word_bytes(Endian::Le, w).iter())
            .map(|&b| U256::from_u64(b.into()))
            .collect()
    }

    /// The body's result must be the meaning's on the concrete arguments, and decoding an
    /// encoding gives back the encoded node.
    #[test]
    fn a_result_that_is_not_the_meaning_s_is_a_mismatch() {
        let (a, g) = (artifact(), crate::group::ristretto());
        let mut l = Lifter::new(&a, &g, &[], 1 << 20);
        let five = U256::from_u64(5);
        let n = l.node(Node::Const(five), Val::Scalar(five));
        let enc = call(
            Rule::ToBytes(Codec::Scalar),
            vec![Tag::Whole(n)],
            vec![five],
        );
        let six = le(U256::from_u64(6));
        assert_eq!(l.intrinsic(&enc, &six, &[]), Err(Reason::Mismatch));
        let (tags, _) = l.intrinsic(&enc, &le(five), &[]).expect("the meaning");
        let back = call(Rule::FromBytes(Codec::Word(Endian::Le)), tags, le(five));
        assert_eq!(
            l.intrinsic(&back, &[five], &[]),
            Ok((vec![Tag::Whole(n)], Vec::new()))
        );
        assert_eq!(l.intrinsic(&back, &[U256::ONE], &[]), Err(Reason::Mismatch));
    }

    /// A hash tag is a constant; a scalar codec needs a scalar node.
    #[test]
    fn an_argument_of_another_kind_is_unknown() {
        let (a, g) = (artifact(), crate::group::ristretto());
        let mut l = Lifter::new(&a, &g, &[], 1 << 20);
        let b = l.node(Node::Input(0), Val::Bytes(vec![7]));
        let byte = ByteTag {
            word: Tag::Byte(b, 0),
            byte: 31,
        };
        let mut hash = call(Rule::Hash { scalar: false }, Vec::new(), Vec::new());
        hash.data = [&len_word(1)[..], &[7], &len_word(0)].concat();
        hash.data_tags = [
            vec![ByteTag::CLEAR; 32],
            vec![byte],
            vec![ByteTag::CLEAR; 32],
        ]
        .concat();
        assert_eq!(l.intrinsic(&hash, &[], &[]), Err(Reason::IntrinsicArgument));
        let w = l.node(Node::Input(1), Val::Word(U256::ONE));
        let enc = call(
            Rule::ToBytes(Codec::Scalar),
            vec![Tag::Whole(w)],
            vec![U256::ONE],
        );
        assert_eq!(
            l.intrinsic(&enc, &le(U256::ONE), &[]),
            Err(Reason::IntrinsicArgument)
        );
    }

    fn byte_block(data: &[u8], tag: NodeId) -> (Vec<u8>, Vec<ByteTag>) {
        let mut bytes = len_word(data.len()).to_vec();
        bytes.extend_from_slice(data);
        let mut tags = vec![ByteTag::CLEAR; 32];
        tags.extend((0..data.len() as u32).map(|i| ByteTag {
            word: Tag::Byte(tag, i),
            byte: 31,
        }));
        (bytes, tags)
    }

    #[test]
    fn secp256k1_point_rules_match_lib_representation() {
        let (a, g) = (artifact(), crate::group::secp());
        for (id, rule) in [
            ("codec.mbg_encode", Rule::EncodePoint),
            ("codec.mbg_decode", Rule::DecodePoint),
            ("hash.mbg_item_point", Rule::Item(2)),
            ("group.mbg_eq", Rule::PointEq),
        ] {
            let m = Meaning { id, version: 1 };
            assert_eq!(Rule::of(m, pin::Group::Secp256k1), Some(rule), "{id}");
        }

        let gx =
            crate::group::hex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        let gy =
            crate::group::hex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8");
        let neg_gy =
            crate::group::hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
                .wrapping_sub(gy);
        let g0 = g.generators()[0];
        let id = g.identity();
        let gen_sec1 = g.encode(g0).expect("33-byte SEC1");
        assert_eq!(gen_sec1.len(), 33);
        let gen_words = [gx, gy, U256::ZERO];
        let id_words = [U256::ZERO, U256::ZERO, U256::ONE];

        let mut l = Lifter::new(&a, &g, &[], 1 << 20);
        let gn = l.node(Node::Input(0), Val::Point(g0));
        let idn = l.node(Node::Input(1), Val::Point(id));
        let neg_gn = l.node(Node::PointNeg(gn), Val::Point(-g0));
        let g_tags = vec![Tag::Coord(gn, 0), Tag::Coord(gn, 1), Tag::Coord(gn, 2)];
        let id_tags = vec![Tag::Coord(idn, 0), Tag::Coord(idn, 1), Tag::Coord(idn, 2)];
        let neg_g_tags = vec![
            Tag::Coord(neg_gn, 0),
            Tag::Coord(neg_gn, 1),
            Tag::Coord(neg_gn, 2),
        ];

        // mbg_encode: 33 bytes for G, mismatch for 32 bytes, IntrinsicArgument for INF,
        // SplitPoint if projective coords `[gx, gy, 1]` are passed.
        let enc_rets: Vec<U256> = gen_sec1.iter().map(|&b| U256::from_u64(b.into())).collect();
        let enc = call(Rule::EncodePoint, g_tags.clone(), gen_words.to_vec());
        let (tags, _) = l.intrinsic(&enc, &enc_rets, &[]).expect("mbg_encode G");
        assert_eq!(tags.len(), 33);
        assert_eq!(
            l.intrinsic(&enc, &enc_rets[..32], &[]),
            Err(Reason::Mismatch)
        );
        let enc_id = call(Rule::EncodePoint, id_tags.clone(), id_words.to_vec());
        assert_eq!(
            l.intrinsic(&enc_id, &[], &[]),
            Err(Reason::IntrinsicArgument)
        );
        let enc_proj = call(Rule::EncodePoint, g_tags.clone(), vec![gx, gy, U256::ONE]);
        assert_eq!(
            l.intrinsic(&enc_proj, &enc_rets, &[]),
            Err(Reason::SplitPoint)
        );

        // mbg_decode: valid 33-byte SEC1 yields `{ ok, x, y, 0 }`; identity `[0x00]` yields
        // `{ false, Opaque, Opaque, Opaque }`.
        let bin = l.node(Node::Input(2), Val::Bytes(gen_sec1.clone()));
        let (data, data_tags) = byte_block(&gen_sec1, bin);
        let mut dec = call(Rule::DecodePoint, Vec::new(), Vec::new());
        dec.data = data;
        dec.data_tags = data_tags;
        let dec_rets = [U256::ONE, gx, gy, U256::ZERO];
        let (dtags, _) = l.intrinsic(&dec, &dec_rets, &[]).expect("mbg_decode G");
        assert_eq!(dtags.len(), 4);
        assert!(matches!(dtags[0], Tag::Whole(_)));
        assert!(matches!(
            &dtags[1..],
            &[Tag::Coord(n, 0), Tag::Coord(m, 1), inf @ Tag::Whole(_)]
                if n == m && l.is_point_inf(inf, n)
        ));
        assert_eq!(
            l.intrinsic(&dec, &[U256::ONE, gx, gy, U256::ONE], &[]),
            Err(Reason::Mismatch)
        );
        assert_eq!(
            l.intrinsic(&dec, &[U256::ZERO, U256::ZERO, U256::ZERO, U256::ONE], &[]),
            Err(Reason::Mismatch)
        );

        let bad_bytes = vec![0x00];
        let bad_n = l.node(Node::Input(3), Val::Bytes(bad_bytes.clone()));
        let (bad_data, bad_tags) = byte_block(&bad_bytes, bad_n);
        let mut dec_bad = call(Rule::DecodePoint, Vec::new(), Vec::new());
        dec_bad.data = bad_data;
        dec_bad.data_tags = bad_tags;
        let (btags, _) = l
            .intrinsic(
                &dec_bad,
                &[U256::ZERO, U256::ZERO, U256::ZERO, U256::ONE],
                &[],
            )
            .expect("mbg_decode rejects identity");
        assert_eq!(btags.len(), 4);
        assert!(matches!(btags[0], Tag::Whole(_)));
        assert!(btags[1..].iter().all(|t| matches!(t, Tag::Opaque(_))));

        // mbg_item_point: `[2] || u32_le(33) || sec1(G)` (38 bytes), IntrinsicArgument for INF.
        let mut item = vec![2u8];
        item.extend_from_slice(&33u32.to_le_bytes());
        item.extend_from_slice(&gen_sec1);
        let mut returned = len_word(item.len()).to_vec();
        returned.extend_from_slice(&item);
        let it = call(Rule::Item(2), g_tags.clone(), gen_words.to_vec());
        let (itags, iret) = l.intrinsic(&it, &[], &returned).expect("mbg_item_point G");
        assert!(itags.is_empty());
        assert_eq!(iret.len(), 32 + 38);
        let it_id = call(Rule::Item(2), id_tags.clone(), id_words.to_vec());
        assert_eq!(
            l.intrinsic(&it_id, &[], &returned),
            Err(Reason::IntrinsicArgument)
        );

        // mbg_eq: G == G, G != -G, G != INF, INF == INF, and mismatch on wrong result bit.
        let eq_call = |t1: &[Tag], w1: &[U256], t2: &[Tag], w2: &[U256]| {
            call(Rule::PointEq, [t1, t2].concat(), [w1, w2].concat())
        };
        let eq_gg = eq_call(&g_tags, &gen_words, &g_tags, &gen_words);
        assert!(l.intrinsic(&eq_gg, &[U256::ONE], &[]).is_ok());
        assert_eq!(
            l.intrinsic(&eq_gg, &[U256::ZERO], &[]),
            Err(Reason::Mismatch)
        );
        let eq_gn = eq_call(&g_tags, &gen_words, &neg_g_tags, &[gx, neg_gy, U256::ZERO]);
        assert!(l.intrinsic(&eq_gn, &[U256::ZERO], &[]).is_ok());
        let eq_gi = eq_call(&g_tags, &gen_words, &id_tags, &id_words);
        assert!(l.intrinsic(&eq_gi, &[U256::ZERO], &[]).is_ok());
        let eq_ii = eq_call(&id_tags, &id_words, &id_tags, &id_words);
        assert!(l.intrinsic(&eq_ii, &[U256::ONE], &[]).is_ok());
    }
}
