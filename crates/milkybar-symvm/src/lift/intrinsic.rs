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
use crate::primitive;
use crate::term::{ByteTag, Codec, Endian, Fun, Node, NodeId, Tag, Val};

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
    /// `bytes` to its SHA-256 digest, one word a byte.
    Sha256,
    /// `(key, msg)` `bytes` to the HMAC-SHA-256 tag, one word a byte.
    Hmac,
    /// `(prk, info)` `bytes` and a `Clear` length to HKDF-Expand's `bytes`.
    Expand,
    /// A `[u8; 32]` key, a `[u8; 12]` nonce, then `(ad, m)` `bytes`, to the AEAD ciphertext.
    Seal,
    /// The same arguments with `c` for `m`, to the plaintext or the empty string.
    Open,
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
            ("codec.mbg_encode", R) => Rule::EncodePoint,
            ("codec.mbg_decode", R) => Rule::DecodePoint,
            ("codec.mb_scalar_decode", _) => Rule::DecodeScalar,
            ("codec.mbg_wire_bytes" | "hash.mb_bytes32", _) => Rule::Copy,
            ("hash.mb_item_scalar", _) => Rule::Item(1),
            ("hash.mbg_item_point", R) => Rule::Item(2),
            ("hash.mb_item_bytes", _) => Rule::Item(3),
            ("hash.mb_hash_bytes", _) => Rule::Hash { scalar: false },
            ("hash.mb_hash_scalar", _) => Rule::Hash { scalar: true },
            ("draw.mb_scalar_from_wide", _) => Rule::Wide,
            ("group.mbg_eq", R) => Rule::PointEq,
            ("hash.sha256_msg", R) => Rule::Sha256,
            ("mac.hmac_sha256" | "kdf.hkdf_sha256_extract", R) => Rule::Hmac,
            ("kdf.hkdf_sha256_expand", R) => Rule::Expand,
            ("aead.chacha20_poly1305_enc", R) => Rule::Seal,
            ("aead.chacha20_poly1305_dec", R) => Rule::Open,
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

    /// A byte string as one node: its only part, or the concatenation of its parts.
    fn arg(&mut self, src: &[Source], data: &[u8]) -> Result<NodeId, Reason> {
        let parts = self.parts(src, data)?;
        Ok(match parts[..] {
            [] => self.node(Node::Bytes(Vec::new()), Val::Bytes(Vec::new())),
            [n] => n,
            _ => self.node(Node::Cat(parts), Val::Bytes(data.to_vec())),
        })
    }

    /// The fixed-length byte arrays held one byte a word at the front of a call's arguments,
    /// with these lengths: each as one node, and its bytes.
    fn arrays(&mut self, call: &Call, lens: &[usize]) -> Result<Vec<(NodeId, Vec<u8>)>, Reason> {
        let mut at = 0;
        let mut out = Vec::new();
        for &n in lens {
            let (tags, words) = (call.tags.get(at..at + n), call.words.get(at..at + n));
            let (tags, words) = tags.zip(words).ok_or(Reason::IntrinsicArgument)?;
            let data = Self::word_data(words)?;
            out.push((self.arg(&Self::word_sources(tags)?, &data)?, data));
            at += n;
        }
        Ok(out)
    }

    /// A returned `bytes` block made by a meaning, checked against what the body returned.
    fn made_block(
        &mut self,
        node: Node,
        bytes: Vec<u8>,
        got: &[u8],
    ) -> Result<Vec<ByteTag>, Reason> {
        if got != [&len_word(bytes.len())[..], &bytes].concat() {
            return Err(Reason::Mismatch);
        }
        let len = bytes.len();
        Ok(match len {
            0 => vec![ByteTag::CLEAR; 32],
            _ => Self::block(self.node(node, Val::Bytes(bytes)), len),
        })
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
                let p = self.point(&call.tags, &call.words)?;
                let bytes = g
                    .encode(self.point_val(p))
                    .ok_or(Reason::IntrinsicArgument)?;
                let e = self.made_bytes(
                    Node::Encode(Codec::Point, p, 0),
                    bytes.to_vec(),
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
                        let p = g.point(&rets[1..]).ok_or(Reason::Mismatch)?;
                        if g.encode(p).as_ref().map(|e| &e[..]) != Some(&data[..]) {
                            return Err(Reason::Mismatch);
                        }
                        let n = self.node(Node::Decode(Codec::Point, b), Val::Point(p));
                        (0..g.coords() as u8).map(|k| Tag::Coord(n, k)).collect()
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
                        let p = self.point(&call.tags, &call.words)?;
                        let e = g
                            .encode(self.point_val(p))
                            .ok_or(Reason::IntrinsicArgument)?;
                        (p, e.to_vec())
                    }
                    _ => {
                        let [(src, data)] = &Self::blocks(call, 1)?[..] else {
                            unreachable!("one block")
                        };
                        (self.whole(src, data)?, data.to_vec())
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
                let a = self.point(&call.tags[..c], &call.words[..c])?;
                let b = self.point(&call.tags[c..], &call.words[c..])?;
                let enc = |me: &Self, n| g.encode(me.point_val(n));
                let eq = enc(self, a).ok_or(Reason::IntrinsicArgument)?
                    == enc(self, b).ok_or(Reason::IntrinsicArgument)?;
                if rets != [U256::from_u64(eq.into())] {
                    return Err(Reason::Mismatch);
                }
                (
                    vec![Tag::Whole(self.node(Node::Eq(a, b), Val::Bool(eq)))],
                    Vec::new(),
                )
            }
            Rule::Sha256 | Rule::Hmac => {
                let blocks = Self::blocks(call, if rule == Rule::Hmac { 2 } else { 1 })?;
                let mut args = Vec::new();
                for (src, data) in &blocks {
                    args.push(self.arg(src, data)?);
                }
                let (f, d) = match &blocks[..] {
                    [(_, m)] => (Fun::Sha256, crate::meaning::sha256(m)),
                    [(_, k), (_, m)] => (Fun::Hmac, primitive::hmac_sha256(k, m)),
                    _ => unreachable!("one or two blocks"),
                };
                let n = self.made_bytes(Node::App(f, args), d.to_vec(), &as_bytes(rets)?)?;
                (Self::byte_words(n, 32), Vec::new())
            }
            Rule::Expand => {
                let blocks = Self::blocks(call, 2)?;
                let [(psrc, prk), (isrc, info)] = &blocks[..] else {
                    unreachable!("two blocks")
                };
                let l = match call.tags[..] {
                    [Tag::Clear] => call.words[0].as_u64().ok_or(Reason::IntrinsicArgument)?,
                    _ => return Err(Reason::IntrinsicArgument),
                };
                let okm = primitive::hkdf_expand(prk, info, l as usize).ok_or(Reason::Mismatch)?;
                let args = vec![self.arg(psrc, prk)?, self.arg(isrc, info)?];
                let node = Node::App(Fun::Expand(l as u32), args);
                (Vec::new(), self.made_block(node, okm, returned)?)
            }
            Rule::Seal | Rule::Open => {
                let arrays = self.arrays(call, &[32, 12])?;
                let [(k, key), (n, nonce)] = &arrays[..] else {
                    unreachable!("two arrays")
                };
                let blocks = Self::blocks(call, 2)?;
                let [(asrc, ad), (msrc, m)] = &blocks[..] else {
                    unreachable!("two blocks")
                };
                let key: &[u8; 32] = key[..].try_into().expect("32");
                let nonce: &[u8; 12] = nonce[..].try_into().expect("12");
                let args = vec![*k, *n, self.arg(asrc, ad)?, self.arg(msrc, m)?];
                if rule == Rule::Seal {
                    let c = primitive::aead_enc(key, nonce, ad, m);
                    return Ok((
                        Vec::new(),
                        self.made_block(Node::App(Fun::Seal, args), c, returned)?,
                    ));
                }
                let opened = primitive::aead_dec(key, nonce, ad, m);
                // Whether `c` opens decides the path, so the lift holds only where it does.
                let ok = self.node(
                    Node::App(Fun::Opens, args.clone()),
                    Val::Bool(opened.is_some()),
                );
                self.guards.push((ok, opened.is_some()));
                let plain = opened.unwrap_or_default();
                let sealed = match &self.nodes[args[3] as usize].0 {
                    Node::App(Fun::Seal, a) if a[..3] == args[..3] => Some(a[3]),
                    _ => None,
                };
                match sealed {
                    // `dec(k, n, ad, enc(k, n, ad, m)) = m`.
                    Some(m) if !plain.is_empty() => {
                        if returned != [&len_word(plain.len())[..], &plain].concat() {
                            return Err(Reason::Mismatch);
                        }
                        (Vec::new(), Self::block(m, plain.len()))
                    }
                    _ => (
                        Vec::new(),
                        self.made_block(Node::App(Fun::Open, args), plain, returned)?,
                    ),
                }
            }
        })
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
}
