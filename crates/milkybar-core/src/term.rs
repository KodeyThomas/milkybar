//! Concrete values and the operations both engines share: the reference meanings of hashing,
//! group arithmetic and declared generators.

use curve25519_dalek::ristretto::RistrettoPoint;
use sha2::{Digest, Sha256, Sha512};

use std::borrow::Cow;

use crate::ast::{BinaryOp, GroupDecl, bytes_type};
use crate::group::{Domain, Elem, Fq, Profile};
use crate::span::{Diagnostic, Span};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Scalar(Fq),
    Point(Elem),
    Bytes(Vec<u8>),
    Bool(bool),
    /// A `Counter`: 8 bytes big-endian on the wire and as a hash item.
    Counter(u64),
    Str(String),
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Scalar(_) => "Scalar",
            Value::Point(_) => "Point",
            Value::Bytes(_) => "Bytes",
            Value::Bool(_) => "Bool",
            Value::Counter(_) => "Counter",
            Value::Str(_) => "String",
        }
    }

    /// The value's type as the protocol spells it: `Bytes<N>` by its length, `Bytes` for 32.
    pub fn ty(&self) -> Cow<'static, str> {
        match self {
            Value::Bytes(b) => bytes_type(b.len() as u64).into(),
            v => v.type_name().into(),
        }
    }

    pub fn display(&self) -> String {
        match self {
            Value::Scalar(s) => format!("Scalar({})", hex(&s.to_bytes())),
            Value::Point(p) => match p.encode() {
                Some(b) => format!("Point({})", hex(&b)),
                None => "Point(identity)".into(),
            },
            Value::Bytes(b) => format!("Bytes({})", hex(b)),
            Value::Bool(b) => b.to_string(),
            Value::Counter(c) => format!("Counter({c})"),
            Value::Str(s) => format!("{s:?}"),
        }
    }

    /// The value's encoding as a hash item, or `None` for a point the group's
    /// encoding cannot represent (the secp256k1 identity).
    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        Some(match self {
            Value::Scalar(s) => s.to_bytes().to_vec(),
            Value::Point(p) => p.encode()?,
            Value::Bytes(b) => b.clone(),
            Value::Bool(b) => vec![*b as u8],
            Value::Counter(c) => c.to_be_bytes().to_vec(),
            Value::Str(s) => s.as_bytes().to_vec(),
        })
    }

    /// What a receiver decodes from the value's wire encoding,
    /// `decode(encode(v))`: the value itself, or `None` when the group's
    /// encoding cannot represent it, or when it is a byte string of another
    /// length than `width`, the width of the `Bytes<N>` slot it is delivered on
    /// (`None` for a slot of another type, or for a check of a value at rest).
    /// The identity map for Ristretto255 values of the slot's width.
    pub fn transmit(&self, width: Option<usize>) -> Option<Value> {
        Some(match self {
            Value::Scalar(s) => Value::Scalar(Fq::from_canonical(s.group(), &s.to_bytes())?),
            Value::Point(p) => Value::Point(Elem::decode(p.group(), &p.encode()?)?),
            Value::Bytes(b) if width.is_some_and(|n| n != b.len()) => return None,
            other => other.clone(),
        })
    }

    /// The length of a byte string, `None` for any other value.
    pub fn width(&self) -> Option<usize> {
        match self {
            Value::Bytes(b) => Some(b.len()),
            _ => None,
        }
    }

    pub(crate) fn type_tag(&self) -> u8 {
        match self {
            Value::Scalar(_) => 1,
            Value::Point(_) => 2,
            Value::Bytes(_) => 3,
            Value::Bool(_) => 4,
            Value::Str(_) => 5,
            Value::Counter(_) => 6,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `LE32(len(b)) || b`.
fn with_len(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u32).to_le_bytes());
    h.update(b);
}

/// The concrete point a declared generator denotes. The first declared group is
/// the group's standard generator, so a single-generator protocol is unchanged;
/// each further group is a distinct point derived from its declaration, which
/// makes `G != H` hold with overwhelming probability and leaves the discrete logs
/// unknown. Aliasing every generator to one basepoint would make `G - H` the
/// identity, silently changing what the protocol computes.
///
/// The legacy profile derives by hash-to-group under `milkybar/generator/v1`
/// (Ristretto255). Every other profile uses try-and-increment under
/// `milkybar/generator/v2` (decision D9): the first counter `c` for which
/// `02 || SHA-256("milkybar/generator/v2" || id(group) || LE64(index) ||
/// id(name) || LE32(c))` decodes, where `id(s)` is `LE32(len(s)) || s`.
pub fn generator(profile: Profile, index: usize, g: &GroupDecl) -> Elem {
    if index == 0 {
        return Elem::generator(profile.group);
    }
    if profile.domain() == Domain::V2 {
        return (0u32..)
            .find_map(|c| {
                let mut h = Sha256::new();
                h.update(b"milkybar/generator/v2");
                with_len(&mut h, profile.group.spec().name.as_bytes());
                h.update((index as u64).to_le_bytes());
                with_len(&mut h, g.generator.name.as_bytes());
                h.update(c.to_le_bytes());
                Elem::decode(profile.group, &[&[2u8][..], &h.finalize()].concat())
            })
            .expect("about half of all x decode");
    }
    let mut d = Sha512::new();
    d.update(b"milkybar/generator/v1");
    d.update((index as u64).to_le_bytes());
    d.update(g.curve.name.as_bytes());
    d.update([0u8]);
    d.update(g.generator.name.as_bytes());
    let digest = d.finalize();
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&digest);
    RistrettoPoint::from_uniform_bytes(&wide).into()
}

/// `hash`/`hash_scalar` in the profile's domain (decision D7):
/// `domain || counter || LE32(len(tag)) || tag || items`, each item
/// `type || LE32(len) || encoding`. The domain is `milkybar-v1` for the legacy
/// profile and `milkybar-v2 || id(group) || id(encoding) || id(hash)` for every
/// other, where `id(s)` is `LE32(len(s)) || s`. `hash` is counter 0;
/// `hash_scalar` reduces the first `wide_len` bytes of the digests with
/// counters 1, 2, … . `None` when an item has no encoding.
pub fn hash(profile: Profile, to_scalar: bool, tag: &str, payload: &[Value]) -> Option<Value> {
    let items = (payload.iter())
        .map(|v| Some((v.type_tag(), v.encode()?)))
        .collect::<Option<Vec<_>>>()?;
    let digest = |counter: u8| {
        let mut h = Sha256::new();
        match profile.domain() {
            Domain::V1 => h.update(b"milkybar-v1"),
            Domain::V2 => {
                h.update(b"milkybar-v2");
                with_len(&mut h, profile.group.spec().name.as_bytes());
                with_len(&mut h, profile.encoding.spec().name.as_bytes());
                with_len(&mut h, profile.hash.spec().name.as_bytes());
            }
        }
        h.update([counter]);
        with_len(&mut h, tag.as_bytes());
        for (ty, enc) in &items {
            h.update([*ty]);
            with_len(&mut h, enc);
        }
        h.finalize()
    };
    if !to_scalar {
        return Some(Value::Bytes(digest(0).to_vec()));
    }
    let wide: Vec<u8> = (1..=2).flat_map(digest).collect();
    let g = profile.group;
    Some(Value::Scalar(Fq::from_wide(g, &wide[..g.spec().wide_len])))
}

/// `l op r`, or an error naming the operand types.
pub fn apply_binary(op: BinaryOp, l: Value, r: Value, span: Span) -> Result<Value, Diagnostic> {
    use Value::*;
    let v = match (op, l, r) {
        (BinaryOp::Add, Scalar(a), Scalar(b)) => Scalar(a + b),
        (BinaryOp::Sub, Scalar(a), Scalar(b)) => Scalar(a - b),
        (BinaryOp::Mul, Scalar(a), Scalar(b)) => Scalar(a * b),
        (BinaryOp::Add, Point(a), Point(b)) => Point(a + b),
        (BinaryOp::Sub, Point(a), Point(b)) => Point(a - b),
        (BinaryOp::Mul, Scalar(a), Point(b)) | (BinaryOp::Mul, Point(b), Scalar(a)) => Point(a * b),
        (BinaryOp::Concat, Bytes(a), Bytes(b)) => Bytes([a, b].concat()),
        (BinaryOp::Add, Counter(a), Counter(b)) => match a.checked_add(b) {
            Some(c) => Counter(c),
            None => {
                return Err(Diagnostic::error(
                    crate::codes::COUNTER_OP,
                    format!("`Counter` overflow: {a} + {b}"),
                    span,
                ));
            }
        },
        (BinaryOp::Lt, Counter(a), Counter(b)) => Bool(a < b),
        (BinaryOp::Le, Counter(a), Counter(b)) => Bool(a <= b),
        (BinaryOp::Gt, Counter(a), Counter(b)) => Bool(a > b),
        (BinaryOp::Ge, Counter(a), Counter(b)) => Bool(a >= b),
        (BinaryOp::Eq, a, b) if a.type_name() == b.type_name() => Bool(a == b),
        (BinaryOp::Neq, a, b) if a.type_name() == b.type_name() => Bool(a != b),
        (op, a, b) => {
            return Err(Diagnostic::error(
                crate::codes::RUNTIME,
                format!(
                    "cannot apply {op:?} to {} and {}",
                    a.type_name(),
                    b.type_name()
                ),
                span,
            ));
        }
    };
    Ok(v)
}
