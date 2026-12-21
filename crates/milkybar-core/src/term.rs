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
    Counter(u64),
    Str(String),
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Scalar(_) => "Scalar",
            Self::Point(_) => "Point",
            Self::Bytes(_) => "Bytes",
            Self::Bool(_) => "Bool",
            Self::Counter(_) => "Counter",
            Self::Str(_) => "String",
        }
    }

    pub fn ty(&self) -> Cow<'static, str> {
        match self {
            Self::Bytes(b) => bytes_type(b.len() as u64).into(),
            v => v.type_name().into(),
        }
    }

    pub fn display(&self) -> String {
        match self {
            Self::Scalar(s) => format!("Scalar({})", hex(&s.to_bytes())),
            Self::Point(p) => match p.encode() {
                Some(b) => format!("Point({})", hex(&b)),
                None => "Point(identity)".into(),
            },
            Self::Bytes(b) => format!("Bytes({})", hex(b)),
            Self::Bool(b) => b.to_string(),
            Self::Counter(c) => format!("Counter({c})"),
            Self::Str(s) => format!("{s:?}"),
        }
    }

    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        Some(match self {
            Self::Scalar(s) => s.to_bytes().to_vec(),
            Self::Point(p) => p.encode()?,
            Self::Bytes(b) => b.clone(),
            Self::Bool(b) => vec![*b as u8],
            Self::Counter(c) => c.to_be_bytes().to_vec(),
            Self::Str(s) => s.as_bytes().to_vec(),
        })
    }

    pub fn transmit(&self, width: Option<usize>) -> Option<Self> {
        Some(match self {
            Self::Scalar(s) => Self::Scalar(Fq::from_canonical(s.group(), &s.to_bytes())?),
            Self::Point(p) => Self::Point(Elem::decode(p.group(), &p.encode()?)?),
            Self::Bytes(b) if width.is_some_and(|n| n != b.len()) => return None,
            other => other.clone(),
        })
    }

    pub fn width(&self) -> Option<usize> {
        match self {
            Self::Bytes(b) => Some(b.len()),
            _ => None,
        }
    }

    pub(crate) fn type_tag(&self) -> u8 {
        match self {
            Self::Scalar(_) => 1,
            Self::Point(_) => 2,
            Self::Bytes(_) => 3,
            Self::Bool(_) => 4,
            Self::Str(_) => 5,
            Self::Counter(_) => 6,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn with_len(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u32).to_le_bytes());
    h.update(b);
}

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

pub fn hash(profile: Profile, to_scalar: bool, tag: &str, payload: &[Value]) -> Option<Value> {
    let items = (payload.iter())
        .map(|v| Some((v.type_tag(), v.encode()?)))
        .collect::<Option<Vec<_>>>()?;
    let digest = |counter: u8| {
        let mut h = Sha256::new();
        match profile.domain_ids() {
            None => h.update(b"milkybar-v1"),
            Some(ids) => {
                h.update(b"milkybar-v2");
                ids.iter().for_each(|id| with_len(&mut h, id.as_bytes()));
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
