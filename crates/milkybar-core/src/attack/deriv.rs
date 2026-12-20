use std::collections::BTreeMap;

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Dual, Env, Poly, Sym};
use super::eval::Ctx;
use super::sim::Wire;
use super::syntax::protocol_literals;
use crate::ast::Protocol;
use crate::group::{Field, Fq};
use crate::term::{Value, hash};

/// Where a term of a derivation comes from: a value that exists in any run of
/// the same protocol at the same point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ItemPath {
    /// The value `session`'s wire at global slot `slot` sent on the wire.
    Wire { slot: usize },
    /// A role-level `public` binding.
    Public { role: String, var: String },
    /// A `hash_scalar` the attacker computes from values it already holds;
    /// `atom` indexes the probe run's atom table. Replay cannot rebuild it, so
    /// a candidate that uses one is never confirmed: it fails closed to
    /// `UNKNOWN`, and the hash-recomputation oracle gets its turn.
    Hash { atom: usize },
}

#[derive(Clone, Debug)]
pub(super) enum DAtom<F: Field> {
    /// The constants 1 and G.
    One,
    Gen,
    /// A declared generator by name, for a constant point over several.
    Generator(String),
    /// The value of the message being rewritten, before the attacker touched it.
    Base,
    Item(ItemPath),
    /// Product of two seen values (scalar × scalar, or scalar × point).
    Mul(Box<DAtom<F>>, Box<DAtom<F>>),
    /// A literal scalar (used by the soundness forger for hash payloads).
    Const(F),
    /// `hash_scalar(tag, args...)` recomputed concretely when the delivery is
    /// resolved. Only the soundness forger builds this, so it never enters the
    /// agreement derivation search.
    HashScalar {
        tag: String,
        args: Vec<DAtom<F>>,
    },
    /// A concrete value delivered whole, as the only term of a derivation. The
    /// oracle search justifies it from the attacker's knowledge separately.
    Forced(Value),
}

impl<F: Field> DAtom<F> {
    fn name(&self, names: &[(ItemPath, String)], base: &str, gen_name: &str) -> String {
        match self {
            DAtom::One => "1".into(),
            DAtom::Gen => gen_name.to_string(),
            DAtom::Generator(g) => g.clone(),
            DAtom::Base => base.to_string(),
            DAtom::Item(p) => lookup_name(names, p),
            DAtom::Mul(a, b) => {
                let inner = format!(
                    "{}*{}",
                    a.name(names, base, gen_name),
                    b.name(names, base, gen_name)
                );
                if matches!(**a, DAtom::Mul(..)) || matches!(**b, DAtom::Mul(..)) {
                    format!("({inner})")
                } else {
                    inner
                }
            }
            DAtom::Const(s) => scalar_literal(s),
            DAtom::HashScalar { tag, .. } => format!("hash_scalar({tag}, ..)"),
            DAtom::Forced(v) => v.display(),
        }
    }
}

fn lookup_name(names: &[(ItemPath, String)], path: &ItemPath) -> String {
    names
        .iter()
        .find(|(p, _)| p == path)
        .map(|(_, n)| n.clone())
        .unwrap_or_else(|| "?".into())
}

#[derive(Clone, Debug)]
pub(super) struct DerivTerm<F: Field> {
    pub(super) atom: DAtom<F>,
    pub(super) coef: F,
}

#[derive(Clone, Debug)]
pub(super) struct Deriv<F: Field> {
    pub(super) point: bool,
    pub(super) terms: Vec<DerivTerm<F>>,
    /// The derivation rendered as `R' = R + 1*G`.
    pub(super) text: String,
}

impl<F: Field> Deriv<F> {
    pub(super) fn describe(&self) -> String {
        self.text.clone()
    }

    /// A constant delivery, built from literals and generators alone.
    pub(super) fn is_constant(&self) -> bool {
        self.terms.iter().all(|t| {
            matches!(
                t.atom,
                DAtom::One | DAtom::Gen | DAtom::Generator(_) | DAtom::Const(_)
            )
        })
    }
}

fn positive_small_int<F: Field>(s: &F) -> Option<u128> {
    let b = s.to_le_bytes();
    if b[16..].iter().any(|x| *x != 0) {
        return None;
    }
    let mut mag: u128 = 0;
    for i in (0..16).rev() {
        mag = (mag << 8) | u128::from(b[i]);
    }
    Some(mag)
}

/// The scalar as a signed integer when it is exactly one that fits in i128.
/// Field elements are residues; anything larger falls back to an exact decimal
/// rendering rather than being approximated.
pub(super) fn scalar_small_int<F: Field>(s: &F) -> Option<i128> {
    if *s == F::ZERO {
        return Some(0);
    }
    if let Some(mag) = positive_small_int(s)
        && mag <= i128::MAX as u128
    {
        return Some(mag as i128);
    }
    let neg = -*s;
    if let Some(mag) = positive_small_int(&neg)
        && mag <= i128::MAX as u128
    {
        return Some(-(mag as i128));
    }
    None
}

/// Write a coefficient as an exact rational `p/q` when it is one with a
/// denominator up to 1024; otherwise the caller renders the exact decimal
/// field element. Never lossy.
pub(super) fn ratio_coef<F: Field>(c: &F) -> Option<(i128, i128)> {
    if *c == F::ZERO {
        return Some((0, 1));
    }
    for q in 1..=1024u64 {
        if let Some(p) = scalar_small_int(&(*c * F::from(q)))
            && p != 0
        {
            return Some((p, q as i128));
        }
    }
    None
}

/// Canonical decimal integer of a scalar (its residue in 0..p), exact for any
/// size. Used when no small rational representation exists, so a receipt never
/// loses a coefficient.
fn scalar_decimal<F: Field>(c: &F) -> String {
    let mut bytes = c.to_le_bytes();
    let mut digits: Vec<u8> = Vec::new();
    loop {
        if bytes.iter().all(|b| *b == 0) {
            break;
        }
        let mut rem: u16 = 0;
        for b in bytes.iter_mut().rev() {
            let cur = (rem << 8) | u16::from(*b);
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_else(|_| "0".into())
}

/// Exact scalar literal, used when no small rational representation exists.
fn scalar_literal<F: Field>(c: &F) -> String {
    match ratio_coef(c) {
        Some((p, 1)) => p.to_string(),
        Some((p, q)) => format!("{p}/{q}"),
        None => scalar_decimal(c),
    }
}

/// `R' = R + 1*G`, `s' = s + 1`, ... — the attacker's receipt. Every
/// coefficient is exact: small rationals print as `p/q`, everything else as
/// the exact decimal field element.
pub(super) fn render_deriv<F: Field>(
    var: &str,
    terms: &[DerivTerm<F>],
    names: &[(ItemPath, String)],
    gen_name: &str,
) -> String {
    let mut out = String::new();
    for (i, t) in terms.iter().enumerate() {
        let base = t.atom.name(names, var, gen_name);
        let (sign, body) = match ratio_coef(&t.coef) {
            Some((p, q)) => {
                let a = p.unsigned_abs();
                let body = if p == 0 {
                    "0".to_string()
                } else {
                    match &t.atom {
                        DAtom::One if q == 1 => a.to_string(),
                        DAtom::One => format!("{a}/{q}"),
                        _ if a == 1 && q == 1 => base.clone(),
                        _ if a == 1 => format!("{base}/{q}"),
                        _ if q == 1 => format!("{a}*{base}"),
                        _ => format!("{a}*{base}/{q}"),
                    }
                };
                (if p < 0 { "-" } else { "+" }, body)
            }
            None => {
                let lit = scalar_literal(&t.coef);
                let body = match &t.atom {
                    DAtom::One => lit,
                    _ => format!("{lit}*{base}"),
                };
                ("+", body)
            }
        };
        if i == 0 {
            if sign == "-" {
                out.push('-');
            }
            out.push_str(&body);
        } else {
            out.push_str(if sign == "-" { " - " } else { " + " });
            out.push_str(&body);
        }
    }
    format!("{var}' = {out}")
}

fn resolve_path<F: Field>(
    path: &ItemPath,
    wires: &[Wire<F>],
    longterm: &BTreeMap<String, Env<F>>,
) -> Option<Dual<F>> {
    match path {
        ItemPath::Wire { slot } => wires
            .iter()
            .find(|w| w.slot_index == *slot)
            .map(|w| w.sent.clone()),
        ItemPath::Public { role, var } => longterm.get(role).and_then(|e| e.get(var)).cloned(),
        ItemPath::Hash { .. } => None,
    }
}

fn scale_dual<F: Field>(d: &Dual<F>, coef: &F) -> Option<Dual<F>> {
    match (&d.sym, &d.val) {
        (Sym::Scalar(p), Value::Scalar(s)) => Some(Dual {
            sym: Sym::Scalar(p.scale(coef)),
            val: Value::Scalar(Into::<Fq>::into(*coef) * *s),
        }),
        (Sym::Point(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(p.scale(coef)),
            val: Value::Point(Into::<Fq>::into(*coef) * *q),
        }),
        _ => None,
    }
}

fn add_duals<F: Field>(a: &Dual<F>, b: &Dual<F>) -> Option<Dual<F>> {
    match (&a.sym, &b.sym, &a.val, &b.val) {
        (Sym::Scalar(x), Sym::Scalar(y), Value::Scalar(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Scalar(x.add(y)),
            val: Value::Scalar(*p + *q),
        }),
        (Sym::Point(x), Sym::Point(y), Value::Point(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(x.add(y)),
            val: Value::Point(*p + *q),
        }),
        _ => None,
    }
}

fn mul_duals<F: Field>(a: &Dual<F>, b: &Dual<F>) -> Option<Dual<F>> {
    match (&a.sym, &b.sym, &a.val, &b.val) {
        (Sym::Scalar(x), Sym::Scalar(y), Value::Scalar(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Scalar(x.mul(y)),
            val: Value::Scalar(*p * *q),
        }),
        (Sym::Scalar(x), Sym::Point(y), Value::Scalar(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(x.mul(y)),
            val: Value::Point(*p * *q),
        }),
        (Sym::Point(x), Sym::Scalar(y), Value::Point(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Point(x.mul(y)),
            val: Value::Point(*q * *p),
        }),
        _ => None,
    }
}

fn atom_dual<R: RngCore + CryptoRng, F: Field>(
    atom: &DAtom<F>,
    base: &Dual<F>,
    cur_slot: usize,
    wires: &[Wire<F>],
    longterm: &BTreeMap<String, Env<F>>,
    ctx: &Ctx<'_, R, F>,
) -> Option<Dual<F>> {
    let gen0 = ctx.gen0;
    match atom {
        DAtom::One => Some(Dual {
            sym: Sym::Scalar(Poly::constant(F::ONE)),
            val: Value::Scalar(F::ONE.into()),
        }),
        DAtom::Gen => Some(Dual {
            sym: Sym::Point(match gen0 {
                Some(g) => Poly::atom(g),
                None => Poly::constant(F::ONE),
            }),
            val: Value::Point(F::generator().into()),
        }),
        DAtom::Generator(g) => {
            let id = *ctx.generators.get(g)?;
            Some(Dual {
                sym: Sym::Point(Poly::atom(id)),
                val: ctx.atoms[id].val.clone(),
            })
        }
        DAtom::Base => Some(base.clone()),
        DAtom::Item(ItemPath::Wire { slot }) if *slot == cur_slot => Some(base.clone()),
        DAtom::Item(p) => resolve_path(p, wires, longterm),
        DAtom::Mul(a, b) => {
            let x = atom_dual(a, base, cur_slot, wires, longterm, ctx)?;
            let y = atom_dual(b, base, cur_slot, wires, longterm, ctx)?;
            mul_duals(&x, &y)
        }
        DAtom::Const(s) => Some(Dual {
            sym: Sym::Scalar(Poly::constant(*s)),
            val: Value::Scalar((*s).into()),
        }),
        DAtom::HashScalar { tag, args } => {
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(atom_dual(a, base, cur_slot, wires, longterm, ctx)?.val);
            }
            match hash(ctx.profile, true, tag, &vals)? {
                Value::Scalar(s) => Some(Dual {
                    sym: Sym::Scalar(Poly::constant(F::from_fq(s))),
                    val: Value::Scalar(s),
                }),
                _ => None,
            }
        }
        DAtom::Forced(_) => None,
    }
}

/// Rebuild a derived delivery from the values a run has produced so far. A
/// failure here is a bug in the search, never a quiet fallback: the caller turns
/// it into an error.
pub(super) fn resolve_deriv<R: RngCore + CryptoRng, F: Field>(
    d: &Deriv<F>,
    base: &Dual<F>,
    cur_slot: usize,
    wires: &[Wire<F>],
    longterm: &BTreeMap<String, Env<F>>,
    ctx: &mut Ctx<'_, R, F>,
) -> Option<Dual<F>> {
    let acc = match d.terms.as_slice() {
        [
            DerivTerm {
                atom: DAtom::Forced(v),
                ..
            },
        ] => return Some(ctx.opaque(format!("forced#{cur_slot}"), v.clone())),
        // A whole copy needs no scaling, so it can carry Bytes as well.
        [DerivTerm { atom, coef }] if *coef == F::ONE => {
            atom_dual(atom, base, cur_slot, wires, longterm, ctx)?
        }
        terms => {
            let mut acc: Option<Dual<F>> = None;
            for t in terms {
                let scaled = scale_dual(
                    &atom_dual(&t.atom, base, cur_slot, wires, longterm, ctx)?,
                    &t.coef,
                )?;
                acc = Some(match acc {
                    None => scaled,
                    Some(a) => add_duals(&a, &scaled)?,
                });
            }
            acc?
        }
    };
    let typed = matches!(
        (&acc.sym, d.point),
        (Sym::Scalar(_) | Sym::Bytes(_) | Sym::Cat(_), false) | (Sym::Point(_), true)
    );
    typed.then_some(acc)
}

/// Constants tried as attacker deliveries for secrecy: small integers, a few
/// reciprocals, and integer literals the protocol mentions (up to a fixed cap).
pub(super) fn secrecy_constants<F: Field>(proto: &Protocol) -> Vec<F> {
    let mut out: Vec<F> = Vec::new();
    let mut push = |s: F| {
        if out.len() < 64 && !out.contains(&s) {
            out.push(s);
        }
    };
    for i in 0..=8u64 {
        push(F::from(i));
        if i > 0 {
            push(-F::from(i));
        }
    }
    for (p, q) in [(1u64, 2u64), (1, 3), (2, 3), (1, 4), (3, 4), (1, 5), (1, 8)] {
        let v = F::from(p) * F::from(q).invert();
        push(v);
        push(-v);
    }
    for n in protocol_literals(proto).into_iter().take(16) {
        push(F::from(n));
        push(-F::from(n));
    }
    out
}

pub(super) fn constant_deriv<F: Field>(var: &str, point: bool, c: F, gen_name: &str) -> Deriv<F> {
    let atom = if point { DAtom::Gen } else { DAtom::One };
    let terms = vec![DerivTerm { atom, coef: c }];
    let text = render_deriv(var, &terms, &[], gen_name);
    Deriv { point, terms, text }
}
