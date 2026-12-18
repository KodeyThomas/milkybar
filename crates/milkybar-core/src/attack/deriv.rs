//! Attacker derivations: rendering and concrete replay.

use std::collections::BTreeMap;

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;

use super::algebra::{Dual, Env, Poly, Sym};
use super::sim::Wire;
use super::syntax::protocol_literals;
use crate::ast::Protocol;
use crate::runtime::{Value, hash_values};

/// A value present in every run of the protocol at the same point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ItemPath {
    Wire { slot: usize },
    Public { role: String, var: String },
}

#[derive(Clone, Debug)]
pub(super) enum DAtom {
    One,
    Gen,
    /// The intercepted message itself.
    Base,
    Item(ItemPath),
    Mul(Box<DAtom>, Box<DAtom>),
    Const(Scalar),
    /// Recomputed concretely on resolution; built only by the soundness forger.
    HashScalar {
        tag: String,
        args: Vec<DAtom>,
    },
}

impl DAtom {
    fn name(&self, names: &[(ItemPath, String)], base: &str, gen_name: &str) -> String {
        match self {
            DAtom::One => "1".into(),
            DAtom::Gen => gen_name.to_string(),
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
pub(super) struct DerivTerm {
    pub(super) atom: DAtom,
    pub(super) coef: Scalar,
}

#[derive(Clone, Debug)]
pub(super) struct Deriv {
    pub(super) point: bool,
    pub(super) terms: Vec<DerivTerm>,
    pub(super) text: String,
}

impl Deriv {
    pub(super) fn describe(&self) -> String {
        self.text.clone()
    }
}

fn positive_small_int(s: &Scalar) -> Option<u128> {
    let b = s.as_bytes();
    if b[16..].iter().any(|x| *x != 0) {
        return None;
    }
    let mut mag: u128 = 0;
    for i in (0..16).rev() {
        mag = (mag << 8) | u128::from(b[i]);
    }
    Some(mag)
}

pub(super) fn scalar_small_int(s: &Scalar) -> Option<i128> {
    if *s == Scalar::ZERO {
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

/// Exact `p/q` with `q <= 1024`, if one exists.
pub(super) fn ratio_coef(c: &Scalar) -> Option<(i128, i128)> {
    if *c == Scalar::ZERO {
        return Some((0, 1));
    }
    for q in 1..=1024u64 {
        if let Some(p) = scalar_small_int(&(*c * Scalar::from(q)))
            && p != 0
        {
            return Some((p, q as i128));
        }
    }
    None
}

/// The scalar's residue in decimal.
fn scalar_decimal(c: &Scalar) -> String {
    let mut bytes = *c.as_bytes();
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

fn scalar_literal(c: &Scalar) -> String {
    match ratio_coef(c) {
        Some((p, 1)) => p.to_string(),
        Some((p, q)) => format!("{p}/{q}"),
        None => scalar_decimal(c),
    }
}

/// Render `var' = ...` with exact coefficients.
pub(super) fn render_deriv(
    var: &str,
    terms: &[DerivTerm],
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

fn resolve_path(path: &ItemPath, wires: &[Wire], longterm: &BTreeMap<String, Env>) -> Option<Dual> {
    match path {
        ItemPath::Wire { slot } => wires
            .iter()
            .find(|w| w.slot_index == *slot)
            .map(|w| w.sent.clone()),
        ItemPath::Public { role, var } => longterm.get(role).and_then(|e| e.get(var)).cloned(),
    }
}

fn scale_dual(d: &Dual, coef: &Scalar) -> Option<Dual> {
    match (&d.sym, &d.val) {
        (Sym::Scalar(p), Value::Scalar(s)) => Some(Dual {
            sym: Sym::Scalar(p.scale(coef)),
            val: Value::Scalar(coef * s),
        }),
        (Sym::Point(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(p.scale(coef)),
            val: Value::Point(coef * q),
        }),
        _ => None,
    }
}

fn add_duals(a: &Dual, b: &Dual) -> Option<Dual> {
    match (&a.sym, &b.sym, &a.val, &b.val) {
        (Sym::Scalar(x), Sym::Scalar(y), Value::Scalar(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Scalar(x.add(y)),
            val: Value::Scalar(p + q),
        }),
        (Sym::Point(x), Sym::Point(y), Value::Point(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(x.add(y)),
            val: Value::Point(p + q),
        }),
        _ => None,
    }
}

fn mul_duals(a: &Dual, b: &Dual) -> Option<Dual> {
    match (&a.sym, &b.sym, &a.val, &b.val) {
        (Sym::Scalar(x), Sym::Scalar(y), Value::Scalar(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Scalar(x.mul(y)),
            val: Value::Scalar(p * q),
        }),
        (Sym::Scalar(x), Sym::Point(y), Value::Scalar(p), Value::Point(q)) => Some(Dual {
            sym: Sym::Point(x.mul(y)),
            val: Value::Point(*p * q),
        }),
        (Sym::Point(x), Sym::Scalar(y), Value::Point(p), Value::Scalar(q)) => Some(Dual {
            sym: Sym::Point(x.mul(y)),
            val: Value::Point(*q * p),
        }),
        _ => None,
    }
}

fn atom_dual(
    atom: &DAtom,
    base: &Dual,
    cur_slot: usize,
    wires: &[Wire],
    longterm: &BTreeMap<String, Env>,
    gen0: Option<usize>,
) -> Option<Dual> {
    match atom {
        DAtom::One => Some(Dual {
            sym: Sym::Scalar(Poly::constant(Scalar::ONE)),
            val: Value::Scalar(Scalar::ONE),
        }),
        DAtom::Gen => Some(Dual {
            sym: Sym::Point(match gen0 {
                Some(g) => Poly::atom(g),
                None => Poly::constant(Scalar::ONE),
            }),
            val: Value::Point(RISTRETTO_BASEPOINT_POINT),
        }),
        DAtom::Base => Some(base.clone()),
        DAtom::Item(ItemPath::Wire { slot }) if *slot == cur_slot => Some(base.clone()),
        DAtom::Item(p) => resolve_path(p, wires, longterm),
        DAtom::Mul(a, b) => {
            let x = atom_dual(a, base, cur_slot, wires, longterm, gen0)?;
            let y = atom_dual(b, base, cur_slot, wires, longterm, gen0)?;
            mul_duals(&x, &y)
        }
        DAtom::Const(s) => Some(Dual {
            sym: Sym::Scalar(Poly::constant(*s)),
            val: Value::Scalar(*s),
        }),
        DAtom::HashScalar { tag, args } => {
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(atom_dual(a, base, cur_slot, wires, longterm, gen0)?.val);
            }
            match hash_values(true, tag, &vals) {
                Value::Scalar(s) => Some(Dual {
                    sym: Sym::Scalar(Poly::constant(s)),
                    val: Value::Scalar(s),
                }),
                _ => None,
            }
        }
    }
}

/// Rebuild a derived delivery from the run so far; `None` is a search bug, never an honest fallback.
pub(super) fn resolve_deriv(
    d: &Deriv,
    base: &Dual,
    cur_slot: usize,
    wires: &[Wire],
    longterm: &BTreeMap<String, Env>,
    gen0: Option<usize>,
) -> Option<Dual> {
    let mut acc: Option<Dual> = None;
    for t in &d.terms {
        let scaled = scale_dual(
            &atom_dual(&t.atom, base, cur_slot, wires, longterm, gen0)?,
            &t.coef,
        )?;
        acc = Some(match acc {
            None => scaled,
            Some(a) => add_duals(&a, &scaled)?,
        });
    }
    let acc = acc?;
    let typed = matches!(
        (&acc.sym, d.point),
        (Sym::Scalar(_), false) | (Sym::Point(_), true)
    );
    typed.then_some(acc)
}

/// Secrecy probe constants: small integers, unit fractions and up to 16 protocol literals.
pub(super) fn secrecy_constants(proto: &Protocol) -> Vec<Scalar> {
    let mut out: Vec<Scalar> = Vec::new();
    let mut push = |s: Scalar| {
        if out.len() < 64 && !out.contains(&s) {
            out.push(s);
        }
    };
    for i in 0..=8u64 {
        push(Scalar::from(i));
        if i > 0 {
            push(-Scalar::from(i));
        }
    }
    for (p, q) in [(1u64, 2u64), (1, 3), (2, 3), (1, 4), (3, 4), (1, 5), (1, 8)] {
        let v = Scalar::from(p) * Scalar::from(q).invert();
        push(v);
        push(-v);
    }
    for n in protocol_literals(proto).into_iter().take(16) {
        push(Scalar::from(n));
        push(-Scalar::from(n));
    }
    out
}

pub(super) fn constant_deriv(var: &str, point: bool, c: Scalar, gen_name: &str) -> Deriv {
    let atom = if point { DAtom::Gen } else { DAtom::One };
    let terms = vec![DerivTerm { atom, coef: c }];
    let text = render_deriv(var, &terms, &[], gen_name);
    Deriv { point, terms, text }
}
