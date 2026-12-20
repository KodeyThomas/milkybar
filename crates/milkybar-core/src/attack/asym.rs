//! The signature and KEM theories (WS15 M15.9, the theory half of WS20 20.a)
//! over the declarations `sig S = ed25519;` and `kem Q = ml_kem_768;`, and the
//! probabilistic-equation rule (attack README §6).
//!
//! **Terms.** Every operation is an interned atom of its declaration, as in
//! `symmetric.rs`. `S.pk(sk)` and `Q.pk(sk)` are one-way free functions.
//! `S.sign(sk, items..)` is a constructor: the attacker computes it from `sk`
//! and the items, and learns the items from it (`msg(sign(sk, m)) = m`, the
//! attacker-favourable choice of WS15 §2.2's optional rule). `S.verify(pk(sk),
//! items.., sign(sk, items..)) = true` and nothing else verifies.
//! `Q.encaps(pk, r)` and `Q.key(pk, r)` are free functions of the public key
//! and the coins, and `Q.decaps(sk, c)` rewrites by
//! `decaps(sk, encaps(pk(sk), r)) = key(pk(sk), r)` (the key binds the public
//! key, part a §3.3 item 1), or by implicit rejection to the free function
//! `rej(sk, c)`. The attacker decapsulates a known `encaps(pk(sk), r)` once it
//! derives `sk`.
//!
//! **The attacker's own keys and ciphertexts.** The per-slot menu's chosen
//! value for a wire carrying a public key is `pk(sk')` for a fresh `sk'` the
//! attacker holds, and for a wire carrying a KEM ciphertext an encapsulation
//! under the attacker's coins to whichever key decapsulates it, so the
//! substitution of a key or a ciphertext is explored rather than assumed away.
//!
//! **Completeness.** Outside this fragment a secrecy goal stays UNKNOWN:
//!
//! * every `Q.encaps` takes coins drawn by `random(Q.Coins)` in its own block,
//!   used by no other encapsulation (`symmetric::static_gap`);
//! * when a step (not a `verify` block) checks `S.verify`, the declaration has
//!   one `S.sign` call site and signs no delivered value: the menu replays a
//!   signature with its own session's items only, so a second signing site or
//!   a signing oracle could feed a verify the search never tries;
//! * a step verifies under an honest `S.pk(sk)` whose `sk` the attacker does
//!   not derive (`symmetric::run_gap`): the menu builds no signature;
//! * a decapsulated value is a ciphertext of its declaration or the attacker's.
//!
//! **Strength and probability.** `ed25519` (canonical `s`) and `bip340` are
//! strongly unforgeable; `ecdsa_secp256k1` accepts `(r, n - s)`, so its theory
//! is best-effort and no goal of a protocol declaring it reaches HOLDS (WS15
//! decision 6). ML-KEM's decapsulation equation is probabilistic: a goal whose
//! value depends on an ML-KEM decapsulation is UNKNOWN (§6, decision 10).

use std::collections::BTreeSet;

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Atom, Dual, Env, Ev, Sym};
use super::eval::Ctx;
use super::symmetric::{Use, calls, delivered, enc_args, frame, owned_exprs, prf};
use super::syntax::{bindings_with_owner, expr_refs};
use crate::ast::{Expr, GoalKind, LocalStmt, PrimDecl, PrimKind, Protocol, StepItem};
use crate::group::Field;
use crate::term::Value;

/// How `explain` names a value read out of a signature, by the theory's `msg` rule.
pub(super) const SIGNED_MESSAGE: &str = "read from the signed message of";

/// The interned atom tag of operation `op` of declaration `decl`. It starts
/// with a byte no source string contains, as `symmetric.rs`'s tags do.
fn tag(decl: &str, op: &str) -> String {
    format!("\0{decl}.{op}")
}

/// The declaration, operation and arguments of an interned atom.
fn op_of<F: Field>(a: &Atom<F>) -> Option<(&str, &str, &[Sym<F>])> {
    let (false, t, deps) = a.key.as_ref()? else {
        return None;
    };
    let (d, op) = t.strip_prefix('\0')?.split_once('.')?;
    Some((d, op, deps))
}

/// Whether the protocol declares a signature or a KEM.
pub(super) fn declared(proto: &Protocol) -> bool {
    proto
        .prims
        .iter()
        .any(|d| matches!(d.kind, PrimKind::Sig | PrimKind::Kem))
}

/// The secret key `sk` of a public key `pk` that is the atom `decl.pk(sk)`.
pub(super) fn secret_of<'a, F: Field>(
    atoms: &'a [Atom<F>],
    decl: &str,
    pk: &Sym<F>,
) -> Option<&'a Sym<F>> {
    let Sym::Bytes(id) = pk else { return None };
    match op_of(&atoms[*id])? {
        (d, "pk", [sk]) if d == decl => Some(sk),
        _ => None,
    }
}

/// A destructor rule applicable to a known constructor atom: what it needs
/// derivable, what it yields (with concrete values where it has them), and
/// how `explain` names it.
pub(super) struct Opening<F: Field> {
    pub(super) needs: Vec<Sym<F>>,
    pub(super) yields: Vec<(Sym<F>, Option<Value>)>,
    /// The prefix of a knowledge row's name.
    pub(super) row: &'static str,
    pub(super) how: (&'static str, &'static str),
}

/// The destructor rule of `a`: AEAD decryption, a signature's message, or
/// decapsulation under a derivable secret key.
pub(super) fn opening<F: Field>(atoms: &[Atom<F>], a: &Atom<F>) -> Option<Opening<F>> {
    if let Some([k, n, ad, m]) = enc_args(&a.key) {
        return Some(Opening {
            needs: vec![k.clone(), n.clone(), ad.clone()],
            yields: vec![(m.clone(), a.plain.first().cloned())],
            row: "dec",
            how: (
                "decrypted from",
                ", whose key, nonce and associated data are derivable",
            ),
        });
    }
    match op_of(a)? {
        (_, "sign", [_, items @ ..]) => Some(Opening {
            needs: Vec::new(),
            yields: items
                .iter()
                .enumerate()
                .map(|(i, m)| (m.clone(), a.plain.get(i).cloned()))
                .collect(),
            row: "msg",
            how: (SIGNED_MESSAGE, ""),
        }),
        (d, "encaps", [pk, r]) => {
            let sk = secret_of(atoms, d, pk)?;
            let key = Some((false, tag(d, "key"), vec![pk.clone(), r.clone()]));
            let k = atoms.iter().position(|x| x.key == key)?;
            Some(Opening {
                needs: vec![sk.clone()],
                yields: vec![(Sym::Bytes(k), None)],
                row: "decaps",
                how: ("decapsulated from", " with a derivable secret key"),
            })
        }
        _ => None,
    }
}

/// The menu's chosen value for a wire whose honest value is a public key or a
/// KEM ciphertext: the attacker's own key pair, or its own encapsulation.
pub(super) fn chosen<R: RngCore + CryptoRng, F: Field>(
    ctx: &mut Ctx<'_, R, F>,
    honest: &Dual<F>,
    label: &str,
) -> Option<Dual<F>> {
    let Sym::Bytes(id) = &honest.sym else {
        return None;
    };
    let (d, op, _) = op_of(&ctx.atoms[*id])?;
    let d = d.to_string();
    let mut b = vec![0u8; 32];
    ctx.rng.fill_bytes(&mut b);
    match op {
        "pk" => {
            let sk = ctx.fresh_bytes(format!("{label}.sk"), true, b);
            let one = std::slice::from_ref(&sk.val);
            let val = match real(ctx, &d, "pk", one) {
                Some(v) => v.ok()?,
                None => ideal(ctx, &d, "pk", one).ok()?,
            };
            ctx.sym.keys.push((d.clone(), val.clone(), sk.val));
            Some(ctx.intern_op(&d, "pk", vec![sk.sym], val))
        }
        "encaps" => {
            // With the concrete KEM the ciphertext is the encapsulation under the attacker's
            // coins `b` (DHKEM's is X25519(b, 9), whatever the key), which `key` maps back to.
            let c = match real(
                ctx,
                &d,
                "encaps",
                &[Value::Bytes(b.clone()), Value::Bytes(b.clone())],
            ) {
                Some(c) => {
                    let Value::Bytes(c) = c.ok()? else {
                        return None;
                    };
                    ctx.sym
                        .wild_coins
                        .push((Value::Bytes(c.clone()), Value::Bytes(b)));
                    ctx.fresh_bytes(label.to_string(), true, c)
                }
                None => ctx.fresh_bytes(label.to_string(), true, b),
            };
            if let Sym::Bytes(c) = c.sym {
                ctx.sym.wild.insert(c);
            }
            Some(c)
        }
        _ => None,
    }
}

/// `decl.op` through the concrete scheme, when the caller passed the schemes
/// and the VM runs every declared one (`ASYM_SCHEMES`): `pk(sk)`, `sign(sk, items..)` and
/// `verify(pk, items.., sig)` with the items framed as `hash` frames them, and
/// a KEM's `encaps(pk, r)`, `key(pk, r)` and `decaps(sk, c)`, so the values
/// are the bytes the generated code computes. `None` without them. A value of
/// another length than the scheme's arrives on no wire slot, and a `key` or
/// `decaps` the scheme refuses (an all-zero DHKEM secret) aborts the role as
/// the generated code does: the run stops there. `key` on an attacker's own
/// ciphertext takes the coins it was made with.
fn real<R: RngCore + CryptoRng, F: Field>(
    ctx: &Ctx<'_, R, F>,
    decl: &str,
    op: &str,
    vals: &[Value],
) -> Option<Result<Value, Ev>> {
    let schemes = ctx.sym.schemes.as_ref()?;
    let scheme = ctx.sym.scheme_of.get(decl)?;
    // Only when every declared scheme runs on the VM: otherwise no attack can replay, and the
    // ideal stand-ins are as good and far cheaper.
    let asym = |n: &String| matches!(ctx.sym.prims.get(n), Some(PrimKind::Sig | PrimKind::Kem));
    if !(ctx.sym.scheme_of.iter())
        .filter(|(n, _)| asym(n))
        .all(|(_, s)| super::ASYM_SCHEMES.contains(&s.as_str()))
    {
        return None;
    }
    let bytes = |v: &Value, n: usize| match v {
        Value::Bytes(b) if b.len() == n => Ok(b.clone()),
        _ => Err(Ev::Unbound),
    };
    let args = (|| {
        Ok(match op {
            "pk" => vec![bytes(&vals[0], 32)?],
            "sign" => vec![bytes(&vals[0], 32)?, frame(&vals[1..]).ok_or(Ev::Unbound)?],
            "encaps" | "decaps" => vec![bytes(&vals[0], 32)?, bytes(&vals[1], 32)?],
            "key" => {
                let coins = (ctx.sym.wild_coins.iter())
                    .find(|(c, _)| *c == vals[1])
                    .map_or(&vals[1], |(_, r)| r);
                vec![bytes(&vals[0], 32)?, bytes(coins, 32)?]
            }
            _ => {
                let (t, items) = vals[1..].split_last().expect("arity checked");
                let msg = frame(items).ok_or(Ev::Unbound)?;
                vec![bytes(&vals[0], 32)?, msg, bytes(t, 64)?]
            }
        })
    })();
    let args: Vec<Vec<u8>> = match args {
        Ok(a) => a,
        Err(e) => return Some(Err(e)),
    };
    let refs: Vec<&[u8]> = args.iter().map(Vec::as_slice).collect();
    let out = schemes
        .asym(scheme, op, &refs)
        .ok_or_else(|| Ev::fatal(format!("`{decl}.{op}` ({scheme}) failed")));
    Some(out.and_then(|b| match op {
        "verify" => Ok(Value::Bool(b == [1])),
        "key" | "decaps" if b.is_empty() => Err(Ev::Unbound),
        _ => Ok(Value::Bytes(b)),
    }))
}

/// The ideal stand-in of `decl.op` over concrete values: a keyed random
/// oracle over the protocol's hash, never the scheme's bytes (part a §3.4).
fn ideal<R: RngCore + CryptoRng, F: Field>(
    ctx: &Ctx<'_, R, F>,
    decl: &str,
    op: &str,
    vals: &[Value],
) -> Result<Value, Ev> {
    prf(ctx.profile, &format!("\0ideal:{decl}.{op}"), vals)
        .map(Value::Bytes)
        .ok_or(Ev::Unbound)
}

impl<R: RngCore + CryptoRng, F: Field> Ctx<'_, R, F> {
    fn intern_op(&mut self, decl: &str, op: &str, syms: Vec<Sym<F>>, val: Value) -> Dual<F> {
        let id = self.intern(false, &tag(decl, op), syms, val.clone());
        self.atoms[id].label = format!("{decl}.{op}(..)");
        Dual {
            sym: Sym::Bytes(id),
            val,
        }
    }

    /// Which rule `decaps(sk, c)` takes: `Some(r)` for the correctness
    /// equation (the coins, or the attacker's ciphertext itself), `None` for
    /// implicit rejection.
    fn decaps_rule(&mut self, decl: &str, pk: &Sym<F>, c: &Sym<F>) -> Result<Option<Sym<F>>, Ev> {
        let Sym::Bytes(id) = c else {
            return Err(Ev::Unbound);
        };
        if self.markers.contains(id) || self.marker_deps.contains(id) {
            return Err(Ev::fatal(
                "the derivation search does not decapsulate a delivered ciphertext it solves for",
            ));
        }
        if self.sym.wild.contains(id) {
            return Ok(Some(c.clone()));
        }
        let atom = &self.atoms[*id];
        Ok(match op_of(atom) {
            Some((d, "encaps", [p, r])) if d == decl => (p == pk).then(|| r.clone()),
            _ if atom.attacker => None,
            _ => {
                self.sym.uses.push(Use::Unmodelled(
                    "an honest role decapsulates a value that is no ciphertext of its KEM, and the search builds no encapsulation in its place",
                ));
                None
            }
        })
    }

    /// `NAME.op(args)` for a `sig` or `kem` declaration, on concrete and
    /// symbolic values together.
    pub(super) fn call_asym(
        &mut self,
        env: &Env<F>,
        decl: &str,
        op: &str,
        args: &[Expr],
    ) -> Result<Dual<F>, Ev> {
        let arity_ok = match op {
            "pk" => args.len() == 1,
            "sign" => args.len() >= 2,
            "verify" => args.len() >= 3,
            _ => args.len() == 2,
        };
        if !arity_ok {
            return Err(Ev::fatal(format!(
                "`{decl}.{op}` has the wrong number of arguments"
            )));
        }
        self.sym.expect = None;
        let mut duals = Vec::new();
        for a in args {
            duals.push(self.eval(env, a)?);
        }
        let vals: Vec<Value> = duals.iter().map(|d| d.val.clone()).collect();
        let syms: Vec<Sym<F>> = duals.into_iter().map(|d| d.sym).collect();
        match op {
            "pk" => {
                let val = match real(self, decl, "pk", &vals) {
                    Some(v) => v?,
                    None => ideal(self, decl, "pk", &vals)?,
                };
                self.sym
                    .keys
                    .push((decl.to_string(), val.clone(), vals[0].clone()));
                Ok(self.intern_op(decl, "pk", syms, val))
            }
            "sign" => {
                let val = match real(self, decl, "sign", &vals) {
                    Some(v) => v?,
                    None => ideal(self, decl, "sign", &vals)?,
                };
                let d = self.intern_op(decl, "sign", syms, val);
                if let Sym::Bytes(id) = d.sym {
                    self.atoms[id].plain = vals[1..].to_vec();
                }
                Ok(d)
            }
            "verify" => {
                if !self.sym.in_verify {
                    self.sym
                        .uses
                        .push(Use::Verify(decl.to_string(), syms[0].clone()));
                }
                if let Some(v) = real(self, decl, "verify", &vals) {
                    return Ok(Dual {
                        sym: Sym::Bool,
                        val: v?,
                    });
                }
                let (t, items) = vals[1..].split_last().expect("arity checked");
                let sks: Vec<Value> = self
                    .sym
                    .keys
                    .iter()
                    .filter(|(d, pk, _)| d == decl && *pk == vals[0])
                    .map(|(_, _, sk)| sk.clone())
                    .collect();
                let mut ok = false;
                for sk in sks {
                    let signed: Vec<Value> = std::iter::once(sk).chain(items.to_vec()).collect();
                    ok |= ideal(self, decl, "sign", &signed)? == *t;
                }
                Ok(Dual {
                    sym: Sym::Bool,
                    val: Value::Bool(ok),
                })
            }
            "encaps" => {
                let val = match real(self, decl, "encaps", &vals) {
                    Some(v) => v?,
                    None => ideal(self, decl, "encaps", &vals)?,
                };
                self.sym.encaps.push((
                    decl.to_string(),
                    val.clone(),
                    vals[0].clone(),
                    vals[1].clone(),
                ));
                Ok(self.intern_op(decl, "encaps", syms, val))
            }
            "key" => {
                let val = match real(self, decl, "key", &vals) {
                    Some(v) => v?,
                    None => ideal(self, decl, "key", &vals)?,
                };
                Ok(self.intern_op(decl, "key", syms, val))
            }
            _ => {
                let (sk, c) = (&vals[0], &vals[1]);
                let pk_val = match real(self, decl, "pk", std::slice::from_ref(sk)) {
                    Some(v) => v?,
                    None => ideal(self, decl, "pk", std::slice::from_ref(sk))?,
                };
                let pk = self.intern_op(decl, "pk", vec![syms[0].clone()], pk_val.clone());
                let rule = self.decaps_rule(decl, &pk.sym, &syms[1])?;
                // The concrete scheme answers for itself; the theory's rule names the term.
                if let Some(val) = real(self, decl, "decaps", &vals) {
                    let val = val?;
                    return Ok(match rule {
                        Some(r) => self.intern_op(decl, "key", vec![pk.sym, r], val),
                        None => self.intern_op(decl, "rej", syms, val),
                    });
                }
                // The stand-in's own answer, from its tables.
                let wild = matches!(&syms[1], Sym::Bytes(id) if self.sym.wild.contains(id));
                let coins = match wild {
                    true => Some(c.clone()),
                    false => self
                        .sym
                        .encaps
                        .iter()
                        .find(|(d, ct, p, _)| d == decl && ct == c && *p == pk_val)
                        .map(|(.., r)| r.clone()),
                };
                match (rule, coins) {
                    (Some(r), Some(rv)) => {
                        let val = ideal(self, decl, "key", &[pk_val, rv])?;
                        Ok(self.intern_op(decl, "key", vec![pk.sym, r], val))
                    }
                    (None, None) => {
                        let val = ideal(self, decl, "rej", &vals)?;
                        Ok(self.intern_op(decl, "rej", syms, val))
                    }
                    _ => Err(Ev::fatal(
                        "the ideal KEM and its theory disagree on a decapsulation",
                    )),
                }
            }
        }
    }

    /// The symbolic-only twin of [`Ctx::call_asym`], for marker runs.
    pub(super) fn call_asym_sym(
        &mut self,
        env: &Env<F>,
        decl: &str,
        op: &str,
        args: &[Expr],
    ) -> Result<Sym<F>, Ev> {
        self.sym.expect = None;
        let mut syms = Vec::new();
        for a in args {
            syms.push(self.eval_sym(env, a)?);
        }
        let intern = |ctx: &mut Self, op: &str, syms: Vec<Sym<F>>| {
            let id = ctx.intern_sym(false, &tag(decl, op), syms);
            ctx.atoms[id].label = format!("{decl}.{op}(..)");
            Sym::Bytes(id)
        };
        match op {
            "verify" => {
                if !self.sym.in_verify && !syms.is_empty() {
                    self.sym
                        .uses
                        .push(Use::Verify(decl.to_string(), syms[0].clone()));
                }
                Ok(Sym::Bool)
            }
            "decaps" if syms.len() == 2 => {
                let pk = intern(self, "pk", vec![syms[0].clone()]);
                match self.decaps_rule(decl, &pk, &syms[1])? {
                    Some(r) => Ok(intern(self, "key", vec![pk, r])),
                    None => Ok(intern(self, "rej", syms)),
                }
            }
            _ => Ok(intern(self, op, syms)),
        }
    }
}

/// The signature fragment's text-level conditions (see the module docs).
pub(super) fn static_gap(proto: &Protocol) -> Option<String> {
    // Expressions a step evaluates: role-level and step bindings, step asserts.
    let mut stepped: Vec<&Expr> = bindings_with_owner(proto)
        .into_iter()
        .map(|(_, b)| &b.value)
        .collect();
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                stepped.extend(rb.stmts.iter().filter_map(|s| match s {
                    LocalStmt::Assert(a) => Some(&a.expr),
                    LocalStmt::Binding(_) | LocalStmt::Set(_) => None,
                }));
            }
        }
    }
    let exprs = owned_exprs(proto);
    for d in proto.prims.iter().filter(|d| d.kind == PrimKind::Sig) {
        let name = &d.name.name;
        let is = |callee: &str, op: &str| proto.prim_item(callee) == Some((d, op));
        if !stepped
            .iter()
            .any(|e| calls(e).iter().any(|(c, _)| is(&c.name, "verify")))
        {
            continue;
        }
        let signs: Vec<(&str, &[Expr])> = exprs
            .iter()
            .flat_map(|(role, e, _)| {
                calls(e)
                    .into_iter()
                    .filter(|(c, _)| is(&c.name, "sign"))
                    .map(|(_, args)| (*role, args))
            })
            .collect();
        if signs.len() > 1 {
            return Some(format!(
                "`{name}` signs at {} sites and a step checks `{name}.verify`; the search replays a signature only with its own session's items, so a signature from another site is never tried",
                signs.len()
            ));
        }
        if signs
            .iter()
            .any(|(role, args)| args[1..].iter().any(|a| delivered(proto, role, a)))
        {
            return Some(format!(
                "`{name}.sign` signs a delivered value and a step checks `{name}.verify`: the attacker may obtain a signature on a value of its choice, which the search never delivers"
            ));
        }
    }
    None
}

/// `S` (ecdsa_secp256k1)'s reason to refuse every HOLDS (WS15 decision 6).
pub(super) fn best_effort(proto: &Protocol) -> Option<String> {
    proto
        .prims
        .iter()
        .find(|d| d.kind == PrimKind::Sig && d.scheme.name == "ecdsa_secp256k1")
        .map(|d| {
            format!(
                "`{}` ({}) is not strongly unforgeable, since its verify accepts (r, n - s), so its theory is best-effort and supports no HOLDS (attack README, decision 6)",
                d.name.name, d.scheme.name
            )
        })
}

/// A KEM whose decapsulation equation is probabilistic: ML-KEM's decryption
/// fails with small probability (attack README §6).
fn is_probabilistic(d: &PrimDecl) -> bool {
    d.kind == PrimKind::Kem && d.scheme.name.starts_with("ml_kem")
}

/// The probabilistic declaration `e` decapsulates with, if any.
fn decapsulates<'p>(proto: &'p Protocol, e: &Expr) -> Option<&'p PrimDecl> {
    calls(e).iter().find_map(|(c, _)| {
        let (d, op) = proto.prim_item(&c.name)?;
        (op == "decaps" && is_probabilistic(d)).then_some(d)
    })
}

/// Why `kind`'s verdict would depend on a decapsulation failure: a secrecy
/// target computed, through its role's bindings and the wires that feed them,
/// from an ML-KEM decapsulation; for any other goal, an ML-KEM decapsulation
/// anywhere (it may decide acceptance).
pub(super) fn probabilistic(proto: &Protocol, kind: &GoalKind) -> Option<String> {
    let bindings = bindings_with_owner(proto);
    let hit = match kind {
        GoalKind::Secrecy { owner, var, .. } => {
            let mut seen = BTreeSet::new();
            let mut todo = vec![(owner.name.clone(), var.name.clone())];
            let mut hit = None;
            while let Some((role, name)) = todo.pop() {
                if hit.is_some() || !seen.insert((role.clone(), name.clone())) {
                    continue;
                }
                for (_, b) in bindings
                    .iter()
                    .filter(|(o, b)| *o == role && b.name.name == name)
                {
                    hit = hit.or_else(|| decapsulates(proto, &b.value));
                    let mut refs = BTreeSet::new();
                    expr_refs(&b.value, &mut refs);
                    todo.extend(refs.into_iter().map(|n| (role.clone(), n)));
                }
                for st in &proto.steps {
                    for it in &st.items {
                        if let StepItem::Send(s) = it
                            && s.to.name == role
                            && s.vars.iter().any(|v| v.name == name)
                        {
                            todo.push((s.from.name.clone(), name.clone()));
                        }
                    }
                }
            }
            hit
        }
        _ => owned_exprs(proto)
            .iter()
            .find_map(|(_, e, _)| decapsulates(proto, e)),
    }?;
    Some(format!(
        "the verdict would depend on a decryption-failure event of `{}` ({}), which is not modelled (attack README §6)",
        hit.name.name, hit.scheme.name
    ))
}

/// The HOLDS note naming the signature and KEM theories a protocol declares.
pub(super) fn holds_note(proto: &Protocol) -> String {
    let has = |k: PrimKind| proto.prims.iter().any(|d| d.kind == k);
    let mut parts = Vec::new();
    if has(PrimKind::Sig) {
        parts.push("`sig` has verify(pk(sk), m, sign(sk, m)) = true for strongly unforgeable schemes, and a signature reveals its message");
    }
    if has(PrimKind::Kem) {
        parts.push("`kem` has decaps(sk, encaps(pk(sk), r)) = key(pk(sk), r) with implicit rejection, and fresh coins");
    }
    format!(
        "signature and KEM theories (attack README, M15.9): {}",
        parts.join("; ")
    )
}
