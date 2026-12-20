//! The symmetric theories (WS15 M15.8, the theory half of WS20 20.a): `mac/1`,
//! `kdf/1` and `aead/1` over the declarations `mac M = hmac_sha256;`,
//! `kdf K = hkdf_sha256;` and `aead E = chacha20_poly1305;`, and `psk`.
//!
//! **Terms.** Every operation is an interned atom of its declaration, like a
//! hash: `M.mac(k, x..)`, `K.extract(s, x..)` and `K.expand(p, i)` are free
//! functions, so the attacker computes one exactly when it derives every
//! argument, and `E.enc(k, n, ad, m)` is a constructor with the destructor
//! `dec(k, n, ad, enc(k, n, ad, m)) = m`: the attacker learns `m` from a
//! ciphertext once it derives `k`, `n` and `ad` (`Know`'s decryption rule).
//! `M.mac` and `K.extract` are one function, HMAC keyed by the key or the
//! salt, so the equation `mac(k, x..) = extract(k, x..)` holds by congruence.
//! `K.expand` is indexed by its output length. A `psk` is a long-term secret
//! atom every sharing role holds.
//!
//! **Concrete values** are the schemes' bytes when the caller passes
//! [`Schemes`] (the `lib/lang` implementations the generated code runs, WS20
//! part a decision 5), laid out as the generated code lays out its inputs
//! (milkybar-proto, `prims.rs`); every ATTACK then needs its VM replay to
//! stand (decision 6), which [`AttackReport::replay_required`] tells the caller.
//! Without them they come from ideal stand-ins over the protocol's hash
//! (§3.4): keyed random-oracle constructions that satisfy exactly the equations
//! above. They are not the schemes' bytes, so an attack found on them is an
//! attack in the ideal model only, which cannot replay, and [`settle`] reports
//! it UNKNOWN.
//!
//! [`AttackReport::replay_required`]: super::AttackReport::replay_required
//!
//! **Completeness.** A failed derivation is evidence only inside the fragment
//! these theories are complete for; outside it a secrecy goal stays UNKNOWN:
//!
//! * every `E.enc` takes a nonce drawn by `random(E.Nonce)` earlier in its own
//!   block, used by no other encryption (WS20 part a §3.3 item 2): the theory
//!   knows nothing of keystream reuse;
//! * every `K.expand` of one declaration has one output length: HKDF's
//!   shorter output is a prefix of the longer, an equation the theory lacks;
//! * no HMAC key (a MAC key, an extract salt or an expand PRK) depends on a
//!   delivered value while the protocol declares both a `mac` and a `kdf`: the
//!   attacker could steer it onto another HMAC use's key;
//! * the attacker derives no key an honest role decrypts with, nor, when a
//!   step asserts, any MAC key: the search delivers no forged ciphertext or
//!   tag, so a role that would accept one is never explored.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rand_core::{CryptoRng, RngCore};

use super::algebra::{Dual, Env, Ev, Sym};
use super::budget::WorkBudget;
use super::eval::Ctx;
use super::know::{KnowledgeSpec, build_knowledge_until};
use super::sim::RunData;
use super::syntax::{bindings_with_owner, expr_refs, wire_delivered_to};
use super::{Schemes, Verdict};
use crate::ast::{
    BindingStmt, Expr, ExprKind, GoalKind, Ident, LocalStmt, PrimDecl, PrimKind, Protocol,
    RoleItem, StepItem,
};
use crate::group::{Elem, Field, Fq, Profile};
use crate::term::{Value, hash};

/// What a run records for the completeness checks of [`run_gap`].
#[derive(Clone, Debug)]
pub(super) enum Use<F: Field> {
    /// The key of an honest `E.dec`.
    DecKey(Sym<F>),
    /// The key of an `M.mac`.
    MacKey(Sym<F>),
    /// The public key of an `S.verify` outside a `verify` block, with its
    /// declaration (`asym.rs`).
    Verify(String, Sym<F>),
    /// A step the theories do not decide, with the reason.
    Unmodelled(&'static str),
}

/// The symmetric part of an evaluation context.
#[derive(Debug)]
pub(super) struct State<F: Field> {
    /// Each declaration's kind, by name.
    pub(super) prims: BTreeMap<String, PrimKind>,
    /// Each declaration's scheme, by name.
    pub(super) scheme_of: BTreeMap<String, String>,
    /// The type annotation of the binding being evaluated, which fixes the
    /// sort `E.dec` decodes and the length `K.expand` derives.
    pub(super) expect: Option<String>,
    pub(super) uses: Vec<Use<F>>,
    /// A role asserted inside a step in this run.
    pub(super) step_checks: bool,
    /// A `verify` block is being evaluated.
    pub(super) in_verify: bool,
    /// The ideal signature and KEM stand-ins' tables (`asym.rs`): every key
    /// pair `(decl, pk, sk)` and encapsulation `(decl, c, pk, r)` computed.
    pub(super) keys: Vec<(String, Value, Value)>,
    pub(super) encaps: Vec<(String, Value, Value, Value)>,
    /// Attacker ciphertexts, each an encapsulation under the attacker's coins
    /// to whichever key decapsulates it.
    pub(super) wild: BTreeSet<usize>,
    /// With the concrete KEM, each attacker ciphertext and the coins it was made with.
    pub(super) wild_coins: Vec<(Value, Value)>,
    /// The concrete schemes, or `None` for the ideal stand-ins.
    pub(super) schemes: Option<Arc<dyn Schemes>>,
}

impl<F: Field> Default for State<F> {
    fn default() -> Self {
        State {
            prims: BTreeMap::new(),
            scheme_of: BTreeMap::new(),
            expect: None,
            uses: Vec::new(),
            step_checks: false,
            in_verify: false,
            keys: Vec::new(),
            encaps: Vec::new(),
            wild: BTreeSet::new(),
            wild_coins: Vec::new(),
            schemes: None,
        }
    }
}

impl<F: Field> State<F> {
    pub(super) fn of(proto: &Protocol) -> Self {
        State {
            prims: proto
                .prims
                .iter()
                .map(|d| (d.name.name.clone(), d.kind))
                .collect(),
            scheme_of: (proto.prims.iter())
                .map(|d| (d.name.name.clone(), d.scheme.name.clone()))
                .collect(),
            schemes: SCHEMES.with(|s| s.borrow().clone()),
            ..State::default()
        }
    }
}

thread_local! {
    /// The schemes of the `attack` call running on this thread. Every run the engine builds
    /// starts in `sim::simulate_on`, which has no options parameter; the driver sets this for the
    /// duration of one call instead of threading it through every run. When the `RunSource` seam
    /// (WS18 M9) lands, its AST source should carry them.
    static SCHEMES: RefCell<Option<Arc<dyn Schemes>>> = const { RefCell::new(None) };
}

/// Run `f` with `schemes` as the concrete schemes of every run it builds.
pub(super) fn with_schemes<T>(schemes: Option<Arc<dyn Schemes>>, f: impl FnOnce() -> T) -> T {
    let outer = SCHEMES.with(|s| s.replace(schemes));
    let out = f();
    SCHEMES.with(|s| s.replace(outer));
    out
}

/// Items framed as `hash` frames its payload: each `type tag || LE32(len) || encoding`.
pub(super) fn frame(vals: &[Value]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for v in vals {
        let enc = v.encode()?;
        out.push(v.type_tag());
        out.extend((enc.len() as u32).to_le_bytes());
        out.extend(enc);
    }
    Some(out)
}

/// An HMAC key, salt or PRK: a byte string, or a string's bytes.
fn key_bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Bytes(b) => Some(b.clone()),
        Value::Str(s) => Some(s.as_bytes().to_vec()),
        _ => None,
    }
}

/// A plaintext: its sort tag, then its wire bytes (WS20 part a §3.2).
fn plain_bytes(m: &Value) -> Option<Vec<u8>> {
    let mut body = vec![sort_of(m)];
    body.extend(m.encode()?);
    Some(body)
}

/// A plaintext's value, if its sort is the one `expect` names and its bytes decode.
fn decode_plain(profile: Profile, plain: &[u8], expect: Option<&str>) -> Option<Value> {
    let (sort, bytes) = plain.split_first()?;
    if expect.is_some_and(|t| sort_of_annotation(t) != *sort) {
        return None;
    }
    let g = profile.group;
    Some(match sort {
        1 => Value::Scalar(Fq::from_canonical(g, bytes)?),
        2 => Value::Point(Elem::decode(g, bytes)?),
        4 => Value::Bool(*bytes.first()? != 0),
        _ => Value::Bytes(bytes.to_vec()),
    })
}

/// Whether the protocol declares a symmetric primitive or a `psk`.
pub(super) fn uses_primitives(proto: &Protocol) -> bool {
    !proto.prims.is_empty() || !proto.psks.is_empty()
}

/// The annotation `E.dec` and `K.expand` read: the binding's type, when the
/// operation is its whole right-hand side (as the analyzer requires).
pub(super) fn annotation(b: &BindingStmt) -> Option<String> {
    match &b.value.kind {
        ExprKind::Call { callee, .. } if callee.name.contains('.') => {
            b.ty.as_ref().map(|t| t.name.clone())
        }
        _ => None,
    }
}

/// The byte length of a value of the declared type `ty`: an AEAD nonce is 12
/// bytes, every other key, PRK, tag or `Bytes` 32.
pub(super) fn type_len(ty: &str) -> usize {
    match ty.rsplit_once('.') {
        Some((_, "Nonce")) => 12,
        _ => 32,
    }
}

/// The interned atom tag of an operation. HMAC is one function whether it is
/// called as `M.mac` or `K.extract`; the tag starts with a byte no source
/// string contains, so it never meets a protocol `hash` tag.
fn atom_tag(decl: &str, op: &str, len: usize) -> String {
    match op {
        "mac" | "extract" => "\0hmac".into(),
        "expand" => format!("\0{decl}.expand/{len}"),
        _ => format!("\0{decl}.enc"),
    }
}

/// Whether an interned atom is an `E.enc` ciphertext: its four arguments
/// `[k, n, ad, m]`.
pub(super) fn enc_args<F: Field>(key: &Option<(bool, String, Vec<Sym<F>>)>) -> Option<&[Sym<F>]> {
    match key {
        Some((false, tag, deps)) if tag.starts_with('\0') && tag.ends_with(".enc") => {
            Some(deps.as_slice())
        }
        _ => None,
    }
}

/// The frame sort of a plaintext, as `hash` items carry it: the decoder of an
/// annotated `E.dec` must find its own. Every declared type is a byte string.
fn sort_of(v: &Value) -> u8 {
    match v {
        Value::Scalar(_) => 1,
        Value::Point(_) => 2,
        Value::Bool(_) => 4,
        _ => 3,
    }
}

fn sort_of_annotation(ty: &str) -> u8 {
    match ty {
        "Scalar" => 1,
        "Point" => 2,
        "Bool" => 4,
        _ => 3,
    }
}

pub(super) fn prf(profile: Profile, tag: &str, vals: &[Value]) -> Option<Vec<u8>> {
    match hash(profile, false, tag, vals)? {
        Value::Bytes(b) => Some(b),
        _ => None,
    }
}

/// The ideal AEAD: the framed plaintext XOR a keystream of `(k, n)`, then a
/// tag over `(k, n, ad, body)`.
pub(super) fn seal(
    profile: Profile,
    decl: &str,
    k: &Value,
    n: &Value,
    ad: &Value,
    m: &Value,
) -> Option<Value> {
    let mut body = plain_bytes(m)?;
    xor_stream(profile, decl, k, n, &mut body)?;
    let tag = prf(
        profile,
        &format!("\0ideal:{decl}.tag"),
        &[k.clone(), n.clone(), ad.clone(), Value::Bytes(body.clone())],
    )?;
    body.extend(tag);
    Some(Value::Bytes(body))
}

/// `seal`'s inverse: `None` on a bad tag, a short ciphertext, or a plaintext
/// of another sort than `expect` (WS20 part a §3.2, plaintext framing).
pub(super) fn open(
    profile: Profile,
    decl: &str,
    [k, n, ad, c]: [&Value; 4],
    expect: Option<&str>,
) -> Option<Value> {
    let Value::Bytes(c) = c else { return None };
    let split = c.len().checked_sub(32).filter(|s| *s > 0)?;
    let (body, tag) = c.split_at(split);
    let want = prf(
        profile,
        &format!("\0ideal:{decl}.tag"),
        &[
            k.clone(),
            n.clone(),
            ad.clone(),
            Value::Bytes(body.to_vec()),
        ],
    )?;
    if want != tag {
        return None;
    }
    let mut plain = body.to_vec();
    xor_stream(profile, decl, k, n, &mut plain)?;
    decode_plain(profile, &plain, expect)
}

/// Whether an AEAD call's key and nonce have their types' lengths, 32 and 12 bytes.
fn aead_lengths(vals: &[Value]) -> bool {
    matches!((&vals[0], &vals[1]), (Value::Bytes(k), Value::Bytes(n)) if k.len() == 32 && n.len() == 12)
}

/// `E.enc` through the concrete scheme: the framed `ad`, the framed plaintext.
fn real_seal(s: &dyn Schemes, vals: &[Value]) -> Option<Vec<u8>> {
    let (Value::Bytes(k), Value::Bytes(n)) = (&vals[0], &vals[1]) else {
        return None;
    };
    s.seal(k, n, &frame(&vals[2..3])?, &plain_bytes(&vals[3])?)
}

/// `E.dec` through the concrete scheme: `None` if the scheme fails, `Some(None)` if the
/// ciphertext does not open.
fn real_open(s: &dyn Schemes, [k, n, ad, c]: [&Value; 4]) -> Option<Option<Vec<u8>>> {
    let (Value::Bytes(k), Value::Bytes(n)) = (k, n) else {
        return None;
    };
    let Value::Bytes(c) = c else {
        return Some(None);
    };
    let plain = s.open(k, n, &frame(std::slice::from_ref(ad))?, c)?;
    Some((!plain.is_empty()).then_some(plain))
}

fn xor_stream(profile: Profile, decl: &str, k: &Value, n: &Value, buf: &mut [u8]) -> Option<()> {
    for (i, chunk) in buf.chunks_mut(32).enumerate() {
        let block = Value::Bytes((i as u32).to_le_bytes().to_vec());
        let ks = prf(
            profile,
            &format!("\0ideal:{decl}.stream"),
            &[k.clone(), n.clone(), block],
        )?;
        chunk.iter_mut().zip(ks).for_each(|(b, s)| *b ^= s);
    }
    Some(())
}

impl<R: RngCore + CryptoRng, F: Field> Ctx<'_, R, F> {
    /// `random(E.Key)`: fresh bytes of the declared type's length.
    pub(super) fn draw_declared(&mut self, ty: &str) -> Dual<F> {
        let mut b = vec![0u8; type_len(ty)];
        self.rng.fill_bytes(&mut b);
        let label = self.label.clone();
        self.draws.push((label.clone(), Value::Bytes(b.clone())));
        self.fresh_bytes(label, false, b)
    }

    /// The declaration and operation a qualified callee names.
    fn prim_op<'n>(&self, callee: &'n Ident) -> Result<(&'n str, &'n str), Ev> {
        let (decl, op) = callee
            .name
            .split_once('.')
            .ok_or_else(|| Ev::fatal(format!("unknown function `{}`", callee.name)))?;
        match (self.sym.prims.get(decl), op) {
            (Some(PrimKind::Mac), "mac")
            | (Some(PrimKind::Kdf), "extract" | "expand")
            | (Some(PrimKind::Aead), "enc" | "dec")
            | (Some(PrimKind::Sig), "pk" | "sign" | "verify")
            | (Some(PrimKind::Kem), "pk" | "encaps" | "key" | "decaps") => Ok((decl, op)),
            (Some(_), _) => Err(Ev::fatal(format!("`{decl}` has no operation `{op}`"))),
            (None, _) => Err(Ev::fatal(format!("unknown primitive `{decl}`"))),
        }
    }

    /// `NAME.op(args)` on concrete and symbolic values together.
    pub(super) fn call_prim(
        &mut self,
        env: &Env<F>,
        callee: &Ident,
        args: &[Expr],
    ) -> Result<Dual<F>, Ev> {
        let (decl, op) = self.prim_op(callee)?;
        let (decl, op) = (decl.to_string(), op.to_string());
        if matches!(
            self.sym.prims.get(&decl),
            Some(PrimKind::Sig | PrimKind::Kem)
        ) {
            return self.call_asym(env, &decl, &op, args);
        }
        let arity_ok = match op.as_str() {
            "mac" | "extract" => args.len() >= 2,
            "expand" => args.len() == 2,
            _ => args.len() == 4,
        };
        if !arity_ok {
            return Err(Ev::fatal(format!(
                "`{}` has the wrong number of arguments",
                callee.name
            )));
        }
        let expect = self.sym.expect.take();
        let mut duals = Vec::new();
        for a in args {
            duals.push(self.eval(env, a)?);
        }
        let vals: Vec<Value> = duals.iter().map(|d| d.val.clone()).collect();
        let syms: Vec<Sym<F>> = duals.iter().map(|d| d.sym.clone()).collect();
        let profile = self.profile;
        match op.as_str() {
            "mac" | "extract" | "expand" => {
                if op == "mac" {
                    self.sym.uses.push(Use::MacKey(syms[0].clone()));
                }
                let len = match op.as_str() {
                    "expand" => type_len(expect.as_deref().unwrap_or("Bytes")),
                    _ => 32,
                };
                let tag = atom_tag(&decl, &op, len);
                let val = match &self.sym.schemes {
                    Some(s) => {
                        let key = key_bytes(&vals[0])
                            .ok_or_else(|| Ev::fatal("an HMAC key must be a byte string"))?;
                        let real = match op.as_str() {
                            "expand" => {
                                frame(&vals[1..]).and_then(|info| s.hkdf_expand(&key, &info, len))
                            }
                            _ => frame(&vals[1..]).and_then(|msg| s.hmac(&key, &msg)),
                        };
                        real.filter(|v| v.len() == len)
                            .ok_or_else(|| Ev::fatal(format!("`{}` failed", callee.name)))?
                    }
                    None => {
                        let mut val = prf(profile, &tag, &vals).ok_or(Ev::Unbound)?;
                        val.truncate(len);
                        val
                    }
                };
                let val = Value::Bytes(val);
                let id = self.intern(false, &tag, syms, val.clone());
                self.atoms[id].label = format!("{}(..)", callee.name);
                Ok(Dual {
                    sym: Sym::Bytes(id),
                    val,
                })
            }
            // A key or nonce of another length than its type's arrives on no wire slot: the
            // run is not one the VM can have, and the role stops there.
            "enc" | "dec" if self.sym.schemes.is_some() && !aead_lengths(&vals) => Err(Ev::Unbound),
            "enc" => {
                let val = match &self.sym.schemes {
                    Some(s) => Value::Bytes(
                        real_seal(&**s, &vals)
                            .ok_or_else(|| Ev::fatal(format!("`{}` failed", callee.name)))?,
                    ),
                    None => seal(profile, &decl, &vals[0], &vals[1], &vals[2], &vals[3])
                        .ok_or(Ev::Unbound)?,
                };
                let id = self.intern(false, &atom_tag(&decl, "enc", 0), syms, val.clone());
                self.atoms[id].label = format!("{}(..)", callee.name);
                self.atoms[id].plain = vec![vals[3].clone()];
                Ok(Dual {
                    sym: Sym::Bytes(id),
                    val,
                })
            }
            _ => {
                self.sym.uses.push(Use::DecKey(syms[0].clone()));
                let [k, n, ad, c] = [&vals[0], &vals[1], &vals[2], &vals[3]];
                let opened = match &self.sym.schemes {
                    Some(s) => real_open(&**s, [k, n, ad, c])
                        .ok_or_else(|| Ev::fatal(format!("`{}` failed", callee.name)))?
                        .and_then(|p| decode_plain(profile, &p, expect.as_deref())),
                    None => open(profile, &decl, [k, n, ad, c], expect.as_deref()),
                };
                let plain = self.rewrite_dec(&decl, &syms)?;
                match (opened, plain) {
                    (Some(val), Some(sym)) => Ok(Dual { sym, val }),
                    // Both fail: the receiver aborts, as a failed `E.dec` does.
                    (None, None) => Err(Ev::Unbound),
                    // The rewrite applies but the bytes do not open: only a
                    // plaintext of the wrong sort does that.
                    (None, Some(_)) => Err(Ev::Unbound),
                    (Some(_), None) => Err(Ev::fatal(
                        "a ciphertext decrypts concretely but is no encryption of the run",
                    )),
                }
            }
        }
    }

    /// `dec(k, n, ad, enc(k, n, ad, m)) = m`, or `None` when no rule applies.
    /// A ciphertext the derivation search solves for is outside the theory's
    /// rewriting here: the search stops rather than guess its plaintext.
    fn rewrite_dec(&self, decl: &str, syms: &[Sym<F>]) -> Result<Option<Sym<F>>, Ev> {
        let Sym::Bytes(c) = &syms[3] else {
            return Ok(None);
        };
        if self.markers.contains(c) || self.marker_deps.contains(c) {
            return Err(Ev::fatal(
                "the derivation search does not decrypt a delivered ciphertext it solves for",
            ));
        }
        let atom = &self.atoms[*c];
        Ok(enc_args(&atom.key)
            .filter(|_| {
                atom.key
                    .as_ref()
                    .is_some_and(|(_, t, _)| *t == atom_tag(decl, "enc", 0))
            })
            .filter(|a| a[..3] == syms[..3])
            .map(|a| a[3].clone()))
    }

    /// The symbolic-only twin of [`Ctx::call_prim`], for marker runs.
    pub(super) fn call_prim_sym(
        &mut self,
        env: &Env<F>,
        callee: &Ident,
        args: &[Expr],
    ) -> Result<Sym<F>, Ev> {
        let (decl, op) = self.prim_op(callee)?;
        let (decl, op) = (decl.to_string(), op.to_string());
        if matches!(
            self.sym.prims.get(&decl),
            Some(PrimKind::Sig | PrimKind::Kem)
        ) {
            return self.call_asym_sym(env, &decl, &op, args);
        }
        let expect = self.sym.expect.take();
        let mut syms = Vec::new();
        for a in args {
            syms.push(self.eval_sym(env, a)?);
        }
        match op.as_str() {
            "dec" => self.rewrite_dec(&decl, &syms)?.ok_or(Ev::Unbound),
            _ => {
                let len = type_len(expect.as_deref().unwrap_or("Bytes"));
                let id = self.intern_sym(false, &atom_tag(&decl, &op, len), syms);
                Ok(Sym::Bytes(id))
            }
        }
    }
}

/// Every expression of the protocol with the role that evaluates it.
pub(super) fn owned_exprs(proto: &Protocol) -> Vec<(&str, &Expr, Option<&Ident>)> {
    let mut out: Vec<(&str, &Expr, Option<&Ident>)> = bindings_with_owner(proto)
        .into_iter()
        .map(|(o, b)| (o, &b.value, b.ty.as_ref()))
        .collect();
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                for s in &rb.stmts {
                    if let LocalStmt::Assert(a) = s {
                        out.push((rb.role.name.as_str(), &a.expr, None));
                    }
                }
            }
        }
    }
    for v in &proto.verifies {
        if let Some(r) = &v.role {
            out.extend(v.asserts.iter().map(|a| (r.name.as_str(), &a.expr, None)));
        }
    }
    out
}

/// Every call in `e`, nested ones included.
pub(super) fn calls(e: &Expr) -> Vec<(&Ident, &[Expr])> {
    let mut out = Vec::new();
    let mut stack = vec![e];
    while let Some(e) = stack.pop() {
        match &e.kind {
            ExprKind::Call { callee, args } => {
                out.push((callee, args.as_slice()));
                stack.extend(args);
            }
            ExprKind::Unary { expr, .. } => stack.push(expr),
            ExprKind::Binary { left, right, .. } => stack.extend([&**left, &**right]),
            _ => {}
        }
    }
    out
}

/// Whether `e`, evaluated by `role`, may depend on a value delivered to it:
/// any name it reaches through `role`'s bindings arrives on a wire.
pub(super) fn delivered(proto: &Protocol, role: &str, e: &Expr) -> bool {
    let bindings = bindings_with_owner(proto);
    let mut names = BTreeSet::new();
    expr_refs(e, &mut names);
    let mut todo: Vec<String> = names.iter().cloned().collect();
    while let Some(n) = todo.pop() {
        if wire_delivered_to(proto, role, &n) {
            return true;
        }
        for (_, b) in bindings
            .iter()
            .filter(|(o, b)| *o == role && b.name.name == n)
        {
            let mut more = BTreeSet::new();
            expr_refs(&b.value, &mut more);
            todo.extend(more.into_iter().filter(|m| names.insert(m.clone())));
        }
    }
    false
}

/// The completeness conditions that need only the protocol's text: the AEAD
/// nonce rule, one output length per KDF and no attacker-steered HMAC key.
pub(super) fn static_gap(proto: &Protocol) -> Option<String> {
    if !uses_primitives(proto) {
        return None;
    }
    fn kind<'a, 'c>(
        proto: &'a Protocol,
        c: &'c Ident,
    ) -> Option<(PrimKind, &'a PrimDecl, &'c str)> {
        proto.prim_item(&c.name).map(|(d, op)| (d.kind, d, op))
    }
    // The nonce rule, block by block: a role's level, or one step's block.
    let mut blocks: Vec<Vec<(&str, &Expr)>> = proto
        .roles
        .iter()
        .map(|r| {
            r.items
                .iter()
                .filter_map(|i| match i {
                    RoleItem::Binding(b) => Some((b.name.name.as_str(), &b.value)),
                    RoleItem::Knows(_) => None,
                })
                .collect()
        })
        .collect();
    for st in &proto.steps {
        for it in &st.items {
            if let StepItem::RoleBlock(rb) = it {
                blocks.push(
                    rb.stmts
                        .iter()
                        .map(|s| match s {
                            LocalStmt::Binding(b) => (b.name.name.as_str(), &b.value),
                            LocalStmt::Set(s) => (s.name.name.as_str(), &s.value),
                            LocalStmt::Assert(a) => ("", &a.expr),
                        })
                        .collect(),
                );
            }
        }
    }
    for block in &blocks {
        let mut drawn: BTreeMap<&str, (&str, &str, bool)> = BTreeMap::new();
        for (name, e) in block {
            for (callee, args) in calls(e) {
                // The AEAD nonce rule, and its KEM twin: coins drawn for one
                // encapsulation (the theory knows nothing of coin reuse, which
                // gives ML-KEM's coins away to a key the attacker holds).
                let ty = match kind(proto, callee) {
                    Some((PrimKind::Aead, d, "enc")) => ("Nonce", d),
                    Some((PrimKind::Kem, d, "encaps")) => ("Coins", d),
                    _ => continue,
                };
                let nonce = match args.get(1).map(|a| &a.kind) {
                    Some(ExprKind::Ident(n)) => drawn.get_mut(n.as_str()),
                    _ => None,
                };
                match (nonce, ty) {
                    (Some((decl, t, used)), (want, d))
                        if *decl == d.name.name && *t == want && !*used =>
                    {
                        *used = true
                    }
                    (_, ("Nonce", d)) => {
                        return Some(format!(
                            "`{}` encrypts under a nonce that is not a fresh `random({}.Nonce)` of its own block used once, and the AEAD theory knows nothing of nonce reuse (WS20 part a §3.3)",
                            callee.name, d.name.name
                        ));
                    }
                    (_, (_, d)) => {
                        return Some(format!(
                            "`{}` encapsulates with coins that are not a fresh `random({}.Coins)` of its own block used once, and the KEM theory knows nothing of coin reuse",
                            callee.name, d.name.name
                        ));
                    }
                }
            }
            if let ExprKind::Call { callee, args } = &e.kind
                && callee.name == "random"
                && let [
                    Expr {
                        kind: ExprKind::Ident(t),
                        ..
                    },
                ] = args.as_slice()
                && let Some((decl, ty @ ("Nonce" | "Coins"))) = t.split_once('.')
            {
                drawn.insert(name, (decl, ty, false));
            } else {
                drawn.remove(name);
            }
        }
    }
    let exprs = owned_exprs(proto);
    // One output length per `K.expand`.
    let mut lengths: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for (_, e, ann) in &exprs {
        if let ExprKind::Call { callee, .. } = &e.kind
            && let Some((PrimKind::Kdf, d, "expand")) = kind(proto, callee)
        {
            let len = type_len(ann.map_or("Bytes", |a| a.name.as_str()));
            lengths.entry(&d.name.name).or_default().insert(len);
        }
    }
    if let Some((k, _)) = lengths.iter().find(|(_, l)| l.len() > 1) {
        return Some(format!(
            "`{k}.expand` derives outputs of different lengths, and the KDF theory does not model that a shorter HKDF output is a prefix of a longer one"
        ));
    }
    // An HMAC key the attacker can steer, next to another HMAC use.
    let has = |k: PrimKind| proto.prims.iter().any(|d| d.kind == k);
    if has(PrimKind::Mac) && has(PrimKind::Kdf) {
        for (role, e, _) in &exprs {
            for (callee, args) in calls(e) {
                if let Some((PrimKind::Mac | PrimKind::Kdf, ..)) = kind(proto, callee)
                    && delivered(proto, role, &args[0])
                {
                    return Some(format!(
                        "the key of `{}` depends on a delivered value, so the attacker may steer it onto the key of another HMAC use (`mac`, `extract` and `expand` are all HMAC)",
                        callee.name
                    ));
                }
            }
        }
    }
    super::asym::static_gap(proto)
}

/// The completeness conditions of one run: the attacker forges no ciphertext
/// an honest role decrypts and, when a step asserts, no MAC. Judged on the
/// knowledge it may use for a delivery: the threat's untimed compromise and
/// any timed one placed before the run's last slot, never `forward`, which
/// only follows the run.
pub(super) fn run_gap<R: RngCore + CryptoRng, F: Field>(
    run: &RunData<'_, R, F>,
    spec: &KnowledgeSpec<'_>,
    budget: WorkBudget,
) -> Option<String> {
    let atoms = &run.ctx.atoms;
    let forged = |how: &str| {
        format!(
            "the attacker derives a key an honest role {how}, and the search delivers no forged ciphertext or tag"
        )
    };
    let mut keys: Vec<(&Sym<F>, String)> = Vec::new();
    for u in &run.ctx.sym.uses {
        match u {
            Use::DecKey(k) => keys.push((k, forged("decrypts with"))),
            Use::MacKey(k) if run.ctx.sym.step_checks => keys.push((k, forged("checks a MAC with"))),
            Use::MacKey(_) => {}
            Use::Verify(d, vk) => match super::asym::secret_of(atoms, d, vk) {
                Some(sk) => keys.push((
                    sk,
                    format!(
                        "the attacker derives the secret key of a `{d}` public key an honest role verifies with, and the search delivers no forged signature"
                    ),
                )),
                None => {
                    return Some(format!(
                        "an honest role verifies `{d}` signatures under a key that is not an honest `{d}.pk(..)`, whose secret the attacker may hold, and the search delivers no forged signature"
                    ));
                }
            },
            Use::Unmodelled(why) => return Some((*why).into()),
        }
    }
    if keys.is_empty() {
        return None;
    }
    let slots = run
        .wires
        .iter()
        .map(|w| w.slot_index + 1)
        .max()
        .unwrap_or(0);
    let timed: Vec<_> = spec
        .timed
        .iter()
        .filter(|g| g.at < slots)
        .cloned()
        .collect();
    let before = KnowledgeSpec {
        corrupt: spec.corrupt,
        leaks: spec.leaks,
        forward: false,
        timed: &timed,
    };
    let know = build_knowledge_until(run, &before, None, budget);
    if know.is_truncated() {
        return Some("the knowledge closure that checks forgeable keys hit its budget".into());
    }
    keys.into_iter()
        .find(|(k, _)| know.derivable(k))
        .map(|(_, why)| why)
}

/// The verdicts M15.8 and M15.9 stand behind for a protocol with primitive
/// declarations. An ATTACK found on the concrete schemes (`real`, only when
/// every declaration is symmetric) stays an ATTACK, which the caller keeps only
/// once it replays on the VM, and only when the VM runs every declared scheme
/// (`ASYM_SCHEMES`: Ed25519 and BIP-340, WS20 part a M5a). Any other ATTACK is
/// UNKNOWN: it holds in the ideal model, whose bytes are not the schemes', so
/// it cannot replay; so is one that reads a signed message. A HOLDS stands for secrecy only: the
/// derivation search and the soundness rules do not model these theories, so
/// agreement and soundness never reach HOLDS here. A best-effort signature
/// scheme or a probabilistic decapsulation turns a HOLDS into UNKNOWN too
/// (`asym.rs`).
pub(super) fn settle(proto: &Protocol, kind: &GoalKind, v: &mut Verdict, real: bool) {
    let schemes: Vec<String> = proto
        .prims
        .iter()
        .map(|d| format!("`{}` ({})", d.name.name, d.scheme.name))
        .collect();
    let schemes = match schemes.is_empty() {
        true => "its `psk`".to_string(),
        false => schemes.join(", "),
    };
    let asym = super::asym::declared(proto);
    let symmetric = !proto.psks.is_empty()
        || proto
            .prims
            .iter()
            .any(|d| matches!(d.kind, PrimKind::Mac | PrimKind::Kdf | PrimKind::Aead));
    let (model, theories, ws) = match asym {
        true => ("the declared primitives", "the primitives' theories", "M5"),
        false => (
            "the symmetric primitives",
            "the symmetric theories",
            "M3/M4",
        ),
    };
    let probabilistic = super::asym::probabilistic(proto, kind);
    // The declarations the VM does not run; without any, an attack's trace can replay there.
    let ideal_only: Vec<String> = (proto.prims.iter())
        .filter(|d| matches!(d.kind, PrimKind::Sig | PrimKind::Kem))
        .filter(|d| !super::ASYM_SCHEMES.contains(&d.scheme.name.as_str()))
        .map(|d| format!("`{}` ({})", d.name.name, d.scheme.name))
        .collect();
    let replayable = ideal_only.is_empty();
    *v = match (&*v, kind) {
        // The theory lets the attacker read a signed message (WS15 §2.2's optional rule, the
        // attacker-favourable choice); Ed25519 and BIP-340 do not reveal it, and a replay checks
        // the trace's bytes, not that the attacker could compute the value, so such an attack
        // never stands.
        (
            Verdict::Attack {
                summary,
                derivation,
                ..
            },
            _,
        ) if derivation
            .iter()
            .any(|l| l.contains(super::asym::SIGNED_MESSAGE)) =>
        {
            Verdict::Unknown(format!(
                "an attack reads a value out of a signature, which the signature theory allows but {schemes} does not reveal: {summary}"
            ))
        }
        (Verdict::Attack { .. }, _) if real && replayable => return,
        (Verdict::Attack { summary, .. }, _) => {
            let replay = match replayable {
                false => format!(
                    "an attack holds in the ideal model of {model}, but it cannot replay on the VM, which has no implementation of {} yet (WS20 {ws}): {summary}",
                    ideal_only.join(", ")
                ),
                true => format!(
                    "an attack holds in the ideal model of {model}, but this run had no implementation of {schemes} to replay it on the VM: {summary}"
                ),
            };
            Verdict::Unknown(match probabilistic {
                Some(why) => format!("{why}; {replay}"),
                None => replay,
            })
        }
        (Verdict::Holds(m), GoalKind::Agreement { .. } | GoalKind::Soundness { .. }) => {
            Verdict::Unknown(format!(
                "{m}; but the derivation search does not model {theories}, so only secrecy is decided for a protocol with {schemes}"
            ))
        }
        (Verdict::Holds(m), _) => {
            if let Some(why) = probabilistic.or_else(|| super::asym::best_effort(proto)) {
                Verdict::Unknown(format!("{m}; but {why}"))
            } else {
                let mut parts = Vec::new();
                if symmetric {
                    parts.push("symmetric theories (attack README, M15.8): `mac` and `kdf` are free functions (HMAC under one key, HKDF length-indexed), `aead` has dec(k, n, ad, enc(k, n, ad, m)) = m with unique nonces, and a `psk` is uniformly random".to_string());
                }
                if asym {
                    parts.push(super::asym::holds_note(proto));
                }
                Verdict::Holds(format!("{m}; {}", parts.join("; ")))
            }
        }
        _ => return,
    };
}
