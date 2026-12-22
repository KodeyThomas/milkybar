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

#[derive(Clone, Debug)]
pub(super) enum Use<F: Field> {
    DecKey(Sym<F>),
    MacKey(Sym<F>),
    Verify(String, Sym<F>),
    Unmodelled(&'static str),
}

#[derive(Debug)]
pub(super) struct State<F: Field> {
    pub(super) prims: BTreeMap<String, PrimKind>,
    pub(super) scheme_of: BTreeMap<String, String>,
    pub(super) expect: Option<String>,
    pub(super) uses: Vec<Use<F>>,
    pub(super) step_checks: bool,
    pub(super) in_verify: bool,
    pub(super) keys: Vec<(String, Value, Value)>,
    pub(super) encaps: Vec<(String, Value, Value, Value)>,
    pub(super) wild: BTreeSet<usize>,
    pub(super) wild_coins: Vec<(Value, Value)>,
    pub(super) schemes: Option<Arc<dyn Schemes>>,
}

impl<F: Field> Default for State<F> {
    fn default() -> Self {
        Self {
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
        Self {
            prims: proto
                .prims
                .iter()
                .map(|d| (d.name.name.clone(), d.kind))
                .collect(),
            scheme_of: (proto.prims.iter())
                .map(|d| (d.name.name.clone(), d.scheme.name.clone()))
                .collect(),
            schemes: SCHEMES.with(|s| s.borrow().clone()),
            ..Self::default()
        }
    }
}

thread_local! {
    static SCHEMES: RefCell<Option<Arc<dyn Schemes>>> = const { RefCell::new(None) };
}

pub(super) fn with_schemes<T>(schemes: Option<Arc<dyn Schemes>>, f: impl FnOnce() -> T) -> T {
    let outer = SCHEMES.with(|s| s.replace(schemes));
    let out = f();
    SCHEMES.with(|s| s.replace(outer));
    out
}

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

fn key_bytes(v: &Value) -> Option<Vec<u8>> {
    match v {
        Value::Bytes(b) => Some(b.clone()),
        Value::Str(s) => Some(s.as_bytes().to_vec()),
        _ => None,
    }
}

fn plain_bytes(m: &Value) -> Option<Vec<u8>> {
    let mut body = vec![sort_of(m)];
    body.extend(m.encode()?);
    Some(body)
}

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

pub(super) fn uses_primitives(proto: &Protocol) -> bool {
    !proto.prims.is_empty() || !proto.psks.is_empty()
}

pub(super) fn annotation(b: &BindingStmt) -> Option<String> {
    match &b.value.kind {
        ExprKind::Call { callee, .. } if callee.name.contains('.') => {
            b.ty.as_ref().map(|t| t.name.clone())
        }
        _ => None,
    }
}

pub(super) fn type_len(ty: &str) -> usize {
    match ty.rsplit_once('.') {
        Some((_, "Nonce")) => 12,
        _ => 32,
    }
}

fn atom_tag(decl: &str, op: &str, len: usize) -> String {
    match op {
        "mac" | "extract" => "\0hmac".into(),
        "expand" => format!("\0{decl}.expand/{len}"),
        _ => format!("\0{decl}.enc"),
    }
}

pub(super) fn enc_args<F: Field>(key: &Option<(bool, String, Vec<Sym<F>>)>) -> Option<&[Sym<F>]> {
    match key {
        Some((false, tag, deps)) if tag.starts_with('\0') && tag.ends_with(".enc") => {
            Some(deps.as_slice())
        }
        _ => None,
    }
}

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

fn aead_lengths(vals: &[Value]) -> bool {
    matches!((&vals[0], &vals[1]), (Value::Bytes(k), Value::Bytes(n)) if k.len() == 32 && n.len() == 12)
}

fn real_seal(s: &dyn Schemes, vals: &[Value]) -> Option<Vec<u8>> {
    let (Value::Bytes(k), Value::Bytes(n)) = (&vals[0], &vals[1]) else {
        return None;
    };
    s.seal(k, n, &frame(&vals[2..3])?, &plain_bytes(&vals[3])?)
}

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
    pub(super) fn draw_declared(&mut self, ty: &str) -> Dual<F> {
        let mut b = vec![0u8; type_len(ty)];
        self.rng.fill_bytes(&mut b);
        let label = self.label.clone();
        self.draws.push((label.clone(), Value::Bytes(b.clone())));
        self.fresh_bytes(label, false, b)
    }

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
                let val = if let Some(s) = &self.sym.schemes {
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
                } else {
                    let mut val = prf(profile, &tag, &vals).ok_or(Ev::Unbound)?;
                    val.truncate(len);
                    val
                };
                let val = Value::Bytes(val);
                let id = self.intern(false, &tag, syms, val.clone());
                self.atoms[id].label = format!("{}(..)", callee.name);
                Ok(Dual {
                    sym: Sym::Bytes(id),
                    val,
                })
            }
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
                    (None, None) => Err(Ev::Unbound),
                    (None, Some(_)) => Err(Ev::Unbound),
                    (Some(_), None) => Err(Ev::fatal(
                        "a ciphertext decrypts concretely but is no encryption of the run",
                    )),
                }
            }
        }
    }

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
        if op.as_str() == "dec" {
            self.rewrite_dec(&decl, &syms)?.ok_or(Ev::Unbound)
        } else {
            let len = type_len(expect.as_deref().unwrap_or("Bytes"));
            let id = self.intern_sym(false, &atom_tag(&decl, &op, len), syms);
            Ok(Sym::Bytes(id))
        }
    }
}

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
                        *used = true;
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
    let ideal_only: Vec<String> = (proto.prims.iter())
        .filter(|d| matches!(d.kind, PrimKind::Sig | PrimKind::Kem))
        .filter(|d| !super::ASYM_SCHEMES.contains(&d.scheme.name.as_str()))
        .map(|d| format!("`{}` ({})", d.name.name, d.scheme.name))
        .collect();
    let replayable = ideal_only.is_empty();
    *v = match (&*v, kind) {
        (
            Verdict::Violated {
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
        (Verdict::Violated { .. }, _) if real && replayable => return,
        (Verdict::Violated { summary, .. }, _) => {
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
