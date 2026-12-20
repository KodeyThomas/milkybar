//! WS20 part a's primitives in generated code (crates/milkybar-core/README.md, *Primitives*,
//! §3.2, §3.4 and §5): each declaration imports its scheme's `lib/lang` module, operations call
//! it on framed inputs, and each `psk` is drawn by its first sharing role's setup and handed to the
//! others as a `knows` import is, off the wire. The byte layout here is the one the attack engine's
//! concrete schemes compute (`milkybar_core::attack::Schemes`), so an attack trace replays:
//!
//! * `M.mac(k, x..)` is HMAC-SHA-256 under `k` of the items framed as `hash` frames its payload
//!   (`tag || LE32(len) || bytes`, a string item with tag 5), and `K.extract(s, x..)` is the same
//!   function under the salt `s`;
//! * `K.expand(p, i)` is HKDF-Expand of the one framed item `i`, to the binding's length;
//! * `E.enc(k, n, ad, m)` is ChaCha20-Poly1305 with the framed item `ad` as associated data and
//!   `m`'s sort tag and wire bytes as plaintext; `E.dec` checks the length and the sort tag of
//!   what it opens, and decodes it as the binding's annotation says.

use milkybar_core::ast::{BindingKind, BindingStmt, Expr, ExprKind, Ident, PrimKind, PskDecl};
use milkybar_core::span::Span;
use milkybar_lang::stdlib;

use super::{Gen, Helper, Op, Res, Scope, bytes_literal, field, reads, reject};
use crate::{AssertKind, Channel, Draw, EntryKind, Message, Primitive, Psk, Ty};

/// The `std/` module and import alias of a declaration. The alias carries the kind, so it never
/// meets a name of the prelude, the adapter or the generated code.
pub(crate) fn import(kind: PrimKind, name: &str, scheme: &str) -> (String, String) {
    (
        format!("std/{scheme}.mb"),
        format!("{}_{name}", kind.keyword()),
    )
}

/// The `lib/lang` bundle line of a scheme whose adapter is not yet importable: a `sig`'s, which
/// sits on a curve library (WS17 M7(b)/(c)).
fn legacy_bundle(kind: PrimKind, scheme: &str) -> Option<String> {
    (kind == PrimKind::Sig).then(|| format!("Sig-{scheme}"))
}

/// The `import` lines of a protocol's declarations, then a blank line; empty without any.
pub(crate) fn imports(g: &Gen) -> String {
    let lines: String = g
        .proto
        .prims
        .iter()
        .filter(|d| legacy_bundle(d.kind, &d.scheme.name).is_none())
        .map(|d| {
            let (path, alias) = import(d.kind, &d.name.name, &d.scheme.name);
            format!("import \"{path}\" as {alias};\n")
        })
        .collect();
    match lines.is_empty() {
        true => lines,
        false => lines + "\n",
    }
}

/// The files of each not-yet-importable scheme's bundle line that the backend's bundle lacks,
/// once each, tests stripped (see [`crate::Generated::libraries`]).
pub(crate) fn libraries(g: &Gen) -> String {
    // The backend's group code is in its own modules (WS17 M7(d)), so the root has none of it.
    let have: Vec<&str> = Vec::new();
    let mut files: Vec<&str> = Vec::new();
    for d in &g.proto.prims {
        let Some(line) = legacy_bundle(d.kind, &d.scheme.name) else {
            continue;
        };
        // A library that imports (WS17 M7) comes after its imports, with them blanked.
        for f in stdlib::import_closure(&stdlib::bundle(&line).unwrap_or_default()) {
            if !have.contains(&f) && !files.contains(&f) {
                files.push(f);
            }
        }
    }
    files
        .into_iter()
        .filter_map(|f| {
            let text = stdlib::file(f)?;
            Some(format!(
                "// ---- lib/lang/{f} ----\n{}",
                stdlib::unimported(&stdlib::strip_tests(text))
            ))
        })
        .collect()
}

/// Refuses a `sig` whose library cannot sit beside the backend's bundle or another `sig`'s:
/// each signature library brings its curve's `field Scalar`, and two curves' collide until
/// WS17 M7(b)/(c) make the curve libraries importable modules. Ed25519 runs with Ristretto255
/// or no group, BIP-340 with Secp256k1.
pub(crate) fn check_sig_libraries(g: &Gen) -> Res<()> {
    let fields = |f: &str| -> Vec<String> {
        let text = stdlib::file(f).unwrap_or_default();
        (text.lines())
            .filter_map(|l| l.strip_prefix("field ")?.split_whitespace().next())
            .map(str::to_string)
            .collect()
    };
    // The backend's group code is in modules now, but a field there still counts: lifting the
    // refusal is its own change (WS17 M7(b)/(c)).
    let adapter = g
        .backend
        .adapter
        .strip_prefix("std/")
        .unwrap_or(g.backend.adapter);
    let mut have = stdlib::import_closure(&[adapter]);
    let mut defined: Vec<String> = have.iter().flat_map(|f| fields(f)).collect();
    for d in &g.proto.prims {
        let Some(line) = legacy_bundle(d.kind, &d.scheme.name) else {
            continue;
        };
        for f in stdlib::bundle(&line).unwrap_or_default() {
            if have.contains(&f) {
                continue;
            }
            if let Some(clash) = fields(f).into_iter().find(|n| defined.contains(n)) {
                return reject(
                    format!(
                        "`sig {} = {}` cannot run on the VM beside this protocol's group or another `sig` yet: `lib/lang/{f}` defines field `{clash}` again (WS17 M7(b)/(c)); Ed25519 runs with Ristretto255 or no group, BIP-340 with Secp256k1",
                        d.name.name, d.scheme.name
                    ),
                    d.span,
                );
            }
            defined.extend(fields(f));
            have.push(f);
        }
    }
    Ok(())
}

/// The manifest's view of the declarations and `psk`s.
pub(crate) fn declarations(g: &Gen) -> (Vec<Primitive>, Vec<Psk>) {
    let primitives = g
        .proto
        .prims
        .iter()
        .map(|d| Primitive {
            name: d.name.name.clone(),
            kind: d.kind.keyword(),
            scheme: d.scheme.name.clone(),
            module: match legacy_bundle(d.kind, &d.scheme.name) {
                Some(_) => format!("lib/lang/mbs_{}.mb", d.scheme.name),
                None => import(d.kind, &d.name.name, &d.scheme.name).0,
            },
        })
        .collect();
    let psks = g
        .proto
        .psks
        .iter()
        .map(|p| {
            let holder = &p.roles[0].name;
            let r = g.roles.iter().position(|r| r.name == *holder);
            Psk {
                name: p.name.name.clone(),
                ty: r
                    .and_then(|r| g.roles[r].ty(&p.name.name))
                    .unwrap_or(Ty::BYTES),
                roles: p.roles.iter().map(|r| r.name.clone()).collect(),
            }
        })
        .collect();
    (primitives, psks)
}

/// The sort tag a plaintext of type `ty` is framed with, as `hash` items are tagged.
fn sort(ty: Ty) -> u8 {
    match ty {
        Ty::Scalar => 1,
        Ty::Point => 2,
        Ty::Bool => 4,
        Ty::Bytes(_) => 3,
        Ty::Counter => unreachable!("a Counter plaintext is refused"),
    }
}

impl Gen<'_> {
    /// The generated type of a declared type name (`E.Key`), `None` for a ciphertext, whose
    /// length depends on its plaintext.
    fn declared(&self, ty: &str) -> Option<Ty> {
        match self.proto.prim_item(ty)? {
            (_, "Nonce") => Some(Ty::Bytes(12)),
            (_, "Sig") => Some(Ty::Bytes(64)),
            _ => Some(Ty::BYTES),
        }
    }

    /// Whether a value of type `ty` may be bound under the annotation `ann`.
    pub(super) fn annotated(&self, ann: &str, ty: Ty) -> bool {
        match self.proto.prim_item(ann) {
            Some((_, "Ct")) => matches!(ty, Ty::Bytes(_)),
            Some(_) => self.declared(ann) == Some(ty),
            None => ann == ty.name(),
        }
    }

    /// `random(T)` of a declared type: a `Bytes<N>` draw.
    pub(super) fn random_declared(&self, ty: &str, span: Span) -> Res<Ty> {
        match self.declared(ty) {
            Some(t) => Ok(t),
            None => reject(
                format!("`random({ty})` is not a type a role can draw"),
                span,
            ),
        }
    }

    /// A fixed-length byte string as `bytes`.
    fn as_bytes(&mut self, code: &str, ty: Ty) -> String {
        match ty {
            Ty::BYTES => format!("wire::mb_bytes32({code})"),
            Ty::Bytes(n) => format!("{}({code})", self.helper(Helper::Bytes(n))),
            _ => unreachable!("only byte strings are taken as bytes"),
        }
    }

    /// `n` bytes of `bytes` code as `[u8; n]`.
    fn array_of(&mut self, code: &str, n: usize) -> String {
        format!("{}({code})", self.helper(Helper::Arr(n)))
    }

    /// One framed item and its length: `tag || LE32(len) || bytes`.
    fn item(&mut self, scope: &Scope, a: &Expr) -> Res<(String, usize)> {
        if let ExprKind::String(s) = &a.kind {
            return Ok((
                format!("wire::mb_item(5u8, {})", bytes_literal(s)),
                5 + s.len(),
            ));
        }
        let (c, ty) = self.expr(scope, a)?;
        let len = 5 + self.backend.wire_len(ty);
        Ok(match ty {
            Ty::Scalar => (format!("g::mb_item_scalar({c})"), len),
            Ty::Point => {
                if !self.backend.encodes_identity {
                    self.hashed.push((c.clone(), a.span, reads(a)));
                }
                (format!("g::mbg_item_point({c})"), len)
            }
            Ty::Bytes(_) => {
                let b = self.as_bytes(&c, ty);
                (format!("wire::mb_item(3u8, {b})"), len)
            }
            Ty::Bool => return reject("a Bool primitive input is not supported", a.span),
            Ty::Counter => {
                return reject(
                    "a Counter primitive input is not supported; use be_bytes",
                    a.span,
                );
            }
        })
    }

    /// The framed items `args`, concatenated, and their length.
    fn items(&mut self, scope: &Scope, args: &[Expr]) -> Res<(String, usize)> {
        let mut parts = Vec::new();
        let mut len = 0;
        for a in args {
            let (c, l) = self.item(scope, a)?;
            parts.push(c);
            len += l;
        }
        let code = match parts.is_empty() {
            true => "b\"\"".to_string(),
            false => parts.join(" + "),
        };
        Ok((code, len))
    }

    /// An HMAC key or salt as `bytes`: a string's bytes, or a byte string.
    fn key(&mut self, scope: &Scope, a: &Expr) -> Res<String> {
        if let ExprKind::String(s) = &a.kind {
            return Ok(bytes_literal(s));
        }
        match self.expr(scope, a)? {
            (c, t @ Ty::Bytes(_)) => Ok(self.as_bytes(&c, t)),
            (_, t) => reject(format!("a {} cannot key an HMAC", t.name()), a.span),
        }
    }

    /// An operand of exactly type `want`.
    fn operand(&mut self, scope: &Scope, a: &Expr, want: Ty, what: &str) -> Res<String> {
        match self.expr(scope, a)? {
            (c, t) if t == want => Ok(c),
            (_, t) => reject(format!("{what} has the wrong type, {}", t.name()), a.span),
        }
    }

    /// `m`'s sort tag and wire bytes, and its type.
    fn plaintext(&mut self, scope: &Scope, a: &Expr) -> Res<(String, Ty)> {
        let (c, ty) = self.expr(scope, a)?;
        let wire = match ty {
            Ty::Scalar => format!("wire::mb_bytes32(g::mbg_scalar_encode({c}))"),
            Ty::Point => {
                if !self.backend.encodes_identity {
                    self.hashed.push((c.clone(), a.span, reads(a)));
                }
                format!("g::mbg_point_bytes({c})")
            }
            Ty::Bytes(_) => self.as_bytes(&c, ty),
            Ty::Bool => return reject("a Bool plaintext is not supported", a.span),
            Ty::Counter => {
                return reject("a Counter plaintext is not supported; use be_bytes", a.span);
            }
        };
        Ok((format!("wire::mb_le({}u64, 1u64) + {wire}", sort(ty)), ty))
    }

    /// A ciphertext's length for a plaintext of type `ty`: the sort tag, the wire bytes, the tag.
    fn ct_len(&self, ty: Ty) -> usize {
        1 + self.backend.wire_len(ty) + 16
    }

    /// `NAME.op(args)` other than `E.dec`, which [`Gen::bind_dec`] emits.
    pub(super) fn prim_call(
        &mut self,
        scope: &Scope,
        callee: &Ident,
        args: &[Expr],
        span: Span,
    ) -> Res<(String, Ty)> {
        let Some((d, op)) = self.proto.prim_item(&callee.name) else {
            return reject(format!("unsupported call `{}`", callee.name), span);
        };
        let (_, alias) = import(d.kind, &d.name.name, &d.scheme.name);
        let expect = self.expect.take();
        match (d.kind, op, args) {
            (PrimKind::Mac, "mac", [k, rest @ ..]) | (PrimKind::Kdf, "extract", [k, rest @ ..])
                if !rest.is_empty() =>
            {
                let key = self.key(scope, k)?;
                let (payload, len) = self.items(scope, rest)?;
                self.hash_input = self.hash_input.max(len + 128);
                Ok((format!("{alias}::{op}({key}, {payload})"), Ty::BYTES))
            }
            (PrimKind::Kdf, "expand", [prk, info]) => {
                let ty = expect
                    .as_deref()
                    .and_then(|t| self.declared(t))
                    .unwrap_or(Ty::BYTES);
                let n = self.backend.wire_len(ty);
                let prk = self.key(scope, prk)?;
                let (info, len) = self.item(scope, info)?;
                self.hash_input = self.hash_input.max(len + 64 + n);
                let out = format!("{alias}::expand({prk}, {info}, {n}u64)");
                Ok((self.array_of(&out, n), ty))
            }
            (PrimKind::Aead, "enc", [k, n, ad, m]) => {
                let k = self.operand(scope, k, Ty::BYTES, "an AEAD key")?;
                let n = self.operand(scope, n, Ty::Bytes(12), "an AEAD nonce")?;
                let (ad, ad_len) = self.item(scope, ad)?;
                let (pt, ty) = self.plaintext(scope, m)?;
                let c = self.ct_len(ty);
                self.hash_input = self.hash_input.max(ad_len + c + 64);
                let out = format!("{alias}::enc({k}, {n}, {ad}, {pt})");
                Ok((self.array_of(&out, c), Ty::Bytes(c)))
            }
            (PrimKind::Sig, _, _) if !matches!(d.scheme.name.as_str(), "ed25519" | "bip340") => {
                reject(
                    format!(
                        "`{}` has no VM implementation: its DER signatures have no fixed length, and its theory is best-effort, so its attacks stay UNKNOWN",
                        d.scheme.name
                    ),
                    span,
                )
            }
            (PrimKind::Sig, "pk", [sk]) => {
                let sk = self.operand(scope, sk, Ty::BYTES, "a secret key")?;
                Ok((format!("mbs_{}_pk({sk})", d.scheme.name), Ty::BYTES))
            }
            (PrimKind::Sig, "sign", [sk, rest @ ..]) if !rest.is_empty() => {
                let sk = self.operand(scope, sk, Ty::BYTES, "a secret key")?;
                let (msg, len) = self.items(scope, rest)?;
                self.hash_input = self.hash_input.max(len + 192);
                let code = format!("mbs_{}_sign({sk}, {msg})", d.scheme.name);
                Ok((code, Ty::Bytes(64)))
            }
            (PrimKind::Sig, "verify", [pk, rest @ .., t]) if !rest.is_empty() => {
                let pk = self.operand(scope, pk, Ty::BYTES, "a public key")?;
                let (msg, len) = self.items(scope, rest)?;
                let t = self.operand(scope, t, Ty::Bytes(64), "a signature")?;
                self.hash_input = self.hash_input.max(len + 192);
                let code = format!("mbs_{}_verify({pk}, {msg}, {t})", d.scheme.name);
                Ok((code, Ty::Bool))
            }
            (PrimKind::Kem, "pk", [sk]) => {
                let sk = self.operand(scope, sk, Ty::BYTES, "a secret key")?;
                Ok((format!("{alias}::pk({sk})"), Ty::BYTES))
            }
            (PrimKind::Kem, "encaps", [pk, r]) => {
                let pk = self.operand(scope, pk, Ty::BYTES, "a public key")?;
                let r = self.operand(scope, r, Ty::BYTES, "the coins")?;
                Ok((format!("{alias}::encaps({pk}, {r})"), Ty::BYTES))
            }
            (PrimKind::Kem, "key" | "decaps", _) => reject(
                format!(
                    "`{}` must be the whole right-hand side of a binding",
                    callee.name
                ),
                span,
            ),
            (PrimKind::Aead, "dec", _) => reject(
                "`E.dec` must be the whole right-hand side of an annotated binding",
                span,
            ),
            _ => reject(format!("`{}` has the wrong arguments", callee.name), span),
        }
    }

    /// `let v: T = E.dec(k, n, ad, c);`: open, then require the plaintext's length and sort tag
    /// and decode it as `T`; any failure is the role's `REVERT` (kind `decrypt`), as the runtime
    /// aborts a role whose `E.dec` fails.
    pub(super) fn bind_dec(
        &mut self,
        r: usize,
        e: usize,
        b: &BindingStmt,
        alias: &str,
        args: &[Expr],
    ) -> Res<()> {
        let scope = Scope::Role(r, None);
        let Some(ann) = &b.ty else {
            return reject("`E.dec` needs a type annotation", b.span);
        };
        let ty = match ann.name.as_str() {
            "Scalar" => Ty::Scalar,
            "Point" => Ty::Point,
            "Bytes" => Ty::BYTES,
            t => match self.declared(t) {
                Some(t) => t,
                None => return reject(format!("`E.dec` cannot decode a {t}"), ann.span),
            },
        };
        let [k, n, ad, c] = args else {
            return reject(
                "`E.dec` takes a key, a nonce, an ad and a ciphertext",
                b.span,
            );
        };
        let k = self.operand(&scope, k, Ty::BYTES, "an AEAD key")?;
        let n = self.operand(&scope, n, Ty::Bytes(12), "an AEAD nonce")?;
        let (ad, ad_len) = self.item(&scope, ad)?;
        let want = self.ct_len(ty);
        let c = match self.expr(&scope, c)? {
            (c, t @ Ty::Bytes(l)) if l == want => self.as_bytes(&c, t),
            _ => {
                return reject(
                    format!("this ciphertext cannot hold a {}", ann.name),
                    b.span,
                );
            }
        };
        self.hash_input = self.hash_input.max(ad_len + want + 64);
        self.check_hashed(r, e);
        self.tmp += 1;
        let p = format!("mbp_plain_{}", self.tmp);
        let w = self.backend.wire_len(ty);
        let (var, kind, read) = (&b.name.name, b.kind, reads(&b.value));
        let code = |s: String| Op::Bind {
            var: var.clone(),
            code: s,
            span: b.span,
            kind,
            reads: read.clone(),
        };
        let check = |s: String| Op::Assert {
            code: s,
            span: b.span,
            kind: AssertKind::Decrypt,
            reads: read.clone(),
        };
        let open = code(format!("let {p} = {alias}::dec({k}, {n}, {ad}, {c});"));
        self.push(r, e, open);
        self.push(r, e, check(format!("len({p}) == {}u64", 1 + w)));
        self.push(r, e, check(format!("{p}[0u64] == {}u8", sort(ty))));
        let body = format!("{p}[1u64..{}u64]", 1 + w);
        let dst = format!("st.{}", field(var));
        match ty {
            Ty::Scalar | Ty::Point => {
                let (decode, part) = match ty {
                    Ty::Scalar => ("g::mb_scalar_decode", "v"),
                    _ => ("g::mbg_decode", "p"),
                };
                let d = format!("{p}_d");
                self.push(r, e, code(format!("let {d} = {decode}({body});")));
                self.push(r, e, check(format!("{d}.ok")));
                self.push(r, e, code(format!("{dst} = {d}.{part};")));
            }
            _ => {
                let v = self.array_of(&body, w);
                self.push(r, e, code(format!("{dst} = {v};")));
            }
        }
        self.bind_field(r, &b.name.name, ty, b.span)
    }

    /// `let k = Q.key(pk, r);` or `Q.decaps(sk, c)`: the shared secret, and the role's `REVERT`
    /// (kind `decrypt`) when the Diffie-Hellman output is all zero, as RFC 9180 aborts.
    pub(super) fn bind_kem(
        &mut self,
        r: usize,
        e: usize,
        b: &BindingStmt,
        (alias, op): (&str, &str),
        args: &[Expr],
    ) -> Res<()> {
        let scope = Scope::Role(r, None);
        let [a, c] = args else {
            return reject(format!("`{op}` takes two arguments"), b.span);
        };
        let (what, other) = match op {
            "key" => ("a public key", "the coins"),
            _ => ("a secret key", "a ciphertext"),
        };
        let a = self.operand(&scope, a, Ty::BYTES, what)?;
        let c = self.operand(&scope, c, Ty::BYTES, other)?;
        self.check_hashed(r, e);
        self.tmp += 1;
        let t = format!("mbp_kem_{}", self.tmp);
        let (var, kind, read) = (&b.name.name, b.kind, reads(&b.value));
        let code = |s: String| Op::Bind {
            var: var.clone(),
            code: s,
            span: b.span,
            kind,
            reads: read.clone(),
        };
        self.push(r, e, code(format!("let {t} = {alias}::{op}({a}, {c});")));
        let check = Op::Assert {
            code: format!("{t}.ok"),
            span: b.span,
            kind: AssertKind::Decrypt,
            reads: read.clone(),
        };
        self.push(r, e, check);
        self.push(r, e, code(format!("st.{} = {t}.k;", field(var))));
        self.bind_field(r, var, Ty::BYTES, b.span)
    }

    /// Each `psk`: its first sharing role draws it in a setup entry of its own, and exports it to
    /// the others as a `knows` import, which the network never sees. These entries run before
    /// every other role-level item, as the runtime holds a `psk` before any role runs.
    pub(super) fn provision_psks(&mut self) -> Res<()> {
        let psks: Vec<&PskDecl> = self.proto.psks.iter().collect();
        let mut opened: Vec<Option<usize>> = vec![None; self.roles.len()];
        for p in psks {
            let (holder, others) = match p.roles.split_first() {
                Some(split) => split,
                None => return reject("a `psk` names no role", p.span),
            };
            let h = self.role_index(holder)?;
            let ty = self.random_declared(&p.ty.name, p.ty.span)?;
            let name = &p.name.name;
            let e = match opened[h] {
                Some(e) => e,
                None => {
                    let n = self.roles[h].entries.len();
                    *opened[h].insert(self.open(h, EntryKind::Setup(n), (0, 0, 0, false)))
                }
            };
            let code = self.draw((h, e), name, None, ty, false);
            let op = Op::Bind {
                var: name.clone(),
                code: format!("st.{} = {code};", field(name)),
                span: p.span,
                kind: BindingKind::Secret,
                reads: Vec::new(),
            };
            self.push(h, e, op);
            self.bind_field(h, name, ty, p.span)?;
            self.roles[h].bound_in.insert(name.clone(), e);
            for other in others {
                let r = self.role_index(other)?;
                if r == h {
                    return reject(
                        format!("`{}` shares the `psk` twice", other.name),
                        other.span,
                    );
                }
                let m = self.message(
                    Message {
                        from: holder.name.clone(),
                        to: other.name.clone(),
                        var: name.clone(),
                        ty,
                        channel: Channel::Known,
                    },
                    p.span,
                );
                let n = self.roles[r].entries.len();
                let into = self.open(r, EntryKind::Setup(n), (0, 0, 0, true));
                self.push(h, e, Op::Send(m));
                self.push(r, into, Op::Recv(m));
                self.bind_field(r, name, ty, p.span)?;
                self.roles[r].bound_in.insert(name.clone(), into);
            }
        }
        Ok(())
    }

    /// Record a draw of `role.var` in entry `e` and return the code reading it; a `public` draw
    /// (a `let` binding's) is declassified.
    pub(super) fn draw(
        &mut self,
        (role, e): (usize, usize),
        var: &str,
        step: Option<&str>,
        ty: Ty,
        public: bool,
    ) -> String {
        let len = match ty {
            Ty::Bytes(n) => n,
            _ => self.backend.profile.group.spec().wide_len,
        };
        self.draws.push(Draw {
            role: self.roles[role].name.clone(),
            var: var.to_string(),
            step: step.map(str::to_string),
            ty,
            len,
        });
        let draws = &mut self.roles[role].entries[e].entry.draws;
        draws.push(self.draws.len() - 1);
        let k = draws.len() - 1;
        let rnd = match public {
            true => format!("declassify(rnd_{k}, \"label:let\")"),
            false => format!("rnd_{k}"),
        };
        match ty {
            Ty::Scalar => format!("g::mb_scalar_from_wide({rnd})"),
            Ty::BYTES => format!("mbp_first32({rnd})"),
            Ty::Bytes(n) => format!("{}({rnd})", self.helper(Helper::First(n))),
            _ => unreachable!("a draw is a scalar or bytes"),
        }
    }
}
