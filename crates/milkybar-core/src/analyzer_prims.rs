//! The primitive declarations of WS20 part a (`crates/milkybar-core/README.md`, "Primitives"):
//! `mac`, `kdf`, `aead`, `sig` and `kem` declarations, their qualified operations and types, and
//! `psk`; `hash` declarations, the optional group's phase W and the `M0200` codes (WS20 M2).

use std::collections::{BTreeMap, BTreeSet};

use super::{BaseLabel, Binding, Ctx, Flow, RESERVED_NAMES, SyntheticTag, Ty};
use crate::ast::{self, BindingKind, Expr, ExprKind, LocalStmt, PrimKind, RoleItem, StepItem};
use crate::codes;
use crate::span::Span;

/// The types `random` draws: keys, nonces, PRKs, secret keys and KEM coins, never a
/// ciphertext, a tag, a public key or a signature.
const DRAWN: [&str; 5] = ["Key", "Nonce", "Prk", "Sk", "Coins"];

impl Ctx<'_> {
    /// Declarations: a known scheme of the right kind, a name no role, generator, `fn` or other
    /// declaration uses; `psk`: a declared key type and at least two distinct, existing roles.
    /// Also warns when one block encrypts twice under one nonce binding.
    pub(super) fn validate_prims(&mut self) {
        let proto = self.proto;
        let mut names = BTreeSet::new();
        for d in &proto.prims {
            let name = d.name.name.as_str();
            let clash = if RESERVED_NAMES.contains(&name) {
                Some((codes::RESERVED_NAME, "is reserved"))
            } else if !names.insert(name) {
                Some((codes::DUPLICATE_NAME, "is declared twice"))
            } else if self.roles_by_name.contains_key(name) {
                Some((codes::NAME_CLASH, "collides with a role"))
            } else if self.group_generator_by_name.contains_key(name) {
                Some((codes::NAME_CLASH, "collides with a group generator"))
            } else if proto.fns.iter().any(|f| f.name.name == name) {
                Some((codes::NAME_CLASH, "collides with a `fn`"))
            } else {
                None
            };
            if let Some((_, why)) = clash {
                self.error(
                    codes::DECL_NAME,
                    format!("declaration name `{name}` {why}"),
                    d.name.span,
                );
            }
            if !d.kind.schemes().contains(&d.scheme.name.as_str()) {
                self.error(
                    codes::UNKNOWN_SCHEME,
                    format!(
                        "`{}` is not a scheme for `{}` (expected `{}`)",
                        d.scheme.name,
                        d.kind.keyword(),
                        d.kind.schemes().join("`, `")
                    ),
                    d.scheme.span,
                );
            }
        }
        for h in &proto.hashes {
            let name = h.name.name.as_str();
            let clash = if RESERVED_NAMES.contains(&name) {
                Some("is reserved")
            } else if !names.insert(name) {
                Some("is declared twice")
            } else if self.roles_by_name.contains_key(name) {
                Some("collides with a role")
            } else if self.group_generator_by_name.contains_key(name) {
                Some("collides with a group generator")
            } else if proto.fns.iter().any(|f| f.name.name == name) {
                Some("collides with a `fn`")
            } else {
                None
            };
            if let Some(why) = clash {
                self.error(
                    codes::DECL_NAME,
                    format!("declaration name `{name}` {why}"),
                    h.name.span,
                );
            }
            if !ast::HASH_SCHEMES.contains(&h.scheme.name.as_str()) {
                let d = crate::span::Diagnostic::error(
                    codes::UNKNOWN_SCHEME,
                    format!("`{}` is not a scheme for `hash` (expected `{}`)", h.scheme.name, ast::HASH_SCHEMES.join("`, `")),
                    h.scheme.span,
                )
                .with_help("`sha3_256` and `keccak_256` wait for the engine and the runtime to hash with them; a protocol has one hash (WS20 part a, decision 2)");
                self.diags.push(d);
            }
        }
        // One hash per protocol: the `hash` declaration's, which the group's `hash` clause, if
        // there is a group, must name too (WS20 part a, §3.1).
        if let Some(extra) = proto.hashes.get(1) {
            self.error(
                codes::ONE_HASH,
                "a protocol has one `hash` declaration".to_string(),
                extra.span,
            );
        }
        if let (Some(h), Ok(profile)) = (proto.hashes.first(), proto.group_profile())
            && profile.grouped
            && h.scheme.name != profile.hash.spec().name
            && ast::HASH_SCHEMES.contains(&h.scheme.name.as_str())
        {
            self.error(
                codes::ONE_HASH,
                format!(
                    "`hash {}` names `{}`, but the group hashes with `{}`",
                    h.name.name,
                    h.scheme.name,
                    profile.hash.spec().name
                ),
                h.scheme.span,
            );
        }
        let mut psks = BTreeSet::new();
        for p in &proto.psks {
            if !psks.insert(p.name.name.as_str()) {
                self.error(
                    codes::PSK_DECL,
                    format!("duplicate psk `{}`", p.name.name),
                    p.name.span,
                );
            }
            if !matches!(self.ty_of_name(&p.ty.name), Ty::Prim(_, "Key")) {
                self.error(
                    codes::PSK_DECL,
                    format!(
                        "a psk's type must be a declared key type, such as `E.Key`, not `{}`",
                        p.ty.name
                    ),
                    p.ty.span,
                );
            }
            let mut roles = BTreeSet::new();
            for r in &p.roles {
                if !self.roles_by_name.contains_key(&r.name) {
                    self.error(
                        codes::PSK_DECL,
                        format!("unknown role `{}` in psk", r.name),
                        r.span,
                    );
                } else if !roles.insert(r.name.as_str()) {
                    self.error(
                        codes::PSK_DECL,
                        format!("role `{}` is named twice", r.name),
                        r.span,
                    );
                }
            }
            if p.roles.len() < 2 {
                self.error(
                    codes::PSK_DECL,
                    "a psk is shared by at least two roles".to_string(),
                    p.span,
                );
            }
        }
        self.warn_nonce_reuse();
    }

    /// Warning: one block encrypts twice under one nonce binding, which makes the AEAD theory
    /// best-effort (WS20 part a, §3.3 item 2, and §4).
    fn warn_nonce_reuse(&mut self) {
        let proto = self.proto;
        let blocks = proto
            .roles
            .iter()
            .map(|r| {
                r.items
                    .iter()
                    .filter_map(|i| match i {
                        RoleItem::Binding(b) => Some(&b.value),
                        RoleItem::Knows(_) => None,
                    })
                    .collect::<Vec<_>>()
            })
            .chain(proto.steps.iter().flat_map(|s| &s.items).filter_map(|i| {
                match i {
                    StepItem::RoleBlock(rb) => Some(
                        rb.stmts
                            .iter()
                            .map(|s| match s {
                                LocalStmt::Binding(b) => &b.value,
                                LocalStmt::Assert(a) => &a.expr,
                                LocalStmt::Set(s) => &s.value,
                            })
                            .collect(),
                    ),
                    StepItem::Send(_) => None,
                }
            }));
        let mut warnings = Vec::new();
        for exprs in blocks {
            let mut seen: BTreeMap<String, usize> = BTreeMap::new();
            for e in exprs {
                for (nonce, span) in enc_nonces(proto, e) {
                    let n = seen.entry(nonce.clone()).or_default();
                    *n += 1;
                    if *n == 2 {
                        warnings.push((nonce, span));
                    }
                }
            }
        }
        for (nonce, span) in warnings {
            self.warning(codes::NONCE_REUSE,
                format!("the nonce `{nonce}` encrypts twice in this block; an AEAD nonce must be unique per key"),
                span,
            );
        }
    }

    /// Every sharing role holds a `psk` as a role-level `secret`.
    pub(super) fn register_psks(&mut self) {
        for p in &self.proto.psks {
            let ty = self.ty_of_name(&p.ty.name);
            let name = &p.name.name;
            for r in &p.roles {
                let Some(&role) = self.roles_by_name.get(&r.name) else {
                    continue;
                };
                if RESERVED_NAMES.contains(&name.as_str())
                    || self.group_generator_by_name.contains_key(name)
                    || self.roles[role].scope.contains_key(name)
                {
                    self.error(
                        codes::PSK_DECL,
                        format!("psk name `{name}` is taken"),
                        p.name.span,
                    );
                    continue;
                }
                let id = self.bindings.len();
                self.bindings.push(Binding {
                    id,
                    name: name.clone(),
                    role,
                    kind: BindingKind::Secret,
                    synthetic: SyntheticTag::Normal,
                    flow: Some(secret_flow(ty, BTreeSet::new())),
                    derived_from_random: true,
                    span: p.span,
                    source: None,
                });
                self.roles[role].scope.insert(name.clone(), id);
            }
        }
    }

    /// The type a name denotes: a built-in, or a declaration's `NAME.Type`; `Ty::Error` if none.
    pub(super) fn ty_of_name(&self, name: &str) -> Ty {
        let Some((decl, item)) = name.split_once('.') else {
            return Ty::from_name(name).unwrap_or(Ty::Error);
        };
        self.proto
            .prims
            .iter()
            .position(|d| d.name.name == decl)
            .and_then(|i| {
                let ty = self.proto.prims[i]
                    .kind
                    .types()
                    .iter()
                    .find(|t| **t == item)?;
                Some(Ty::Prim(i, ty))
            })
            .unwrap_or(Ty::Error)
    }

    /// A type as the protocol spells it: `E.Key`, `Scalar`.
    pub(super) fn ty_label(&self, ty: Ty) -> String {
        match ty {
            Ty::Prim(i, t) => format!("{}.{t}", self.proto.prims[i].name.name),
            other => other.name().to_string(),
        }
    }

    /// The type `random(E.Key)` draws.
    pub(super) fn prim_random_ty(&mut self, name: &str, span: Span) -> Ty {
        let ty = self.ty_of_name(name);
        match ty {
            Ty::Prim(_, t) if DRAWN.contains(&t) => ty,
            Ty::Prim(..) => {
                self.error(
                    codes::PRIM_TYPE,
                    format!("random() cannot draw a `{name}`"),
                    span,
                );
                Ty::Error
            }
            _ => {
                self.error(codes::PRIM_TYPE, format!("unknown type `{name}`"), span);
                Ty::Error
            }
        }
    }

    /// `NAME.op(args)` for a declaration `NAME` (WS20 part a, §2's operation table).
    pub(super) fn flow_prim(
        &mut self,
        callee: &ast::Ident,
        args: &[Expr],
        expr: &Expr,
        role_idx: usize,
    ) -> Flow {
        let annotation = self.annotation.take();
        let Some((decl, op)) = callee.name.split_once('.') else {
            return Flow::poison();
        };
        let Some(index) = self.proto.prims.iter().position(|d| d.name.name == decl) else {
            self.error(
                codes::PRIM_OP,
                format!("unknown primitive `{decl}`"),
                callee.span,
            );
            return Flow::poison();
        };
        let kind = self.proto.prims[index].kind;
        let own = |t: &'static str| Ty::Prim(index, t);
        let arity = match (kind, op) {
            (PrimKind::Mac, "mac") | (PrimKind::Kdf, "extract") => 2..=usize::MAX,
            (PrimKind::Kdf, "expand") => 2..=2,
            (PrimKind::Aead, "enc" | "dec") => 4..=4,
            (PrimKind::Sig | PrimKind::Kem, "pk") => 1..=1,
            (PrimKind::Sig, "sign") => 2..=usize::MAX,
            (PrimKind::Sig, "verify") => 3..=usize::MAX,
            (PrimKind::Kem, "encaps" | "key" | "decaps") => 2..=2,
            _ => {
                self.error(
                    codes::PRIM_OP,
                    format!(
                        "`{decl}` is a `{}` declaration, which has no operation `{op}`",
                        kind.keyword()
                    ),
                    callee.span,
                );
                return Flow::poison();
            }
        };
        if !arity.contains(&args.len()) {
            self.error(
                codes::PRIM_OP,
                format!(
                    "`{}` takes {} arguments, got {}",
                    callee.name,
                    arity_text(&arity),
                    args.len()
                ),
                expr.span,
            );
            return Flow::poison();
        }
        // The result type of `dec` and `expand` is the binding's annotation.
        let result = match op {
            "dec" | "expand" => {
                let Some(ann) = annotation else {
                    self.error(codes::PRIM_ANNOTATION,
                        format!("`{}` must be the whole right-hand side of a binding with a type annotation", callee.name),
                        expr.span,
                    );
                    return Flow::poison();
                };
                let ty = self.ty_of_name(&ann.name);
                let allowed = match op {
                    "dec" => !matches!(ty, Ty::Bool | Ty::Error),
                    _ => ty == Ty::BYTES || matches!(ty, Ty::Prim(_, t) if DRAWN.contains(&t)),
                };
                if !allowed {
                    self.error(
                        codes::PRIM_ANNOTATION,
                        format!("`{}` cannot produce a `{}`", callee.name, ann.name),
                        ann.span,
                    );
                    return Flow::poison();
                }
                ty
            }
            "mac" => own("Tag"),
            "extract" => own("Prk"),
            "pk" => own("Pk"),
            "sign" => own("Sig"),
            "verify" => Ty::Bool,
            "key" | "decaps" => own("Key"),
            _ => own("Ct"),
        };
        // Each argument: a value of the expected type, a payload item, or (for the AEAD's
        // associated data, the KDF's salt and info) a string literal.
        let mut expected: Vec<Option<Ty>> = match op {
            "mac" => vec![Some(own("Key"))],
            "extract" => vec![None],
            "expand" => vec![Some(own("Prk")), None],
            "enc" => vec![Some(own("Key")), Some(own("Nonce")), None, None],
            "dec" => vec![Some(own("Key")), Some(own("Nonce")), None, Some(own("Ct"))],
            "pk" | "sign" => vec![Some(own("Sk"))],
            "verify" => vec![Some(own("Pk"))],
            "encaps" | "key" => vec![Some(own("Pk")), Some(own("Coins"))],
            _ => vec![Some(own("Sk")), Some(own("Ct"))],
        };
        // `S.verify(vk, items.., t)`: the signature comes last.
        if op == "verify" {
            expected.resize(args.len() - 1, None);
            expected.push(Some(own("Sig")));
        }
        let string_ok = |i: usize| match op {
            "extract" => i == 0,
            "expand" => i == 1,
            "enc" | "dec" => i == 2,
            "sign" => i > 0,
            "verify" => i > 0 && i + 1 < args.len(),
            _ => false,
        };
        let mut flows = Vec::new();
        for (i, a) in args.iter().enumerate() {
            if string_ok(i) && matches!(a.kind, ExprKind::String(_)) {
                continue;
            }
            let f = self.expr_flow(a, role_idx);
            if self.is_poison(&f) {
                return Flow::poison();
            }
            let fits = match expected.get(i).copied().flatten() {
                Some(t) => f.ty == t,
                None => matches!(f.ty, Ty::Scalar | Ty::Point | Ty::Bytes(_) | Ty::Prim(..)),
            };
            if !fits {
                let want = match expected.get(i).copied().flatten() {
                    Some(t) => format!("a `{}`", self.ty_label(t)),
                    None => "a `Scalar`, `Point`, `Bytes` or declared value".to_string(),
                };
                self.error(
                    codes::PRIM_ARG,
                    format!(
                        "argument {} of `{}` must be {want}, found `{}`",
                        i + 1,
                        callee.name,
                        self.ty_label(f.ty)
                    ),
                    a.span,
                );
                return Flow::poison();
            }
            flows.push((i, f));
        }
        let deps: BTreeSet<_> = flows.iter().flat_map(|(_, f)| f.all_nonce_deps()).collect();
        let key_secret = flows
            .iter()
            .find(|(i, _)| *i == 0)
            .is_some_and(|(_, f)| f.base != BaseLabel::Public || f.has_secret_term);
        let any_secret = flows.iter().any(|(_, f)| {
            f.base != BaseLabel::Public || f.has_secret_term || !f.all_nonce_deps().is_empty()
        });
        let items_secret = flows.iter().any(|(i, f)| {
            *i > 0
                && (f.base != BaseLabel::Public
                    || f.has_secret_term
                    || !f.all_nonce_deps().is_empty())
        });
        match op {
            // A tag or a ciphertext under a secret key reveals nothing of its inputs; nor does
            // a public key, a KEM ciphertext or a signature's verdict.
            "mac" | "enc" if key_secret => Flow::public(result),
            "pk" | "encaps" | "verify" => Flow::public(result),
            // A signature reveals its message (the theory's `msg` rule), never its key.
            "sign" if items_secret => secret_flow(result, deps),
            "sign" => Flow::public(result),
            _ if any_secret => secret_flow(result, deps),
            _ => Flow::public(result),
        }
    }
}

fn secret_flow(ty: Ty, residue: BTreeSet<usize>) -> Flow {
    Flow {
        base: BaseLabel::Secret,
        has_secret_term: true,
        residue_nonce_deps: residue,
        ..Flow::public(ty)
    }
}

fn arity_text(r: &std::ops::RangeInclusive<usize>) -> String {
    match *r.end() {
        usize::MAX => format!("at least {}", r.start()),
        n => n.to_string(),
    }
}

/// The nonce identifiers of every `E.enc` call in `e`, for an AEAD declaration `E`.
fn enc_nonces(proto: &ast::Protocol, e: &Expr) -> Vec<(String, Span)> {
    let mut out = Vec::new();
    let mut stack = vec![e];
    while let Some(e) = stack.pop() {
        match &e.kind {
            ExprKind::Call { callee, args } => {
                if let Some((d, "enc")) = proto.prim_item(&callee.name)
                    && d.kind == PrimKind::Aead
                    && let Some(Expr {
                        kind: ExprKind::Ident(n),
                        span,
                    }) = args.get(1)
                {
                    out.push((n.clone(), *span));
                }
                stack.extend(args);
            }
            ExprKind::Unary { expr, .. } => stack.push(expr),
            ExprKind::Binary { left, right, .. } => stack.extend([&**left, &**right]),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::analyzer::analyze;
    use crate::parser::parse_str;
    use crate::span::Severity;

    /// The diagnostics of a two-role protocol with `decls` and `body`.
    fn diags(decls: &str, body: &str) -> Vec<(Severity, String)> {
        let src =
            format!("protocol P {{ {decls} role A {{}} role B {{}} {body} goal secrecy A.x; }}");
        let proto = parse_str(&src).unwrap_or_else(|e| panic!("parse: {e:?}"));
        analyze(&proto)
            .into_iter()
            .map(|d| (d.severity, d.message))
            .collect()
    }

    fn errors(decls: &str, body: &str) -> Vec<String> {
        diags(decls, body)
            .into_iter()
            .filter_map(|(s, m)| (s == Severity::Error).then_some(m))
            .collect()
    }

    const SEND: &str = r#"step s { A { secret x = random(Bytes); nonce n = random(E.Nonce); let c = E.enc(k, n, "ad", x); } A -> B: n; A -> B: c; }
        step r { B { let p: Bytes = E.dec(k, n, "ad", c); } }"#;

    #[test]
    fn a_psk_channel_passes() {
        let decls = "aead E = chacha20_poly1305; psk k: E.Key shared A, B;";
        assert_eq!(errors(decls, SEND), Vec::<String>::new());
    }

    #[test]
    fn declarations_are_checked() {
        let cases = [
            (
                "aead E = hkdf_sha256; psk k: E.Key shared A, B;",
                "not a scheme for `aead`",
            ),
            (
                "aead E = chacha20_poly1305; psk k: E.Nonce shared A, B;",
                "Key",
            ),
            ("aead E = chacha20_poly1305; psk k: E.Key shared A;", "two"),
            (
                "aead E = chacha20_poly1305; psk k: E.Key shared A, C;",
                "unknown role `C`",
            ),
            (
                "aead E = chacha20_poly1305; aead E = chacha20_poly1305; psk k: E.Key shared A, B;",
                "E",
            ),
        ];
        for (decls, want) in cases {
            let errs = errors(decls, SEND);
            assert!(errs.iter().any(|m| m.contains(want)), "{decls}: {errs:?}");
        }
    }

    #[test]
    fn operations_are_typed() {
        let decls = "aead E = chacha20_poly1305; mac M = hmac_sha256; psk k: E.Key shared A, B;";
        let cases = [
            // `dec` names its plaintext type.
            (
                r#"step s { A { let c = random(Bytes); let p = E.dec(k, c, "ad", c); } }"#,
                "annotation",
            ),
            // A tag is not drawn, it is computed.
            ("step s { A { let t = random(M.Tag); } }", "cannot draw"),
            // The key of `enc` is an `E.Key`.
            (
                r#"step s { A { let j = random(Bytes); nonce n = random(E.Nonce); let c = E.enc(j, n, "ad", j); } }"#,
                "E.Key",
            ),
            ("step s { A { let t = M.mac(k); } }", "arguments"),
        ];
        for (body, want) in cases {
            let errs = errors(
                decls,
                &format!("{body} step z {{ A {{ secret x = random(Bytes); }} }}"),
            );
            assert!(errs.iter().any(|m| m.contains(want)), "{body}: {errs:?}");
        }
    }

    #[test]
    fn a_nonce_encrypting_twice_warns() {
        let decls = "aead E = chacha20_poly1305; psk k: E.Key shared A, B;";
        let body = r#"step s { A { secret x = random(Bytes); nonce n = random(E.Nonce); let c = E.enc(k, n, "a", x); let d = E.enc(k, n, "b", x); } A -> B: c; A -> B: d; }"#;
        let warned = diags(decls, body)
            .into_iter()
            .any(|(s, m)| s == Severity::Warning && m.contains("unique per key"));
        assert!(warned);
    }

    #[test]
    fn a_ciphertext_under_a_secret_key_is_public() {
        // `c` is sent with no `reveal`; `k` and `x` are secret.
        let decls = "aead E = chacha20_poly1305; psk k: E.Key shared A, B;";
        assert!(errors(decls, SEND).is_empty());
        // Under a public key it is as secret as its plaintext.
        let body = SEND.replace("E.enc(k,", "E.enc(j,").replace(
            "nonce n = random(E.Nonce);",
            "nonce n = random(E.Nonce); let j = random(E.Key);",
        );
        let errs = errors(decls, &body);
        assert!(errs.iter().any(|m| m.contains("`c`")), "{errs:?}");
    }

    /// The codes of a protocol's diagnostics.
    fn codes(src: &str) -> Vec<&'static str> {
        let proto = parse_str(src).unwrap_or_else(|e| panic!("parse: {e:?}"));
        analyze(&proto).into_iter().map(|d| d.code).collect()
    }

    #[test]
    fn hash_declarations_and_phase_w() {
        use crate::codes::*;
        let p = |decls: &str, body: &str| {
            format!("protocol P {{ {decls} role A {{}} role B {{}} {body} goal secrecy A.x; }}")
        };
        let commit = r#"step s { A { secret x = random(Bytes); nonce n = random(Bytes); let c = H.hash("t", x, n); } A -> B: c; }"#;
        // A no-group hash commitment checks clean, with or without a group.
        assert_eq!(codes(&p("hash H = sha256;", commit)), Vec::<&str>::new());
        assert_eq!(
            codes(&p("group G = Ristretto255; hash H = sha256;", commit)),
            Vec::<&str>::new()
        );
        // One hash, from the catalog; a declaration name is taken once.
        assert!(codes(&p("hash H = sha3_256;", commit)).contains(&UNKNOWN_SCHEME));
        assert!(codes(&p("hash H = sha256; hash K = sha256;", commit)).contains(&ONE_HASH));
        assert!(codes(&p("hash H = sha256; mac H = hmac_sha256;", commit)).contains(&DECL_NAME));
        // No group, no Scalar or Point: one M0201, at the first such value.
        let scalar = r#"step s { A { secret x = random(Scalar); let y = x * x; } }"#;
        let got = codes(&p("hash H = sha256;", scalar));
        assert_eq!(
            got.iter().filter(|c| **c == NO_GROUP_VALUE).count(),
            1,
            "{got:?}"
        );
        assert!(
            !codes(&p("group G = Ristretto255; hash H = sha256;", scalar))
                .contains(&NO_GROUP_VALUE)
        );
        // Without a WS20 declaration the legacy default holds, with M0200 from `check`.
        let legacy = parse_str(&p("", scalar)).unwrap();
        assert!(!legacy.groupless());
        assert_eq!(
            crate::analyzer::default_group_warning(&legacy).map(|d| d.code),
            Some(DEFAULT_GROUP)
        );
        let declared = parse_str(&p("hash H = sha256;", commit)).unwrap();
        assert!(
            declared.groupless() && crate::analyzer::default_group_warning(&declared).is_none()
        );
        assert_eq!(
            declared.group_profile().unwrap(),
            crate::group::Profile::NONE
        );
    }

    #[test]
    fn prim_diagnostics_carry_their_codes() {
        use crate::codes::*;
        let src = |decls: &str, body: &str| {
            format!(
                "protocol P {{ group G = Ristretto255; {decls} role A {{}} role B {{}} {body} goal secrecy A.x; }}"
            )
        };
        let e = "aead E = chacha20_poly1305;";
        let cases = [
            (src("aead E = sha256;", ""), UNKNOWN_SCHEME),
            (
                src(&format!("{e} psk k: E.Nonce shared A, B;"), ""),
                PSK_DECL,
            ),
            (
                src(e, "step s { A { secret x = random(E.Ct); } }"),
                PRIM_TYPE,
            ),
            (
                src(
                    e,
                    "step s { A { secret x = random(Bytes); let y = E.seal(x); } }",
                ),
                PRIM_OP,
            ),
            (
                src(
                    e,
                    r#"step s { A { secret x = random(Bytes); let c = E.enc(x, x, "ad", x); } }"#,
                ),
                PRIM_ARG,
            ),
            (
                src(
                    e,
                    r#"step s { A { secret x = random(E.Key); nonce n = random(E.Nonce); let c = E.enc(x, n, "ad", x); let y = E.dec(x, n, "ad", c); } }"#,
                ),
                PRIM_ANNOTATION,
            ),
        ];
        for (src, code) in cases {
            assert!(
                codes(&src).contains(&code),
                "{code}: {:?}\n{src}",
                codes(&src)
            );
        }
    }

    #[test]
    fn hash_named_after_generator_is_rejected() {
        let src = "protocol P { group G = Ristretto255; hash G = sha256; role A { secret x = random(Scalar); } goal secrecy A.x; }";
        let diags = codes(src);
        assert!(
            diags.contains(&crate::codes::DECL_NAME),
            "expected {}, got {diags:?}",
            crate::codes::DECL_NAME
        );
    }
}
