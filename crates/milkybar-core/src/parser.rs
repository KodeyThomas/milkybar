use crate::ast::*;
use crate::codes;
use crate::lexer::lex;
use crate::span::{Diagnostic, Span};
use crate::token::{Token, TokenKind};

/// Convenience entrypoint: lex + parse + expand Milkybar source into a `Protocol` AST.
pub fn parse_str(source: &str) -> Result<Protocol, Vec<Diagnostic>> {
    let raw = parse_str_raw(source)?;
    crate::expand::expand(raw)
}

/// Lex + parse Milkybar source without running macro expansion.
fn parse_str_raw(source: &str) -> Result<Protocol, Vec<Diagnostic>> {
    let tokens = lex(source)?;
    parse_raw(&tokens).map_err(|diag| vec![diag])
}

/// Parse a token slice (ending with `TokenKind::Eof`) and expand `fn` macros into a `Protocol`.
pub fn parse(tokens: &[Token]) -> Result<Protocol, Diagnostic> {
    let raw = parse_raw(tokens)?;
    crate::expand::expand(raw).map_err(|mut diags| diags.remove(0))
}

/// Parse a token slice (ending with `TokenKind::Eof`) without running macro expansion.
fn parse_raw(tokens: &[Token]) -> Result<Protocol, Diagnostic> {
    let mut parser = Parser::new(tokens);
    let protocol = parser.parse_protocol()?;
    parser.expect(&TokenKind::Eof)?;
    Ok(protocol)
}

/// Deepest expression tree the parser builds, counting each link of an operator chain. Later
/// passes recurse on expressions, so this bounds their stack use too.
pub const MAX_DEPTH: usize = 256;

struct Parser<'tok> {
    tokens: &'tok [Token],
    pos: usize,
    /// Nesting of the expression being parsed; see [`MAX_DEPTH`].
    depth: usize,
}

impl<'tok> Parser<'tok> {
    fn new(tokens: &'tok [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            depth: 0,
        }
    }

    fn depth_error(span: Span) -> Diagnostic {
        Diagnostic::error(
            codes::TOO_DEEP,
            format!("nesting exceeds the limit of {MAX_DEPTH} levels"),
            span,
        )
        .with_help("split the expression into `let` bindings")
    }

    /// Wrap `left op right`, failing if the chain grows past [`MAX_DEPTH`].
    fn binary(&self, op: BinaryOp, left: Expr, right: Expr) -> Result<Expr, Diagnostic> {
        let expr = Expr {
            span: left.span.merge(right.span),
            kind: ExprKind::Binary {
                op,
                left: Box::new(left),
                right: Box::new(right),
            },
        };
        if self.depth + height(&expr) > MAX_DEPTH {
            return Err(Self::depth_error(expr.span));
        }
        Ok(expr)
    }

    // -------------------------------------------------------------------------
    // Cursor helpers
    // -------------------------------------------------------------------------

    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("token stream must end with Eof"))
    }

    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    fn peek_at(&self, offset: usize) -> &Token {
        self.tokens
            .get(self.pos + offset)
            .unwrap_or_else(|| self.tokens.last().expect("token stream must end with Eof"))
    }

    fn advance(&mut self) -> &Token {
        let tok = self.peek();
        if !matches!(tok.kind, TokenKind::Eof) {
            self.pos += 1;
        }
        &self.tokens[self.pos.saturating_sub(1).min(self.tokens.len() - 1)]
    }

    fn check(&self, expected: &TokenKind) -> bool {
        self.peek_kind() == expected
    }

    fn match_kind(&mut self, expected: &TokenKind) -> Option<Span> {
        if self.check(expected) {
            Some(self.advance().span)
        } else {
            None
        }
    }

    fn expect(&mut self, expected: &TokenKind) -> Result<Span, Diagnostic> {
        if self.check(expected) {
            Ok(self.advance().span)
        } else {
            let found = self.peek();
            Err(Diagnostic::error(
                codes::SYNTAX,
                format!("expected {expected}, found {}", found.kind),
                found.span,
            ))
        }
    }

    fn expect_ident(&mut self) -> Result<Ident, Diagnostic> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(name) => {
                self.advance();
                Ok(Ident {
                    name,
                    span: tok.span,
                })
            }
            other => Err(Diagnostic::error(
                codes::SYNTAX,
                format!("expected identifier, found {other}"),
                tok.span,
            )),
        }
    }

    // -------------------------------------------------------------------------
    // Top-level protocol items
    // -------------------------------------------------------------------------

    fn parse_protocol(&mut self) -> Result<Protocol, Diagnostic> {
        let start = self.expect(&TokenKind::Protocol)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;

        let mut groups = Vec::new();
        let mut group_spec = None;
        let mut prims = Vec::new();
        let mut psks = Vec::new();
        let mut hashes = Vec::new();
        let mut fns = Vec::new();
        let mut roles = Vec::new();
        let mut steps = Vec::new();
        let mut verifies = Vec::new();
        let mut threat = None;
        let mut goals = Vec::new();

        while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Group if matches!(self.peek_at(2).kind, TokenKind::Eq) => {
                    groups.push(self.parse_group_decl()?)
                }
                TokenKind::Group => {
                    let spec = self.parse_group_spec_decl()?;
                    if group_spec.is_some() {
                        return Err(Diagnostic::error(
                            codes::DUPLICATE_BLOCK,
                            "duplicate `group` declaration without a generator name",
                            spec.span,
                        ));
                    }
                    group_spec = Some(spec);
                }
                TokenKind::Ident(w)
                    if matches!(w.as_str(), "mac" | "kdf" | "aead" | "sig" | "kem")
                        && matches!(self.peek_at(2).kind, TokenKind::Eq) =>
                {
                    prims.push(self.parse_prim_decl()?)
                }
                TokenKind::Ident(w) if w == "psk" => psks.push(self.parse_psk_decl()?),
                TokenKind::Ident(w)
                    if w == "hash" && matches!(self.peek_at(2).kind, TokenKind::Eq) =>
                {
                    let kw = self.expect_ident()?;
                    let name = self.expect_ident()?;
                    self.expect(&TokenKind::Eq)?;
                    let scheme = self.expect_ident()?;
                    let end = self.expect(&TokenKind::Semi)?;
                    hashes.push(HashDecl {
                        name,
                        scheme,
                        span: kw.span.merge(end),
                    });
                }
                TokenKind::Fn => fns.push(self.parse_fn_decl()?),
                TokenKind::Role => roles.push(self.parse_role_decl()?),
                TokenKind::Step => steps.push(self.parse_step_decl()?),
                TokenKind::Verify => verifies.push(self.parse_verify_decl()?),
                TokenKind::Ident(w) if w == "threat" => {
                    let t = self.parse_threat_decl()?;
                    if threat.is_some() {
                        return Err(Diagnostic::error(
                            codes::DUPLICATE_BLOCK,
                            "duplicate `threat` block",
                            t.span,
                        ));
                    }
                    threat = Some(t);
                }
                TokenKind::Ident(w) if w == "goal" => goals.push(self.parse_goal_decl()?),
                other => {
                    return Err(Diagnostic::error(
                        codes::SYNTAX,
                        format!("unexpected token {other} inside protocol `{}`", name.name),
                        self.peek().span,
                    )
                    .with_help(
                        "expected `group`, `hash`, `mac`, `kdf`, `aead`, `sig`, `kem`, `psk`, `fn`, `role`, `step`, `verify`, `threat`, or `goal`",
                    ));
                }
            }
        }

        let end = self.expect(&TokenKind::RBrace)?;
        Ok(Protocol {
            name,
            groups,
            group_spec,
            prims,
            psks,
            hashes,
            fns,
            roles,
            steps,
            verifies,
            threat,
            goals,
            span: start.merge(end),
        })
    }

    fn expect_word(&mut self, word: &str) -> Result<Span, Diagnostic> {
        match self.peek_kind() {
            TokenKind::Ident(w) if w == word => Ok(self.advance().span),
            _ => Err(Diagnostic::error(
                codes::SYNTAX,
                format!("expected `{word}`"),
                self.peek().span,
            )),
        }
    }

    fn check_word(&self, word: &str) -> bool {
        matches!(self.peek_kind(), TokenKind::Ident(w) if w == word)
    }

    fn parse_qualified(&mut self) -> Result<(Ident, Ident), Diagnostic> {
        let owner = self.expect_ident()?;
        self.expect(&TokenKind::Dot)?;
        let var = self.expect_ident()?;
        Ok((owner, var))
    }

    /// An optional `after step <name>`.
    fn parse_after_step(&mut self) -> Result<Option<Ident>, Diagnostic> {
        if !self.check_word("after") {
            return Ok(None);
        }
        self.advance();
        self.expect(&TokenKind::Step)?;
        Ok(Some(self.expect_ident()?))
    }

    fn parse_threat_decl(&mut self) -> Result<ThreatDecl, Diagnostic> {
        let start = self.expect_word("threat")?;
        self.expect(&TokenKind::LBrace)?;
        let mut sessions = Vec::new();
        let mut network = None;
        let mut passive = false;
        let mut corrupt = Vec::new();
        let mut corrupt_after = Vec::new();
        let mut leaks = Vec::new();
        let mut interleave = false;
        let mut rom_programmable = false;
        while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
            let kw = self.expect_ident()?;
            match kw.name.as_str() {
                "sessions" => loop {
                    let role = self.expect_ident()?;
                    self.expect(&TokenKind::Eq)?;
                    let n = match self.peek_kind().clone() {
                        TokenKind::Int(n) if (1..=MAX_SESSIONS as u64).contains(&n) => {
                            self.advance();
                            n as u32
                        }
                        _ => {
                            return Err(Diagnostic::error(
                                codes::BAD_THREAT,
                                format!(
                                    "session count must be an integer between 1 and {MAX_SESSIONS}"
                                ),
                                self.peek().span,
                            ));
                        }
                    };
                    sessions.push((role, n));
                    if self.match_kind(&TokenKind::Comma).is_none() {
                        break;
                    }
                },
                "network" => {
                    let mode = self.expect_ident()?;
                    match mode.name.as_str() {
                        "active" => passive = false,
                        "passive" => passive = true,
                        _ => {
                            return Err(Diagnostic::error(
                                codes::BAD_THREAT,
                                "network mode must be `active` or `passive`",
                                mode.span,
                            ));
                        }
                    }
                    network = Some(mode);
                }
                "corrupt" => {
                    let mut roles = vec![self.expect_ident()?];
                    while self.match_kind(&TokenKind::Comma).is_some() {
                        roles.push(self.expect_ident()?);
                    }
                    match self.parse_after_step()? {
                        Some(step) => {
                            corrupt_after.extend(roles.into_iter().map(|role| TimedCorrupt {
                                span: kw.span.merge(step.span),
                                role,
                                after_step: step.clone(),
                            }))
                        }
                        None => corrupt.extend(roles),
                    }
                }
                "leak" => {
                    let (owner, var) = self.parse_qualified()?;
                    let after_step = self.parse_after_step()?;
                    let end = after_step.as_ref().map_or(var.span, |s| s.span);
                    leaks.push(LeakDecl {
                        span: kw.span.merge(end),
                        owner,
                        var,
                        after_step,
                    });
                }
                "interleave" => interleave = true,
                "rom" => {
                    let mode = self.expect_ident()?;
                    if mode.name != "programmable" {
                        return Err(Diagnostic::error(
                            codes::BAD_THREAT,
                            "the only `rom` setting is `programmable`",
                            mode.span,
                        ));
                    }
                    rom_programmable = true;
                }
                other => {
                    return Err(Diagnostic::error(
                        codes::BAD_THREAT,
                        format!("unknown threat setting `{other}`"),
                        kw.span,
                    )
                    .with_help(
                        "expected `sessions`, `network`, `corrupt`, `leak`, `interleave`, or `rom`",
                    ));
                }
            }
            self.expect(&TokenKind::Semi)?;
        }
        let end = self.expect(&TokenKind::RBrace)?;
        Ok(ThreatDecl {
            sessions,
            network,
            passive,
            corrupt,
            corrupt_after,
            leaks,
            interleave,
            rom_programmable,
            span: start.merge(end),
        })
    }

    fn parse_goal_decl(&mut self) -> Result<GoalDecl, Diagnostic> {
        let start = self.expect_word("goal")?;
        let kind_tok = self.expect_ident()?;
        let kind = match kind_tok.name.as_str() {
            "secrecy" => {
                let (owner, var) = self.parse_qualified()?;
                let forward = self.check_word("forward");
                let healing = self.check_word("healing");
                if forward || healing {
                    self.advance();
                }
                let at = self.peek().span;
                let timed = match self.parse_after_step()? {
                    Some(step) if forward || healing => Some(TimedGoal { healing, step }),
                    None if !healing => None,
                    _ => {
                        return Err(Diagnostic::error(
                            codes::SYNTAX,
                            "a timed secrecy goal is `forward after step <name>` or `healing after step <name>`",
                            at,
                        ));
                    }
                };
                GoalKind::Secrecy {
                    owner,
                    var,
                    forward,
                    timed,
                }
            }
            "agreement" => {
                let verifier = self.expect_ident()?;
                self.expect_word("accepts")?;
                self.expect_word("with")?;
                let peer = self.expect_ident()?;
                self.expect_word("on")?;
                self.expect(&TokenKind::LBrace)?;
                let mut vars = vec![self.expect_ident()?];
                while self.match_kind(&TokenKind::Comma).is_some() {
                    vars.push(self.expect_ident()?);
                }
                self.expect(&TokenKind::RBrace)?;
                let injective = if self.check_word("non_injective") {
                    self.advance();
                    false
                } else {
                    true
                };
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    injective,
                }
            }
            "soundness" => {
                let verifier = self.expect_ident()?;
                self.expect_word("accepts")?;
                self.expect(&TokenKind::FatArrow)?;
                self.expect(&TokenKind::Knows)?;
                let (owner, var) = self.parse_qualified()?;
                GoalKind::Soundness {
                    verifier,
                    owner,
                    var,
                }
            }
            "zero_knowledge" => {
                let (owner, var) = self.parse_qualified()?;
                GoalKind::ZeroKnowledge { owner, var }
            }
            "never" => {
                self.expect(&TokenKind::LBrace)?;
                let expr = self.parse_expr()?;
                self.expect(&TokenKind::RBrace)?;
                GoalKind::Never { expr }
            }
            other => {
                return Err(Diagnostic::error(
                    codes::UNKNOWN_GOAL,
                    format!("unknown goal `{other}`"),
                    kind_tok.span,
                )
                .with_help(
                    "expected `secrecy`, `agreement`, `soundness`, `zero_knowledge`, or `never`",
                ));
            }
        };
        let end = self.expect(&TokenKind::Semi)?;
        Ok(GoalDecl {
            kind,
            span: start.merge(end),
        })
    }

    fn parse_group_decl(&mut self) -> Result<GroupDecl, Diagnostic> {
        let start = self.expect(&TokenKind::Group)?;
        let generator = self.expect_ident()?;
        self.expect(&TokenKind::Eq)?;
        let curve = self.expect_ident()?;
        let clauses = self
            .check_word("encoding")
            .then(|| self.parse_group_clauses())
            .transpose()?;
        let end = self.expect(&TokenKind::Semi)?;
        Ok(GroupDecl {
            generator,
            curve,
            clauses,
            span: start.merge(end),
        })
    }

    /// `group <Curve> encoding <id> hash <id>;`: the profile without a generator name.
    fn parse_group_spec_decl(&mut self) -> Result<GroupSpecDecl, Diagnostic> {
        let start = self.expect(&TokenKind::Group)?;
        let curve = self.expect_ident()?;
        if !self.check_word("encoding") {
            return Err(Diagnostic::error(
                codes::SYNTAX,
                format!("expected `=` or `encoding` after `group {}`", curve.name),
                self.peek().span,
            )
            .with_help(format!(
                "write `group G = {0};` or `group {0} encoding <id> hash <id>;`",
                curve.name
            )));
        }
        let clauses = self.parse_group_clauses()?;
        let end = self.expect(&TokenKind::Semi)?;
        Ok(GroupSpecDecl {
            curve,
            clauses,
            span: start.merge(end),
        })
    }

    /// `encoding <id> hash <id>`; both words are contextual keywords.
    fn parse_group_clauses(&mut self) -> Result<GroupClauses, Diagnostic> {
        self.expect_word("encoding")?;
        let encoding = self.expect_ident()?;
        self.expect_word("hash")?;
        let hash = self.expect_ident()?;
        Ok(GroupClauses { encoding, hash })
    }

    /// `mac|kdf|aead|sig|kem NAME = SCHEME;` (WS20 part a, §2).
    fn parse_prim_decl(&mut self) -> Result<PrimDecl, Diagnostic> {
        let kw = self.expect_ident()?;
        let kind = match kw.name.as_str() {
            "mac" => PrimKind::Mac,
            "kdf" => PrimKind::Kdf,
            "sig" => PrimKind::Sig,
            "kem" => PrimKind::Kem,
            _ => PrimKind::Aead,
        };
        let name = self.expect_ident()?;
        self.expect(&TokenKind::Eq)?;
        let scheme = self.expect_ident()?;
        let end = self.expect(&TokenKind::Semi)?;
        Ok(PrimDecl {
            kind,
            name,
            scheme,
            span: kw.span.merge(end),
        })
    }

    /// `psk NAME: TYPE shared R1, R2..;` (WS20 part a, §2).
    fn parse_psk_decl(&mut self) -> Result<PskDecl, Diagnostic> {
        let start = self.expect_word("psk")?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::Colon)?;
        let ty = self.parse_type()?;
        self.expect_word("shared")?;
        let mut roles = vec![self.expect_ident()?];
        while self.match_kind(&TokenKind::Comma).is_some() {
            roles.push(self.expect_ident()?);
        }
        let end = self.expect(&TokenKind::Semi)?;
        Ok(PskDecl {
            name,
            ty,
            roles,
            span: start.merge(end),
        })
    }

    /// A type name, `Scalar` or a declaration's qualified `E.Key`, which is
    /// kept as one identifier spelled with its dot.
    fn parse_type(&mut self) -> Result<Ident, Diagnostic> {
        let ty = self.expect_ident()?;
        if ty.name == "Bytes" && self.check(&TokenKind::Lt) {
            return self.parse_width(ty);
        }
        if !self.check(&TokenKind::Dot) {
            return Ok(ty);
        }
        self.advance();
        let item = self.expect_ident()?;
        Ok(Ident {
            name: format!("{}.{}", ty.name, item.name),
            span: ty.span.merge(item.span),
        })
    }

    /// `<N>` after `Bytes`: the type named by [`bytes_type`], so `Bytes<32>` is `Bytes`.
    fn parse_width(&mut self, ty: Ident) -> Result<Ident, Diagnostic> {
        self.expect(&TokenKind::Lt)?;
        let tok = self.advance().clone();
        let TokenKind::Int(n) = tok.kind else {
            return Err(Diagnostic::error(
                codes::BYTES_WIDTH,
                format!(
                    "expected a constant width after `Bytes<`, found {}",
                    tok.kind
                ),
                tok.span,
            ));
        };
        let end = self.expect(&TokenKind::Gt)?;
        Ok(Ident {
            name: bytes_type(n),
            span: ty.span.merge(end),
        })
    }

    fn parse_fn_decl(&mut self) -> Result<FnDecl, Diagnostic> {
        let start = self.expect(&TokenKind::Fn)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LParen)?;

        let mut params = Vec::new();
        if !self.check(&TokenKind::RParen) {
            loop {
                let pname = self.expect_ident()?;
                self.expect(&TokenKind::Colon)?;
                let pty = self.expect_ident()?;
                let pspan = pname.span.merge(pty.span);
                params.push(FnParam {
                    name: pname,
                    ty: pty,
                    span: pspan,
                });
                if self.match_kind(&TokenKind::Comma).is_none() {
                    break;
                }
                if self.check(&TokenKind::RParen) {
                    break;
                }
            }
        }
        self.expect(&TokenKind::RParen)?;
        self.expect(&TokenKind::Arrow)?;
        let ret_ty = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;

        let mut lets = Vec::new();
        loop {
            match self.peek_kind() {
                TokenKind::Let => {
                    let lstart = self.advance().span;
                    let lname = self.expect_ident()?;
                    let lty = if self.match_kind(&TokenKind::Colon).is_some() {
                        Some(self.expect_ident()?)
                    } else {
                        None
                    };
                    self.expect(&TokenKind::Eq)?;
                    let value = self.parse_expr()?;
                    let lend = self.expect(&TokenKind::Semi)?;
                    lets.push(FnLetStmt {
                        name: lname,
                        ty: lty,
                        value,
                        span: lstart.merge(lend),
                    });
                }
                TokenKind::Secret | TokenKind::Public | TokenKind::Nonce => {
                    return Err(Diagnostic::error(
                        codes::NOT_ALLOWED_HERE,
                        "`secret`, `public`, and `nonce` bindings are not allowed inside a `fn` body in S1; only `let` is allowed",
                        self.peek().span,
                    ));
                }
                TokenKind::Reveal => {
                    return Err(Diagnostic::error(
                        codes::NOT_ALLOWED_HERE,
                        "`reveal` is not allowed inside a `fn` body in S1",
                        self.peek().span,
                    ));
                }
                TokenKind::Assert => {
                    return Err(Diagnostic::error(
                        codes::NOT_ALLOWED_HERE,
                        "`assert` is not allowed inside a `fn` body in S1",
                        self.peek().span,
                    ));
                }
                TokenKind::RBrace => {
                    return Err(Diagnostic::error(
                        codes::FN_RESULT,
                        "`fn` body must end with a result expression",
                        self.peek().span,
                    ));
                }
                _ => break,
            }
        }

        let body = self.parse_expr()?;
        if self.check(&TokenKind::Semi) {
            return Err(Diagnostic::error(
                codes::FN_RESULT,
                "`fn` body must end with a result expression (omit trailing `;`)",
                self.peek().span,
            ));
        }
        let end = self.expect(&TokenKind::RBrace)?;

        Ok(FnDecl {
            name,
            params,
            ret_ty,
            lets,
            body,
            span: start.merge(end),
        })
    }

    fn parse_role_decl(&mut self) -> Result<RoleDecl, Diagnostic> {
        let start = self.expect(&TokenKind::Role)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;

        let mut items = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Knows => items.push(RoleItem::Knows(self.parse_knows_stmt()?)),
                TokenKind::Secret | TokenKind::Public | TokenKind::Nonce | TokenKind::Let => {
                    items.push(RoleItem::Binding(self.parse_binding_stmt()?));
                }
                // `state` is contextual: a modifier only before a label.
                TokenKind::Ident(w)
                    if w == "state"
                        && matches!(
                            self.peek_at(1).kind,
                            TokenKind::Secret
                                | TokenKind::Public
                                | TokenKind::Nonce
                                | TokenKind::Let
                        ) =>
                {
                    let start = self.advance().span;
                    let mut b = self.parse_binding_stmt()?;
                    b.state = true;
                    b.span = start.merge(b.span);
                    items.push(RoleItem::Binding(b));
                }
                other => {
                    return Err(Diagnostic::error(
                        codes::SYNTAX,
                        format!("unexpected token {other} inside role `{}`", name.name),
                        self.peek().span,
                    )
                    .with_help("expected `knows`, `secret`, `public`, `nonce`, or `let`"));
                }
            }
        }

        let end = self.expect(&TokenKind::RBrace)?;
        Ok(RoleDecl {
            name,
            items,
            span: start.merge(end),
        })
    }

    fn parse_knows_stmt(&mut self) -> Result<KnowsStmt, Diagnostic> {
        let start = self.expect(&TokenKind::Knows)?;
        let owner = self.expect_ident()?;
        self.expect(&TokenKind::Dot)?;
        let var = self.expect_ident()?;
        let end = self.expect(&TokenKind::Semi)?;
        Ok(KnowsStmt {
            owner,
            var,
            span: start.merge(end),
        })
    }

    fn parse_binding_stmt(&mut self) -> Result<BindingStmt, Diagnostic> {
        let tok = self.peek().clone();
        let kind = match tok.kind {
            TokenKind::Secret => BindingKind::Secret,
            TokenKind::Public => BindingKind::Public,
            TokenKind::Nonce => BindingKind::Nonce,
            TokenKind::Let => BindingKind::Let,
            other => {
                return Err(Diagnostic::error(
                    codes::SYNTAX,
                    format!("expected binding keyword, found {other}"),
                    tok.span,
                ));
            }
        };
        let start = self.advance().span;
        let name = self.expect_ident()?;

        let ty = if self.match_kind(&TokenKind::Colon).is_some() {
            Some(self.parse_type()?)
        } else {
            None
        };

        self.expect(&TokenKind::Eq)?;
        let value = self.parse_expr()?;
        let end = self.expect(&TokenKind::Semi)?;

        Ok(BindingStmt {
            kind,
            state: false,
            name,
            ty,
            value,
            span: start.merge(end),
        })
    }

    fn parse_step_decl(&mut self) -> Result<StepDecl, Diagnostic> {
        let start = self.expect(&TokenKind::Step)?;
        let name = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;

        let mut items = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Reveal => items.push(StepItem::Send(self.parse_send_stmt()?)),
                TokenKind::Ident(_) => match self.peek_at(1).kind {
                    TokenKind::LBrace => items.push(StepItem::RoleBlock(self.parse_role_block()?)),
                    TokenKind::Arrow => items.push(StepItem::Send(self.parse_send_stmt()?)),
                    _ => {
                        let next = self.peek_at(1);
                        return Err(Diagnostic::error(
                            codes::SYNTAX,
                            format!(
                                "expected `{{` for role block or `->` for message send, found {}",
                                next.kind
                            ),
                            next.span,
                        ));
                    }
                },
                other => {
                    return Err(Diagnostic::error(
                        codes::SYNTAX,
                        format!("unexpected token {other} inside step `{}`", name.name),
                        self.peek().span,
                    )
                    .with_help("expected a role block (`Role { ... }`) or send (`A -> B: x;`)"));
                }
            }
        }

        let end = self.expect(&TokenKind::RBrace)?;
        Ok(StepDecl {
            name,
            items,
            span: start.merge(end),
        })
    }

    fn parse_role_block(&mut self) -> Result<RoleBlock, Diagnostic> {
        let role = self.expect_ident()?;
        self.expect(&TokenKind::LBrace)?;

        let mut stmts = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
            match self.peek_kind() {
                TokenKind::Secret | TokenKind::Public | TokenKind::Nonce | TokenKind::Let => {
                    stmts.push(LocalStmt::Binding(self.parse_binding_stmt()?));
                }
                TokenKind::Assert => {
                    stmts.push(LocalStmt::Assert(self.parse_assert_stmt()?));
                }
                // `set` is contextual: `set NAME = EXPR;`.
                TokenKind::Ident(w)
                    if w == "set"
                        && matches!(self.peek_at(1).kind, TokenKind::Ident(_))
                        && self.peek_at(2).kind == TokenKind::Eq =>
                {
                    let start = self.advance().span;
                    let name = self.expect_ident()?;
                    self.expect(&TokenKind::Eq)?;
                    let value = self.parse_expr()?;
                    let end = self.expect(&TokenKind::Semi)?;
                    stmts.push(LocalStmt::Set(SetStmt {
                        name,
                        value,
                        span: start.merge(end),
                    }));
                }
                other => {
                    return Err(Diagnostic::error(
                        codes::SYNTAX,
                        format!("unexpected token {other} inside role block `{}`", role.name),
                        self.peek().span,
                    )
                    .with_help(
                        "expected a binding (`let`/`nonce`/`secret`/`public`), `set` or `assert`",
                    ));
                }
            }
        }

        let end = self.expect(&TokenKind::RBrace)?;
        let span = role.span.merge(end);
        Ok(RoleBlock { role, stmts, span })
    }

    fn parse_send_stmt(&mut self) -> Result<SendStmt, Diagnostic> {
        let reveal_span = self.match_kind(&TokenKind::Reveal);
        let from = self.expect_ident()?;
        self.expect(&TokenKind::Arrow)?;
        let to = self.expect_ident()?;
        self.expect(&TokenKind::Colon)?;

        let mut vars = vec![self.expect_ident()?];
        while self.match_kind(&TokenKind::Comma).is_some() {
            vars.push(self.expect_ident()?);
        }

        let end = self.expect(&TokenKind::Semi)?;
        let start = reveal_span.unwrap_or(from.span);

        Ok(SendStmt {
            is_reveal: reveal_span.is_some(),
            from,
            to,
            vars,
            span: start.merge(end),
        })
    }

    fn parse_verify_decl(&mut self) -> Result<VerifyDecl, Diagnostic> {
        let start = self.expect(&TokenKind::Verify)?;
        let role = if matches!(self.peek_kind(), TokenKind::Ident(_)) {
            Some(self.expect_ident()?)
        } else {
            None
        };

        self.expect(&TokenKind::LBrace)?;
        let mut asserts = Vec::new();
        while !self.check(&TokenKind::RBrace) && !self.check(&TokenKind::Eof) {
            asserts.push(self.parse_assert_stmt()?);
        }
        let end = self.expect(&TokenKind::RBrace)?;

        Ok(VerifyDecl {
            role,
            asserts,
            span: start.merge(end),
        })
    }

    fn parse_assert_stmt(&mut self) -> Result<AssertStmt, Diagnostic> {
        let start = self.expect(&TokenKind::Assert)?;
        let expr = self.parse_expr()?;
        let end = self.expect(&TokenKind::Semi)?;
        Ok(AssertStmt {
            expr,
            span: start.merge(end),
        })
    }

    // -------------------------------------------------------------------------
    // Expressions (precedence: equality < additive < multiplicative < unary < primary)
    // -------------------------------------------------------------------------

    fn parse_expr(&mut self) -> Result<Expr, Diagnostic> {
        self.parse_equality()
    }

    fn parse_equality(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_additive()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::EqEq => BinaryOp::Eq,
                TokenKind::BangEq => BinaryOp::Neq,
                TokenKind::Lt => BinaryOp::Lt,
                TokenKind::Le => BinaryOp::Le,
                TokenKind::Gt => BinaryOp::Gt,
                TokenKind::Ge => BinaryOp::Ge,
                _ => break,
            };
            self.advance();
            let right = self.parse_additive()?;
            left = self.binary(op, left, right)?;
        }
        Ok(left)
    }

    fn parse_additive(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_multiplicative()?;
        loop {
            let op = match self.peek_kind() {
                TokenKind::Plus => BinaryOp::Add,
                TokenKind::Minus => BinaryOp::Sub,
                TokenKind::PlusPlus => BinaryOp::Concat,
                _ => break,
            };
            self.advance();
            let right = self.parse_multiplicative()?;
            left = self.binary(op, left, right)?;
        }
        Ok(left)
    }

    fn parse_multiplicative(&mut self) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_unary()?;
        while self.match_kind(&TokenKind::Star).is_some() {
            let right = self.parse_unary()?;
            left = self.binary(BinaryOp::Mul, left, right)?;
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Expr, Diagnostic> {
        if self.depth >= MAX_DEPTH {
            return Err(Self::depth_error(self.peek().span));
        }
        self.depth += 1;
        let result = self.parse_unary_inner();
        self.depth -= 1;
        result
    }

    fn parse_unary_inner(&mut self) -> Result<Expr, Diagnostic> {
        if let Some(minus_span) = self.match_kind(&TokenKind::Minus) {
            let expr = self.parse_unary()?;
            let span = minus_span.merge(expr.span);
            return Ok(Expr {
                kind: ExprKind::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                },
                span,
            });
        }
        self.parse_postfix()
    }

    /// A primary expression and its slices, `b[i..j]`.
    fn parse_postfix(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_primary()?;
        while self.match_kind(&TokenKind::LBracket).is_some() {
            let start = self.slice_bound()?;
            self.expect(&TokenKind::Dot)?;
            self.expect(&TokenKind::Dot)?;
            let end = self.slice_bound()?;
            let close = self.expect(&TokenKind::RBracket)?;
            let span = expr.span.merge(close);
            expr = Expr {
                kind: ExprKind::Slice {
                    expr: Box::new(expr),
                    start,
                    end,
                },
                span,
            };
            if self.depth + height(&expr) > MAX_DEPTH {
                return Err(Self::depth_error(span));
            }
        }
        Ok(expr)
    }

    fn slice_bound(&mut self) -> Result<u64, Diagnostic> {
        let tok = self.advance().clone();
        match tok.kind {
            TokenKind::Int(n) => Ok(n),
            other => Err(Diagnostic::error(
                codes::BAD_SLICE,
                format!("expected a constant slice bound, found {other}"),
                tok.span,
            )
            .with_help("slice bounds are integer literals, `b[0..16]`")),
        }
    }

    fn parse_primary(&mut self) -> Result<Expr, Diagnostic> {
        let tok = self.peek().clone();
        match tok.kind {
            TokenKind::Ident(name) => {
                self.advance();
                let ident = Ident {
                    name: name.clone(),
                    span: tok.span,
                };
                // `Bytes<16>`, a type in expression position, as in `random(Bytes<16>)`.
                if name == "Bytes" && self.check(&TokenKind::Lt) {
                    let ty = self.parse_width(ident)?;
                    return Ok(Expr {
                        span: ty.span,
                        kind: ExprKind::Ident(ty.name),
                    });
                }

                // `random(E.Key)` names a declaration's type, kept as one
                // identifier as `random(Scalar)` keeps its type.
                if name == "random"
                    && matches!(self.peek_kind(), TokenKind::LParen)
                    && matches!(self.peek_at(1).kind, TokenKind::Ident(_))
                    && matches!(self.peek_at(2).kind, TokenKind::Dot)
                    && matches!(self.peek_at(4).kind, TokenKind::RParen)
                {
                    self.advance();
                    let ty = self.parse_type()?;
                    let end = self.expect(&TokenKind::RParen)?;
                    let arg = Expr {
                        span: ty.span,
                        kind: ExprKind::Ident(ty.name),
                    };
                    return Ok(Expr {
                        kind: ExprKind::Call {
                            callee: ident,
                            args: vec![arg],
                        },
                        span: tok.span.merge(end),
                    });
                }
                // `E.enc(..)`: an operation of a primitive declaration, whose
                // callee is the qualified name.
                // `S.verify(..)` spells its operation with the `verify` keyword.
                let qualified_call = matches!(self.peek_kind(), TokenKind::Dot)
                    && matches!(
                        self.peek_at(1).kind,
                        TokenKind::Ident(_) | TokenKind::Verify
                    )
                    && matches!(self.peek_at(2).kind, TokenKind::LParen);
                let ident = if qualified_call {
                    self.advance();
                    let op = match self.peek_kind() {
                        TokenKind::Verify => Ident {
                            name: "verify".into(),
                            span: self.advance().span,
                        },
                        _ => self.expect_ident()?,
                    };
                    Ident {
                        name: format!("{name}.{}", op.name),
                        span: ident.span.merge(op.span),
                    }
                } else {
                    ident
                };
                if self.match_kind(&TokenKind::LParen).is_some() {
                    let mut args = Vec::new();
                    if !self.check(&TokenKind::RParen) {
                        args.push(self.parse_expr()?);
                        while self.match_kind(&TokenKind::Comma).is_some() {
                            if self.check(&TokenKind::RParen) {
                                break;
                            }
                            args.push(self.parse_expr()?);
                        }
                    }
                    let end = self.expect(&TokenKind::RParen)?;
                    Ok(Expr {
                        kind: ExprKind::Call {
                            callee: ident,
                            args,
                        },
                        span: tok.span.merge(end),
                    })
                } else if self.match_kind(&TokenKind::Dot).is_some() {
                    let var = self.expect_ident()?;
                    let span = ident.span.merge(var.span);
                    Ok(Expr {
                        kind: ExprKind::Qualified { role: ident, var },
                        span,
                    })
                } else {
                    Ok(Expr {
                        kind: ExprKind::Ident(name),
                        span: tok.span,
                    })
                }
            }
            TokenKind::Int(v) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Int(v),
                    span: tok.span,
                })
            }
            TokenKind::String(s) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::String(s),
                    span: tok.span,
                })
            }
            TokenKind::Bytes(b) => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Bytes(b),
                    span: tok.span,
                })
            }
            TokenKind::True => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Bool(true),
                    span: tok.span,
                })
            }
            TokenKind::False => {
                self.advance();
                Ok(Expr {
                    kind: ExprKind::Bool(false),
                    span: tok.span,
                })
            }
            TokenKind::LParen => {
                self.advance();
                let mut inner = self.parse_expr()?;
                let end = self.expect(&TokenKind::RParen)?;
                inner.span = tok.span.merge(end);
                Ok(inner)
            }
            other => Err(Diagnostic::error(
                codes::SYNTAX,
                format!("expected expression, found {other}"),
                tok.span,
            )),
        }
    }
}

/// Height of an expression tree; only called on trees already bounded by [`MAX_DEPTH`].
fn height(expr: &Expr) -> usize {
    1 + match &expr.kind {
        ExprKind::Unary { expr, .. } | ExprKind::Slice { expr, .. } => height(expr),
        ExprKind::Binary { left, right, .. } => height(left).max(height(right)),
        ExprKind::Call { args, .. } => args.iter().map(height).max().unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_schnorr_example() {
        let src = include_str!("../../../examples/schnorr.mb");
        let proto = parse_str(src).expect("schnorr.mb should parse cleanly");
        assert_eq!(proto.name.name, "Schnorr");
        assert_eq!(proto.groups.len(), 1);
        assert_eq!(proto.groups[0].generator.name, "G");
        assert_eq!(proto.groups[0].curve.name, "Ristretto255");
        assert_eq!(proto.roles.len(), 2);
        assert_eq!(proto.steps.len(), 3);
        assert_eq!(proto.verifies.len(), 1);
        assert_eq!(proto.verifies[0].role.as_ref().unwrap().name, "Verifier");
    }

    #[test]
    fn parses_rom_programmable() {
        let threat = |t: &str| parse_str(&format!("protocol P {{ threat {{ {t} }} }}"));
        let t = threat("interleave; rom programmable;")
            .unwrap()
            .threat
            .unwrap();
        assert!(t.interleave && t.rom_programmable);
        assert!(
            !threat("interleave;")
                .unwrap()
                .threat
                .unwrap()
                .rom_programmable
        );
        let err = threat("rom fixed;").unwrap_err();
        assert!(err[0].message.contains("`programmable`"), "{err:?}");
    }

    #[test]
    fn parses_group_clauses() {
        let proto = parse_str(
            "protocol P { group G = Secp256k1 encoding sec1_compressed hash sha256; group Secp256k1 encoding sec1_compressed hash sha256; }",
        )
        .unwrap();
        let clauses = proto.groups[0].clauses.as_ref().unwrap();
        assert_eq!(
            (clauses.encoding.name.as_str(), clauses.hash.name.as_str()),
            ("sec1_compressed", "sha256")
        );
        let spec = proto.group_spec.unwrap();
        assert_eq!(spec.curve.name, "Secp256k1");
        assert_eq!(spec.clauses.encoding.name, "sec1_compressed");
        let legacy = parse_str("protocol P { group G = Ristretto255; }").unwrap();
        assert_eq!(legacy.groups[0].clauses, None);
        assert_eq!(legacy.group_spec, None);
    }

    #[test]
    fn rejects_malformed_group_clauses() {
        for (src, message) in [
            ("group Ristretto255;", "expected `=` or `encoding`"),
            (
                "group G = Ristretto255 encoding ristretto255;",
                "expected `hash`",
            ),
            (
                "group G = Ristretto255 hash sha256;",
                "expected `;`, found identifier `hash`",
            ),
            (
                "group Ristretto255 encoding ristretto255 hash sha256; group Ristretto255 encoding ristretto255 hash sha256;",
                "duplicate `group` declaration",
            ),
        ] {
            let diags = parse_str(&format!("protocol P {{ {src} }}")).unwrap_err();
            assert!(
                diags[0].message.contains(message),
                "{src}: {}",
                diags[0].message
            );
        }
    }

    #[test]
    fn parses_diffie_hellman_example() {
        let src = include_str!("../../../examples/diffie_hellman.mb");
        let proto = parse_str(src).expect("diffie_hellman.mb should parse cleanly");
        assert_eq!(proto.name.name, "DiffieHellman");
        assert_eq!(proto.roles.len(), 2);
        assert_eq!(proto.steps.len(), 2);
        assert_eq!(proto.verifies.len(), 1);
        assert!(proto.verifies[0].role.is_none());
    }

    #[test]
    fn parses_commit_reveal_example() {
        let src = include_str!("../../../examples/commit_reveal.mb");
        let proto = parse_str(src).expect("commit_reveal.mb should parse cleanly");
        assert_eq!(proto.name.name, "CommitReveal");
        let open_step = &proto.steps[1];
        match &open_step.items[0] {
            StepItem::Send(send) => {
                assert!(send.is_reveal);
                assert_eq!(send.from.name, "Alice");
                assert_eq!(send.to.name, "Bob");
                assert_eq!(send.vars.len(), 2);
            }
            other => panic!("expected reveal send, got {other:?}"),
        }
    }

    #[test]
    fn respects_operator_precedence() {
        // `s * G == R + c * X` must parse as `(s * G) == (R + (c * X))`
        let src = r#"
            protocol Prec {
                verify {
                    assert s * G == R + c * X;
                }
            }
        "#;
        let proto = parse_str(src).expect("precedence test should parse");
        let expr = &proto.verifies[0].asserts[0].expr;
        match &expr.kind {
            ExprKind::Binary {
                op: BinaryOp::Eq,
                left,
                right,
            } => {
                assert!(matches!(
                    left.kind,
                    ExprKind::Binary {
                        op: BinaryOp::Mul,
                        ..
                    }
                ));
                match &right.kind {
                    ExprKind::Binary {
                        op: BinaryOp::Add,
                        right: rhs_mul,
                        ..
                    } => {
                        assert!(matches!(
                            rhs_mul.kind,
                            ExprKind::Binary {
                                op: BinaryOp::Mul,
                                ..
                            }
                        ));
                    }
                    other => panic!("expected R + (c * X), got {other:?}"),
                }
            }
            other => panic!("expected top-level `==`, got {other:?}"),
        }
    }

    #[test]
    fn parses_unary_negation_and_parens() {
        let src = r#"
            protocol Unary {
                verify {
                    assert -(a + b) == -a - b;
                }
            }
        "#;
        let proto = parse_str(src).expect("unary test should parse");
        assert_eq!(proto.verifies[0].asserts.len(), 1);
    }

    #[test]
    fn parses_all_negative_examples() {
        // Negative security examples should still be syntactically valid!
        parse_str(include_str!("../../../examples/bad_secret_leak.mb"))
            .expect("bad_secret_leak.mb should parse");
        parse_str(include_str!("../../../examples/bad_nonce_reuse.mb"))
            .expect("bad_nonce_reuse.mb should parse");
    }

    #[test]
    fn deep_nesting_is_a_diagnostic() {
        let chain = vec!["G"; MAX_DEPTH + 9].join(" + ");
        let src = format!("protocol P {{ role A {{ let x = {chain}; }} }}");
        let diags = parse_str(&src).unwrap_err();
        assert!(
            diags[0]
                .message
                .contains("nesting exceeds the limit of 256 levels")
        );
        assert_eq!(diags[0].span.start, src.find('G').unwrap());
    }

    #[test]
    fn names_tokens_as_written() {
        for (src, message) in [
            ("", "expected `protocol`, found end of file"),
            (
                "protocol P { role A { let x = 1 } }",
                "expected `;`, found `}`",
            ),
            (
                "protocol P { 7 }",
                "unexpected token integer `7` inside protocol `P`",
            ),
        ] {
            assert_eq!(parse_str(src).unwrap_err()[0].message, message);
        }
    }

    #[test]
    fn reports_helpful_syntax_error() {
        let src = r#"
            protocol Broken {
                step s {
                    Alice == Bob;
                }
            }
        "#;
        let errs = parse_str(src).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert!(errs[0].message.contains("role block"));
    }
}
