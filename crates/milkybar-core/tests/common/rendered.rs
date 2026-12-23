//! The legacy tree and the unified text of a protocol that `false_holds.rs` renders, without the
//! legacy parser. It reads only what that generator writes.

#![allow(dead_code)]

use milkybar_source::scan::{Token, TokenKind, scan};

use super::ast::*;
use super::span::Span;

type Level = &'static [(&'static str, BinaryOp)];

/// The operators from the loosest to the tightest.
const LEVELS: [Level; 3] = [
    &[("==", BinaryOp::Eq)],
    &[("+", BinaryOp::Add), ("-", BinaryOp::Sub)],
    &[("*", BinaryOp::Mul)],
];

pub fn tree(source: &str) -> Protocol {
    let tokens = scan(source).unwrap_or_else(|errors| panic!("{errors:?}\n{source}"));
    let mut reader = Reader {
        source,
        tokens,
        at: 0,
    };
    let protocol = reader.protocol();
    assert_eq!(reader.at + 1, reader.tokens.len(), "{source}");
    protocol
}

struct Reader<'a> {
    source: &'a str,
    tokens: Vec<Token<'a>>,
    at: usize,
}

impl<'a> Reader<'a> {
    fn word(&self) -> &'a str {
        self.tokens[self.at].text
    }

    fn take(&mut self) -> &'a str {
        let word = self.word();
        self.at += 1;
        word
    }

    fn eat(&mut self, word: &str) -> bool {
        let found = self.word() == word;
        self.at += usize::from(found);
        found
    }

    fn unexpected(&self, wanted: &str) -> ! {
        panic!("{wanted}, not `{}`, in\n{}", self.word(), self.source)
    }

    fn expect(&mut self, word: &str) {
        if !self.eat(word) {
            self.unexpected(word);
        }
    }

    fn start(&self) -> usize {
        self.tokens[self.at].span.start
    }

    fn since(&self, start: usize) -> Span {
        let end = self.tokens[self.at - 1].span.end;
        Span { start, end }
    }

    fn name(&mut self) -> Ident {
        let start = self.start();
        if !matches!(self.tokens[self.at].kind, TokenKind::Ident(_)) {
            self.unexpected("a name");
        }
        Ident {
            name: self.take().into(),
            span: self.since(start),
        }
    }

    fn names(&mut self) -> Vec<Ident> {
        let mut names = vec![self.name()];
        while self.eat(",") {
            names.push(self.name());
        }
        names
    }

    /// A name, or an item of a declared primitive such as `E.Key`.
    fn path(&mut self) -> Ident {
        let mut path = self.name();
        if self.eat(".") {
            let item = self.name();
            path.name = format!("{}.{}", path.name, item.name);
            path.span.end = item.span.end;
        }
        path
    }

    fn value_of_role(&mut self) -> (Ident, Ident) {
        let owner = self.name();
        self.expect(".");
        (owner, self.name())
    }

    fn block<T>(&mut self, mut item: impl FnMut(&mut Self) -> T) -> Vec<T> {
        self.expect("{");
        let mut items = Vec::new();
        while !self.eat("}") {
            items.push(item(self));
        }
        items
    }

    fn protocol(&mut self) -> Protocol {
        let start = self.start();
        self.expect("protocol");
        let mut protocol = Protocol {
            name: self.name(),
            groups: Vec::new(),
            group_spec: None,
            prims: Vec::new(),
            psks: Vec::new(),
            hashes: Vec::new(),
            roles: Vec::new(),
            steps: Vec::new(),
            verifies: Vec::new(),
            threat: None,
            goals: Vec::new(),
            span: Span { start, end: start },
        };
        self.block(|reader| match reader.word() {
            "group" => protocol.groups.push(reader.group()),
            "mac" => protocol.prims.push(reader.primitive(PrimKind::Mac)),
            "kdf" => protocol.prims.push(reader.primitive(PrimKind::Kdf)),
            "aead" => protocol.prims.push(reader.primitive(PrimKind::Aead)),
            "sig" => protocol.prims.push(reader.primitive(PrimKind::Sig)),
            "kem" => protocol.prims.push(reader.primitive(PrimKind::Kem)),
            "psk" => protocol.psks.push(reader.psk()),
            "role" => protocol.roles.push(reader.role()),
            "step" => protocol.steps.push(reader.step()),
            "verify" => protocol.verifies.push(reader.verify()),
            "threat" if protocol.threat.is_none() => protocol.threat = Some(reader.threat()),
            "goal" => protocol.goals.push(reader.goal()),
            _ => reader.unexpected("a declaration"),
        });
        protocol.span = self.since(start);
        protocol
    }

    fn group(&mut self) -> GroupDecl {
        let start = self.start();
        self.expect("group");
        let generator = self.name();
        self.expect("=");
        let curve = self.name();
        let clauses = self.eat("encoding").then(|| {
            let encoding = self.name();
            self.expect("hash");
            GroupClauses {
                encoding,
                hash: self.name(),
            }
        });
        self.expect(";");
        GroupDecl {
            generator,
            curve,
            clauses,
            span: self.since(start),
        }
    }

    fn primitive(&mut self, kind: PrimKind) -> PrimDecl {
        let start = self.start();
        self.expect(kind.keyword());
        let name = self.name();
        self.expect("=");
        let scheme = self.name();
        self.expect(";");
        PrimDecl {
            kind,
            name,
            scheme,
            span: self.since(start),
        }
    }

    fn psk(&mut self) -> PskDecl {
        let start = self.start();
        self.expect("psk");
        let name = self.name();
        self.expect(":");
        let ty = self.path();
        self.expect("shared");
        let roles = self.names();
        self.expect(";");
        PskDecl {
            name,
            ty,
            roles,
            span: self.since(start),
        }
    }

    fn role(&mut self) -> RoleDecl {
        let start = self.start();
        self.expect("role");
        let name = self.name();
        let items = self.block(|reader| {
            let start = reader.start();
            if !reader.eat("knows") {
                return RoleItem::Binding(reader.binding());
            }
            let (owner, var) = reader.value_of_role();
            reader.expect(";");
            RoleItem::Knows(KnowsStmt {
                owner,
                var,
                span: reader.since(start),
            })
        });
        RoleDecl {
            name,
            items,
            span: self.since(start),
        }
    }

    fn binding(&mut self) -> BindingStmt {
        let start = self.start();
        let kind = match self.word() {
            "secret" => BindingKind::Secret,
            "public" => BindingKind::Public,
            "nonce" => BindingKind::Nonce,
            "let" => BindingKind::Let,
            _ => self.unexpected("a binding"),
        };
        self.at += 1;
        let name = self.name();
        let ty = self.eat(":").then(|| self.path());
        self.expect("=");
        let value = self.expression();
        self.expect(";");
        BindingStmt {
            kind,
            state: false,
            name,
            ty,
            value,
            span: self.since(start),
        }
    }

    fn step(&mut self) -> StepDecl {
        let start = self.start();
        self.expect("step");
        let name = self.name();
        let items = self.block(|reader| {
            let is_block = reader.tokens[reader.at + 1].text == "{";
            if is_block {
                StepItem::RoleBlock(reader.role_block())
            } else {
                StepItem::Send(reader.send())
            }
        });
        StepDecl {
            name,
            items,
            span: self.since(start),
        }
    }

    fn role_block(&mut self) -> RoleBlock {
        let start = self.start();
        let role = self.name();
        let stmts = self.block(|reader| match reader.word() {
            "assert" => LocalStmt::Assert(reader.assertion()),
            _ => LocalStmt::Binding(reader.binding()),
        });
        RoleBlock {
            role,
            stmts,
            span: self.since(start),
        }
    }

    fn send(&mut self) -> SendStmt {
        let start = self.start();
        let is_reveal = self.eat("reveal");
        let from = self.name();
        self.expect("->");
        let to = self.name();
        self.expect(":");
        let vars = self.names();
        self.expect(";");
        SendStmt {
            is_reveal,
            from,
            to,
            vars,
            span: self.since(start),
        }
    }

    fn verify(&mut self) -> VerifyDecl {
        let start = self.start();
        self.expect("verify");
        let role = Some(self.name());
        let asserts = self.block(Self::assertion);
        VerifyDecl {
            role,
            asserts,
            span: self.since(start),
        }
    }

    fn assertion(&mut self) -> AssertStmt {
        let start = self.start();
        self.expect("assert");
        let expr = self.expression();
        self.expect(";");
        AssertStmt {
            expr,
            span: self.since(start),
        }
    }

    fn threat(&mut self) -> ThreatDecl {
        let start = self.start();
        self.expect("threat");
        let mut threat = ThreatDecl {
            sessions: Vec::new(),
            network: None,
            passive: false,
            corrupt: Vec::new(),
            corrupt_after: Vec::new(),
            leaks: Vec::new(),
            interleave: false,
            rom_programmable: false,
            span: Span { start, end: start },
        };
        self.block(|reader| {
            let start = reader.start();
            match reader.take() {
                "sessions" => loop {
                    let role = reader.name();
                    reader.expect("=");
                    let count = reader.take().parse().expect("a session count");
                    threat.sessions.push((role, count));
                    if !reader.eat(",") {
                        break;
                    }
                },
                "network" => {
                    let mode = reader.name();
                    threat.passive = mode.name == "passive";
                    threat.network = Some(mode);
                }
                "corrupt" => {
                    let roles = reader.names();
                    if let Some(after_step) = reader.after_step() {
                        let span = reader.since(start);
                        let timed = roles.into_iter().map(|role| TimedCorrupt {
                            role,
                            after_step: after_step.clone(),
                            span,
                        });
                        threat.corrupt_after.extend(timed);
                    } else {
                        threat.corrupt.extend(roles);
                    }
                }
                "leak" => {
                    let (owner, var) = reader.value_of_role();
                    let after_step = reader.after_step();
                    threat.leaks.push(LeakDecl {
                        owner,
                        var,
                        after_step,
                        span: reader.since(start),
                    });
                }
                setting => panic!("the threat setting `{setting}` in\n{}", reader.source),
            }
            reader.expect(";");
        });
        threat.span = self.since(start);
        threat
    }

    fn after_step(&mut self) -> Option<Ident> {
        self.eat("after").then(|| {
            self.expect("step");
            self.name()
        })
    }

    fn goal(&mut self) -> GoalDecl {
        let start = self.start();
        self.expect("goal");
        let kind = match self.take() {
            "secrecy" => {
                let (owner, var) = self.value_of_role();
                GoalKind::Secrecy {
                    owner,
                    var,
                    forward: self.eat("forward"),
                    timed: None,
                }
            }
            "agreement" => {
                let verifier = self.name();
                self.expect("accepts");
                self.expect("with");
                let peer = self.name();
                self.expect("on");
                self.expect("{");
                let vars = self.names();
                self.expect("}");
                GoalKind::Agreement {
                    verifier,
                    peer,
                    vars,
                    injective: !self.eat("non_injective"),
                }
            }
            "soundness" => {
                let verifier = self.name();
                self.expect("accepts");
                self.expect("=>");
                self.expect("knows");
                let (owner, var) = self.value_of_role();
                GoalKind::Soundness {
                    verifier,
                    owner,
                    var,
                }
            }
            goal => panic!("the goal `{goal}` in\n{}", self.source),
        };
        self.expect(";");
        GoalDecl {
            kind,
            span: self.since(start),
        }
    }

    fn expression(&mut self) -> Expr {
        self.operation(&LEVELS)
    }

    fn operation(&mut self, levels: &[Level]) -> Expr {
        let Some((level, tighter)) = levels.split_first() else {
            return self.operand();
        };
        let start = self.start();
        let mut left = self.operation(tighter);
        while let Some((_, op)) = level.iter().find(|(symbol, _)| self.word() == *symbol) {
            self.at += 1;
            let right = self.operation(tighter);
            left = Expr {
                kind: ExprKind::Binary {
                    op: *op,
                    left: Box::new(left),
                    right: Box::new(right),
                },
                span: self.since(start),
            };
        }
        left
    }

    fn operand(&mut self) -> Expr {
        let start = self.start();
        let kind = match self.tokens[self.at].kind.clone() {
            TokenKind::LParen => {
                self.at += 1;
                let inner = self.expression();
                self.expect(")");
                inner.kind
            }
            TokenKind::Int { .. } => ExprKind::Int(self.take().parse().expect("an integer")),
            TokenKind::Str(value) => {
                self.at += 1;
                ExprKind::String(value)
            }
            _ => {
                let callee = self.path();
                if self.eat("(") {
                    let mut args = vec![self.expression()];
                    while self.eat(",") {
                        args.push(self.expression());
                    }
                    self.expect(")");
                    ExprKind::Call { callee, args }
                } else {
                    ExprKind::Ident(callee.name)
                }
            }
        };
        Expr {
            kind,
            span: self.since(start),
        }
    }
}

/// Whether the value has no type but the one that is written beside it.
fn is_bare(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Int(_) => true,
        ExprKind::Binary { op, left, right } => {
            *op != BinaryOp::Eq && is_bare(left) && is_bare(right)
        }
        _ => false,
    }
}

/// The unified text of a rendered protocol: one value for each send, a type for a binding of
/// literals, and the width of `Bytes`. The rest is the same in both languages.
pub fn unified(source: &str) -> String {
    let protocol = tree(source);
    let mut edits: Vec<(Span, String)> = (scan(source).expect("a rendered protocol").iter())
        .filter(|token| token.text == "Bytes")
        .map(|token| {
            let (start, end) = (token.span.start, token.span.end);
            (Span { start, end }, "Bytes<32>".into())
        })
        .collect();
    let mut bindings: Vec<&BindingStmt> = Vec::new();
    for item in protocol.roles.iter().flat_map(|role| &role.items) {
        if let RoleItem::Binding(binding) = item {
            bindings.push(binding);
        }
    }
    for item in protocol.steps.iter().flat_map(|step| &step.items) {
        match item {
            StepItem::RoleBlock(block) => {
                bindings.extend(block.stmts.iter().filter_map(|stmt| match stmt {
                    LocalStmt::Binding(binding) => Some(binding),
                    LocalStmt::Assert(_) | LocalStmt::Set(_) => None,
                }));
            }
            StepItem::Send(send) => {
                let route = &source[send.span.start..send.vars[0].span.start];
                let sends = send.vars.iter().map(|var| format!("{route}{};", var.name));
                edits.push((send.span, sends.collect::<Vec<_>>().join(" ")));
            }
        }
    }
    for binding in bindings {
        if binding.ty.is_none() && is_bare(&binding.value) {
            let end = binding.name.span.end;
            edits.push((Span { start: end, end }, ": Scalar".into()));
        }
    }
    edits.sort_by_key(|(span, _)| span.start);
    let mut text = source.to_string();
    for (span, new) in edits.iter().rev() {
        text.replace_range(span.start..span.end, new);
    }
    text
}
