use std::collections::HashSet;

use milkybar_source::scan::{self, ExprKind, ScanDiagnostic, Token, TokenKind};

use crate::ast::{BinOp, Block, Expr, FuncDef, Import, Param, Stmt, TestDef, Type, UnOp};
use crate::codes;
use crate::preview::{Action, Protocol, Role, Step, Verify};
use crate::span::{Diagnostic, Span};
use crate::types::Bits;

const RESERVED: &[&str] = &[
    "import", "as", "pub", "fn", "bool", "return", "test", "let", "assert", "true", "false",
];

pub(super) struct Module {
    pub imports: Vec<Import>,
    pub funcs: Vec<FuncDef>,
    pub tests: Vec<TestDef>,
    pub protocol: Option<Protocol<Stmt>>,
    pub unsupported: Vec<Diagnostic>,
}

pub(super) fn parse(source: &str, base: usize) -> Result<Module, Vec<Diagnostic>> {
    let shift = |s: scan::Span| scan::Span::new(s.start + base, s.end + base);
    let mut tokens = scan::scan(source).map_err(|errors| {
        errors
            .into_iter()
            .map(|mut e| {
                e.span = shift(e.span);
                diagnostic(e)
            })
            .collect::<Vec<_>>()
    })?;
    if let Some(at) = block_comment(source, &tokens) {
        let at = span(shift(scan::Span::new(at, at + 2)));
        return Err(vec![unsupported("a block comment", at)]);
    }
    for token in &mut tokens {
        token.span = shift(token.span);
    }
    let mut parser = Parser {
        tokens,
        pos: 0,
        names: HashSet::new(),
        errors: Vec::new(),
        module: Module {
            imports: Vec::new(),
            funcs: Vec::new(),
            tests: Vec::new(),
            protocol: None,
            unsupported: Vec::new(),
        },
    };
    if let Err(error) = parser.module() {
        parser.errors.push(error);
    }
    if parser.errors.is_empty() {
        Ok(parser.module)
    } else {
        Err(parser.errors)
    }
}

fn block_comment(source: &str, tokens: &[Token<'_>]) -> Option<usize> {
    let mut end = 0;
    for token in tokens {
        let mut at = end;
        for line in source[end..token.span.start].split_inclusive('\n') {
            let text = line.trim_ascii_start();
            if text.starts_with("/*") {
                return Some(at + line.len() - text.len());
            }
            at += line.len();
        }
        end = token.span.end;
    }
    None
}

fn diagnostic(e: ScanDiagnostic) -> Diagnostic {
    let code = match e.code {
        "UNTERMINATED" => codes::UNTERMINATED,
        "UNEXPECTED_CHAR" => codes::UNEXPECTED_CHAR,
        "BAD_LITERAL" => codes::BAD_INT_LITERAL,
        "BAD_ESCAPE" => codes::BAD_ESCAPE,
        "TOO_DEEP" => codes::TOO_DEEP,
        _ => codes::SYNTAX,
    };
    Diagnostic::error(code, e.message, span(e.span))
}

fn span(s: scan::Span) -> Span {
    Span::new(s.start, s.end)
}

fn unsupported(what: &str, at: Span) -> Diagnostic {
    Diagnostic::error(
        codes::UNSUPPORTED,
        format!("{what} is not supported in the Preview subset"),
        at,
    )
}

fn expression(e: scan::Expr) -> Result<Expr, Diagnostic> {
    let at = span(e.span);
    Ok(match e.kind {
        ExprKind::Bool(value) => Expr::Bool { value, span: at },
        ExprKind::Name(name) => Expr::Local { name, span: at },
        ExprKind::Unary {
            op: scan::UnOp::Not,
            operand,
        } => Expr::Unary {
            op: UnOp::Not,
            operand: Box::new(expression(*operand)?),
            span: at,
        },
        ExprKind::Binary { op, left, right } => {
            let op = match op {
                scan::BinOp::And => BinOp::And,
                scan::BinOp::Or => BinOp::Or,
                scan::BinOp::Eq => BinOp::Eq,
                scan::BinOp::Ne => BinOp::Ne,
                other => {
                    return Err(unsupported(&format!("operator `{}`", other.symbol()), at));
                }
            };
            Expr::Binary {
                op,
                lhs: Box::new(expression(*left)?),
                rhs: Box::new(expression(*right)?),
                span: at,
            }
        }
        ExprKind::Call { name, args } => Expr::Call {
            name,
            args: args.into_iter().map(expression).collect::<Result<_, _>>()?,
            span: at,
        },
        _ => return Err(unsupported("this expression", at)),
    })
}

struct Parser<'s> {
    tokens: Vec<Token<'s>>,
    pos: usize,
    names: HashSet<String>,
    errors: Vec<Diagnostic>,
    module: Module,
}

impl Parser<'_> {
    fn kind(&self) -> &TokenKind {
        &self.tokens[self.pos.min(self.tokens.len() - 1)].kind
    }

    fn span(&self) -> Span {
        span(self.tokens[self.pos.min(self.tokens.len() - 1)].span)
    }

    fn at_word(&self, word: &str) -> bool {
        matches!(self.kind(), TokenKind::Ident(name) if name == word)
    }

    fn word(&mut self, word: &str) -> bool {
        let found = self.at_word(word);
        self.pos += usize::from(found);
        found
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        let found = self.kind() == kind;
        self.pos += usize::from(found);
        found
    }

    fn syntax(&self, expected: &str) -> Diagnostic {
        Diagnostic::error(codes::SYNTAX, format!("expected {expected}"), self.span())
    }

    fn expect(&mut self, kind: &TokenKind, what: &str) -> Result<(), Diagnostic> {
        if self.eat(kind) {
            Ok(())
        } else {
            Err(self.syntax(what))
        }
    }

    fn name(&mut self, what: &str) -> Result<(String, Span), Diagnostic> {
        let at = self.span();
        let TokenKind::Ident(name) = self.kind() else {
            return Err(self.syntax(what));
        };
        if RESERVED.contains(&name.as_str()) {
            return Err(Diagnostic::error(
                codes::SYNTAX,
                format!("`{name}` is a reserved word"),
                at,
            ));
        }
        let name = name.clone();
        self.pos += 1;
        Ok((name, at))
    }

    fn item_name(&mut self, what: &str) -> Result<(String, Span), Diagnostic> {
        let (name, at) = self.name(what)?;
        self.claim(&name, at);
        Ok((name, at))
    }

    fn claim(&mut self, name: &str, at: Span) {
        if !self.names.insert(name.to_string()) {
            self.errors.push(Diagnostic::error(
                codes::DUPLICATE,
                format!("duplicate item `{name}`"),
                at,
            ));
        }
    }

    fn ty(&mut self) -> Result<Type, Diagnostic> {
        let at = self.span();
        let TokenKind::Ident(name) = self.kind() else {
            return Err(self.syntax("a type"));
        };
        let ty = if name == "bool" {
            Type::Bool
        } else if let Some(bits) = Bits::from_name(name) {
            self.module
                .unsupported
                .push(unsupported(&format!("type `{bits}`"), at));
            Type::U(bits)
        } else {
            Type::Named(name.clone())
        };
        self.pos += 1;
        Ok(ty)
    }

    fn expr(&mut self) -> Result<Expr, Diagnostic> {
        let start = self.pos;
        let (expr, next) = scan::parse_expression_at(&self.tokens, start).map_err(diagnostic)?;
        self.pos = next;
        let trailing = (self.tokens[start..next].windows(2))
            .find(|pair| pair[0].kind == TokenKind::Comma && pair[1].kind == TokenKind::RParen);
        if let Some(pair) = trailing {
            return Err(Diagnostic::error(
                codes::SYNTAX,
                "expected an argument",
                span(pair[1].span),
            ));
        }
        expression(expr)
    }

    fn string(&mut self, what: &str) -> Result<String, Diagnostic> {
        let token = &self.tokens[self.pos.min(self.tokens.len() - 1)];
        let TokenKind::Str(value) = &token.kind else {
            return Err(self.syntax(what));
        };
        let mut chars = token.text.char_indices();
        while let Some((at, c)) = chars.next() {
            if c == '\\'
                && let Some((_, escaped)) = chars.next()
                && !matches!(escaped, '"' | '\\')
            {
                let start = token.span.start + at;
                return Err(Diagnostic::error(
                    codes::BAD_ESCAPE,
                    format!("invalid escape `\\{escaped}`"),
                    Span::new(start, start + 1 + escaped.len_utf8()),
                ));
            }
        }
        let value = value.clone();
        self.pos += 1;
        Ok(value)
    }

    fn module(&mut self) -> Result<(), Diagnostic> {
        while self.at_word("import") {
            self.import()?;
        }
        while *self.kind() != TokenKind::Eof {
            let at = self.span();
            let public = self.word("pub");
            if self.word("fn") {
                self.function(public)?;
            } else if public {
                return Err(Diagnostic::error(
                    codes::PUB_MISPLACED,
                    "only a function can be `pub`",
                    at,
                ));
            } else if self.word("test") {
                self.test(at)?;
            } else if self.word("protocol") {
                self.protocol()?;
            } else if self.at_word("import") {
                return Err(Diagnostic::error(
                    codes::SYNTAX,
                    "`import` after an item",
                    at,
                ));
            } else if let TokenKind::Ident(word) = self.kind()
                && matches!(
                    word.as_str(),
                    "const"
                        | "table"
                        | "field"
                        | "struct"
                        | "type"
                        | "enum"
                        | "trait"
                        | "impl"
                        | "property"
                )
            {
                return Err(unsupported(&format!("a `{word}` item"), at));
            } else {
                return Err(self.syntax("a mixed module item"));
            }
        }
        Ok(())
    }

    fn import(&mut self) -> Result<(), Diagnostic> {
        let at = self.span();
        self.pos += 1;
        let path = self.string("an import path")?;
        if !self.word("as") {
            return Err(self.syntax("`as`"));
        }
        let (alias, alias_at) = self.name("an import alias")?;
        self.expect(&TokenKind::Semicolon, "`;`")?;
        if !self.names.insert(alias.clone()) {
            self.errors.push(Diagnostic::error(
                codes::IMPORT_ALIAS,
                format!("`{alias}` is already defined"),
                alias_at,
            ));
        }
        self.module.imports.push(Import {
            path,
            alias,
            span: at,
        });
        Ok(())
    }

    fn statement(&mut self) -> Result<Stmt, Diagnostic> {
        let at = self.span();
        if self.word("let") {
            if self.at_word("mut") && matches!(self.tokens[self.pos + 1].kind, TokenKind::Ident(_))
            {
                return Err(unsupported("a mutable binding", self.span()));
            }
            let (name, _) = self.name("a binding name")?;
            let ty = if self.eat(&TokenKind::Colon) {
                Some(self.ty()?)
            } else {
                None
            };
            self.expect(&TokenKind::Assign, "`=`")?;
            let value = self.expr()?;
            let span = at.merge(self.span());
            self.expect(&TokenKind::Semicolon, "`;`")?;
            Ok(Stmt::Let {
                name,
                mutable: false,
                ty,
                value,
                span,
            })
        } else if self.word("assert") {
            let cond = self.expr()?;
            let span = at.merge(cond.span());
            self.expect(&TokenKind::Semicolon, "`;`")?;
            Ok(Stmt::Assert { cond, span })
        } else if let TokenKind::Ident(word) = self.kind()
            && matches!(word.as_str(), "if" | "for" | "set" | "match" | "while")
        {
            Err(unsupported(&format!("a `{word}` statement"), at))
        } else {
            Err(self.syntax("`let` or `assert`"))
        }
    }

    fn function(&mut self, public: bool) -> Result<(), Diagnostic> {
        let (name, at) = self.item_name("a function name")?;
        self.expect(&TokenKind::LParen, "`(`")?;
        let mut params = Vec::new();
        if !self.eat(&TokenKind::RParen) {
            loop {
                let (name, span) = self.name("a parameter name")?;
                self.expect(&TokenKind::Colon, "`:`")?;
                let ty = self.ty()?;
                params.push(Param { name, ty, span });
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "`)`")?;
        }
        self.expect(&TokenKind::Arrow, "`->`")?;
        let ret = self.ty()?;
        let open = self.span();
        self.expect(&TokenKind::LBrace, "`{`")?;
        let mut stmts = Vec::new();
        while !self.at_word("return") {
            stmts.push(self.statement()?);
        }
        let start = self.span();
        self.pos += 1;
        let value = self.expr()?;
        stmts.push(Stmt::Return {
            span: start.merge(value.span()),
            value: Some(value),
        });
        self.expect(&TokenKind::Semicolon, "`;`")?;
        let span = open.merge(self.span());
        self.expect(&TokenKind::RBrace, "`}` after `return`")?;
        self.module.funcs.push(FuncDef {
            public,
            name,
            params,
            ret,
            body: Block { stmts, span },
            span: at,
        });
        Ok(())
    }

    fn test(&mut self, at: Span) -> Result<(), Diagnostic> {
        let name = self.string("a test name")?;
        let open = self.span();
        self.expect(&TokenKind::LBrace, "`{`")?;
        let mut stmts = Vec::new();
        while *self.kind() != TokenKind::RBrace {
            stmts.push(self.statement()?);
        }
        if !stmts.iter().any(|s| matches!(s, Stmt::Assert { .. })) {
            return Err(self.syntax("an `assert` in the test"));
        }
        let span = open.merge(self.span());
        self.pos += 1;
        self.module.tests.push(TestDef {
            name,
            body: Block { stmts, span },
            span: at,
        });
        Ok(())
    }

    fn protocol(&mut self) -> Result<(), Diagnostic> {
        let (name, at) = self.item_name("a protocol name")?;
        if self.module.protocol.is_some() {
            self.errors.push(Diagnostic::error(
                codes::DUPLICATE,
                "only one protocol is allowed per module",
                at,
            ));
        }
        self.expect(&TokenKind::LBrace, "`{`")?;
        let mut roles: Vec<Role> = Vec::new();
        while self.word("role") {
            let (name, span) = self.name("a role name")?;
            if roles.iter().any(|r| r.name == name) {
                return Err(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("duplicate role `{name}`"),
                    span,
                ));
            }
            roles.push(Role { name, span });
            self.expect(&TokenKind::LBrace, "`{`")?;
            if !self.eat(&TokenKind::RBrace) {
                return Err(unsupported("a role declaration body", self.span()));
            }
        }
        if roles.is_empty() {
            return Err(self.syntax("`role`"));
        }
        let mut steps: Vec<Step<Stmt>> = Vec::new();
        while self.word("step") {
            let (name, at) = self.name("a step name")?;
            if steps.iter().any(|s| s.name == name) {
                return Err(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("duplicate step `{name}`"),
                    at,
                ));
            }
            self.expect(&TokenKind::LBrace, "`{`")?;
            let mut actions = Vec::new();
            loop {
                self.action(&roles, &mut actions)?;
                if self.eat(&TokenKind::RBrace) {
                    break;
                }
            }
            steps.push(Step { name, actions });
        }
        if steps.is_empty() {
            return Err(self.syntax("`step`"));
        }
        let mut verifies = Vec::new();
        while self.word("verify") {
            let role = self.role(&roles)?;
            self.expect(&TokenKind::LBrace, "`{`")?;
            let mut asserts = Vec::new();
            loop {
                if !self.at_word("assert") {
                    return Err(self.syntax("`assert`"));
                }
                asserts.push(self.statement()?);
                if self.eat(&TokenKind::RBrace) {
                    break;
                }
            }
            verifies.push(Verify { role, asserts });
        }
        self.expect(&TokenKind::RBrace, "`}` after the protocol")?;
        self.module.protocol = Some(Protocol {
            name,
            span: at,
            roles,
            steps,
            verifies,
        });
        Ok(())
    }

    fn role(&mut self, roles: &[Role]) -> Result<usize, Diagnostic> {
        let (name, at) = self.name("a role name")?;
        roles.iter().position(|r| r.name == name).ok_or_else(|| {
            Diagnostic::error(codes::UNKNOWN_NAME, format!("unknown role `{name}`"), at)
        })
    }

    fn action(
        &mut self,
        roles: &[Role],
        actions: &mut Vec<Action<Stmt>>,
    ) -> Result<(), Diagnostic> {
        let role = self.role(roles)?;
        if self.eat(&TokenKind::Arrow) {
            let to = self.role(roles)?;
            self.expect(&TokenKind::Colon, "`:`")?;
            let (name, span) = self.name("a binding to send")?;
            self.expect(&TokenKind::Semicolon, "`;`")?;
            actions.push(Action::Send {
                from: role,
                to,
                name,
                span,
            });
            return Ok(());
        }
        self.expect(&TokenKind::LBrace, "`{` or `->`")?;
        loop {
            let stmt = self.statement()?;
            actions.push(Action::Local { role, stmt });
            if self.eat(&TokenKind::RBrace) {
                return Ok(());
            }
        }
    }
}
