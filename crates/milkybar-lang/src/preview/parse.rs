mod builtin;
mod event;
mod family;
mod field;
mod goal;
mod group;
mod hash;
mod helper;
mod label;
mod primitive;
mod psk;
mod role;
mod setup;
mod stmt;
mod traits;

use std::collections::HashSet;
use std::ops::Range;

use milkybar_source::scan::{self, ExprKind, ScanDiagnostic, Token, TokenKind};

use crate::ast::{
    AliasDef, Arm, BinOp, Block, Clause, ConstDef, ConstKind, Contract, Expr, FieldDecl, FuncDef,
    GenericParam, Generics, Import, Length, Param, ParamKind, Predicate, Stmt, StructDef, TestDef,
    TraitDef, Type, TypeArg, UnOp,
};
use crate::int::IntType;
use crate::integer::Integer;
use crate::preview::counter;
use crate::preview::family::Template;
use crate::preview::helper::Helper;
use crate::preview::{Action, Protocol, Role, RoleBlock, RoleRef, Send, Step, TokenRole, Verify};
use crate::span::{Diagnostic, Span};
use crate::types::{Bits, Variant};
use crate::{codes, constant, lexer, parser, token};

use family::steps_and_family;
use group::Algorithms;
use helper::Effects;
pub(super) use traits::Impl;

const RESERVED: &[&str] = &[
    "import",
    "as",
    "pub",
    "fn",
    "bool",
    "return",
    "test",
    "let",
    "assert",
    "true",
    "false",
    crate::SELF,
];

pub(super) struct Module {
    pub imports: Vec<Import>,
    pub fields: Vec<FieldDecl>,
    pub aliases: Vec<AliasDef>,
    pub structs: Vec<StructDef>,
    pub consts: Vec<ConstDef>,
    pub funcs: Vec<FuncDef>,
    pub traits: Vec<TraitDef>,
    pub impls: Vec<Impl>,
    pub properties: Vec<FuncDef>,
    pub tests: Vec<TestDef>,
    pub templates: Vec<Template>,
    pub protocol: Option<Protocol<Stmt, Type, Expr>>,
    /// Where each item is, in source order.
    pub extents: Vec<Span>,
    pub unsupported: Vec<Diagnostic>,
    pub misnamed: Vec<Diagnostic>,
    pub hashes: bool,
    pub counters: bool,
    pub helpers: Vec<Helper>,
    pub roles: Vec<TokenRole>,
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
    let roles = vec![TokenRole::default(); tokens.len()];
    let mut parser = Parser {
        source,
        base,
        tokens,
        pos: 0,
        names: HashSet::new(),
        errors: Vec::new(),
        depth: 0,
        returns: false,
        in_protocol: false,
        in_helper: false,
        event_driven: false,
        in_handler: false,
        module: Module {
            imports: Vec::new(),
            fields: Vec::new(),
            aliases: Vec::new(),
            structs: Vec::new(),
            consts: Vec::new(),
            funcs: Vec::new(),
            traits: Vec::new(),
            impls: Vec::new(),
            properties: Vec::new(),
            tests: Vec::new(),
            templates: Vec::new(),
            protocol: None,
            extents: Vec::new(),
            unsupported: Vec::new(),
            misnamed: Vec::new(),
            hashes: false,
            counters: false,
            helpers: Vec::new(),
            roles,
        },
    };
    if let Err(error) = parser.module() {
        parser.errors.push(error);
    }
    if parser.errors.is_empty() {
        Ok(parser.module)
    } else {
        let mut errors = parser.module.misnamed;
        errors.append(&mut parser.errors);
        Err(errors)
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

fn only_a_helper_has_effects(at: Span) -> Diagnostic {
    let message = "only a function in the body of a role has an `effects` list, before any `where`";
    Diagnostic::error(codes::EFFECT, message, at)
        .with_help("any other function is pure; pass it the values that it needs")
}

fn steps_and_handlers(step: Span, handler: Span) -> Diagnostic {
    let message = "a protocol declares steps or handlers, not both";
    Diagnostic::error(codes::EFFECT, message, step)
        .with_note("the first handler is here", Some(handler))
        .with_help("write the exchange of this step as handlers that send and receive")
}

fn global_check_of_events(at: Span) -> Diagnostic {
    let message = "a protocol with handlers has no check over every role";
    Diagnostic::error(codes::EFFECT, message, at)
        .with_help("write `verify Role { .. }`, which reads the state of that role")
}

fn unsupported(what: &str, at: Span) -> Diagnostic {
    Diagnostic::error(
        codes::UNSUPPORTED,
        format!("{what} is not supported in the Preview subset"),
        at,
    )
}

fn supported(ty: &Type) -> bool {
    match ty {
        Type::Bool
        | Type::U(_)
        | Type::I(_)
        | Type::Sized { .. }
        | Type::Bytes
        | Type::Named(_) => true,
        Type::Instance(_, args) => args.iter().all(|arg| match arg {
            TypeArg::Type(ty, _) => supported(ty),
            TypeArg::Const(_) => true,
        }),
        Type::Array(elem, _) => supported(elem),
        Type::Checked(inner) => supported(inner),
        Type::Qualified(_, inner) => **inner == Type::Unit || supported(inner),
        Type::Unit => false,
    }
}

fn binary_operator(op: scan::BinOp) -> Option<BinOp> {
    Some(match op {
        scan::BinOp::Add => BinOp::Add,
        scan::BinOp::Sub => BinOp::Sub,
        scan::BinOp::Mul => BinOp::Mul,
        scan::BinOp::WrapAdd => BinOp::WrapAdd,
        scan::BinOp::WrapSub => BinOp::WrapSub,
        scan::BinOp::WrapMul => BinOp::WrapMul,
        scan::BinOp::Div => BinOp::Div,
        scan::BinOp::Rem => BinOp::Rem,
        scan::BinOp::Shl => BinOp::Shl,
        scan::BinOp::Shr => BinOp::Shr,
        scan::BinOp::BitAnd => BinOp::BitAnd,
        scan::BinOp::BitOr => BinOp::BitOr,
        scan::BinOp::BitXor => BinOp::BitXor,
        scan::BinOp::And => BinOp::And,
        scan::BinOp::Or => BinOp::Or,
        scan::BinOp::Eq => BinOp::Eq,
        scan::BinOp::Ne => BinOp::Ne,
        scan::BinOp::Lt => BinOp::Lt,
        scan::BinOp::Le => BinOp::Le,
        scan::BinOp::Gt => BinOp::Gt,
        scan::BinOp::Ge => BinOp::Ge,
        scan::BinOp::Concat => return None,
    })
}

fn type_token(token: &Token<'_>) -> Result<Option<token::Token>, Diagnostic> {
    use token::TokenKind as Kind;

    let at = span(token.span);
    let kind = match &token.kind {
        TokenKind::Ident(name) if name == "as" => Kind::As,
        TokenKind::Ident(name) => Kind::Ident(name.clone()),
        TokenKind::Int { .. } | TokenKind::Hex { .. } => {
            let (value, suffix) = integer(token)?;
            Kind::Int { value, suffix }
        }
        TokenKind::LParen => Kind::LParen,
        TokenKind::RParen => Kind::RParen,
        TokenKind::LBracket => Kind::LBracket,
        TokenKind::RBracket => Kind::RBracket,
        TokenKind::Lt => Kind::Lt,
        TokenKind::Gt => Kind::Gt,
        TokenKind::Ge => Kind::Ge,
        TokenKind::Comma => Kind::Comma,
        TokenKind::ColonColon => Kind::ColonColon,
        TokenKind::Semicolon => Kind::Semicolon,
        TokenKind::Plus => Kind::Plus,
        TokenKind::Minus => Kind::Minus,
        TokenKind::Star => Kind::Star,
        TokenKind::Slash => Kind::Slash,
        TokenKind::Percent => Kind::Percent,
        TokenKind::PlusPercent => Kind::PlusPercent,
        TokenKind::MinusPercent => Kind::MinusPercent,
        TokenKind::StarPercent => Kind::StarPercent,
        TokenKind::Shl => Kind::Shl,
        TokenKind::Shr => Kind::Shr,
        TokenKind::And => Kind::And,
        TokenKind::Or => Kind::Or,
        TokenKind::Xor => Kind::Xor,
        TokenKind::Not => Kind::Not,
        _ => return Ok(None),
    };
    Ok(Some(token::Token::new(kind, at)))
}

fn unescaped(token: &Token<'_>) -> Result<(), Diagnostic> {
    let is_bytes = matches!(token.kind, TokenKind::Bytes(_));
    let mut chars = token.text.char_indices();
    while let Some((at, c)) = chars.next() {
        let start = token.span.start + at;
        if is_bytes && c.is_ascii_control() {
            return Err(Diagnostic::error(
                codes::BAD_ESCAPE,
                "a byte literal holds printable ASCII",
                Span::new(start, start + 1),
            )
            .with_help(format!("write `\\x{:02x}`", u32::from(c))));
        }
        if c == '\\'
            && let Some((_, escaped)) = chars.next()
            && !matches!(escaped, '"' | '\\')
            && !(is_bytes && matches!(escaped, 'n' | 't' | 'x'))
        {
            return Err(Diagnostic::error(
                codes::BAD_ESCAPE,
                format!("invalid escape `\\{escaped}`"),
                Span::new(start, start + 1 + escaped.len_utf8()),
            ));
        }
    }
    Ok(())
}

fn integer(token: &Token<'_>) -> Result<(Integer, Option<IntType>), Diagnostic> {
    let (value, suffix) = lexer::integer(token.text).map_err(|errors| {
        let mut error = errors.into_iter().next().expect("a literal has an error");
        let start = token.span.start;
        error.span = Span::new(start + error.span.start, start + error.span.end);
        error
    })?;
    if suffix.is_none()
        && let TokenKind::Hex { digits } = &token.kind
    {
        let digits = digits.to_ascii_lowercase();
        let integer = if value.bit_len() > 256 {
            "an integer of this size in decimal".to_string()
        } else {
            format!(
                "`{}u64` for an integer, with the suffix of its type",
                token.text
            )
        };
        let padded = format!("{}{digits}", "0".repeat(digits.len() % 2));
        let bytes: String = (padded.as_bytes().chunks(2))
            .map(|pair| format!("\\x{}", String::from_utf8_lossy(pair)))
            .collect();
        return Err(Diagnostic::error(
            codes::BAD_INT_LITERAL,
            format!("`{}` could be an integer or bytes", token.text),
            span(token.span),
        )
        .with_help(format!("write {integer}, or `b\"{bytes}\"` for bytes")));
    }
    Ok((value, suffix))
}

fn admitted(filter: Expr, mut body: Block) -> Block {
    let (at, span) = (filter.span(), body.span);
    let result = |value| Stmt::Return {
        value: Some(Expr::Bool { value, span: at }),
        span: at,
    };
    body.stmts.push(result(true));
    let guarded = Stmt::If {
        cond: filter,
        then: body,
        els: None,
        span: at,
    };
    Block {
        stmts: vec![guarded, result(false)],
        span,
    }
}

struct Parser<'s> {
    source: &'s str,
    base: usize,
    tokens: Vec<Token<'s>>,
    pos: usize,
    names: HashSet<String>,
    errors: Vec<Diagnostic>,
    depth: usize,
    returns: bool,
    in_protocol: bool,
    in_helper: bool,
    /// Whether a role of this protocol has a handler.
    event_driven: bool,
    in_handler: bool,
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
        if found {
            self.pos += 1;
            self.mark_previous(TokenRole::Word);
        }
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
        if let Some(error) = self.reserved_in_protocol(name, at) {
            return Err(error);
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
        if self.redefines_builtin(name, at) {
            return;
        }
        if !self.names.insert(name.to_string()) {
            self.errors.push(Diagnostic::error(
                codes::DUPLICATE,
                format!("duplicate item `{name}`"),
                at,
            ));
        }
    }

    fn ty(&mut self) -> Result<Type, Diagnostic> {
        let (ty, next) = self.type_at(self.pos)?;
        self.pos = next;
        Ok(ty)
    }

    fn type_at(&mut self, start: usize) -> Result<(Type, usize), Diagnostic> {
        let mut tokens = Vec::new();
        let mut depth = 0usize;
        let mut angles = 0usize;
        let mut next = start;
        let mut ends = Vec::new();
        while let Some(token) = self.tokens.get(next) {
            match token.kind {
                TokenKind::Gt | TokenKind::Ge | TokenKind::Shr if angles == 0 && depth == 0 => {
                    break;
                }
                TokenKind::Lt => angles += 1,
                TokenKind::Gt | TokenKind::Ge => angles = angles.saturating_sub(1),
                TokenKind::Shr => angles = angles.saturating_sub(2),
                TokenKind::Comma if angles == 0 => break,
                TokenKind::LBracket | TokenKind::LParen => depth += 1,
                TokenKind::RBracket | TokenKind::RParen | TokenKind::Semicolon if depth == 0 => {
                    break;
                }
                TokenKind::RBracket | TokenKind::RParen => depth -= 1,
                _ => {}
            }
            let read = match self.declared_type(next) {
                Some(declared) => Some((declared, next + 3)),
                None => type_token(token)?.map(|token| (token, next + 1)),
            };
            let Some((token, end)) = read else {
                break;
            };
            tokens.push(token);
            ends.push(end);
            next = end;
        }
        let end = &self.tokens[next.min(self.tokens.len() - 1)];
        tokens.push(token::Token::new(token::TokenKind::Eof, span(end.span)));
        let parser::TypePrefix { ty, len, splits } =
            parser::parse_type_prefix(&tokens).map_err(|errors| {
                let mut error = errors.into_iter().next().expect("a type has an error");
                if let Some(expected) = error.message.strip_suffix(", found end of file") {
                    error.message = expected.to_string();
                }
                error
            })?;
        let mut at = tokens[0].span.merge(tokens[len - 1].span);
        let next = ends[len - 1];
        self.mark_type(start, next);
        if splits {
            at.end = self.split_angle(next);
        }
        self.refuse_role_label(&ty, at);
        if !supported(&ty) {
            let text = &self.source[at.start - self.base..at.end - self.base];
            self.module
                .unsupported
                .push(unsupported(&format!("type `{text}`"), at));
        }
        Ok((ty, next))
    }

    /// Takes the `>` off the token `at`, which is `>>` or `>=`, and gives where the rest starts.
    fn split_angle(&mut self, at: usize) -> usize {
        self.mark(at, TokenRole::Angle);
        let rest = &mut self.tokens[at];
        rest.kind = match rest.kind {
            TokenKind::Ge => TokenKind::Assign,
            _ => TokenKind::Gt,
        };
        rest.span.start += 1;
        rest.text = &rest.text[1..];
        rest.span.start
    }

    fn close_angle(&mut self) -> Result<(), Diagnostic> {
        if matches!(self.kind(), TokenKind::Shr | TokenKind::Ge) {
            self.split_angle(self.pos);
            return Ok(());
        }
        self.expect(&TokenKind::Gt, "`>`")?;
        self.mark_previous(TokenRole::Angle);
        Ok(())
    }

    fn type_arg(&mut self, arg: scan::TypeArg) -> Result<TypeArg, Diagnostic> {
        match arg {
            scan::TypeArg::Type(at) => {
                let first = (self.tokens).partition_point(|t| t.span.start < at.start);
                let (ty, next) = self.type_at(first)?;
                if !matches!(self.tokens[next].kind, TokenKind::Comma | TokenKind::Gt) {
                    let at = span(self.tokens[next].span);
                    return Err(Diagnostic::error(
                        codes::SYNTAX,
                        "expected `,` or `>` after the type",
                        at,
                    ));
                }
                Ok(TypeArg::Type(ty, span(at)))
            }
            scan::TypeArg::Const(e) => {
                let e = self.expression(e)?;
                constant::check_grammar(&e)?;
                Ok(TypeArg::Const(e))
            }
        }
    }

    fn first(&self, at: Span) -> usize {
        let first = self.tokens.partition_point(|t| t.span.start < at.start);
        let parens = (self.tokens[first..].iter()).take_while(|t| t.kind == TokenKind::LParen);
        first + parens.count()
    }

    fn literal(&self, at: Span) -> &Token<'_> {
        &self.tokens[self.first(at)]
    }

    fn expression(&mut self, e: scan::Expr) -> Result<Expr, Diagnostic> {
        let at = span(e.span);
        self.mark_expression(&e);
        if self.in_protocol
            && let ExprKind::Call {
                name,
                type_args,
                args,
            } = &e.kind
            && name == "random"
            && type_args.is_empty()
            && let [ty] = &args[..]
            && !self.declares("fn", "random")
        {
            return self.misplaced_draw(ty.span.start, at);
        }
        if Self::is_tagged(&e)
            && let ExprKind::Call { name, args, .. } = e.kind
        {
            return self.tagged_hash(&name, args, at);
        }
        let is_dotted = matches!(&e.kind, ExprKind::Call { name, .. } if name.contains('.'));
        let mut boxed = |e: Box<scan::Expr>| self.expression(*e).map(Box::new);
        Ok(match e.kind {
            ExprKind::Bool(value) => Expr::Bool { value, span: at },
            ExprKind::Int { .. } | ExprKind::Hex { .. } => {
                let (value, suffix) = integer(self.literal(at))?;
                Expr::Int {
                    value,
                    ty: suffix,
                    span: at,
                }
            }
            ExprKind::Name(name) => Expr::Local { name, span: at },
            ExprKind::Unary { op, operand } => Expr::Unary {
                op: match op {
                    scan::UnOp::Not => UnOp::Not,
                    scan::UnOp::BitNot => UnOp::BitNot,
                    scan::UnOp::Neg => UnOp::Neg,
                },
                operand: boxed(operand)?,
                span: at,
            },
            ExprKind::Binary { op, left, right } => match binary_operator(op) {
                Some(op) => Expr::Binary {
                    op,
                    lhs: boxed(left)?,
                    rhs: boxed(right)?,
                    span: at,
                },
                None => Expr::Call {
                    name: crate::JOIN.to_string(),
                    type_args: Vec::new(),
                    args: vec![self.expression(*left)?, self.expression(*right)?],
                    span: at,
                },
            },
            ExprKind::Cast { value, .. } => {
                let word = (self.tokens).partition_point(|t| t.span.start < value.span.end);
                let value = Box::new(self.expression(*value)?);
                let (ty, _) = self.type_at(word + 1)?;
                Expr::Cast {
                    value,
                    ty,
                    span: at,
                }
            }
            ExprKind::Call {
                name,
                type_args,
                args,
            } if name == crate::DECLASSIFY && type_args.is_empty() => {
                return self.release(args, at);
            }
            ExprKind::Call {
                name,
                type_args,
                args,
            } => Expr::Call {
                name,
                type_args: (type_args.into_iter())
                    .map(|arg| self.type_arg(arg))
                    .collect::<Result<_, _>>()?,
                args: (args.into_iter())
                    .map(|arg| match arg.kind {
                        ExprKind::Str(text) if is_dotted => self.text_operand(text, arg.span),
                        _ => self.expression(arg),
                    })
                    .collect::<Result<_, _>>()?,
                span: at,
            },
            ExprKind::Field { base, field } => Expr::Field {
                base: boxed(base)?,
                field,
                span: at,
            },
            ExprKind::Index { base, index } => Expr::Index {
                base: boxed(base)?,
                index: boxed(index)?,
                span: at,
            },
            ExprKind::ArrayLit { elements } => Expr::ArrayLit {
                elements: (elements.into_iter())
                    .map(|e| self.expression(e))
                    .collect::<Result<_, _>>()?,
                span: at,
            },
            ExprKind::ArrayRepeat { element, count } => Expr::ArrayRepeat {
                element: boxed(element)?,
                count: {
                    let count = self.expression(*count)?;
                    let literal = match &count {
                        Expr::Int { value, .. } => value.to_u64(),
                        _ => None,
                    };
                    literal.map_or_else(|| Length::Expr(Box::new(count)), Length::from)
                },
                span: at,
            },
            ExprKind::StructLit { name, fields } => Expr::StructLit {
                name,
                fields: (fields.into_iter())
                    .map(|(field, value)| Ok((field, self.expression(value)?)))
                    .collect::<Result<_, _>>()?,
                span: at,
            },
            ExprKind::Match { subject, arms } => Expr::Match {
                subject: boxed(subject)?,
                arms: (arms.into_iter())
                    .map(|arm| self.arm(arm))
                    .collect::<Result<_, _>>()?,
                span: at,
            },
            ExprKind::Slice {
                base,
                lo: Some(lo),
                hi: Some(hi),
            } => Expr::Slice {
                target: boxed(base)?,
                lo: boxed(lo)?,
                hi: boxed(hi)?,
                span: at,
            },
            ExprKind::Slice { .. } => {
                return Err(Diagnostic::error(
                    codes::SYNTAX,
                    "expected both bounds of the slice",
                    at,
                )
                .with_help("write `b[0..n]` for a prefix or `b[n..len(b)]` for the rest"));
            }
            ExprKind::Bytes(value) => {
                unescaped(self.literal(at))?;
                Expr::Bytes { value, span: at }
            }
            ExprKind::Str(_) => return Err(unsupported("a string value", at)),
            ExprKind::Unit => return Err(unsupported("the value `()`", at)),
        })
    }

    fn arm(&mut self, arm: scan::Arm) -> Result<Arm, Diagnostic> {
        let (ty, variant) = (arm.variant.rsplit_once("::")).expect("a pattern is qualified");
        let named = |(name, at)| (name, span(at));
        for (name, at) in arm.bindings.iter().flatten() {
            if let Some(error) = self.reserved_in_protocol(name, span(*at)) {
                return Err(error);
            }
        }
        Ok(Arm {
            ty: ty.to_string(),
            variant: variant.to_string(),
            bindings: (arm.bindings).map(|names| names.into_iter().map(named).collect()),
            value: self.expression(arm.value)?,
            span: span(arm.span),
        })
    }

    fn expr(&mut self) -> Result<Expr, Diagnostic> {
        self.expr_before(true)
    }

    fn expr_before(&mut self, struct_literals: bool) -> Result<Expr, Diagnostic> {
        let parsed =
            scan::parse_expression_within(&self.tokens, self.pos, self.depth, struct_literals);
        self.converted(parsed)
    }

    fn converted(
        &mut self,
        parsed: Result<(scan::Expr, usize), ScanDiagnostic>,
    ) -> Result<Expr, Diagnostic> {
        let start = self.pos;
        let (expr, next) = parsed.map_err(diagnostic)?;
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
        self.expression(expr)
    }

    fn string(&mut self, what: &str) -> Result<String, Diagnostic> {
        let token = &self.tokens[self.pos.min(self.tokens.len() - 1)];
        let TokenKind::Str(value) = &token.kind else {
            return Err(self.syntax(what));
        };
        unescaped(token)?;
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
            } else if self.word("struct") {
                self.structure(public, false)?;
            } else if self.at_opaque() {
                self.word("opaque");
                self.word("struct");
                self.structure(public, true)?;
            } else if self.word("trait") {
                self.trait_item(public)?;
            } else if self.word("enum") {
                self.enumeration(public)?;
            } else if self.word("type") {
                self.type_item(public)?;
            } else if self.word("field") {
                self.field(public)?;
            } else if self.word("const") || self.word("table") {
                self.constant(public)?;
            } else if self.word("role") {
                self.template(public)?;
            } else if public {
                return Err(Diagnostic::error(
                    codes::PUB_MISPLACED,
                    "only a function, a type, a struct, an enum, a trait, a field, a role or a constant can be `pub`",
                    at,
                ));
            } else if self.word("test") {
                self.test(at)?;
            } else if self.word("property") {
                self.property()?;
            } else if self.word("protocol") {
                self.protocol()?;
            } else if self.at_word("import") {
                return Err(Diagnostic::error(
                    codes::SYNTAX,
                    "`import` after an item",
                    at,
                ));
            } else if self.word("impl") {
                self.implementation()?;
            } else {
                return Err(self.syntax("a mixed module item"));
            }
            self.module.extents.push(at.merge(self.previous()));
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
        if !self.redefines_builtin(&alias, alias_at) && !self.names.insert(alias.clone()) {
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

    fn generic_params(&mut self) -> Result<Vec<GenericParam>, Diagnostic> {
        let mut params = Vec::new();
        if !self.eat(&TokenKind::Lt) {
            return Ok(params);
        }
        self.mark_previous(TokenRole::Angle);
        loop {
            let is_const = self.word("const");
            let (name, span) = self.name(if is_const {
                "a constant parameter name"
            } else {
                "a type parameter or `const`"
            })?;
            let (kind, bounds) = if is_const {
                (ParamKind::Const(self.const_kind()?), Vec::new())
            } else {
                (ParamKind::Type, self.bounds()?)
            };
            params.push(GenericParam {
                name,
                kind,
                bounds,
                span,
            });
            if !self.eat(&TokenKind::Comma) {
                self.close_angle()?;
                return Ok(params);
            }
        }
    }

    fn const_kind(&mut self) -> Result<ConstKind, Diagnostic> {
        self.expect(&TokenKind::Colon, "`:`")?;
        let kind = match self.kind() {
            TokenKind::Ident(kind) => ConstKind::from_name(kind),
            _ => None,
        };
        let kind = kind.ok_or_else(|| self.syntax("`usize` or `nat`"))?;
        self.pos += 1;
        Ok(kind)
    }

    fn predicates(&mut self) -> Result<Vec<Predicate>, Diagnostic> {
        let mut predicates = Vec::new();
        if self.word("where") {
            loop {
                let e = self.expr_before(false)?;
                predicates.push(constant::predicate(e)?);
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
        }
        Ok(predicates)
    }

    fn generics(&mut self) -> Result<Generics, Diagnostic> {
        Ok(Generics {
            params: self.generic_params()?,
            predicates: self.predicates()?,
        })
    }

    fn enumeration(&mut self, public: bool) -> Result<(), Diagnostic> {
        let (name, span) = self.item_name("an enum name")?;
        let generics = self.generics()?;
        self.expect(&TokenKind::LBrace, "`{`")?;
        self.mark_previous(TokenRole::Fields);
        let mut variants: Vec<Variant> = Vec::new();
        let mut fields = vec![(crate::VARIANT.to_string(), Type::U(Bits::B32), span)];
        loop {
            let (variant, at) = self.name("a variant name")?;
            if variants.iter().any(|v| v.name == variant) {
                self.errors.push(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("duplicate variant `{variant}` in enum `{name}`"),
                    at,
                ));
            }
            let first = fields.len();
            if self.eat(&TokenKind::LParen) {
                loop {
                    let start = self.span();
                    let ty = self.ty()?;
                    let field = format!("{variant}.{}", fields.len() - first);
                    fields.push((field, ty, start.merge(self.previous())));
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.expect(&TokenKind::RParen, "`)` after the payload")?;
            }
            variants.push(Variant {
                name: variant,
                fields: first..fields.len(),
            });
            if !self.eat(&TokenKind::Comma) || *self.kind() == TokenKind::RBrace {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "`}`")?;
        self.module.structs.push(StructDef {
            public,
            opaque: false,
            distinct: false,
            variants,
            name,
            generics,
            fields,
            span,
        });
        Ok(())
    }

    fn structure(&mut self, public: bool, opaque: bool) -> Result<(), Diagnostic> {
        let (name, span) = self.item_name("a struct name")?;
        let generics = self.generics()?;
        self.expect(&TokenKind::LBrace, "`{`")?;
        self.mark_previous(TokenRole::Fields);
        let mut fields = Vec::new();
        while *self.kind() != TokenKind::RBrace {
            let (field, at) = self.name("a field name")?;
            self.expect(&TokenKind::Colon, "`:`")?;
            fields.push((field, self.ty()?, at));
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace, "`}`")?;
        self.module.structs.push(StructDef {
            public,
            opaque,
            distinct: false,
            variants: Vec::new(),
            name,
            generics,
            fields,
            span,
        });
        Ok(())
    }

    fn type_item(&mut self, public: bool) -> Result<(), Diagnostic> {
        let (name, span) = self.item_name("a type name")?;
        if name == "bytes" || IntType::from_name(&name).is_some() {
            self.module.misnamed.push(builtin::redefined(&name, span));
        }
        if *self.kind() == TokenKind::Lt {
            return Err(unsupported("a parameter of a `type`", self.span()));
        }
        self.expect(&TokenKind::Assign, "`=`")?;
        let distinct = self.at_word("distinct")
            && matches!(
                self.tokens[self.pos + 1].kind,
                TokenKind::Ident(_) | TokenKind::LBracket | TokenKind::LParen
            );
        if distinct {
            self.word("distinct");
        }
        let start = self.span();
        let ty = self.ty()?;
        let ty_span = start.merge(self.previous());
        self.expect(&TokenKind::Semicolon, "`;` after the type declaration")?;
        if distinct {
            self.module.structs.push(StructDef {
                public,
                opaque: false,
                distinct,
                variants: Vec::new(),
                name,
                generics: Generics::default(),
                fields: vec![(crate::VALUE.to_string(), ty, ty_span)],
                span,
            });
        } else {
            self.module.aliases.push(AliasDef {
                public,
                name,
                ty,
                ty_span,
                span,
            });
        }
        Ok(())
    }

    fn constant(&mut self, public: bool) -> Result<(), Diagnostic> {
        let (name, span) = self.item_name("a constant name")?;
        self.expect(&TokenKind::Colon, "`:`")?;
        let ty = self.ty()?;
        self.expect(&TokenKind::Assign, "`=`")?;
        let value = self.expr()?;
        self.expect(&TokenKind::Semicolon, "`;`")?;
        self.module.consts.push(ConstDef {
            public,
            name,
            ty,
            value,
            span,
        });
        Ok(())
    }

    fn params(&mut self) -> Result<Vec<Param>, Diagnostic> {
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
        Ok(params)
    }

    fn function(&mut self, public: bool) -> Result<(), Diagnostic> {
        let (name, at) = self.item_name("a function name")?;
        let function = self.pure_function(public, name, at)?;
        self.module.funcs.push(function);
        Ok(())
    }

    fn pure_function(
        &mut self,
        public: bool,
        name: String,
        at: Span,
    ) -> Result<FuncDef, Diagnostic> {
        let (function, effects) = self.signature_and_body(public, name, at)?;
        let refused = effects.map(|effects| only_a_helper_has_effects(effects.span));
        self.module.misnamed.extend(refused);
        Ok(function)
    }

    fn signature_and_body(
        &mut self,
        public: bool,
        name: String,
        at: Span,
    ) -> Result<(FuncDef, Option<Effects>), Diagnostic> {
        let generic_params = self.generic_params()?;
        let params = self.params()?;
        let ret = if self.eat(&TokenKind::Arrow) {
            self.ty()?
        } else {
            Type::Unit
        };
        let effects = self.effects()?;
        let predicates = self.predicates()?;
        let contract = self.contract()?;
        self.refuse_effects()?;
        self.returns = true;
        let body = self.block()?;
        self.returns = false;
        let function = FuncDef {
            public,
            name,
            owner: None,
            generics: Generics {
                params: generic_params,
                predicates,
            },
            params,
            ret,
            contract,
            body,
            span: at,
        };
        Ok((function, effects))
    }

    fn contract(&mut self) -> Result<Contract, Diagnostic> {
        let contract = Contract {
            requires: self.clauses("requires")?,
            ensures: self.clauses("ensures")?,
        };
        if self.at_word("requires") {
            let message = "a `requires` clause goes before every `ensures` clause";
            return Err(Diagnostic::error(codes::SYNTAX, message, self.span()));
        }
        Ok(contract)
    }

    fn clauses(&mut self, word: &str) -> Result<Vec<Clause>, Diagnostic> {
        let mut clauses = Vec::new();
        loop {
            let at = self.span();
            if !self.word(word) {
                return Ok(clauses);
            }
            let cond = self.expr_before(false)?;
            let span = at.merge(cond.span());
            clauses.push(Clause { cond, span });
        }
    }

    fn checks(&mut self, item: &str) -> Result<Block, Diagnostic> {
        let body = self.block()?;
        if !stmt::asserts(&body) {
            return Err(Diagnostic::error(
                codes::SYNTAX,
                format!("expected an `assert` in the {item}"),
                self.previous(),
            ));
        }
        Ok(body)
    }

    fn test(&mut self, at: Span) -> Result<(), Diagnostic> {
        let name = self.string("a test name")?;
        let body = self.checks("test")?;
        self.module.tests.push(TestDef {
            name,
            body,
            span: at,
        });
        Ok(())
    }

    fn refuse_effects(&self) -> Result<(), Diagnostic> {
        if self.at_word("effects") {
            return Err(only_a_helper_has_effects(self.span()));
        }
        Ok(())
    }

    fn refuse_contract(&self) -> Result<(), Diagnostic> {
        let Some(word) = (["requires", "ensures"].iter()).find(|word| self.at_word(word)) else {
            return Ok(());
        };
        let message = format!("only a function has a `{word}` clause");
        let error = Diagnostic::error(codes::SYNTAX, message, self.span());
        Err(error.with_help("restrict the inputs of a property with `where`"))
    }

    fn property(&mut self) -> Result<(), Diagnostic> {
        let (name, span) = self.item_name("a property name")?;
        let params = self.params()?;
        let filtered = self.word("where");
        let open = if filtered {
            self.filter_end()
        } else {
            self.pos
        };
        let end = self.block_end(open);
        let effects = self.forbidden_effects(self.pos..end, &params);
        let (ret, body) = if effects.is_empty() {
            let filter = filtered.then(|| self.expr_before(false)).transpose()?;
            self.refuse_contract()?;
            self.refuse_effects()?;
            let body = self.checks("property")?;
            match filter {
                Some(filter) => (Type::Bool, admitted(filter, body)),
                None => (Type::Unit, body),
            }
        } else {
            self.module.unsupported.extend(effects);
            self.pos = end + 1;
            let stmts = Vec::new();
            (Type::Unit, Block { stmts, span })
        };
        self.module.properties.push(FuncDef {
            public: false,
            name,
            owner: None,
            generics: Generics::default(),
            params,
            ret,
            contract: Contract::default(),
            body,
            span,
        });
        Ok(())
    }

    fn filter_end(&self) -> usize {
        let mut depth = 0usize;
        for (at, token) in self.tokens.iter().enumerate().skip(self.pos) {
            match token.kind {
                TokenKind::LParen | TokenKind::LBracket => depth += 1,
                TokenKind::RParen | TokenKind::RBracket => depth = depth.saturating_sub(1),
                TokenKind::LBrace | TokenKind::Semicolon if depth == 0 => return at,
                _ => {}
            }
        }
        self.pos
    }

    fn block_end(&self, open: usize) -> usize {
        let mut depth = 0usize;
        for (at, token) in self.tokens.iter().enumerate().skip(open) {
            match token.kind {
                TokenKind::LBrace => depth += 1,
                TokenKind::RBrace if depth == 1 => return at,
                TokenKind::RBrace if depth > 1 => depth -= 1,
                _ if depth == 0 => break,
                _ => {}
            }
        }
        open
    }

    fn declares(&self, word: &str, name: &str) -> bool {
        let is = |at: usize, text: &str| matches!(&self.tokens[at].kind, TokenKind::Ident(i) if i == text);
        (1..self.tokens.len()).any(|at| is(at - 1, word) && is(at, name))
    }

    fn forbidden_effects(&self, body: Range<usize>, params: &[Param]) -> Vec<Diagnostic> {
        let ident = |at: usize| match &self.tokens[at].kind {
            TokenKind::Ident(name) => Some(name.as_str()),
            _ => None,
        };
        let is_value = |name: &str| {
            ["let", "mut", "const", "table"]
                .iter()
                .any(|word| self.declares(word, name))
        };
        let effect = |at: usize| {
            let name = ident(at)?;
            let (before, after) = (&self.tokens[at - 1].kind, &self.tokens[at + 1].kind);
            let begins = matches!(
                before,
                TokenKind::LBrace | TokenKind::RBrace | TokenKind::Semicolon
            );
            let calls = *after == TokenKind::LParen
                && *before != TokenKind::ColonColon
                && !self.declares("fn", name);
            let is_role = || {
                self.declares("role", name)
                    && !is_value(name)
                    && params.iter().all(|p| p.name != name)
            };
            Some(match name {
                "random" if calls => "draw randomness",
                "now" if calls => "read the time",
                "set" if begins && ident(at + 1).is_some() => "change the state of a role",
                "send" if begins && ident(at + 1).is_some() => "send a message",
                _ if *after == TokenKind::Arrow => "send a message",
                _ if *after == TokenKind::Dot && is_role() => "read the state of a role",
                _ => return None,
            })
        };
        body.filter_map(|at| {
            let error = Diagnostic::error(
                codes::EFFECT,
                format!("a property cannot {}", effect(at)?),
                span(self.tokens[at].span),
            );
            Some(error.with_help("a property only computes and asserts over its inputs"))
        })
        .collect()
    }

    fn protocol(&mut self) -> Result<(), Diagnostic> {
        let (start, first) = (self.previous(), self.pos);
        let (name, at) = self.item_name("a protocol name")?;
        if self.module.protocol.is_some() {
            self.errors.push(Diagnostic::error(
                codes::DUPLICATE,
                "only one protocol is allowed per module",
                at,
            ));
        }
        self.expect(&TokenKind::LBrace, "`{`")?;
        self.in_protocol = true;
        self.event_driven = self.declares_handlers();
        let Algorithms {
            groups,
            hashes,
            primitives,
            psks,
        } = self.algorithms()?;
        let mut roles: Vec<Role> = Vec::new();
        let mut items = Vec::new();
        let mut handlers = Vec::new();
        let mut instances = Vec::new();
        while self.word("role") {
            let start = self.previous();
            let (name, span) = self.name("a role name")?;
            if roles.iter().any(|r| r.name == name) {
                return Err(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("duplicate role `{name}`"),
                    span,
                ));
            }
            if self.begins_instance(self.pos - 1) {
                instances.push(self.instance(roles.len(), start)?);
            } else {
                self.role_body(roles.len(), &mut items, &mut handlers)?;
            }
            roles.push(Role {
                name,
                span,
                extent: start.merge(self.previous()),
                size: None,
                index: None,
            });
        }
        if roles.is_empty() {
            return Err(self.syntax("`role`"));
        }
        let psks = (psks.into_iter())
            .map(|line| line.resolve(&roles))
            .collect::<Result<_, _>>()?;
        let setup = (items.into_iter())
            .map(|(role, item)| Ok((role, item.resolve(&roles)?)))
            .collect::<Result<_, Diagnostic>>()?;
        let handlers = (handlers.into_iter())
            .map(|handler| handler.resolve(&roles))
            .collect::<Result<Vec<_>, _>>()?;
        let instances = (instances.into_iter())
            .map(|instance| instance.resolve(&roles))
            .collect::<Result<Vec<_>, _>>()?;
        let mut steps: Vec<Step<Stmt, Type>> = Vec::new();
        while self.word("step") {
            let start = self.previous();
            if let Some(instance) = instances.first() {
                return Err(steps_and_family(&roles[instance.role], start));
            }
            if let Some(handler) = handlers.first() {
                return Err(steps_and_handlers(start, handler.span));
            }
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
                actions.push(self.action(&roles)?);
                if self.eat(&TokenKind::RBrace) {
                    break;
                }
            }
            steps.push(Step {
                name,
                span: at,
                actions,
                extent: start.merge(self.previous()),
            });
        }
        let mut verifies = Vec::new();
        while self.word("verify") {
            let start = self.previous();
            let role = if *self.kind() == TokenKind::LBrace {
                if self.event_driven {
                    return Err(global_check_of_events(start));
                }
                None
            } else {
                Some(self.role(&roles)?)
            };
            self.expect(&TokenKind::LBrace, "`{`")?;
            let mut asserts = Vec::new();
            while !self.eat(&TokenKind::RBrace) {
                if !self.at_word("assert") {
                    return Err(self.syntax("`assert`"));
                }
                asserts.push(self.statement()?);
            }
            verifies.push(Verify {
                role,
                asserts,
                extent: start.merge(self.previous()),
            });
        }
        let (threat, goals) = self.threat_and_goals()?;
        self.expect(&TokenKind::RBrace, "`}` after the protocol")?;
        self.finds_counters(first);
        let event_driven = self.event_driven;
        self.in_protocol = false;
        self.event_driven = false;
        self.module.protocol = Some(Protocol {
            name,
            span: at,
            groups,
            hashes,
            primitives,
            psks,
            roles,
            instances,
            setup: vec![setup],
            steps,
            event_driven,
            handlers,
            verifies,
            threat,
            goals,
            extent: start.merge(self.previous()),
        });
        Ok(())
    }

    fn finds_counters(&mut self, first: usize) {
        self.module.counters |= (self.tokens[first..self.pos].iter())
            .any(|token| [counter::NAME, counter::BYTES].contains(&token.text));
    }

    fn role(&mut self, roles: &[Role]) -> Result<RoleRef, Diagnostic> {
        let (name, span) = self.name("a role name")?;
        match roles.iter().position(|r| r.name == name) {
            Some(id) => Ok(RoleRef { id, span }),
            None => Err(Diagnostic::error(
                codes::UNKNOWN_NAME,
                format!("unknown role `{name}`"),
                span,
            )),
        }
    }

    fn action(&mut self, roles: &[Role]) -> Result<Action<Stmt, Type>, Diagnostic> {
        let start = self.span();
        let chooses = ["if", "for"].into_iter().any(|word| {
            self.begins(word)
                && !self.follows(|next| matches!(next, TokenKind::Arrow | TokenKind::LBrace))
        });
        if chooses {
            return Err(Diagnostic::error(
                codes::EFFECT,
                "a step runs each of its actions once",
                start,
            )
            .with_help("write the statement inside a role block, and send its result after it"));
        }
        let reveal = self.reveals() && self.word("reveal");
        let role = self.role(roles)?;
        if reveal || *self.kind() == TokenKind::Arrow {
            self.expect(&TokenKind::Arrow, "`->`")?;
            let to = self.role(roles)?;
            self.expect(&TokenKind::Colon, "`:`")?;
            let (name, span) = self.name("a binding to send")?;
            self.expect(&TokenKind::Semicolon, "`;`")?;
            let extent = start.merge(self.previous());
            return Ok(Action::Send(Send {
                reveal,
                from: role,
                to,
                name,
                span,
                extent,
            }));
        }
        self.expect(&TokenKind::LBrace, "`{` or `->`")?;
        let mut body = Vec::new();
        loop {
            body.push(self.local()?);
            if self.eat(&TokenKind::RBrace) {
                return Ok(Action::Block(RoleBlock {
                    role,
                    body,
                    extent: start.merge(self.previous()),
                }));
            }
        }
    }
}
