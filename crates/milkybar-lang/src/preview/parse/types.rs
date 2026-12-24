#[cfg(test)]
mod tests;

use std::borrow::Cow;

use milkybar_source::scan::{MAX_DEPTH, Token, TokenKind};

use super::{Parser, integer, span};
use crate::ast::{BinOp, Expr, Length, Type, TypeArg, TypeName, UnOp};
use crate::int::IntType;
use crate::integer::Integer;
use crate::span::{Diagnostic, Span};
use crate::types::Label;
use crate::{codes, constant};

const SUM_LEVEL: usize = 8;

#[derive(Debug, PartialEq)]
pub(super) struct TypePrefix {
    pub ty: Type,
    pub span: Span,
    /// The first token that is not wholly part of the type.
    pub next: usize,
    /// Whether the type ends with the first `>` of the token `next`, which is `>>` or `>=`.
    pub splits: bool,
}

enum Kind<'t> {
    Name(Cow<'t, str>),
    As,
    Int(Integer, Option<IntType>),
    Symbol(&'t Token<'t>),
    End,
}

struct TypeToken<'t> {
    kind: Kind<'t>,
    span: Span,
    next: usize,
}

/// A node with the height of its syntax tree.
type Tall<T> = (T, usize);

impl Parser<'_> {
    pub(super) fn type_prefix(&self, start: usize) -> Result<TypePrefix, Diagnostic> {
        let tokens = self.type_tokens(start)?;
        let mut parser = TypeParser {
            tokens: &tokens,
            pos: 0,
            depth: 0,
            split_at: None,
        };
        let (ty, _) = parser.ty()?;
        let last = &tokens[parser.pos - 1];
        Ok(TypePrefix {
            ty,
            span: tokens[0].span.merge(last.span),
            next: last.next,
            splits: parser.is_split(),
        })
    }

    fn type_tokens(&self, start: usize) -> Result<Vec<TypeToken<'_>>, Diagnostic> {
        let mut tokens = Vec::new();
        let mut depth = 0usize;
        let mut angles = 0usize;
        let mut next = start;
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
            let read = if let Some((name, span)) = self.declared_type(next) {
                TypeToken {
                    kind: Kind::Name(Cow::Owned(name)),
                    span,
                    next: next + 3,
                }
            } else if let Some(kind) = kind(token)? {
                TypeToken {
                    kind,
                    span: span(token.span),
                    next: next + 1,
                }
            } else {
                break;
            };
            next = read.next;
            tokens.push(read);
        }
        let end = &self.tokens[next.min(self.tokens.len() - 1)];
        tokens.push(TypeToken {
            kind: Kind::End,
            span: span(end.span),
            next,
        });
        Ok(tokens)
    }
}

fn kind<'t>(token: &'t Token<'t>) -> Result<Option<Kind<'t>>, Diagnostic> {
    Ok(Some(match &token.kind {
        TokenKind::Ident(name) if name == "as" => Kind::As,
        TokenKind::Ident(name) => Kind::Name(Cow::Borrowed(name)),
        TokenKind::Int { .. } | TokenKind::Hex { .. } => {
            let (value, suffix) = integer(token)?;
            Kind::Int(value, suffix)
        }
        TokenKind::LParen
        | TokenKind::RParen
        | TokenKind::LBracket
        | TokenKind::RBracket
        | TokenKind::Lt
        | TokenKind::Gt
        | TokenKind::Ge
        | TokenKind::Comma
        | TokenKind::ColonColon
        | TokenKind::Semicolon
        | TokenKind::Plus
        | TokenKind::Minus
        | TokenKind::Star
        | TokenKind::Slash
        | TokenKind::Percent
        | TokenKind::PlusPercent
        | TokenKind::MinusPercent
        | TokenKind::StarPercent
        | TokenKind::Shl
        | TokenKind::Shr
        | TokenKind::And
        | TokenKind::Or
        | TokenKind::Xor
        | TokenKind::Not => Kind::Symbol(token),
        _ => return Ok(None),
    }))
}

fn operator(kind: &TokenKind) -> Option<(usize, BinOp)> {
    Some(match kind {
        TokenKind::Lt => (3, BinOp::Lt),
        TokenKind::Gt => (3, BinOp::Gt),
        TokenKind::Ge => (3, BinOp::Ge),
        TokenKind::Or => (4, BinOp::BitOr),
        TokenKind::Xor => (5, BinOp::BitXor),
        TokenKind::And => (6, BinOp::BitAnd),
        TokenKind::Shl => (7, BinOp::Shl),
        TokenKind::Shr => (7, BinOp::Shr),
        TokenKind::Plus => (SUM_LEVEL, BinOp::Add),
        TokenKind::Minus => (SUM_LEVEL, BinOp::Sub),
        TokenKind::PlusPercent => (SUM_LEVEL, BinOp::WrapAdd),
        TokenKind::MinusPercent => (SUM_LEVEL, BinOp::WrapSub),
        TokenKind::Star => (9, BinOp::Mul),
        TokenKind::StarPercent => (9, BinOp::WrapMul),
        TokenKind::Slash => (9, BinOp::Div),
        TokenKind::Percent => (9, BinOp::Rem),
        _ => return None,
    })
}

fn too_deep(at: Span) -> Diagnostic {
    let message = format!("nesting exceeds the limit of {MAX_DEPTH} levels");
    Diagnostic::error(codes::TOO_DEEP, message, at)
        .with_help("split the code into smaller functions or `let` bindings")
}

struct TypeParser<'t> {
    tokens: &'t [TypeToken<'t>],
    pos: usize,
    depth: usize,
    split_at: Option<usize>,
}

impl<'t> TypeParser<'t> {
    fn kind(&self) -> &'t Kind<'t> {
        &self.tokens[self.pos].kind
    }

    fn span(&self) -> Span {
        self.tokens[self.pos].span
    }

    fn previous(&self) -> Span {
        self.tokens[self.pos - 1].span
    }

    fn is_split(&self) -> bool {
        self.split_at == Some(self.pos)
    }

    fn name(&self, ahead: usize) -> Option<&'t str> {
        match &self.tokens.get(self.pos + ahead)?.kind {
            Kind::Name(name) => Some(name),
            _ => None,
        }
    }

    fn symbol(&self, ahead: usize) -> Option<&'t TokenKind> {
        let Kind::Symbol(token) = &self.tokens.get(self.pos + ahead)?.kind else {
            return None;
        };
        Some(if ahead > 0 || !self.is_split() {
            &token.kind
        } else if token.kind == TokenKind::Ge {
            &TokenKind::Assign
        } else {
            &TokenKind::Gt
        })
    }

    fn at(&self, kind: &TokenKind) -> bool {
        self.symbol(0) == Some(kind)
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        let found = self.at(kind);
        self.pos += usize::from(found);
        found
    }

    fn expect(&mut self, kind: &TokenKind, what: &str) -> Result<(), Diagnostic> {
        if self.eat(kind) {
            Ok(())
        } else {
            Err(self.expected(what))
        }
    }

    fn syntax(&self, message: impl Into<String>) -> Diagnostic {
        Diagnostic::error(codes::SYNTAX, message, self.span())
    }

    fn expected(&self, what: &str) -> Diagnostic {
        self.syntax(match self.kind() {
            Kind::Name(name) => format!("expected {what}, found identifier `{name}`"),
            Kind::As => format!("expected {what}, found `as`"),
            Kind::Int(..) => format!("expected {what}, found integer literal"),
            Kind::Symbol(token) => {
                let found = &token.text[usize::from(self.is_split())..];
                format!("expected {what}, found `{found}`")
            }
            Kind::End => format!("expected {what}"),
        })
    }

    fn nested<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Diagnostic>,
    ) -> Result<T, Diagnostic> {
        if self.depth >= MAX_DEPTH {
            return Err(too_deep(self.span()));
        }
        self.depth += 1;
        let result = read(self);
        self.depth -= 1;
        result
    }

    fn fits(&self, expr: Expr, height: usize) -> Result<Tall<Expr>, Diagnostic> {
        if self.depth + height <= MAX_DEPTH {
            Ok((expr, height))
        } else {
            Err(too_deep(expr.span()))
        }
    }

    fn ty(&mut self) -> Result<Tall<Type>, Diagnostic> {
        self.nested(Self::ty_inner)
    }

    /// Each level of a type needs the stack of this function and of one that it calls. A debug
    /// build reserves room for every value that a function names, so this one names few.
    fn ty_inner(&mut self) -> Result<Tall<Type>, Diagnostic> {
        let at = self.span();
        if self.eat(&TokenKind::LBracket) {
            return self.array_type();
        }
        if self.eat(&TokenKind::LParen) {
            return self.unit(at);
        }
        let Some(name) = self.name(0) else {
            return Err(self.syntax("expected a type"));
        };
        self.pos += 1;
        if let Some(label) = Label::from_name(name)
            && (self.name(0).is_some()
                || self.at(&TokenKind::LParen)
                || self.at(&TokenKind::LBracket))
        {
            return self.labelled(label);
        }
        if name == crate::CHECKED && self.eat(&TokenKind::Lt) {
            return self.checked();
        }
        if !self.at(&TokenKind::ColonColon)
            && let Some(scalar) = Type::scalar(name)
        {
            return Ok((scalar, 0));
        }
        if self.at(&TokenKind::Lt) && (name == crate::UINT || name == crate::INT) {
            return self.sized(name);
        }
        self.declared(name)
    }

    fn array_type(&mut self) -> Result<Tall<Type>, Diagnostic> {
        let (elem, elem_height) = self.ty()?;
        self.expect(&TokenKind::Semicolon, "`;`")?;
        let (len, len_height) = self.length()?;
        self.expect(&TokenKind::RBracket, "`]`")?;
        let height = 1 + elem_height.max(len_height);
        Ok((Type::Array(Box::new(elem), len), height))
    }

    fn unit(&mut self, at: Span) -> Result<Tall<Type>, Diagnostic> {
        if self.eat(&TokenKind::RParen) {
            return Ok((Type::Unit, 0));
        }
        let message = "expected `)` in unit type `()`";
        Err(Diagnostic::error(codes::SYNTAX, message, at))
    }

    fn labelled(&mut self, label: Label) -> Result<Tall<Type>, Diagnostic> {
        let (inner, height) = self.ty()?;
        Ok((Type::Qualified(label, Box::new(inner)), 1 + height))
    }

    fn checked(&mut self) -> Result<Tall<Type>, Diagnostic> {
        let (inner, height) = self.ty()?;
        self.close_angle()?;
        Ok((Type::Checked(Box::new(inner)), 1 + height))
    }

    fn sized(&mut self, name: &str) -> Result<Tall<Type>, Diagnostic> {
        let (bits, height) = self.width(name)?;
        let signed = name == crate::INT;
        Ok((Type::Sized { signed, bits }, 1 + height))
    }

    fn declared(&mut self, name: &str) -> Result<Tall<Type>, Diagnostic> {
        let start = self.previous().start;
        let name = TypeName::written(self.path(name)?, start);
        if !self.at(&TokenKind::Lt) {
            return Ok((Type::Named(name), 0));
        }
        let (args, height) = self.type_args()?;
        Ok((Type::Instance(name, args.into()), 1 + height))
    }

    fn path(&mut self, first: &str) -> Result<String, Diagnostic> {
        let mut path = first.to_string();
        while self.symbol(1) != Some(&TokenKind::Lt) && self.eat(&TokenKind::ColonColon) {
            let Some(segment) = self.name(0) else {
                return Err(self.syntax("expected a name after `::`"));
            };
            self.pos += 1;
            path.push_str("::");
            path.push_str(segment);
        }
        Ok(path)
    }

    fn type_args(&mut self) -> Result<Tall<Vec<TypeArg>>, Diagnostic> {
        self.expect(&TokenKind::Lt, "`<`")?;
        let mut args = Vec::new();
        let mut tallest = 0;
        loop {
            let (arg, height) = self.type_arg()?;
            args.push(arg);
            tallest = tallest.max(height);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.close_angle()?;
        Ok((args, tallest))
    }

    fn type_arg(&mut self) -> Result<Tall<TypeArg>, Diagnostic> {
        if self.at_type() {
            self.type_argument()
        } else {
            self.const_argument()
        }
    }

    fn const_argument(&mut self) -> Result<Tall<TypeArg>, Diagnostic> {
        let (value, height) = self.binary(SUM_LEVEL)?;
        constant::check_grammar(&value)?;
        Ok((TypeArg::Const(value), height))
    }

    fn type_argument(&mut self) -> Result<Tall<TypeArg>, Diagnostic> {
        let start = self.span().start;
        let (ty, height) = self.ty()?;
        let end = if self.is_split() {
            self.span().start + 1
        } else {
            self.previous().end
        };
        Ok((TypeArg::Type(ty, Span::new(start, end)), height))
    }

    fn at_type(&self) -> bool {
        let Some(name) = self.name(0) else {
            return self.at(&TokenKind::LBracket)
                || self.at(&TokenKind::LParen) && self.symbol(1) == Some(&TokenKind::RParen);
        };
        let mut end = 1;
        while self.symbol(end) == Some(&TokenKind::ColonColon) && self.name(end + 1).is_some() {
            end += 2;
        }
        match self.symbol(end) {
            Some(TokenKind::Lt) => true,
            Some(TokenKind::LBracket) => Label::from_name(name).is_some(),
            _ => self.name(end).is_some() && Label::from_name(name).is_some(),
        }
    }

    fn close_angle(&mut self) -> Result<(), Diagnostic> {
        if self.at(&TokenKind::Shr) || self.at(&TokenKind::Ge) {
            self.split_at = Some(self.pos);
            return Ok(());
        }
        self.expect(&TokenKind::Gt, "`>`")
    }

    fn width(&mut self, name: &str) -> Result<Tall<Length>, Diagnostic> {
        let start = self.span();
        let (args, height) = self.type_args()?;
        let found = args.len();
        Err(match <[TypeArg; 1]>::try_from(args) {
            Ok([TypeArg::Const(bits)]) => return Ok((Length::Expr(Box::new(bits)), height)),
            Ok([TypeArg::Type(_, at)]) => {
                let message = format!("the width of `{name}` is a constant, found a type");
                Diagnostic::error(codes::TYPE_MISMATCH, message, at)
            }
            Err(_) => {
                let message = format!("`{name}` expects 1 constant argument(s), found {found}");
                Diagnostic::error(codes::ARITY, message, start.merge(self.previous()))
            }
        })
    }

    fn length(&mut self) -> Result<Tall<Length>, Diagnostic> {
        if let Kind::Int(value, _) = self.kind()
            && let Some(n) = value.to_u64()
            && self.symbol(1) == Some(&TokenKind::RBracket)
        {
            self.pos += 1;
            return Ok((Length::Literal(n), 0));
        }
        let (value, height) = self.binary(0)?;
        Ok((Length::Expr(Box::new(value)), height))
    }

    fn binary(&mut self, min_level: usize) -> Result<Tall<Expr>, Diagnostic> {
        let mut lhs = self.cast()?;
        while let Some((level, op)) =
            (self.symbol(0).and_then(operator)).filter(|&(level, _)| level >= min_level)
        {
            lhs = self.operation(lhs, op, level)?;
        }
        Ok(lhs)
    }

    fn operation(
        &mut self,
        (lhs, height): Tall<Expr>,
        op: BinOp,
        level: usize,
    ) -> Result<Tall<Expr>, Diagnostic> {
        self.pos += 1;
        let (rhs, rhs_height) = self.binary(level + 1)?;
        let span = lhs.span().merge(rhs.span());
        let binary = Expr::Binary {
            op,
            lhs: Box::new(lhs),
            rhs: Box::new(rhs),
            span,
        };
        self.fits(binary, 1 + height.max(rhs_height))
    }

    fn cast(&mut self) -> Result<Tall<Expr>, Diagnostic> {
        let mut value = self.unary()?;
        while matches!(self.kind(), Kind::As) {
            value = self.cast_of(value)?;
        }
        Ok(value)
    }

    fn cast_of(&mut self, (value, height): Tall<Expr>) -> Result<Tall<Expr>, Diagnostic> {
        self.pos += 1;
        let (ty, ty_height) = self.ty()?;
        let span = value.span().merge(self.previous());
        let cast = Expr::Cast {
            value: Box::new(value),
            ty,
            span,
        };
        self.fits(cast, 1 + height.max(ty_height))
    }

    fn unary(&mut self) -> Result<Tall<Expr>, Diagnostic> {
        self.nested(Self::unary_inner)
    }

    fn unary_inner(&mut self) -> Result<Tall<Expr>, Diagnostic> {
        match self.symbol(0) {
            Some(TokenKind::Not) => self.operand_of(UnOp::BitNot),
            Some(TokenKind::Minus) => self.operand_of(UnOp::Neg),
            _ => self.postfix(),
        }
    }

    fn operand_of(&mut self, op: UnOp) -> Result<Tall<Expr>, Diagnostic> {
        let start = self.span();
        self.pos += 1;
        let (operand, height) = self.unary()?;
        let span = start.merge(operand.span());
        let unary = Expr::Unary {
            op,
            operand: Box::new(operand),
            span,
        };
        Ok((unary, 1 + height))
    }

    fn postfix(&mut self) -> Result<Tall<Expr>, Diagnostic> {
        let mut base = self.primary()?;
        while self.eat(&TokenKind::LBracket) {
            base = self.element(base)?;
        }
        Ok(base)
    }

    fn element(&mut self, (base, height): Tall<Expr>) -> Result<Tall<Expr>, Diagnostic> {
        let (index, index_height) = self.binary(0)?;
        self.expect(&TokenKind::RBracket, "`]`")?;
        let span = base.span().merge(self.previous());
        let element = Expr::Index {
            base: Box::new(base),
            index: Box::new(index),
            span,
        };
        self.fits(element, 1 + height.max(index_height))
    }

    fn primary(&mut self) -> Result<Tall<Expr>, Diagnostic> {
        let start = self.span();
        match self.kind() {
            Kind::Int(value, ty) => {
                self.pos += 1;
                let literal = Expr::Int {
                    value: value.clone(),
                    ty: *ty,
                    span: start,
                };
                Ok((literal, 1))
            }
            Kind::Name(name) => {
                self.pos += 1;
                self.named(name, start)
            }
            _ if self.eat(&TokenKind::LParen) => self.group(),
            _ if self.eat(&TokenKind::LBracket) => self.array(start),
            _ => Err(self.expected("an expression")),
        }
    }

    fn group(&mut self) -> Result<Tall<Expr>, Diagnostic> {
        if self.eat(&TokenKind::RParen) {
            let span = self.previous();
            return Ok((Expr::Unit { span }, 1));
        }
        let inner = self.binary(0)?;
        self.expect(&TokenKind::RParen, "`)`")?;
        Ok(inner)
    }

    fn named(&mut self, name: &str, start: Span) -> Result<Tall<Expr>, Diagnostic> {
        let name = self.path(name)?;
        let span = start.merge(self.previous());
        if self.eat(&TokenKind::ColonColon) {
            return self.generic_call(name, span);
        }
        if !self.eat(&TokenKind::LParen) {
            return Ok((Expr::Local { name, span }, 1));
        }
        match name.as_str() {
            crate::DECLASSIFY => self.refused_declassify(),
            crate::LEN => self.len(span),
            _ => self.call(name, (Vec::new(), 0), span),
        }
    }

    fn generic_call(&mut self, name: String, start: Span) -> Result<Tall<Expr>, Diagnostic> {
        let type_args = self.type_args()?;
        self.expect(&TokenKind::LParen, "`(`")?;
        self.call(name, type_args, start)
    }

    fn len(&mut self, start: Span) -> Result<Tall<Expr>, Diagnostic> {
        let (target, height) = self.binary(0)?;
        self.expect(&TokenKind::RParen, "`)`")?;
        let len = Expr::Len {
            target: Box::new(target),
            span: start.merge(self.previous()),
        };
        Ok((len, 1 + height))
    }

    fn call(
        &mut self,
        name: String,
        (type_args, mut tallest): Tall<Vec<TypeArg>>,
        start: Span,
    ) -> Result<Tall<Expr>, Diagnostic> {
        let mut args = Vec::new();
        while !self.at(&TokenKind::RParen) {
            if matches!(self.kind(), Kind::End) {
                return Err(self.syntax("unexpected end of file in argument list"));
            }
            let (arg, height) = self.binary(0)?;
            args.push(arg);
            tallest = tallest.max(height);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "`)`")?;
        let call = Expr::Call {
            name,
            type_args,
            args,
            span: start.merge(self.previous()),
        };
        Ok((call, 1 + tallest))
    }

    /// Reads a `declassify` up to its reason, which no type can hold.
    fn refused_declassify(&mut self) -> Result<Tall<Expr>, Diagnostic> {
        self.binary(0)?;
        self.eat(&TokenKind::Comma);
        Err(Diagnostic::error(
            codes::DECLASSIFY_REASON,
            "`declassify` needs a non-empty string-literal reason",
            self.span(),
        )
        .with_help("write `declassify(value, \"why this may be public\")`"))
    }

    fn array(&mut self, start: Span) -> Result<Tall<Expr>, Diagnostic> {
        let mut elements = Vec::new();
        let mut tallest = 0;
        while !self.at(&TokenKind::RBracket) {
            let (element, height) = self.binary(0)?;
            if elements.is_empty() && self.eat(&TokenKind::Semicolon) {
                let (count, count_height) = self.length()?;
                self.expect(&TokenKind::RBracket, "`]`")?;
                let repeat = Expr::ArrayRepeat {
                    element: Box::new(element),
                    count,
                    span: start.merge(self.previous()),
                };
                return Ok((repeat, 1 + height.max(count_height)));
            }
            elements.push(element);
            tallest = tallest.max(height);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBracket, "`]`")?;
        let array = Expr::ArrayLit {
            elements,
            span: start.merge(self.previous()),
        };
        Ok((array, 1 + tallest))
    }
}
