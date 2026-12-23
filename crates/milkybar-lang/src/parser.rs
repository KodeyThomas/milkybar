use crate::ast::*;
use crate::span::{Diagnostic, Span};
use crate::token::{Token, TokenKind};
use crate::types::{ByteOrder, Label};
use crate::{codes, constant};

pub fn parse(tokens: &[Token]) -> Result<Program, Vec<Diagnostic>> {
    Parser::new(tokens).parse_program()
}

#[cfg(test)]
pub(crate) struct TypePrefix {
    pub ty: Type,
    pub len: usize,
    pub splits: bool,
}

#[cfg(test)]
pub(crate) fn parse_type_prefix(tokens: &[Token]) -> Result<TypePrefix, Vec<Diagnostic>> {
    let mut parser = Parser::new(tokens);
    match parser.parse_type() {
        Some(ty) if parser.errors.is_empty() => Ok(TypePrefix {
            ty,
            len: parser.pos,
            splits: parser.is_split(),
        }),
        _ => Err(parser.errors),
    }
}

pub(crate) fn place(target: Expr) -> Result<Place, Diagnostic> {
    match target {
        Expr::Local { name, span } => Ok(Place::Local { name, span }),
        Expr::Field { base, field, span } => Ok(Place::Field {
            base: Box::new(place(*base)?),
            field,
            span,
        }),
        Expr::Index { base, index, span } => Ok(Place::Index {
            base: Box::new(place(*base)?),
            index: *index,
            span,
        }),
        other => Err(Diagnostic::error(
            codes::SYNTAX,
            "invalid assignment target (expected a variable, field, or index)",
            other.span(),
        )),
    }
}

pub const MAX_DEPTH: usize = 256;

const BOUND: &str = "a bound on a type parameter";
const BOUND_HELP: &str =
    "write `T` alone for a type, and `const N: usize` or `const N: nat` for a constant";

struct Parser<'t> {
    tokens: &'t [Token],
    pos: usize,
    errors: Vec<Diagnostic>,
    no_struct_lit: bool,
    depth: usize,
    too_deep: bool,
    split_at: Option<usize>,
}

impl<'t> Parser<'t> {
    fn new(tokens: &'t [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            errors: Vec::new(),
            no_struct_lit: false,
            depth: 0,
            too_deep: false,
            split_at: None,
        }
    }

    fn nested<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<T> {
        if self.depth >= MAX_DEPTH {
            self.depth_error(self.peek_span());
            return None;
        }
        self.depth += 1;
        let result = f(self);
        self.depth -= 1;
        result
    }

    fn fits(&mut self, expr: Expr) -> Option<Expr> {
        if self.depth + height(&expr) <= MAX_DEPTH {
            return Some(expr);
        }
        self.depth_error(expr.span());
        None
    }

    fn depth_error(&mut self, span: Span) {
        self.error(
            Diagnostic::error(
                codes::TOO_DEEP,
                format!("nesting exceeds the limit of {MAX_DEPTH} levels"),
                span,
            )
            .with_help("split the code into smaller functions or `let` bindings"),
        );
        self.too_deep = true;
        self.pos = self.tokens.len() - 1;
    }

    fn error(&mut self, diag: Diagnostic) {
        if !self.too_deep {
            self.errors.push(diag);
        }
    }

    fn parse_expr_no_struct(&mut self) -> Option<Expr> {
        let saved = self.no_struct_lit;
        self.no_struct_lit = true;
        let result = self.parse_expr();
        self.no_struct_lit = saved;
        result
    }

    fn parse_program(mut self) -> Result<Program, Vec<Diagnostic>> {
        let mut fields = Vec::new();
        let mut imports = Vec::new();
        let mut structs = Vec::new();
        let mut consts = Vec::new();
        let mut funcs = Vec::new();
        let mut tests = Vec::new();

        while !self.at(&TokenKind::Eof) {
            if self.at_ident("import") {
                if let Some(i) = self.parse_import() {
                    imports.push(i);
                }
                continue;
            }
            let public = self.at_ident("pub");
            if public {
                self.pos += 1;
            }
            if self.at_ident("field") {
                if let Some(f) = self.parse_field(public) {
                    fields.push(f);
                }
                continue;
            }
            let opaque = self.at_ident("opaque");
            if opaque || self.at_ident("trait") || self.at_ident("impl") {
                let message = if opaque {
                    "an implementation file has no opaque structures"
                } else {
                    "an implementation file has no traits"
                };
                let error = Diagnostic::error(codes::SYNTAX, message, self.peek_span());
                self.error(error.with_help("a file that `check` accepts may have them"));
                self.recover_item();
                continue;
            }
            if public
                && !matches!(
                    self.peek(),
                    TokenKind::Struct | TokenKind::Const | TokenKind::Table | TokenKind::Fn
                )
            {
                let code = if self.at(&TokenKind::Test) || self.at_ident("import") {
                    codes::PUB_MISPLACED
                } else {
                    codes::SYNTAX
                };
                self.error(Diagnostic::error(
                    code,
                    "expected `fn`, `struct`, `const`, `table` or `field` after `pub`",
                    self.peek_span(),
                ));
                self.recover_item();
                continue;
            }
            match self.peek() {
                TokenKind::Struct => {
                    if let Some(d) = self.parse_struct(public) {
                        structs.push(d);
                    }
                }
                TokenKind::Const | TokenKind::Table => {
                    if let Some(d) = self.parse_const(public) {
                        consts.push(d);
                    }
                }
                TokenKind::Fn => {
                    if let Some(d) = self.parse_fn(public) {
                        funcs.push(d);
                    }
                }
                TokenKind::Test => {
                    if let Some(d) = self.parse_test() {
                        tests.push(d);
                    }
                }
                tok => {
                    let span = self.peek_span();
                    let msg = format!("expected an item, found {}", display_kind(tok));
                    self.error(Diagnostic::error(codes::SYNTAX, msg, span));
                    self.recover_item();
                }
            }
        }

        if self.errors.is_empty() {
            Ok(Program {
                fields,
                imports,
                aliases: Vec::new(),
                structs,
                consts,
                funcs,
                tests,
                traits: Vec::new(),
                impls: Vec::new(),
                scopes: Vec::new(),
            })
        } else {
            Err(self.errors)
        }
    }

    fn parse_field(&mut self, public: bool) -> Option<FieldDecl> {
        let start = self.peek_span();
        self.pos += 1;
        let Some(name) = self.expect_ident("expected a field type name after `field`") else {
            self.recover_item();
            return None;
        };
        self.expect(&TokenKind::Assign)?;
        let modulus = self.parse_expr_no_struct()?;
        let cert = self.parse_certificate()?;
        self.expect(&TokenKind::Semicolon)?;
        Some(FieldDecl {
            name,
            public,
            modulus,
            cert,
            encoding: ByteOrder::default(),
            span: self.span_from(start),
        })
    }

    fn parse_import(&mut self) -> Option<Import> {
        let start = self.peek_span();
        self.pos += 1;
        let TokenKind::Str(path) = self.peek().clone() else {
            self.error_here("expected a path string after `import`");
            return None;
        };
        self.pos += 1;
        self.expect(&TokenKind::As)?;
        let alias = self.expect_ident("expected an alias after `as`")?;
        self.expect(&TokenKind::Semicolon)?;
        Some(Import {
            path,
            alias,
            span: self.span_from(start),
        })
    }

    fn parse_certificate(&mut self) -> Option<Option<Vec<CertFactor>>> {
        if !self.at_ident("by") {
            return Some(None);
        }
        self.pos += 1;
        self.expect(&TokenKind::LBrace)?;
        let mut factors = Vec::new();
        while !self.at(&TokenKind::RBrace) {
            let start = self.peek_span();
            let prime = self.parse_postfix()?;
            let exp = if self.eat(&TokenKind::Xor) {
                let exponent = match self.peek() {
                    TokenKind::Int {
                        value,
                        suffix: None,
                    } => value.to_u64().and_then(|e| u32::try_from(e).ok()),
                    _ => None,
                };
                let Some(exponent) = exponent.filter(|e| *e > 0) else {
                    self.error_here("expected a positive exponent after `^`");
                    return None;
                };
                self.pos += 1;
                exponent
            } else {
                1
            };
            self.expect(&TokenKind::Colon)?;
            let witness = self.parse_postfix()?;
            let cert = self.nested(Self::parse_certificate)?;
            factors.push(CertFactor {
                prime,
                exp,
                witness,
                cert,
                span: self.span_from(start),
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace)?;
        Some(Some(factors))
    }

    fn parse_struct(&mut self, public: bool) -> Option<StructDef> {
        let start = self.expect(&TokenKind::Struct)?;
        let name = self.expect_ident("expected struct name")?;
        let generics = Generics {
            params: self.parse_generic_params()?,
            predicates: self.parse_where()?,
        };
        self.expect(&TokenKind::LBrace)?;
        let mut fields = Vec::new();
        while !self.at(&TokenKind::RBrace) {
            if self.at(&TokenKind::Eof) {
                self.error_here("unexpected end of file in struct body");
                break;
            }
            let fname = self.expect_ident("expected field name")?;
            let fspan = self.prev_span();
            self.expect(&TokenKind::Colon)?;
            let ty = self.parse_type()?;
            fields.push((fname, ty, fspan));
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace)?;
        Some(StructDef {
            public,
            opaque: false,
            distinct: false,
            variants: Vec::new(),
            name,
            generics,
            fields,
            span: self.span_from(start),
        })
    }

    fn parse_const(&mut self, public: bool) -> Option<ConstDef> {
        let start = self.expect_any(&[&TokenKind::Const, &TokenKind::Table])?;
        let name = self.expect_ident("expected constant name")?;
        self.expect(&TokenKind::Colon)?;
        let ty = self.parse_type()?;
        self.expect(&TokenKind::Assign)?;
        let value = self.parse_expr()?;
        self.expect(&TokenKind::Semicolon)?;
        Some(ConstDef {
            public,
            name,
            ty,
            value,
            span: self.span_from(start),
        })
    }

    fn parse_fn(&mut self, public: bool) -> Option<FuncDef> {
        let start = self.expect(&TokenKind::Fn)?;
        let name = self.expect_ident("expected function name")?;
        let generic_params = self.parse_generic_params()?;
        self.expect(&TokenKind::LParen)?;
        let mut params = Vec::new();
        while !self.at(&TokenKind::RParen) {
            if self.at(&TokenKind::Eof) {
                self.error_here("unexpected end of file in parameter list");
                break;
            }
            let pname = self.expect_ident("expected parameter name")?;
            let pspan = self.prev_span();
            self.expect(&TokenKind::Colon)?;
            let ty = self.parse_type()?;
            params.push(Param {
                name: pname,
                ty,
                span: pspan,
            });
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen)?;
        self.expect(&TokenKind::Arrow)?;
        let ret = self.parse_type()?;
        let predicates = self.parse_where()?;
        let body = self.parse_block()?;
        Some(FuncDef {
            public,
            name,
            owner: None,
            generics: Generics {
                params: generic_params,
                predicates,
            },
            params,
            ret,
            contract: Contract::default(),
            body,
            span: self.span_from(start),
        })
    }

    fn parse_generic_params(&mut self) -> Option<Vec<GenericParam>> {
        let mut params = Vec::new();
        if !self.eat(&TokenKind::Lt) {
            return Some(params);
        }
        loop {
            let is_const = self.eat(&TokenKind::Const);
            let name = self.expect_ident(if is_const {
                "expected a constant parameter name"
            } else {
                "expected a type parameter or `const`"
            })?;
            let span = self.prev_span();
            let kind = if is_const {
                self.expect(&TokenKind::Colon)?;
                ParamKind::Const(self.parse_const_kind()?)
            } else if self.at(&TokenKind::Colon) {
                let message = format!("{BOUND} is not supported");
                let error = Diagnostic::error(codes::SYNTAX, message, self.peek_span());
                self.error(error.with_help(BOUND_HELP));
                return None;
            } else {
                ParamKind::Type
            };
            params.push(GenericParam {
                name,
                kind,
                bounds: Vec::new(),
                span,
            });
            if !self.eat(&TokenKind::Comma) {
                self.expect(&TokenKind::Gt)?;
                return Some(params);
            }
        }
    }

    fn parse_const_kind(&mut self) -> Option<ConstKind> {
        let kind = match self.peek() {
            TokenKind::Ident(kind) => ConstKind::from_name(kind),
            _ => None,
        };
        if kind.is_some() {
            self.pos += 1;
        } else {
            self.error_here("a constant parameter has kind `usize` or `nat`");
        }
        kind
    }

    fn parse_where(&mut self) -> Option<Vec<Predicate>> {
        let mut predicates = Vec::new();
        if !self.at_ident("where") {
            return Some(predicates);
        }
        self.pos += 1;
        loop {
            let e = self.parse_expr_no_struct()?;
            match constant::predicate(e) {
                Ok(predicate) => predicates.push(predicate),
                Err(error) => {
                    self.error(error);
                    return None;
                }
            }
            if !self.eat(&TokenKind::Comma) {
                return Some(predicates);
            }
        }
    }

    fn parse_type_args(&mut self) -> Option<Vec<TypeArg>> {
        self.expect(&TokenKind::Lt)?;
        let mut args = Vec::new();
        loop {
            args.push(self.parse_type_arg()?);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.close_angle()?;
        Some(args)
    }

    fn parse_type_arg(&mut self) -> Option<TypeArg> {
        if self.at_type() {
            let start = self.peek_span();
            let ty = self.parse_type()?;
            let end = if self.is_split() {
                self.peek_span().start + 1
            } else {
                self.prev_span().end
            };
            return Some(TypeArg::Type(ty, Span::new(start.start, end)));
        }
        let arg = self.parse_binary(SUM_LEVEL)?;
        if let Err(error) = constant::check_grammar(&arg) {
            self.error(error);
            return None;
        }
        Some(TypeArg::Const(arg))
    }

    fn at_type(&self) -> bool {
        match self.peek() {
            TokenKind::LBracket => true,
            TokenKind::LParen => self.peek_nth(1) == &TokenKind::RParen,
            TokenKind::Ident(name) => {
                let mut end = 1;
                while self.peek_nth(end) == &TokenKind::ColonColon
                    && matches!(self.peek_nth(end + 1), TokenKind::Ident(_))
                {
                    end += 2;
                }
                match self.peek_nth(end) {
                    TokenKind::Lt => true,
                    TokenKind::Ident(_) | TokenKind::LBracket => Label::from_name(name).is_some(),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    fn close_angle(&mut self) -> Option<()> {
        if !self.is_split() && matches!(self.peek(), TokenKind::Shr | TokenKind::Ge) {
            self.split_at = Some(self.pos);
            return Some(());
        }
        self.expect(&TokenKind::Gt).map(|_| ())
    }

    fn is_split(&self) -> bool {
        self.split_at == Some(self.pos)
    }

    fn parse_test(&mut self) -> Option<TestDef> {
        let start = self.expect(&TokenKind::Test)?;
        let name = if let TokenKind::Str(s) = self.peek() {
            let s = s.clone();
            self.pos += 1;
            s
        } else {
            self.error_here("expected a string test name after `test`");
            "unnamed".to_string()
        };
        let body = self.parse_block()?;
        Some(TestDef {
            name,
            body,
            span: self.span_from(start),
        })
    }

    fn parse_type(&mut self) -> Option<Type> {
        self.nested(Self::parse_type_inner)
    }

    fn parse_type_inner(&mut self) -> Option<Type> {
        let tok = self.peek().clone();
        match tok {
            TokenKind::Ident(s)
                if Label::from_name(&s).is_some()
                    && matches!(
                        self.peek_nth(1),
                        TokenKind::Ident(_) | TokenKind::LParen | TokenKind::LBracket
                    ) =>
            {
                self.pos += 1;
                let label = Label::from_name(&s)?;
                Some(Type::Qualified(label, Box::new(self.parse_type()?)))
            }
            TokenKind::Ident(s) if s == "Checked" && self.peek_nth(1) == &TokenKind::Lt => {
                self.pos += 2;
                let inner = self.parse_type()?;
                self.close_angle()?;
                Some(Type::Checked(Box::new(inner)))
            }
            TokenKind::Ident(s) => {
                self.pos += 1;
                if !self.at(&TokenKind::ColonColon)
                    && let Some(scalar) = Type::scalar(&s)
                {
                    return Some(scalar);
                }
                if self.at(&TokenKind::Lt) && (s == crate::UINT || s == crate::INT) {
                    let bits = self.parse_width(&s)?;
                    let signed = s == crate::INT;
                    return Some(Type::Sized { signed, bits });
                }
                let name = self.parse_path(s)?;
                Some(if self.at(&TokenKind::Lt) {
                    Type::Instance(name, self.parse_type_args()?.into())
                } else {
                    Type::Named(name)
                })
            }
            TokenKind::LParen => {
                self.pos += 1;
                let span = self.prev_span();
                if self.eat(&TokenKind::RParen) {
                    return Some(Type::Unit);
                }
                self.error(Diagnostic::error(
                    codes::SYNTAX,
                    "expected `)` in unit type `()`",
                    span,
                ));
                None
            }
            TokenKind::LBracket => {
                self.pos += 1;
                let elem = self.parse_type()?;
                self.expect(&TokenKind::Semicolon)?;
                let n = self.parse_length()?;
                self.expect(&TokenKind::RBracket)?;
                Some(Type::Array(Box::new(elem), n))
            }
            _ => {
                self.error_here("expected a type");
                None
            }
        }
    }

    fn parse_width(&mut self, name: &str) -> Option<Length> {
        let start = self.peek_span();
        let args = self.parse_type_args()?;
        let found = args.len();
        let error = match <[TypeArg; 1]>::try_from(args) {
            Ok([TypeArg::Const(bits)]) => return Some(Length::Expr(Box::new(bits))),
            Ok([TypeArg::Type(_, at)]) => {
                let message = format!("the width of `{name}` is a constant, found a type");
                Diagnostic::error(codes::TYPE_MISMATCH, message, at)
            }
            Err(_) => {
                let message = format!("`{name}` expects 1 constant argument(s), found {found}");
                Diagnostic::error(codes::ARITY, message, self.span_from(start))
            }
        };
        self.error(error);
        None
    }

    fn parse_length(&mut self) -> Option<Length> {
        if let TokenKind::Int { value, .. } = self.peek()
            && let Some(n) = value.to_u64()
            && self.peek_nth(1) == &TokenKind::RBracket
        {
            self.pos += 1;
            return Some(Length::Literal(n));
        }
        self.parse_expr().map(|e| Length::Expr(Box::new(e)))
    }

    fn parse_block(&mut self) -> Option<Block> {
        self.nested(Self::parse_block_inner)
    }

    fn parse_block_inner(&mut self) -> Option<Block> {
        let start = self.expect(&TokenKind::LBrace)?;
        let mut stmts = Vec::new();
        while !self.at(&TokenKind::RBrace) {
            if self.at(&TokenKind::Eof) {
                self.error_here("unexpected end of file in block");
                break;
            }
            match self.parse_stmt() {
                Some(s) => stmts.push(s),
                None => self.recover_stmt(),
            }
        }
        self.expect(&TokenKind::RBrace)?;
        Some(Block {
            stmts,
            span: self.span_from(start),
        })
    }

    fn parse_stmt(&mut self) -> Option<Stmt> {
        match self.peek() {
            TokenKind::LBrace => self.nested(Self::parse_block).map(Stmt::Block),
            TokenKind::Let => self.parse_let(),
            TokenKind::Ident(s) if s == "pub" && self.peek_nth(1) == &TokenKind::Let => {
                let d =
                    Diagnostic::error(codes::PUB_MISPLACED, "`pub` on a local", self.peek_span());
                self.error(d);
                self.pos += 1;
                self.parse_let()
            }
            TokenKind::If => self.parse_if(),
            TokenKind::For => self.nested(Self::parse_for),
            TokenKind::Return => self.parse_return(),
            TokenKind::Assert => self.parse_assert(),
            _ => self.parse_assign_or_expr(),
        }
    }

    fn parse_let(&mut self) -> Option<Stmt> {
        let start = self.expect(&TokenKind::Let)?;
        let mutable = self.eat(&TokenKind::Mut);
        let name = self.expect_ident("expected variable name after `let`")?;
        let mut ty = None;
        if self.eat(&TokenKind::Colon) {
            ty = self.parse_type();
        }
        self.expect(&TokenKind::Assign)?;
        let value = self.parse_expr()?;
        self.expect(&TokenKind::Semicolon)?;
        Some(Stmt::Let {
            name,
            mutable,
            ty,
            value,
            span: self.span_from(start),
        })
    }

    fn parse_if(&mut self) -> Option<Stmt> {
        self.nested(Self::parse_if_inner)
    }

    fn parse_if_inner(&mut self) -> Option<Stmt> {
        let start = self.expect(&TokenKind::If)?;
        let cond = self.parse_expr_no_struct()?;
        let then = self.parse_block()?;
        let els = if self.eat(&TokenKind::Else) {
            if self.at(&TokenKind::If) {
                Some(Box::new(self.parse_if()?))
            } else {
                Some(Box::new(Stmt::Block(self.parse_block()?)))
            }
        } else {
            None
        };
        Some(Stmt::If {
            cond,
            then,
            els,
            span: self.span_from(start),
        })
    }

    fn parse_for(&mut self) -> Option<Stmt> {
        let start = self.expect(&TokenKind::For)?;
        let var = self.expect_ident("expected loop variable after `for`")?;
        self.expect(&TokenKind::In)?;
        let start_expr = self.parse_expr_no_struct()?;
        self.expect(&TokenKind::Range)?;
        let end_expr = self.parse_expr_no_struct()?;
        let body = self.parse_block()?;
        Some(Stmt::For {
            var,
            start: start_expr,
            end: end_expr,
            body,
            span: self.span_from(start),
        })
    }

    fn parse_return(&mut self) -> Option<Stmt> {
        let start = self.expect(&TokenKind::Return)?;
        let value = if self.at(&TokenKind::Semicolon) {
            None
        } else {
            Some(self.parse_expr()?)
        };
        self.expect(&TokenKind::Semicolon)?;
        Some(Stmt::Return {
            value,
            span: self.span_from(start),
        })
    }

    fn parse_assert(&mut self) -> Option<Stmt> {
        let start = self.expect(&TokenKind::Assert)?;
        self.expect(&TokenKind::LParen)?;
        let cond = self.parse_expr()?;
        self.expect(&TokenKind::RParen)?;
        self.expect(&TokenKind::Semicolon)?;
        Some(Stmt::Assert {
            cond,
            span: self.span_from(start),
        })
    }

    fn parse_assign_or_expr(&mut self) -> Option<Stmt> {
        let expr = self.parse_expr()?;
        if self.at(&TokenKind::Assign) {
            let place = match place(expr) {
                Ok(place) => place,
                Err(error) => {
                    self.error(error);
                    return None;
                }
            };
            let span_start = match &place {
                Place::Local { span, .. } => *span,
                Place::Index { span, .. } => *span,
                Place::Field { span, .. } => *span,
            };
            self.pos += 1;
            let value = self.parse_expr()?;
            let span = Span::new(span_start.start, value.span().end);
            self.expect(&TokenKind::Semicolon)?;
            Some(Stmt::Assign {
                set: false,
                place,
                value,
                span,
            })
        } else {
            self.expect(&TokenKind::Semicolon)?;
            Some(Stmt::Expr(expr))
        }
    }

    fn parse_expr(&mut self) -> Option<Expr> {
        self.parse_binary(0)
    }

    fn parse_binary(&mut self, min_level: usize) -> Option<Expr> {
        let mut lhs = self.parse_cast()?;
        while let Some((level, op)) = binop(self.peek()).filter(|&(level, _)| level >= min_level) {
            self.pos += 1;
            let rhs = self.parse_binary(level + 1)?;
            let span = lhs.span().merge(rhs.span());
            lhs = self.fits(Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            })?;
        }
        Some(lhs)
    }

    fn parse_cast(&mut self) -> Option<Expr> {
        let mut value = self.parse_unary()?;
        while self.at(&TokenKind::As) {
            self.pos += 1;
            let ty = self.parse_type()?;
            let span = value.span().merge(self.prev_span());
            value = self.fits(Expr::Cast {
                value: Box::new(value),
                ty,
                span,
            })?;
        }
        Some(value)
    }

    fn parse_unary(&mut self) -> Option<Expr> {
        self.nested(Self::parse_unary_inner)
    }

    fn parse_unary_inner(&mut self) -> Option<Expr> {
        match self.peek() {
            TokenKind::Bang => {
                self.pos += 1;
                let op_span = self.prev_span();
                let operand = self.parse_unary()?;
                let span = Span::new(op_span.start, operand.span().end);
                Some(Expr::Unary {
                    op: UnOp::Not,
                    operand: Box::new(operand),
                    span,
                })
            }
            TokenKind::Not => {
                self.pos += 1;
                let op_span = self.prev_span();
                let operand = self.parse_unary()?;
                let span = Span::new(op_span.start, operand.span().end);
                Some(Expr::Unary {
                    op: UnOp::BitNot,
                    operand: Box::new(operand),
                    span,
                })
            }
            TokenKind::Minus => {
                self.pos += 1;
                let op_span = self.prev_span();
                let operand = self.parse_unary()?;
                let span = Span::new(op_span.start, operand.span().end);
                Some(Expr::Unary {
                    op: UnOp::Neg,
                    operand: Box::new(operand),
                    span,
                })
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Option<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                TokenKind::Dot => {
                    self.pos += 1;
                    let field = self.expect_ident("expected field name after `.`")?;
                    let span = expr.span().merge(self.prev_span());
                    expr = self.fits(Expr::Field {
                        base: Box::new(expr),
                        field,
                        span,
                    })?;
                }
                TokenKind::LBracket => {
                    self.pos += 1;
                    let first = self.parse_expr()?;
                    if self.eat(&TokenKind::Range) {
                        let hi = self.parse_expr()?;
                        self.expect(&TokenKind::RBracket)?;
                        let span = expr.span().merge(self.prev_span());
                        expr = self.fits(Expr::Slice {
                            target: Box::new(expr),
                            lo: Box::new(first),
                            hi: Box::new(hi),
                            span,
                        })?;
                    } else {
                        self.expect(&TokenKind::RBracket)?;
                        let span = expr.span().merge(self.prev_span());
                        expr = self.fits(Expr::Index {
                            base: Box::new(expr),
                            index: Box::new(first),
                            span,
                        })?;
                    }
                }
                _ => break,
            }
        }
        Some(expr)
    }

    fn parse_primary(&mut self) -> Option<Expr> {
        let tok = self.peek().clone();
        match tok {
            TokenKind::Int { value, suffix } => {
                self.pos += 1;
                let span = self.prev_span();
                Some(Expr::Int {
                    value,
                    ty: suffix,
                    span,
                })
            }
            TokenKind::True => {
                self.pos += 1;
                Some(Expr::Bool {
                    value: true,
                    span: self.prev_span(),
                })
            }
            TokenKind::False => {
                self.pos += 1;
                Some(Expr::Bool {
                    value: false,
                    span: self.prev_span(),
                })
            }
            TokenKind::Bytes(v) => {
                self.pos += 1;
                Some(Expr::Bytes {
                    value: v,
                    span: self.prev_span(),
                })
            }
            TokenKind::LParen => {
                self.pos += 1;
                if self.eat(&TokenKind::RParen) {
                    return Some(Expr::Unit {
                        span: self.prev_span(),
                    });
                }
                let e = self.parse_expr()?;
                self.expect(&TokenKind::RParen)?;
                Some(e)
            }
            TokenKind::Ident(name) => {
                let start = self.peek_span();
                self.pos += 1;
                let name = self.parse_path(name)?;
                let span = self.span_from(start);
                if self.eat(&TokenKind::ColonColon) {
                    let type_args = self.parse_type_args()?;
                    return self.parse_call(name, type_args, span);
                }
                match name.as_str() {
                    crate::DECLASSIFY if self.at(&TokenKind::LParen) => self.parse_declassify(span),
                    "len" if self.at(&TokenKind::LParen) => {
                        self.pos += 1;
                        let target = self.parse_expr()?;
                        self.expect(&TokenKind::RParen)?;
                        Some(Expr::Len {
                            target: Box::new(target),
                            span: span.merge(self.prev_span()),
                        })
                    }
                    _ if self.at(&TokenKind::LParen) => self.parse_call(name, Vec::new(), span),
                    _ if !self.no_struct_lit && self.at(&TokenKind::LBrace) => {
                        self.parse_struct_lit(name, span)
                    }
                    _ => Some(Expr::Local { name, span }),
                }
            }
            TokenKind::LBracket => self.parse_array_lit(),
            _ => {
                self.error_here(&format!(
                    "expected an expression, found {}",
                    display_kind(&tok)
                ));
                None
            }
        }
    }

    fn parse_call(&mut self, name: String, type_args: Vec<TypeArg>, start: Span) -> Option<Expr> {
        self.expect(&TokenKind::LParen)?;
        let mut args = Vec::new();
        while !self.at(&TokenKind::RParen) {
            if self.at(&TokenKind::Eof) {
                self.error_here("unexpected end of file in argument list");
                break;
            }
            args.push(self.parse_expr()?);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen)?;
        Some(Expr::Call {
            name,
            type_args,
            args,
            span: start.merge(self.prev_span()),
        })
    }

    fn parse_path(&mut self, mut path: String) -> Option<String> {
        while self.peek_nth(1) != &TokenKind::Lt && self.eat(&TokenKind::ColonColon) {
            let segment = self.expect_ident("expected a name after `::`")?;
            path.push_str("::");
            path.push_str(&segment);
        }
        Some(path)
    }

    fn parse_declassify(&mut self, start: Span) -> Option<Expr> {
        self.pos += 1;
        let value = self.parse_expr()?;
        let reason = match (self.eat(&TokenKind::Comma), self.peek().clone()) {
            (true, TokenKind::Str(reason)) if !reason.is_empty() => {
                self.pos += 1;
                reason
            }
            _ => {
                let span = self.peek_span();
                self.errors.push(
                    Diagnostic::error(
                        codes::DECLASSIFY_REASON,
                        "`declassify` needs a non-empty string-literal reason",
                        span,
                    )
                    .with_help("write `declassify(value, \"why this may be public\")`"),
                );
                String::new()
            }
        };
        self.expect(&TokenKind::RParen)?;
        Some(Expr::Declassify {
            value: Box::new(value),
            reason,
            span: self.span_from(start),
        })
    }

    fn parse_struct_lit(&mut self, name: String, name_span: Span) -> Option<Expr> {
        self.pos += 1;
        let mut fields = Vec::new();
        while !self.at(&TokenKind::RBrace) {
            if self.at(&TokenKind::Eof) {
                self.error_here("unexpected end of file in struct literal");
                break;
            }
            let fname = self.expect_ident("expected field name")?;
            self.expect(&TokenKind::Colon)?;
            let value = self.parse_expr()?;
            fields.push((fname, value));
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBrace)?;
        Some(Expr::StructLit {
            name,
            fields,
            span: name_span.merge(self.prev_span()),
        })
    }

    fn parse_array_lit(&mut self) -> Option<Expr> {
        let start = self.expect(&TokenKind::LBracket)?;
        if self.eat(&TokenKind::RBracket) {
            return Some(Expr::ArrayLit {
                elements: Vec::new(),
                span: self.span_from(start),
            });
        }
        let first = self.parse_expr()?;
        if self.at(&TokenKind::Semicolon) {
            self.pos += 1;
            let count = self.parse_length()?;
            self.expect(&TokenKind::RBracket)?;
            return Some(Expr::ArrayRepeat {
                element: Box::new(first),
                count,
                span: self.span_from(start),
            });
        }
        let mut elements = vec![first];
        while self.eat(&TokenKind::Comma) {
            if self.at(&TokenKind::RBracket) {
                break;
            }
            elements.push(self.parse_expr()?);
        }
        self.expect(&TokenKind::RBracket)?;
        Some(Expr::ArrayLit {
            elements,
            span: self.span_from(start),
        })
    }

    fn peek(&self) -> &TokenKind {
        self.peek_nth(0)
    }

    fn at(&self, kind: &TokenKind) -> bool {
        self.peek() == kind
    }

    fn peek_nth(&self, n: usize) -> &TokenKind {
        if n == 0 && self.is_split() {
            return match self.tokens[self.pos].kind {
                TokenKind::Ge => &TokenKind::Assign,
                _ => &TokenKind::Gt,
            };
        }
        &self.tokens[(self.pos + n).min(self.tokens.len() - 1)].kind
    }

    fn peek_span(&self) -> Span {
        self.tokens[self.pos.min(self.tokens.len() - 1)].span
    }

    fn prev_span(&self) -> Span {
        self.tokens[self.pos.saturating_sub(1).min(self.tokens.len() - 1)].span
    }

    fn at_ident(&self, name: &str) -> bool {
        matches!(self.peek(), TokenKind::Ident(s) if s == name)
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.at(kind) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind) -> Option<Span> {
        if self.at(kind) {
            self.pos += 1;
            Some(self.prev_span())
        } else {
            self.error_here(&format!(
                "expected {}, found {}",
                display_kind(kind),
                display_kind(self.peek())
            ));
            None
        }
    }

    fn expect_any(&mut self, kinds: &[&TokenKind]) -> Option<Span> {
        if kinds.iter().any(|k| self.at(k)) {
            self.pos += 1;
            Some(self.prev_span())
        } else {
            self.error_here("unexpected token");
            None
        }
    }

    fn expect_ident(&mut self, msg: &str) -> Option<String> {
        if let TokenKind::Ident(s) = self.peek().clone() {
            self.pos += 1;
            Some(s)
        } else {
            self.error_here(msg);
            None
        }
    }

    fn error_here(&mut self, msg: &str) {
        let span = self.peek_span();
        self.error(Diagnostic::error(codes::SYNTAX, msg, span));
    }

    fn span_from(&self, start: Span) -> Span {
        let end = self.prev_span();
        Span::new(start.start, end.end)
    }

    fn recover_item(&mut self) {
        while !self.at(&TokenKind::Eof) {
            if matches!(
                self.peek(),
                TokenKind::Struct
                    | TokenKind::Const
                    | TokenKind::Table
                    | TokenKind::Fn
                    | TokenKind::Test
            ) || self.at_ident("import")
                || self.at_ident("pub")
                || self.at_ident("field")
            {
                break;
            }
            self.pos += 1;
        }
    }

    fn recover_stmt(&mut self) {
        while !self.at(&TokenKind::Eof) {
            if self.at(&TokenKind::Semicolon) {
                self.pos += 1;
                break;
            }
            if matches!(
                self.peek(),
                TokenKind::RBrace
                    | TokenKind::Let
                    | TokenKind::If
                    | TokenKind::For
                    | TokenKind::Return
                    | TokenKind::Assert
            ) {
                break;
            }
            self.pos += 1;
        }
    }
}

fn height(expr: &Expr) -> usize {
    1 + match expr {
        Expr::Unary { operand: e, .. }
        | Expr::Field { base: e, .. }
        | Expr::Len { target: e, .. }
        | Expr::Declassify { value: e, .. } => height(e),
        Expr::Cast { value, ty, .. } => height(value).max(type_height(ty)),
        Expr::ArrayRepeat { element, count, .. } => height(element).max(length_height(count)),
        Expr::Binary { lhs, rhs, .. }
        | Expr::Index {
            base: lhs,
            index: rhs,
            ..
        } => height(lhs).max(height(rhs)),
        Expr::Slice { target, lo, hi, .. } => height(target).max(height(lo)).max(height(hi)),
        Expr::Call {
            type_args, args, ..
        } => tallest_arg(type_args).max(tallest(args)),
        Expr::ArrayLit { elements, .. } => tallest(elements),
        Expr::StructLit { fields, .. } => fields.iter().map(|(_, e)| height(e)).max().unwrap_or(0),
        Expr::Variant { args, .. } => args.as_deref().map_or(0, tallest),
        Expr::Match { subject, arms, .. } => {
            let arms = arms.iter().map(|arm| height(&arm.value));
            arms.chain([height(subject)]).max().unwrap_or(0)
        }
        Expr::Int { .. }
        | Expr::Bool { .. }
        | Expr::Bytes { .. }
        | Expr::Unit { .. }
        | Expr::Local { .. } => 0,
    }
}

fn tallest(exprs: &[Expr]) -> usize {
    exprs.iter().map(height).max().unwrap_or(0)
}

fn tallest_arg(args: &[TypeArg]) -> usize {
    let height = |arg: &TypeArg| match arg {
        TypeArg::Type(ty, _) => type_height(ty),
        TypeArg::Const(e) => height(e),
    };
    args.iter().map(height).max().unwrap_or(0)
}

fn type_height(ty: &Type) -> usize {
    match ty {
        Type::Instance(_, args) => 1 + tallest_arg(args),
        Type::Sized { bits, .. } => 1 + length_height(bits),
        Type::Array(elem, n) => 1 + type_height(elem).max(length_height(n)),
        Type::Checked(inner) | Type::Qualified(_, inner) => 1 + type_height(inner),
        Type::U(_) | Type::I(_) | Type::Bool | Type::Bytes | Type::Unit | Type::Named(_) => 0,
    }
}

fn length_height(n: &Length) -> usize {
    match n {
        Length::Literal(_) => 0,
        Length::Expr(e) => height(e),
    }
}

const SUM_LEVEL: usize = 8;

fn binop(kind: &TokenKind) -> Option<(usize, BinOp)> {
    use TokenKind as T;
    Some(match kind {
        T::OrOr => (0, BinOp::Or),
        T::AndAnd => (1, BinOp::And),
        T::Eq => (2, BinOp::Eq),
        T::Ne => (2, BinOp::Ne),
        T::Lt => (3, BinOp::Lt),
        T::Le => (3, BinOp::Le),
        T::Gt => (3, BinOp::Gt),
        T::Ge => (3, BinOp::Ge),
        T::Or => (4, BinOp::BitOr),
        T::Xor => (5, BinOp::BitXor),
        T::And => (6, BinOp::BitAnd),
        T::Shl => (7, BinOp::Shl),
        T::Shr => (7, BinOp::Shr),
        T::Plus => (SUM_LEVEL, BinOp::Add),
        T::Minus => (SUM_LEVEL, BinOp::Sub),
        T::PlusPercent => (SUM_LEVEL, BinOp::WrapAdd),
        T::MinusPercent => (SUM_LEVEL, BinOp::WrapSub),
        T::Star => (9, BinOp::Mul),
        T::StarPercent => (9, BinOp::WrapMul),
        T::Slash => (9, BinOp::Div),
        T::Percent => (9, BinOp::Rem),
        _ => return None,
    })
}

fn display_kind(kind: &TokenKind) -> String {
    match kind {
        TokenKind::Ident(s) => format!("identifier `{s}`"),
        TokenKind::Int { .. } => "integer literal".to_string(),
        TokenKind::Bytes(_) => "byte string literal".to_string(),
        TokenKind::Str(s) => format!("string `{s}`"),
        TokenKind::Struct => "`struct`".to_string(),
        TokenKind::Const => "`const`".to_string(),
        TokenKind::Table => "`table`".to_string(),
        TokenKind::Fn => "`fn`".to_string(),
        TokenKind::Test => "`test`".to_string(),
        TokenKind::Let => "`let`".to_string(),
        TokenKind::Mut => "`mut`".to_string(),
        TokenKind::If => "`if`".to_string(),
        TokenKind::Else => "`else`".to_string(),
        TokenKind::For => "`for`".to_string(),
        TokenKind::In => "`in`".to_string(),
        TokenKind::Return => "`return`".to_string(),
        TokenKind::Assert => "`assert`".to_string(),
        TokenKind::As => "`as`".to_string(),
        TokenKind::True => "`true`".to_string(),
        TokenKind::False => "`false`".to_string(),
        TokenKind::LBrace => "`{`".to_string(),
        TokenKind::RBrace => "`}`".to_string(),
        TokenKind::LParen => "`(`".to_string(),
        TokenKind::RParen => "`)`".to_string(),
        TokenKind::LBracket => "`[`".to_string(),
        TokenKind::RBracket => "`]`".to_string(),
        TokenKind::Comma => "`,`".to_string(),
        TokenKind::Colon => "`:`".to_string(),
        TokenKind::ColonColon => "`::`".to_string(),
        TokenKind::Semicolon => "`;`".to_string(),
        TokenKind::Dot => "`.`".to_string(),
        TokenKind::Range => "`..`".to_string(),
        TokenKind::Assign => "`=`".to_string(),
        TokenKind::Eq => "`==`".to_string(),
        TokenKind::Ne => "`!=`".to_string(),
        TokenKind::Lt => "`<`".to_string(),
        TokenKind::Le => "`<=`".to_string(),
        TokenKind::Gt => "`>`".to_string(),
        TokenKind::Ge => "`>=`".to_string(),
        TokenKind::Plus => "`+`".to_string(),
        TokenKind::Minus => "`-`".to_string(),
        TokenKind::Star => "`*`".to_string(),
        TokenKind::PlusPercent => "`+%`".to_string(),
        TokenKind::MinusPercent => "`-%`".to_string(),
        TokenKind::StarPercent => "`*%`".to_string(),
        TokenKind::Slash => "`/`".to_string(),
        TokenKind::Percent => "`%`".to_string(),
        TokenKind::Shl => "`<<`".to_string(),
        TokenKind::Shr => "`>>`".to_string(),
        TokenKind::And => "`&`".to_string(),
        TokenKind::Or => "`|`".to_string(),
        TokenKind::Xor => "`^`".to_string(),
        TokenKind::Not => "`~`".to_string(),
        TokenKind::Bang => "`!`".to_string(),
        TokenKind::AndAnd => "`&&`".to_string(),
        TokenKind::OrOr => "`||`".to_string(),
        TokenKind::Arrow => "`->`".to_string(),
        TokenKind::Eof => "end of file".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer::lex;

    fn parse_src(src: &str) -> Program {
        let tokens = lex(src).expect("lex failed");
        parse(&tokens).expect("parse failed")
    }

    #[test]
    fn parses_struct_fn_test() {
        let p = parse_src(
            r#"
            struct U256 { l: [u64; 4] }
            const ROUNDS: u64 = 24;
            table RC: [u64; 24] = [1, 2, 3];
            fn add(a: u64, b: u64) -> u64 { return a + b; }
            test "add" { assert(add(1, 2) == 3); }
            "#,
        );
        assert_eq!(p.structs.len(), 1);
        assert_eq!(p.consts.len(), 2);
        assert_eq!(p.funcs.len(), 1);
        assert_eq!(p.tests.len(), 1);
    }

    #[test]
    fn parses_for_and_mutation() {
        let p = parse_src(
            r"
            fn sum(n: u64) -> u64 {
                let mut acc: u64 = 0;
                for i in 0..n {
                    acc = acc + i;
                }
                return acc;
            }
            ",
        );
        assert_eq!(p.funcs[0].body.stmts.len(), 3);
    }

    #[test]
    fn parses_slice_and_len() {
        let p = parse_src(
            r"
            fn first(b: bytes) -> u8 { return b[0]; }
            fn head(b: bytes) -> bytes { return b[0..4]; }
            fn size(b: bytes) -> u64 { return len(b); }
            ",
        );
        assert_eq!(p.funcs.len(), 3);
    }

    #[test]
    fn deep_nesting_is_one_diagnostic_at_the_limit() {
        let src = format!(
            "fn f() -> u8 {{ return {}1u8; }}",
            "(".repeat(MAX_DEPTH + 9)
        );
        let diags = parse(&lex(&src).unwrap()).unwrap_err();
        assert_eq!(diags.len(), 1, "{diags:?}");
        assert!(
            diags[0]
                .message
                .contains("nesting exceeds the limit of 256 levels")
        );
        assert_eq!(
            diags[0].span.start,
            src.find("return").unwrap() + 7 + MAX_DEPTH - 1
        );
    }

    #[test]
    fn deep_declassify_nesting_is_one_diagnostic() {
        let src = format!(
            "fn f() -> u8 {{ return {}1u8{}; }}",
            "declassify(".repeat(MAX_DEPTH + 9),
            ", \"r\")".repeat(MAX_DEPTH + 9)
        );
        let diags = parse(&lex(&src).unwrap()).unwrap_err();
        assert_eq!(diags.len(), 1, "{diags:?}");
        assert!(diags[0].message.contains("nesting exceeds the limit"));
        let fits = format!(
            "fn f() -> u8 {{ return {}1u8{}; }}",
            "declassify(".repeat(MAX_DEPTH / 4),
            ", \"r\")".repeat(MAX_DEPTH / 4)
        );
        assert!(parse(&lex(&fits).unwrap()).is_ok());
    }

    #[test]
    fn parses_imports_and_pub_items() {
        let p = parse_src(
            r#"
            import "std/ed25519.mb" as ed;
            import "util/encode.mb" as enc;
            pub struct Key { d: u256, pk: ed::EPoint }
            pub const ORDER: u256 = ed::L;
            pub table T: [u8; 1] = [1];
            pub fn public_key(d: u256) -> ed::EPoint { return ed::emul_base(d); }
            fn helper(b: bytes) -> bytes { return enc::pad(b); }
            "#,
        );
        let imports: Vec<_> = p.imports.iter().map(|i| (&*i.path, &*i.alias)).collect();
        assert_eq!(
            imports,
            [("std/ed25519.mb", "ed"), ("util/encode.mb", "enc")]
        );
        assert!(p.structs[0].public && p.consts.iter().all(|c| c.public));
        assert_eq!(
            p.funcs.iter().map(|f| f.public).collect::<Vec<_>>(),
            [true, false]
        );
        assert_eq!(p.structs[0].fields[1].1, Type::Named("ed::EPoint".into()));
        assert!(matches!(&p.consts[0].value, Expr::Local { name, .. } if name == "ed::L"));
        assert_eq!(p.funcs[0].ret, Type::Named("ed::EPoint".into()));
    }

    #[test]
    fn parses_paths_wherever_a_name_goes() {
        let src = r"
            fn f(p: secret ed::EPoint, q: [a::b::T; 2]) -> u8 {
                let s = ed::EPoint { x: ed::fe_mul(p.x, ed::P), y: 0 };
                if a::b::c(s) { return 1; }
                return ed::L;
            }
            ";
        let f = &parse_src(src).funcs[0];
        let named = |s: &str| Box::new(Type::Named(s.into()));
        assert_eq!(
            f.params[0].ty,
            Type::Qualified(Label::Secret, named("ed::EPoint"))
        );
        assert_eq!(f.params[1].ty, Type::Array(named("a::b::T"), 2.into()));
        let Stmt::Let {
            value: Expr::StructLit { name, fields, .. },
            ..
        } = &f.body.stmts[0]
        else {
            panic!("{:?}", f.body.stmts[0]);
        };
        assert_eq!(name, "ed::EPoint");
        let Expr::Call {
            name, args, span, ..
        } = &fields[0].1
        else {
            panic!("{fields:?}");
        };
        assert_eq!(name, "ed::fe_mul");
        assert!(matches!(&args[1], Expr::Local { name, .. } if name == "ed::P"));
        assert_eq!(&src[span.start..span.end], "ed::fe_mul(p.x, ed::P)");
        let Stmt::If {
            cond: Expr::Call { name, .. },
            ..
        } = &f.body.stmts[1]
        else {
            panic!("{:?}", f.body.stmts[1]);
        };
        assert_eq!(name, "a::b::c");
    }

    #[test]
    fn import_and_pub_are_identifiers_inside_items() {
        let p = parse_src(
            r"
            struct S { pub: u8, import: u8 }
            fn import(pub: u8) -> u8 {
                let import = pub;
                let mut pub = import;
                pub = pub + 1;
                return pub;
            }
            fn g() -> u8 { return import(S { pub: 1, import: 2 }.pub); }
            ",
        );
        assert!(p.imports.is_empty());
        assert!(!p.structs[0].public && p.funcs.iter().all(|f| !f.public));
        assert_eq!(p.funcs[0].name, "import");
        assert_eq!(p.funcs[0].params[0].name, "pub");
    }

    #[test]
    fn malformed_imports_paths_and_pub_are_errors() {
        for src in [
            "pub test \"t\" {}",
            "pub import \"a.mb\" as a;",
            "pub pub fn f() -> u8 { return 1; }",
            "import a as a;",
            "import \"a.mb\";",
            "import \"a.mb\" as;",
            "import \"a.mb\" as a",
            "fn f() -> u8 { return a::; }",
            "fn f() -> u8 { return a::1; }",
            "fn f(x: a::) -> u8 { return 1; }",
            "fn f() -> u8 { return ::a; }",
        ] {
            assert!(parse(&lex(src).unwrap()).is_err(), "{src}");
        }
    }

    #[test]
    fn parse_error_reported() {
        let tokens = lex("fn f( -> u8 {}").unwrap();
        assert!(parse(&tokens).is_err());
    }

    #[test]
    fn recover_item_stops_at_private_field() {
        let src = "oops field = 7; fn g() -> u8 { return 1; }";
        let errs = parse(&lex(src).unwrap()).unwrap_err();
        assert_eq!(
            errs.len(),
            2,
            "expected recovery to stop at `field`: {errs:?}"
        );
        assert!(errs[0].message.contains("oops"), "{errs:?}");
        assert!(
            errs[1].message.contains("field type name after `field`"),
            "{errs:?}"
        );
    }
}
