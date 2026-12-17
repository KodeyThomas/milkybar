//! Recursive-descent parser for the implementation-tier language.

use crate::ast::*;
use crate::span::{Diagnostic, Span};
use crate::token::{Token, TokenKind, UIntSuffix};

pub fn parse(tokens: &[Token]) -> Result<Program, Vec<Diagnostic>> {
    Parser::new(tokens).parse_program()
}

struct Parser<'t> {
    tokens: &'t [Token],
    pos: usize,
    errors: Vec<Diagnostic>,
    /// When set, `ident {` is not a struct literal (control-flow heads such as
    /// `for i in 0..n {` and `if cond {` end with a block brace).
    no_struct_lit: bool,
}

impl<'t> Parser<'t> {
    fn new(tokens: &'t [Token]) -> Self {
        Self {
            tokens,
            pos: 0,
            errors: Vec::new(),
            no_struct_lit: false,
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
        let mut structs = Vec::new();
        let mut consts = Vec::new();
        let mut funcs = Vec::new();
        let mut tests = Vec::new();

        while !self.at(&TokenKind::Eof) {
            match self.peek() {
                TokenKind::Struct => {
                    if let Some(d) = self.parse_struct() {
                        structs.push(d);
                    }
                }
                TokenKind::Const | TokenKind::Table => {
                    if let Some(d) = self.parse_const() {
                        consts.push(d);
                    }
                }
                TokenKind::Fn => {
                    if let Some(d) = self.parse_fn() {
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
                    self.errors.push(Diagnostic::error(
                        format!("expected an item, found `{}`", display_kind(tok)),
                        span,
                    ));
                    self.recover_item();
                }
            }
        }

        if self.errors.is_empty() {
            Ok(Program {
                structs,
                consts,
                funcs,
                tests,
            })
        } else {
            Err(self.errors)
        }
    }

    // ---- items -----------------------------------------------------------

    fn parse_struct(&mut self) -> Option<StructDef> {
        let start = self.expect(&TokenKind::Struct)?;
        let name = self.expect_ident("expected struct name")?;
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
            name,
            fields,
            span: self.span_from(start),
        })
    }

    fn parse_const(&mut self) -> Option<ConstDef> {
        let start = self.expect_any(&[&TokenKind::Const, &TokenKind::Table])?;
        let name = self.expect_ident("expected constant name")?;
        self.expect(&TokenKind::Colon)?;
        let ty = self.parse_type()?;
        self.expect(&TokenKind::Assign)?;
        let value = self.parse_expr()?;
        self.expect(&TokenKind::Semicolon)?;
        Some(ConstDef {
            name,
            ty,
            value,
            span: self.span_from(start),
        })
    }

    fn parse_fn(&mut self) -> Option<FuncDef> {
        let start = self.expect(&TokenKind::Fn)?;
        let name = self.expect_ident("expected function name")?;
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
        let body = self.parse_block()?;
        Some(FuncDef {
            name,
            params,
            ret,
            body,
            span: self.span_from(start),
        })
    }

    fn parse_test(&mut self) -> Option<TestDef> {
        let start = self.expect(&TokenKind::Test)?;
        let name = match self.peek() {
            TokenKind::Str(s) => {
                let s = s.clone();
                self.pos += 1;
                s
            }
            _ => {
                self.error_here("expected a string test name after `test`");
                "unnamed".to_string()
            }
        };
        let body = self.parse_block()?;
        Some(TestDef {
            name,
            body,
            span: self.span_from(start),
        })
    }

    // ---- types -----------------------------------------------------------

    fn parse_type(&mut self) -> Option<Type> {
        let tok = self.peek().clone();
        match tok {
            TokenKind::Ident(s) => {
                self.pos += 1;
                match s.as_str() {
                    "u8" => Some(Type::U8),
                    "u16" => Some(Type::U16),
                    "u32" => Some(Type::U32),
                    "u64" => Some(Type::U64),
                    "u128" => Some(Type::U128),
                    "u256" => Some(Type::U256),
                    "bool" => Some(Type::Bool),
                    "bytes" => Some(Type::Bytes),
                    other => Some(Type::Named(other.to_string())),
                }
            }
            TokenKind::LParen => {
                self.pos += 1;
                let span = self.prev_span();
                if self.eat(&TokenKind::RParen) {
                    return Some(Type::Unit);
                }
                self.errors
                    .push(Diagnostic::error("expected `)` in unit type `()`", span));
                None
            }
            TokenKind::LBracket => {
                self.pos += 1;
                let elem = self.parse_type()?;
                self.expect(&TokenKind::Semicolon)?;
                let n = match self.peek() {
                    TokenKind::Int { value, .. } if value.fits_u64() => {
                        let v = value.as_u64();
                        self.pos += 1;
                        v
                    }
                    _ => {
                        self.error_here("array length must be a non-negative integer literal");
                        0
                    }
                };
                self.expect(&TokenKind::RBracket)?;
                Some(Type::Array(Box::new(elem), n))
            }
            _ => {
                self.error_here("expected a type");
                None
            }
        }
    }

    // ---- statements ------------------------------------------------------

    fn parse_block(&mut self) -> Option<Block> {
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
            TokenKind::LBrace => self.parse_block().map(Stmt::Block),
            TokenKind::Let => self.parse_let(),
            TokenKind::If => self.parse_if(),
            TokenKind::For => self.parse_for(),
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
        // Look ahead: `place = expr ;` is an assignment; otherwise a call
        // statement (`expr ;`).
        let expr = self.parse_expr()?;
        if self.at(&TokenKind::Assign) {
            let place = self.expr_to_place(expr)?;
            let span_start = match &place {
                Place::Local { span, .. } => *span,
                Place::Index { span, .. } => *span,
                Place::Field { span, .. } => *span,
            };
            self.pos += 1; // consume `=`
            let value = self.parse_expr()?;
            let span = Span::new(span_start.start, value.span().end);
            self.expect(&TokenKind::Semicolon)?;
            Some(Stmt::Assign { place, value, span })
        } else {
            self.expect(&TokenKind::Semicolon)?;
            Some(Stmt::Expr(expr))
        }
    }

    fn expr_to_place(&mut self, expr: Expr) -> Option<Place> {
        match expr {
            Expr::Local { name, span } => Some(Place::Local { name, span }),
            Expr::Field { base, field, span } => {
                let base = self.expr_to_place(*base)?;
                Some(Place::Field {
                    base: Box::new(base),
                    field,
                    span,
                })
            }
            Expr::Index { base, index, span } => {
                let base = self.expr_to_place(*base)?;
                Some(Place::Index {
                    base: Box::new(base),
                    index: *index,
                    span,
                })
            }
            other => {
                self.errors.push(Diagnostic::error(
                    "invalid assignment target (expected a variable, field, or index)",
                    other.span(),
                ));
                None
            }
        }
    }

    // ---- expressions -----------------------------------------------------

    fn parse_expr(&mut self) -> Option<Expr> {
        self.parse_or()
    }

    fn parse_or(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_and()?;
        while self.at(&TokenKind::OrOr) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op: BinOp::Or,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_and(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_eq()?;
        while self.at(&TokenKind::AndAnd) {
            self.pos += 1;
            let rhs = self.parse_eq()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op: BinOp::And,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_eq(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_rel()?;
        loop {
            let op = match self.peek() {
                TokenKind::Eq => BinOp::Eq,
                TokenKind::Ne => BinOp::Ne,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_rel()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_rel(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_bitor()?;
        loop {
            let op = match self.peek() {
                TokenKind::Lt => BinOp::Lt,
                TokenKind::Le => BinOp::Le,
                TokenKind::Gt => BinOp::Gt,
                TokenKind::Ge => BinOp::Ge,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_bitor()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_bitor(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_bitxor()?;
        while self.at(&TokenKind::Or) {
            self.pos += 1;
            let rhs = self.parse_bitxor()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op: BinOp::BitOr,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_bitxor(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_bitand()?;
        while self.at(&TokenKind::Xor) {
            self.pos += 1;
            let rhs = self.parse_bitand()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op: BinOp::BitXor,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_bitand(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_shift()?;
        while self.at(&TokenKind::And) {
            self.pos += 1;
            let rhs = self.parse_shift()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op: BinOp::BitAnd,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_shift(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_add()?;
        loop {
            let op = match self.peek() {
                TokenKind::Shl => BinOp::Shl,
                TokenKind::Shr => BinOp::Shr,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_add()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_add(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                TokenKind::Plus => BinOp::Add,
                TokenKind::Minus => BinOp::Sub,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_mul()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_mul(&mut self) -> Option<Expr> {
        let mut lhs = self.parse_cast()?;
        loop {
            let op = match self.peek() {
                TokenKind::Star => BinOp::Mul,
                TokenKind::Slash => BinOp::Div,
                TokenKind::Percent => BinOp::Rem,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_cast()?;
            let span = lhs.span().merge(rhs.span());
            lhs = Expr::Binary {
                op,
                lhs: Box::new(lhs),
                rhs: Box::new(rhs),
                span,
            };
        }
        Some(lhs)
    }

    fn parse_cast(&mut self) -> Option<Expr> {
        let mut value = self.parse_unary()?;
        while self.at(&TokenKind::As) {
            self.pos += 1;
            let ty = self.parse_type()?;
            let span = value.span().merge(self.prev_span());
            value = Expr::Cast {
                value: Box::new(value),
                ty,
                span,
            };
        }
        Some(value)
    }

    fn parse_unary(&mut self) -> Option<Expr> {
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
                    expr = Expr::Field {
                        base: Box::new(expr),
                        field,
                        span,
                    };
                }
                TokenKind::LBracket => {
                    self.pos += 1;
                    let first = self.parse_expr()?;
                    if self.eat(&TokenKind::Range) {
                        let hi = self.parse_expr()?;
                        self.expect(&TokenKind::RBracket)?;
                        let span = expr.span().merge(self.prev_span());
                        expr = Expr::Slice {
                            target: Box::new(expr),
                            lo: Box::new(first),
                            hi: Box::new(hi),
                            span,
                        };
                    } else {
                        self.expect(&TokenKind::RBracket)?;
                        let span = expr.span().merge(self.prev_span());
                        expr = Expr::Index {
                            base: Box::new(expr),
                            index: Box::new(first),
                            span,
                        };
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
                let ty = match suffix {
                    Some(UIntSuffix::U8) => Some(Type::U8),
                    Some(UIntSuffix::U16) => Some(Type::U16),
                    Some(UIntSuffix::U32) => Some(Type::U32),
                    Some(UIntSuffix::U64) => Some(Type::U64),
                    Some(UIntSuffix::U128) => Some(Type::U128),
                    Some(UIntSuffix::U256) => Some(Type::U256),
                    None => None,
                };
                Some(Expr::Int { value, ty, span })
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
                self.pos += 1;
                let span = self.prev_span();
                match name.as_str() {
                    "len" if self.at(&TokenKind::LParen) => {
                        self.pos += 1;
                        let target = self.parse_expr()?;
                        self.expect(&TokenKind::RParen)?;
                        Some(Expr::Len {
                            target: Box::new(target),
                            span: span.merge(self.prev_span()),
                        })
                    }
                    _ if self.at(&TokenKind::LParen) => {
                        self.pos += 1;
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
                            args,
                            span: span.merge(self.prev_span()),
                        })
                    }
                    _ if !self.no_struct_lit && self.at(&TokenKind::LBrace) => {
                        self.parse_struct_lit(name, span)
                    }
                    _ => Some(Expr::Local { name, span }),
                }
            }
            TokenKind::LBracket => self.parse_array_lit(),
            _ => {
                self.error_here(&format!(
                    "expected an expression, found `{}`",
                    display_kind(&tok)
                ));
                None
            }
        }
    }

    fn parse_struct_lit(&mut self, name: String, name_span: Span) -> Option<Expr> {
        self.pos += 1; // consume `{`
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
            let n = match self.peek() {
                TokenKind::Int { value, .. } if value.fits_u64() => {
                    let v = value.as_u64();
                    self.pos += 1;
                    v
                }
                _ => {
                    self.error_here("array repeat count must be a non-negative integer literal");
                    0
                }
            };
            self.expect(&TokenKind::RBracket)?;
            return Some(Expr::ArrayRepeat {
                element: Box::new(first),
                count: n,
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

    // ---- helpers ---------------------------------------------------------

    fn peek(&self) -> &TokenKind {
        &self.tokens[self.pos.min(self.tokens.len() - 1)].kind
    }

    fn at(&self, kind: &TokenKind) -> bool {
        self.peek() == kind
    }

    fn peek_span(&self) -> Span {
        self.tokens[self.pos.min(self.tokens.len() - 1)].span
    }

    fn prev_span(&self) -> Span {
        self.tokens[self.pos.saturating_sub(1).min(self.tokens.len() - 1)].span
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
                "expected `{}`, found `{}`",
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
        match self.peek().clone() {
            TokenKind::Ident(s) => {
                self.pos += 1;
                Some(s)
            }
            _ => {
                self.error_here(msg);
                None
            }
        }
    }

    fn error_here(&mut self, msg: &str) {
        let span = self.peek_span();
        self.errors.push(Diagnostic::error(msg, span));
    }

    fn span_from(&self, start: Span) -> Span {
        let end = self.prev_span();
        Span::new(start.start, end.end)
    }

    /// Skip tokens until a plausible item boundary after a parse error.
    fn recover_item(&mut self) {
        while !self.at(&TokenKind::Eof) {
            if matches!(
                self.peek(),
                TokenKind::Struct
                    | TokenKind::Const
                    | TokenKind::Table
                    | TokenKind::Fn
                    | TokenKind::Test
            ) {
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
            r#"
            fn sum(n: u64) -> u64 {
                let mut acc: u64 = 0;
                for i in 0..n {
                    acc = acc + i;
                }
                return acc;
            }
            "#,
        );
        assert_eq!(p.funcs[0].body.stmts.len(), 3);
    }

    #[test]
    fn parses_slice_and_len() {
        let p = parse_src(
            r#"
            fn first(b: bytes) -> u8 { return b[0]; }
            fn head(b: bytes) -> bytes { return b[0..4]; }
            fn size(b: bytes) -> u64 { return len(b); }
            "#,
        );
        assert_eq!(p.funcs.len(), 3);
    }

    #[test]
    fn parse_error_reported() {
        let tokens = lex("fn f( -> u8 {}").unwrap();
        assert!(parse(&tokens).is_err());
    }
}
