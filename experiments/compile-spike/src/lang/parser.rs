//! Recursive-descent parser for the toy implementation language.

use super::ast::*;
use super::lexer::{lex, Tok, Token};
use super::u256::U256;

pub fn parse_str(src: &str) -> Result<UProgram, String> {
    let toks = lex(src)?;
    let mut p = Parser { toks, pos: 0 };
    p.program()
}

struct Parser {
    toks: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos].tok
    }

    fn peek2(&self) -> &Tok {
        if self.pos + 1 < self.toks.len() {
            &self.toks[self.pos + 1].tok
        } else {
            &Tok::Eof
        }
    }

    fn here(&self) -> String {
        let t = &self.toks[self.pos];
        format!("line {} col {}", t.line, t.col)
    }

    fn bump(&mut self) -> Tok {
        let t = self.toks[self.pos].tok.clone();
        if self.pos + 1 < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn expect(&mut self, want: Tok) -> Result<(), String> {
        if *self.peek() == want {
            self.bump();
            Ok(())
        } else {
            Err(format!("{}: expected {:?}, found {:?}", self.here(), want, self.peek()))
        }
    }

    fn ident(&mut self) -> Result<String, String> {
        match self.bump() {
            Tok::Ident(s) => Ok(s),
            other => Err(format!("{}: expected identifier, found {:?}", self.here(), other)),
        }
    }

    fn int_lit(&mut self) -> Result<usize, String> {
        let save = self.here();
        match self.bump() {
            Tok::Int(s) => {
                let v = if s.starts_with("0x") || s.starts_with("0X") {
                    U256::parse_hex(&s)
                } else {
                    U256::parse_decimal(&s)
                }
                .ok_or_else(|| format!("{save}: integer literal out of range: {s}"))?;
                if !v.fits_u64() {
                    return Err(format!("{save}: expected small integer, got {s}"));
                }
                Ok(v.low_u64() as usize)
            }
            other => Err(format!("{save}: expected integer, found {:?}", other)),
        }
    }

    fn ty(&mut self) -> Result<UTy, String> {
        let name = self.ident()?;
        if *self.peek() == Tok::LBracket {
            self.bump();
            let len = self.int_lit()?;
            self.expect(Tok::RBracket)?;
            Ok(UTy::Array(name, len))
        } else {
            Ok(UTy::Named(name))
        }
    }

    fn program(&mut self) -> Result<UProgram, String> {
        let mut funcs = Vec::new();
        while *self.peek() != Tok::Eof {
            funcs.push(self.func()?);
        }
        if funcs.is_empty() {
            return Err("program has no functions".into());
        }
        Ok(UProgram { funcs })
    }

    fn func(&mut self) -> Result<UFunc, String> {
        self.expect(Tok::KwFn)?;
        let name = self.ident()?;
        self.expect(Tok::LParen)?;
        let mut params = Vec::new();
        if *self.peek() != Tok::RParen {
            loop {
                let pname = self.ident()?;
                self.expect(Tok::Colon)?;
                let pty = self.ty()?;
                params.push((pname, pty));
                if *self.peek() == Tok::Comma {
                    self.bump();
                } else {
                    break;
                }
            }
        }
        self.expect(Tok::RParen)?;
        self.expect(Tok::Arrow)?;
        let ret = self.ty()?;
        let body = self.block()?;
        Ok(UFunc { name, params, ret, body })
    }

    fn block(&mut self) -> Result<Vec<UStmt>, String> {
        self.expect(Tok::LBrace)?;
        let mut stmts = Vec::new();
        while *self.peek() != Tok::RBrace {
            if *self.peek() == Tok::Eof {
                return Err(format!("{}: unexpected end of file in block", self.here()));
            }
            stmts.push(self.stmt()?);
        }
        self.expect(Tok::RBrace)?;
        Ok(stmts)
    }

    fn stmt(&mut self) -> Result<UStmt, String> {
        match self.peek() {
            Tok::KwLet => {
                self.bump();
                let name = self.ident()?;
                let ty = if *self.peek() == Tok::Colon {
                    self.bump();
                    Some(self.ty()?)
                } else {
                    None
                };
                self.expect(Tok::Eq)?;
                let init = self.expr()?;
                self.expect(Tok::Semi)?;
                Ok(UStmt::Let { name, ty, init })
            }
            Tok::KwReturn => {
                self.bump();
                let e = self.expr()?;
                self.expect(Tok::Semi)?;
                Ok(UStmt::Return(e))
            }
            Tok::KwIf => {
                self.bump();
                let cond = self.expr()?;
                let then = self.block()?;
                let els = if *self.peek() == Tok::KwElse {
                    self.bump();
                    Some(self.block()?)
                } else {
                    None
                };
                Ok(UStmt::If { cond, then, els })
            }
            Tok::KwWhile => {
                self.bump();
                let cond = self.expr()?;
                let body = self.block()?;
                Ok(UStmt::While { cond, body })
            }
            Tok::KwFor => {
                self.bump();
                let var = self.ident()?;
                self.expect(Tok::KwIn)?;
                let start = self.expr()?;
                self.expect(Tok::DotDot)?;
                let end = self.expr()?;
                let body = self.block()?;
                Ok(UStmt::For { var, start, end, body })
            }
            _ => {
                // Assignment or expression statement.
                let save = self.pos;
                if let Tok::Ident(name) = self.peek().clone() {
                    if *self.peek2() == Tok::Eq {
                        self.bump();
                        self.bump();
                        let value = self.expr()?;
                        self.expect(Tok::Semi)?;
                        return Ok(UStmt::Assign { target: ULval::Var(name), value });
                    }
                    if *self.peek2() == Tok::LBracket {
                        // Could be `a[i] = v;` or `a[i] + ...;`
                        if let Some(lval) = self.try_index_lvalue()? {
                            let value = self.expr()?;
                            self.expect(Tok::Semi)?;
                            return Ok(UStmt::Assign { target: lval, value });
                        }
                        self.pos = save;
                    }
                }
                let e = self.expr()?;
                self.expect(Tok::Semi)?;
                Ok(UStmt::ExprStmt(e))
            }
        }
    }

    fn try_index_lvalue(&mut self) -> Result<Option<ULval>, String> {
        let save = self.pos;
        let name = match self.bump() {
            Tok::Ident(s) => s,
            _ => {
                self.pos = save;
                return Ok(None);
            }
        };
        if *self.peek() != Tok::LBracket {
            self.pos = save;
            return Ok(None);
        }
        self.bump();
        let idx = self.expr()?;
        if *self.peek() != Tok::RBracket {
            self.pos = save;
            return Ok(None);
        }
        self.bump();
        if *self.peek() != Tok::Eq {
            self.pos = save;
            return Ok(None);
        }
        self.bump();
        Ok(Some(ULval::Index(name, idx)))
    }

    fn expr(&mut self) -> Result<UExpr, String> {
        self.logical_or()
    }

    fn logical_or(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.logical_and()?;
        while *self.peek() == Tok::PipePipe {
            self.bump();
            let rhs = self.logical_and()?;
            lhs = UExpr::Binary(UBinOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn logical_and(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.bit_or()?;
        while *self.peek() == Tok::AmpAmp {
            self.bump();
            let rhs = self.bit_or()?;
            lhs = UExpr::Binary(UBinOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn bit_or(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.bit_xor()?;
        while *self.peek() == Tok::Pipe {
            self.bump();
            let rhs = self.bit_xor()?;
            lhs = UExpr::Binary(UBinOp::BitOr, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn bit_xor(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.bit_and()?;
        while *self.peek() == Tok::Caret {
            self.bump();
            let rhs = self.bit_and()?;
            lhs = UExpr::Binary(UBinOp::BitXor, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn bit_and(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.equality()?;
        while *self.peek() == Tok::Amp {
            self.bump();
            let rhs = self.equality()?;
            lhs = UExpr::Binary(UBinOp::BitAnd, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn equality(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.relational()?;
        loop {
            let op = match self.peek() {
                Tok::EqEq => UBinOp::Eq,
                Tok::Ne => UBinOp::Ne,
                _ => break,
            };
            self.bump();
            let rhs = self.relational()?;
            lhs = UExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn relational(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.shift()?;
        loop {
            let op = match self.peek() {
                Tok::Lt => UBinOp::Lt,
                Tok::Le => UBinOp::Le,
                Tok::Gt => UBinOp::Gt,
                Tok::Ge => UBinOp::Ge,
                _ => break,
            };
            self.bump();
            let rhs = self.shift()?;
            lhs = UExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn shift(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.additive()?;
        loop {
            let op = match self.peek() {
                Tok::Shl => UBinOp::Shl,
                Tok::Shr => UBinOp::Shr,
                _ => break,
            };
            self.bump();
            let rhs = self.additive()?;
            lhs = UExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn additive(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.multiplicative()?;
        loop {
            let op = match self.peek() {
                Tok::Plus => UBinOp::Add,
                Tok::Minus => UBinOp::Sub,
                _ => break,
            };
            self.bump();
            let rhs = self.multiplicative()?;
            lhs = UExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn multiplicative(&mut self) -> Result<UExpr, String> {
        let mut lhs = self.cast()?;
        loop {
            let op = match self.peek() {
                Tok::Star => UBinOp::Mul,
                Tok::Slash => UBinOp::Div,
                Tok::Percent => UBinOp::Rem,
                _ => break,
            };
            self.bump();
            let rhs = self.cast()?;
            lhs = UExpr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn cast(&mut self) -> Result<UExpr, String> {
        let mut e = self.unary()?;
        while *self.peek() == Tok::KwAs {
            self.bump();
            let t = self.ty()?;
            e = UExpr::Cast(Box::new(e), t);
        }
        Ok(e)
    }

    fn unary(&mut self) -> Result<UExpr, String> {
        match self.peek() {
            Tok::Bang => {
                self.bump();
                let e = self.unary()?;
                Ok(UExpr::Unary(UUnOp::NotLog, Box::new(e)))
            }
            Tok::Tilde => {
                self.bump();
                let e = self.unary()?;
                Ok(UExpr::Unary(UUnOp::BitNot, Box::new(e)))
            }
            _ => self.primary(),
        }
    }

    fn primary(&mut self) -> Result<UExpr, String> {
        match self.peek().clone() {
            Tok::Int(s) => {
                self.bump();
                let v = if s.starts_with("0x") || s.starts_with("0X") {
                    U256::parse_hex(&s)
                } else {
                    U256::parse_decimal(&s)
                }
                .ok_or_else(|| format!("{}: integer literal out of 256-bit range: {s}", self.here()))?;
                Ok(UExpr::Int(v))
            }
            Tok::KwTrue => {
                self.bump();
                Ok(UExpr::Bool(true))
            }
            Tok::KwFalse => {
                self.bump();
                Ok(UExpr::Bool(false))
            }
            Tok::LParen => {
                self.bump();
                let e = self.expr()?;
                self.expect(Tok::RParen)?;
                Ok(e)
            }
            Tok::Ident(name) => {
                self.bump();
                if *self.peek() == Tok::LParen {
                    self.bump();
                    let mut args = Vec::new();
                    if *self.peek() != Tok::RParen {
                        loop {
                            args.push(self.expr()?);
                            if *self.peek() == Tok::Comma {
                                self.bump();
                            } else {
                                break;
                            }
                        }
                    }
                    self.expect(Tok::RParen)?;
                    Ok(UExpr::Call(name, args))
                } else if *self.peek() == Tok::LBracket {
                    self.bump();
                    let idx = self.expr()?;
                    self.expect(Tok::RBracket)?;
                    Ok(UExpr::Index(Box::new(UExpr::Var(name)), Box::new(idx)))
                } else {
                    Ok(UExpr::Var(name))
                }
            }
            Tok::LBracket => {
                self.bump();
                if *self.peek() == Tok::RBracket {
                    return Err(format!("{}: empty array literal", self.here()));
                }
                let first = self.expr()?;
                if *self.peek() == Tok::Semi {
                    self.bump();
                    let n = self.int_lit()?;
                    self.expect(Tok::RBracket)?;
                    Ok(UExpr::ArrayRepeat(Box::new(first), n))
                } else {
                    let mut elems = vec![first];
                    while *self.peek() == Tok::Comma {
                        self.bump();
                        if *self.peek() == Tok::RBracket {
                            break;
                        }
                        elems.push(self.expr()?);
                    }
                    self.expect(Tok::RBracket)?;
                    Ok(UExpr::ArrayList(elems))
                }
            }
            other => Err(format!("{}: unexpected token {:?} in expression", self.here(), other)),
        }
    }
}
