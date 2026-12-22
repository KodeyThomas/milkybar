use milkybar_source::scan::{self, TokenKind};

use super::{TokenRole, token_roles};
use crate::span::Diagnostic;

const INDENT: usize = 4;
const WIDTH: usize = 100;

#[derive(Debug)]
pub enum Unformatted {
    /// The module does not parse, or uses a form that is not available yet.
    Unparsed(Vec<Diagnostic>),
    /// The formatter would have changed a token or a comment. This is a bug in it.
    Altered,
}

/// Lays out one module, whose imports are not read. The result has the tokens and comments of
/// `source`, in the same order and with the same spelling.
pub fn format(source: &str) -> Result<String, Unformatted> {
    let roles = token_roles(source).map_err(Unformatted::Unparsed)?;
    let pieces = pieces(source, &roles).ok_or(Unformatted::Altered)?;
    let formatted = Layout::new(&pieces, source.len()).print();
    let written = self::pieces(&formatted, &roles).ok_or(Unformatted::Altered)?;
    if same(&pieces, &written) {
        Ok(formatted)
    } else {
        Err(Unformatted::Altered)
    }
}

struct Piece<'s> {
    text: &'s str,
    breaks: usize,
    token: Option<(TokenKind, TokenRole)>,
}

impl Piece<'_> {
    fn is_comment(&self) -> bool {
        self.token.is_none()
    }

    fn is(&self, wanted: &TokenKind) -> bool {
        matches!(&self.token, Some((kind, _)) if kind == wanted)
    }

    fn role(&self) -> TokenRole {
        self.token.as_ref().map_or(TokenRole::Plain, |t| t.1)
    }

    fn is_word(&self, word: &str) -> bool {
        self.role() == TokenRole::Word && self.text == word
    }

    fn opens_block(&self) -> bool {
        self.is(&TokenKind::LBrace) && !matches!(self.role(), TokenRole::List | TokenRole::Arms)
    }

    fn width(&self) -> usize {
        self.text.chars().count()
    }
}

fn pieces<'s>(source: &'s str, roles: &[TokenRole]) -> Option<Vec<Piece<'s>>> {
    let tokens = scan::scan(source).ok()?;
    if tokens.len() != roles.len() {
        return None;
    }
    let mut pieces = Vec::with_capacity(tokens.len());
    let mut end = 0;
    for (token, &role) in tokens.into_iter().zip(roles) {
        let mut breaks = 0;
        for line in source[end..token.span.start].split_inclusive('\n') {
            let text = line.trim_ascii();
            if !text.is_empty() {
                pieces.push(Piece {
                    text,
                    breaks: std::mem::take(&mut breaks),
                    token: None,
                });
            }
            breaks += usize::from(line.ends_with('\n'));
        }
        end = token.span.end;
        if token.kind != TokenKind::Eof {
            pieces.push(Piece {
                text: token.text,
                breaks,
                token: Some((token.kind, role)),
            });
        }
    }
    Some(pieces)
}

fn same(before: &[Piece], after: &[Piece]) -> bool {
    before.len() == after.len()
        && (before.iter().zip(after))
            .all(|(a, b)| (a.is_comment(), a.text) == (b.is_comment(), b.text))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bracket {
    Paren,
    Square,
    Brace,
    Angle,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Block,
    Fields,
    Arms,
    List,
    Flowing,
}

struct Frame {
    bracket: Bracket,
    shape: Shape,
    contents: usize,
    closer: usize,
}

impl Frame {
    fn is_block(&self) -> bool {
        matches!(self.shape, Shape::Block | Shape::Fields | Shape::Arms)
    }
}

struct Layout<'p, 's> {
    pieces: &'p [Piece<'s>],
    out: String,
    line_start: usize,
    line_indent: usize,
    frames: Vec<Frame>,
    starts: bool,
    one_line_until: usize,
    token: usize,
}

impl<'p, 's> Layout<'p, 's> {
    fn new(pieces: &'p [Piece<'s>], capacity: usize) -> Self {
        let module = Frame {
            bracket: Bracket::Brace,
            shape: Shape::Block,
            contents: 0,
            closer: 0,
        };
        Self {
            pieces,
            out: String::with_capacity(capacity),
            line_start: 0,
            line_indent: 0,
            frames: vec![module],
            starts: true,
            one_line_until: 0,
            token: 0,
        }
    }

    fn print(mut self) -> String {
        for (at, piece) in self.pieces.iter().enumerate() {
            if at > 0 {
                self.separate(at);
            }
            self.out.push_str(piece.text);
            if let Some((kind, role)) = &piece.token {
                self.place(at, kind, *role);
            }
        }
        if !self.out.is_empty() {
            self.out.push('\n');
        }
        self.out
    }

    fn separate(&mut self, at: usize) {
        if !self.breaks(at) {
            if self.spaced(at) {
                self.out.push(' ');
            }
            return;
        }
        self.out.push('\n');
        if self.keeps_blank_line(at) {
            self.out.push('\n');
        }
        self.line_start = self.out.len();
        self.line_indent = self.indentation(at);
        self.out.extend(std::iter::repeat_n(' ', self.line_indent));
    }

    fn breaks(&self, at: usize) -> bool {
        let (before, piece) = (&self.pieces[at - 1], &self.pieces[at]);
        if at <= self.one_line_until {
            return false;
        }
        if before.is_comment() {
            return true;
        }
        if piece.is_comment() {
            return piece.breaks > 0;
        }
        if piece.is(&TokenKind::RBrace) && self.in_block() {
            return !before.is(&TokenKind::LBrace);
        }
        if self.starts {
            return !piece.is_word("else");
        }
        if piece.opens_block() {
            return self.line_indent > self.statement_indent();
        }
        piece.breaks > 0
    }

    fn keeps_blank_line(&self, at: usize) -> bool {
        let (before, piece) = (&self.pieces[at - 1], &self.pieces[at]);
        let joins = piece.is_word("else") || (piece.opens_block() && !self.starts);
        piece.breaks > 1
            && !before.is(&TokenKind::LBrace)
            && !piece.is(&TokenKind::RBrace)
            && !joins
    }

    fn in_block(&self) -> bool {
        self.top().is_block()
    }

    fn top(&self) -> &Frame {
        self.frames.last().expect("the module is never closed")
    }

    fn statement_indent(&self) -> usize {
        let mut blocks = self.frames.iter().rev();
        let block = blocks.find(|f| f.is_block());
        block.map_or(0, |f| f.contents)
    }

    fn indentation(&mut self, at: usize) -> usize {
        self.token = self.token.max(at);
        while self.pieces.get(self.token).is_some_and(Piece::is_comment) {
            self.token += 1;
        }
        let Some(next) = self.pieces.get(self.token) else {
            return 0;
        };
        let top = self.top();
        let closes = match top.bracket {
            Bracket::Paren => next.is(&TokenKind::RParen),
            Bracket::Square => next.is(&TokenKind::RBracket),
            Bracket::Brace => next.is(&TokenKind::RBrace),
            Bracket::Angle => false,
        };
        if closes && top.shape != Shape::Flowing {
            return top.closer;
        }
        if self.starts || next.opens_block() {
            return self.statement_indent();
        }
        let mut frames = self.frames.iter().rev();
        match frames.find(|f| f.shape != Shape::Flowing) {
            Some(list) if list.shape == Shape::List => list.contents,
            _ => self.statement_indent() + INDENT,
        }
    }

    fn place(&mut self, at: usize, kind: &TokenKind, role: TokenRole) {
        self.starts = false;
        match kind {
            TokenKind::LParen => self.open(at, Bracket::Paren),
            TokenKind::LBracket => self.open(at, Bracket::Square),
            TokenKind::LBrace if role == TokenRole::List => self.open(at, Bracket::Brace),
            TokenKind::LBrace => {
                let (shape, closer) = match role {
                    TokenRole::Fields => (Shape::Fields, self.statement_indent()),
                    TokenRole::Arms => (Shape::Arms, self.line_indent),
                    _ => (Shape::Block, self.statement_indent()),
                };
                self.frames.push(Frame {
                    bracket: Bracket::Brace,
                    shape,
                    contents: closer + INDENT,
                    closer,
                });
                self.starts = true;
                if at > self.one_line_until
                    && let Some(close) = self.one_line(at)
                {
                    self.one_line_until = close;
                }
            }
            TokenKind::RParen => self.close(Bracket::Paren),
            TokenKind::RBracket => self.close(Bracket::Square),
            TokenKind::RBrace => {
                let mut braces = self.frames.iter().rev();
                let brace = braces.find(|f| f.bracket == Bracket::Brace);
                self.starts =
                    brace.is_some_and(|f| matches!(f.shape, Shape::Block | Shape::Fields));
                self.close(Bracket::Brace);
            }
            TokenKind::Semicolon => self.starts = self.top().shape == Shape::Block,
            TokenKind::Comma => {
                self.starts = matches!(self.top().shape, Shape::Fields | Shape::Arms);
            }
            TokenKind::Lt if role == TokenRole::Angle => self.frames.push(Frame {
                bracket: Bracket::Angle,
                shape: Shape::Flowing,
                contents: 0,
                closer: 0,
            }),
            TokenKind::Gt | TokenKind::Ge if role == TokenRole::Angle => {
                self.close(Bracket::Angle);
            }
            TokenKind::Shr if role == TokenRole::Angle => {
                self.close(Bracket::Angle);
                self.close(Bracket::Angle);
            }
            _ => {}
        }
    }

    fn open(&mut self, at: usize, bracket: Bracket) {
        let next = self.pieces.get(at + 1);
        let ends_line = next.is_some_and(|p| p.breaks > 0 || p.is_comment());
        self.frames.push(Frame {
            bracket,
            shape: if ends_line {
                Shape::List
            } else {
                Shape::Flowing
            },
            contents: self.line_indent + INDENT,
            closer: self.line_indent,
        });
    }

    fn close(&mut self, bracket: Bracket) {
        let open = &self.frames[1..];
        if let Some(at) = open.iter().rposition(|f| f.bracket == bracket)
            && (bracket == Bracket::Brace
                || (open[at + 1..].iter()).all(|f| f.bracket == Bracket::Angle))
        {
            self.frames.truncate(at + 1);
        }
    }

    fn one_line(&self, open: usize) -> Option<usize> {
        let mut width = self.out[self.line_start..].chars().count();
        let mut depth = 1;
        let mut close = None;
        for at in open + 1..self.pieces.len() {
            let piece = &self.pieces[at];
            let after = close.map(|close| at - close);
            let ends = match after {
                None if piece.breaks > 0 || piece.is_comment() => return None,
                None => false,
                Some(1) if piece.is_word("else") => false,
                Some(1) if !piece.is_comment() => true,
                Some(_) => piece.breaks > 0,
            };
            if ends {
                break;
            }
            width += usize::from(self.spaced(at)) + piece.width();
            if width > WIDTH {
                return None;
            }
            if after.is_some() {
                if piece.is_comment() || piece.opens_block() {
                    break;
                }
                continue;
            }
            depth += usize::from(piece.is(&TokenKind::LBrace));
            depth -= usize::from(piece.is(&TokenKind::RBrace));
            if depth == 0 {
                close = Some(at);
            }
        }
        close
    }

    fn spaced(&self, at: usize) -> bool {
        let (before, piece) = (&self.pieces[at - 1], &self.pieces[at]);
        let (Some((left, before_role)), Some((right, role))) = (&before.token, &piece.token) else {
            return true;
        };
        let after_angle = *before_role == TokenRole::Angle && *left != TokenKind::Lt;
        if after_angle && *left == TokenKind::Gt && piece.text.starts_with('>') {
            return true;
        }
        if matches!(role, TokenRole::Angle | TokenRole::Exponent) {
            return false;
        }
        if matches!(before_role, TokenRole::Prefix | TokenRole::Exponent)
            || (*before_role == TokenRole::Angle && !after_angle)
        {
            return false;
        }
        if matches!(
            left,
            TokenKind::LParen
                | TokenKind::LBracket
                | TokenKind::Dot
                | TokenKind::ColonColon
                | TokenKind::Range
                | TokenKind::Bang
                | TokenKind::Not
        ) {
            return false;
        }
        let named = matches!(left, TokenKind::Ident(_)) && *before_role != TokenRole::Word;
        match right {
            TokenKind::Comma
            | TokenKind::Semicolon
            | TokenKind::Colon
            | TokenKind::ColonColon
            | TokenKind::Dot
            | TokenKind::Range
            | TokenKind::RParen
            | TokenKind::RBracket => false,
            TokenKind::RBrace => *left != TokenKind::LBrace,
            TokenKind::LParen if before.is_word("assert") => !self.is_whole_condition(at),
            TokenKind::LParen => !named && !after_angle,
            TokenKind::LBracket => {
                let operand = matches!(
                    left,
                    TokenKind::RParen
                        | TokenKind::RBracket
                        | TokenKind::RBrace
                        | TokenKind::Int { .. }
                        | TokenKind::Hex { .. }
                        | TokenKind::Bytes(_)
                        | TokenKind::Str(_)
                );
                !named && !operand
            }
            _ => true,
        }
    }

    fn is_whole_condition(&self, open: usize) -> bool {
        let mut depth = 0;
        for piece in &self.pieces[open..] {
            if depth == 0 && piece.is(&TokenKind::Semicolon) {
                return true;
            }
            if piece.is(&TokenKind::LParen) {
                depth += 1;
            } else if piece.is(&TokenKind::RParen) {
                depth -= 1;
            } else if depth == 0 && !piece.is_comment() {
                return false;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_token_or_comment_is_noticed() {
        let read = |source| {
            let roles = vec![TokenRole::Plain; scan::scan(source).unwrap().len()];
            pieces(source, &roles).unwrap()
        };
        let before = "a >> 1; // b c";
        assert!(same(&read(before), &read("a>>\n1 ;\n// b c  ")));
        for after in [
            "a > > 1; // b c",
            "a >> 0x1; // b c",
            "a >> 1; // b  c",
            "a >> 1;",
        ] {
            assert!(!same(&read(before), &read(after)), "{after}");
        }
        assert!(!same(&read("a // b"), &read("// a\nb")));
    }
}
