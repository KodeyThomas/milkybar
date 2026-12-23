use milkybar_source::scan::TokenKind;

use super::Parser;
use super::psk::PskLine;
use crate::codes;
use crate::preview::primitive::PrimitiveKind;
use crate::preview::{GroupLine, HashLine, PrimitiveLine};
use crate::span::Diagnostic;

#[derive(Default)]
pub(super) struct Algorithms {
    pub groups: Vec<GroupLine>,
    pub hashes: Vec<HashLine>,
    pub primitives: Vec<PrimitiveLine>,
    pub psks: Vec<PskLine>,
}

impl Parser<'_> {
    pub(super) fn algorithms(&mut self) -> Result<Algorithms, Diagnostic> {
        let mut declared = Algorithms::default();
        loop {
            if self.word("group") {
                declared.groups.push(self.group_line()?);
            } else if self.word("hash") {
                declared.hashes.push(self.hash_line()?);
            } else if self.word("psk") {
                declared.psks.push(self.psk_line()?);
            } else if let TokenKind::Ident(word) = self.kind()
                && let Some(kind) = PrimitiveKind::from_keyword(word)
            {
                self.word(kind.keyword());
                declared.primitives.push(self.primitive_line(kind)?);
            } else {
                return Ok(declared);
            }
        }
    }

    fn group_line(&mut self) -> Result<GroupLine, Diagnostic> {
        let start = self.previous();
        let first = self.name("a generator or group name")?;
        let (generator, curve) = if self.eat(&TokenKind::Assign) {
            (Some(first), self.name("a group")?)
        } else {
            (None, first)
        };
        let clauses = if self.word("encoding") {
            let encoding = self.name("an encoding")?;
            if !self.word("hash") {
                return Err(self.syntax("`hash`"));
            }
            Some((encoding, self.name("a hash function")?))
        } else {
            None
        };
        if generator.is_none() && clauses.is_none() {
            let name = &curve.0;
            return Err(Diagnostic::error(
                codes::SYNTAX,
                format!("expected `=` or `encoding` after `group {name}`"),
                self.span(),
            )
            .with_help(format!(
                "write `group G = {name};` or `group {name} encoding ID hash ID;`"
            )));
        }
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(GroupLine {
            generator,
            curve,
            clauses,
            span: start.merge(self.previous()),
        })
    }
}
