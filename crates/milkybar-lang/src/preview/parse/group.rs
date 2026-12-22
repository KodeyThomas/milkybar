use milkybar_source::scan::TokenKind;

use super::Parser;
use crate::codes;
use crate::preview::{GroupLine, HashLine};
use crate::span::Diagnostic;

impl Parser<'_> {
    pub(super) fn algorithms(&mut self) -> Result<(Vec<GroupLine>, Vec<HashLine>), Diagnostic> {
        let (mut groups, mut hashes) = (Vec::new(), Vec::new());
        loop {
            if self.word("group") {
                groups.push(self.group_line()?);
            } else if self.word("hash") {
                hashes.push(self.hash_line()?);
            } else {
                return Ok((groups, hashes));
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
