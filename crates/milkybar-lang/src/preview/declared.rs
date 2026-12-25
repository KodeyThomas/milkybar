use std::ops::Range;

use milkybar_source::scan::{Token, TokenKind, scan};

use super::uses::{NameKind, ResolvedNames, word};
use super::{Curve, GROUP_TYPES, TokenRole, token_roles};
use crate::module::canonical;
use crate::span::SourceMap;

/// The longest initializer of a constant that is shown.
const SHOWN: usize = 80;

/// A file of a program that parses.
pub struct ParsedFile<'s> {
    pub(super) sources: &'s SourceMap,
    pub(super) base: usize,
    pub(super) path: &'s str,
    pub(super) text: &'s str,
    pub(super) tokens: Vec<Token<'s>>,
    pub(super) roles: Vec<TokenRole>,
}

impl<'s> ParsedFile<'s> {
    /// The file that holds `offset`.
    pub fn at(sources: &'s SourceMap, offset: usize) -> Option<Self> {
        let (base, path, text) = sources.file(offset);
        Some(Self {
            sources,
            base,
            path,
            text,
            tokens: scan(text).ok()?,
            roles: token_roles(text).ok()?,
        })
    }

    /// The declaration at `start` as this file writes it, without the body of a function or a role
    /// and without what a local is set to. A local with no written type gets the one that the
    /// checker found, and a computed constant gets its value in a comment.
    pub fn declaration(&self, names: &ResolvedNames, start: usize) -> Option<String> {
        let declaration = names.declarations.get(&start)?;
        let name = self.token(start)?;
        let last = declaration.extent.end.checked_sub(self.base)?;
        let extent = self.extent(declaration.kind, last, name);
        let written = &self.text[extent.clone()];
        Some(match declaration.kind {
            NameKind::Local | NameKind::Parameter if !written.contains(':') => {
                match names.types.get(&start) {
                    Some(Some(ty)) => format!("{written}: {}", self.unqualified(ty)),
                    _ => written.to_string(),
                }
            }
            NameKind::Constant => self.constant(name, extent, names.values.get(&start)),
            _ => written.to_string(),
        })
    }

    pub(super) fn token(&self, start: usize) -> Option<usize> {
        let at = start.checked_sub(self.base)?;
        let tokens = &self.tokens;
        let found = tokens.binary_search_by_key(&at, |token| token.span.start);
        found.ok()
    }

    pub(super) fn word(&self, at: usize) -> Option<&str> {
        self.tokens.get(at).and_then(word)
    }

    /// What declares the name at the token `name`, without a body or the value of a local.
    /// `last` is where the whole construct ends.
    fn extent(&self, kind: NameKind, last: usize, name: usize) -> Range<usize> {
        let before = |count: usize| self.tokens[name - count].span.start;
        match kind {
            NameKind::Field | NameKind::Variant => before(0)..self.end(name, kind),
            NameKind::TypeParameter | NameKind::Parameter => {
                let is_constant = name > 0 && self.word(name - 1) == Some("const");
                before(usize::from(is_constant))..self.end(name, kind)
            }
            NameKind::Local => {
                let labels = (0..name).rev().map_while(|at| self.word(at));
                let labels = labels.take_while(|word| !matches!(*word, "for" | "index"));
                before(labels.count())..self.end(name, kind)
            }
            NameKind::Role if self.word(name - 1) == Some("peer") => {
                before(1)..self.end(name, NameKind::Parameter)
            }
            NameKind::Type | NameKind::Trait => {
                let text = &self.text[..last];
                before(self.words_before(name))..text.trim_end_matches(';').len()
            }
            _ => before(self.words_before(name))..self.end(name, kind),
        }
    }

    /// How many tokens of its statement are before the name of an item.
    fn words_before(&self, name: usize) -> usize {
        let is_edge = |token: &Token| {
            let kind = &token.kind;
            matches!(
                kind,
                TokenKind::Semicolon | TokenKind::LBrace | TokenKind::RBrace
            )
        };
        let edge = self.tokens[..name].iter().rposition(is_edge);
        edge.map_or(name, |edge| name - edge - 1)
    }

    fn end(&self, name: usize, kind: NameKind) -> usize {
        let is_listed = matches!(
            kind,
            NameKind::Field
                | NameKind::Variant
                | NameKind::TypeParameter
                | NameKind::Parameter
                | NameKind::Local
        );
        let has_body = matches!(
            kind,
            NameKind::Function
                | NameKind::Protocol
                | NameKind::Role
                | NameKind::Step
                | NameKind::Parameter
        );
        let mut depth = 0usize;
        for at in name + 1..self.tokens.len() {
            let token = &self.tokens[at];
            let is_angle = self.roles[at] == TokenRole::Angle;
            let is_literal = self.roles[at] == TokenRole::List;
            let closed = match &token.kind {
                TokenKind::LBrace if depth == 0 && has_body && !is_literal => 1,
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    depth += 1;
                    0
                }
                TokenKind::Lt if is_angle => {
                    depth += 1;
                    0
                }
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => 1,
                TokenKind::Gt | TokenKind::Ge if is_angle => 1,
                TokenKind::Shr if is_angle => 2,
                TokenKind::Semicolon if depth == 0 => 1,
                TokenKind::Comma if depth == 0 && is_listed => 1,
                TokenKind::Assign if depth == 0 && kind == NameKind::Local => 1,
                TokenKind::Ident(word)
                    if depth == 0 && kind == NameKind::Local && word.as_str() == "in" =>
                {
                    1
                }
                _ => 0,
            };
            if closed > depth {
                return match depth {
                    0 => self.tokens[at - 1].span.end,
                    _ => token.span.start + depth,
                };
            }
            depth -= closed;
            if depth == 0 && token.kind == TokenKind::Ge && kind == NameKind::Local && closed > 0 {
                return token.span.start + 1;
            }
        }
        self.text.len()
    }

    /// A constant without a long initializer, and its value unless one literal gives that.
    fn constant(&self, name: usize, extent: Range<usize>, value: Option<&String>) -> String {
        let is_value = |token: &Token| token.kind == TokenKind::Assign;
        let assign = self.tokens[name..].iter().position(is_value);
        let Some(assign) = assign.map(|at| name + at) else {
            return self.text[extent].to_string();
        };
        let initializer = &self.text[self.tokens[assign].span.end..extent.end];
        let is_long = initializer.len() > SHOWN || initializer.contains('\n');
        let end = if is_long {
            self.tokens[assign - 1].span.end
        } else {
            extent.end
        };
        let written = &self.text[extent.start..end];
        let parts = self.tokens[assign + 1..].iter();
        let parts = parts.take_while(|token| token.span.start < extent.end);
        match value {
            Some(value) if parts.count() > 1 => format!("{written}\n// = {value}"),
            _ => written.to_string(),
        }
    }

    pub(super) fn imported(&self, start: usize) -> Option<String> {
        let alias = self.token(start)?;
        match &self.tokens.get(alias.checked_sub(2)?)?.kind {
            TokenKind::Str(module) => canonical(self.path, module).ok(),
            _ => None,
        }
    }

    /// `ty` with the name that this file gives to each module in place of its path.
    fn unqualified(&self, ty: &str) -> String {
        let modules = self.sources.files().map(|(_, path, _)| format!("{path}::"));
        let mut names: Vec<_> = modules.map(|module| (module.clone(), module)).collect();
        names.push((format!("{}::", self.path), String::new()));
        for line in self.tokens.windows(4) {
            let [keyword, second, _, last] = line else {
                continue;
            };
            let TokenKind::Ident(last) = &last.kind else {
                continue;
            };
            match (word(keyword), &second.kind) {
                (Some("import"), TokenKind::Str(module)) => {
                    let module = canonical(self.path, module);
                    names.extend(module.map(|module| (format!("{module}::"), format!("{last}::"))));
                }
                (Some("group"), TokenKind::Ident(_)) => {
                    let items = Curve::named(last).into_iter();
                    let items = items.flat_map(|curve| GROUP_TYPES.map(|ty| (curve.item(ty), ty)));
                    names.extend(items.map(|(item, ty)| (item, ty.to_string())));
                }
                _ => {}
            }
        }
        let mut out = String::with_capacity(ty.len());
        let mut rest = ty;
        while let Some(next) = rest.chars().next() {
            let named = names.iter().filter(|(path, _)| rest.starts_with(path));
            if let Some((path, name)) = named.max_by_key(|(path, _)| path.len()) {
                out += name;
                rest = &rest[path.len()..];
            } else {
                out.push(next);
                rest = &rest[next.len_utf8()..];
            }
        }
        out
    }
}
