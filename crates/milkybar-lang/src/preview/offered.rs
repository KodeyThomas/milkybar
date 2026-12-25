use std::collections::BTreeMap;

use milkybar_source::scan::TokenKind;

use super::declared::ParsedFile;
use super::primitive::PrimitiveKind;
use super::uses::{NameKind, ResolvedNames, Wanted, word};
use super::{ParsedModule, Symbol, TokenRole};
use crate::span::Span;

/// A name that can be written at a place, with the start of its declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Offered<'a> {
    pub name: &'a str,
    pub kind: NameKind,
    pub start: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Depth {
    Module,
    Protocol,
    Generics,
    Block(usize),
}

#[derive(Default)]
struct Offers<'a>(BTreeMap<(&'a str, bool), (Depth, Offered<'a>)>);

impl<'a> Offers<'a> {
    fn add(&mut self, offered: Offered<'a>, depth: Depth) {
        let is_value = matches!(
            offered.kind,
            NameKind::Constant | NameKind::Parameter | NameKind::Local | NameKind::Line
        );
        let known = self.0.entry((offered.name, is_value));
        let known = known.or_insert((depth, offered));
        if known.0 <= depth {
            *known = (depth, offered);
        }
    }

    fn all(self) -> Vec<Offered<'a>> {
        self.0.into_values().map(|(_, offered)| offered).collect()
    }
}

#[derive(Clone, Copy)]
struct Place {
    wanted: Wanted,
    starts_path: bool,
    has_dot: bool,
}

impl Place {
    fn fits(self, kind: NameKind) -> bool {
        use NameKind as Kind;

        let is_path = matches!(
            kind,
            Kind::Type | Kind::TypeParameter | Kind::Trait | Kind::Import
        );
        if self.starts_path && !is_path {
            return false;
        }
        match self.wanted {
            Wanted::Value => true,
            Wanted::Constant => !matches!(kind, Kind::Function | Kind::Role),
            Wanted::Call => !self.has_dot && (is_path || kind == Kind::Function),
            Wanted::Local => matches!(kind, Kind::Parameter | Kind::Local),
            Wanted::Type => !self.has_dot && is_path && kind != Kind::Trait,
            Wanted::Trait => matches!(kind, Kind::Trait | Kind::Import),
            Wanted::Template => matches!(kind, Kind::Role | Kind::Import),
            Wanted::Role | Wanted::Step => false,
        }
    }
}

fn holds(extent: Span, place: usize) -> bool {
    (extent.start..extent.end).contains(&place)
}

fn items<'a>(
    modules: &'a [ParsedModule],
    path: &str,
    place: Place,
) -> impl Iterator<Item = (&'a Symbol, Offered<'a>)> {
    let module = modules.iter().find(|module| module.path == path);
    let items = module.into_iter().flat_map(|module| &module.items);
    items.filter_map(move |item| {
        let kind = item.kind.name()?;
        let is_template = kind == NameKind::Role;
        if kind == NameKind::Protocol
            || is_template != (place.wanted == Wanted::Template)
            || !place.fits(kind)
        {
            return None;
        }
        let offered = Offered {
            name: &item.name,
            kind,
            start: item.span.start,
        };
        Some((item, offered))
    })
}

impl<'s> ParsedFile<'s> {
    /// The names that can stand at `offset`, in the order of the alphabet: those in scope, the
    /// public items of a module after its alias, or the fields of a value after a dot. There are
    /// none where a name is declared, in a comment or a literal, and where no code stands.
    pub fn offered<'a>(
        &self,
        names: &ResolvedNames,
        modules: &'a [ParsedModule],
        offset: usize,
    ) -> Vec<Offered<'a>>
    where
        's: 'a,
    {
        let Some(at) = offset.checked_sub(self.base) else {
            return Vec::new();
        };
        let first = self.tokens.partition_point(|token| token.span.end < at);
        let mut near = (self.tokens.iter().enumerate().skip(first)).take(2);
        let touched = near.find(|(_, token)| word(token).is_some() && token.span.start <= at);
        let Some((token, _)) = touched else {
            return self.open_to(names, at).map_or_else(Vec::new, |wanted| {
                let place = Place {
                    wanted,
                    starts_path: false,
                    has_dot: false,
                };
                self.in_scope(names, modules, offset, place)
            });
        };
        let start = self.start(token);
        if names.declarations.contains_key(&start) {
            return Vec::new();
        }
        let before = token.checked_sub(1).map(|before| &self.tokens[before].kind);
        match before {
            Some(TokenKind::Dot) => self.fields(names, start),
            Some(TokenKind::ColonColon) => self.members(names, modules, token),
            _ => match self.place(names, start, token) {
                Some(place) => self.in_scope(names, modules, start, place),
                None => Vec::new(),
            },
        }
    }

    fn start(&self, token: usize) -> usize {
        self.base + self.tokens[token].span.start
    }

    fn named(&self, at: Span) -> &'s str {
        let (base, _, text) = self.sources.file(at.start);
        &text[at.start - base..at.end - base]
    }

    fn place(&self, names: &ResolvedNames, path: usize, token: usize) -> Option<Place> {
        let after = |count: usize| self.tokens.get(token + count).map(|after| &after.kind);
        Some(Place {
            wanted: *names.wanted.get(&path)?,
            starts_path: after(1) == Some(&TokenKind::ColonColon)
                && after(2) != Some(&TokenKind::Lt),
            has_dot: after(1) == Some(&TokenKind::Dot),
        })
    }

    fn open_to(&self, names: &ResolvedNames, at: usize) -> Option<Wanted> {
        let next = self.tokens.partition_point(|token| token.span.end <= at);
        let is_inside = (self.tokens.get(next)).is_some_and(|token| token.span.start < at);
        let place = self.base + at;
        if next == 0 || is_inside || !names.code.iter().any(|code| holds(*code, place)) {
            return None;
        }
        let before = &self.tokens[next - 1];
        let gap = &self.text[before.span.end..at];
        if (gap.rsplit('\n').next()).is_some_and(|line| line.contains("//")) {
            return None;
        }
        let mut closed = 0usize;
        let open = (0..next)
            .rev()
            .find(|&token| match self.tokens[token].kind {
                TokenKind::RParen | TokenKind::RBracket | TokenKind::RBrace => {
                    closed += 1;
                    false
                }
                TokenKind::LParen | TokenKind::LBracket | TokenKind::LBrace => {
                    let is_open = closed == 0;
                    closed = closed.saturating_sub(1);
                    is_open
                }
                _ => false,
            })?;
        let is_after = |kinds: [TokenKind; 3]| kinds.contains(&before.kind);
        if self.tokens[open].kind == TokenKind::LBrace {
            let starts_statement = self.roles[open] == TokenRole::Plain
                && is_after([TokenKind::LBrace, TokenKind::RBrace, TokenKind::Semicolon]);
            return starts_statement.then_some(Wanted::Value);
        }
        if !is_after([TokenKind::LParen, TokenKind::LBracket, TokenKind::Comma]) {
            return None;
        }
        if open + 1 == next && self.is_call(names, open) {
            return Some(Wanted::Value);
        }
        let next = self.base + self.tokens.get(next)?.span.start;
        match names.wanted.get(&next)? {
            Wanted::Call | Wanted::Value => Some(Wanted::Value),
            wanted @ (Wanted::Type | Wanted::Constant) => Some(*wanted),
            _ => None,
        }
    }

    fn is_call(&self, names: &ResolvedNames, open: usize) -> bool {
        let Some(mut first) = open.checked_sub(1) else {
            return false;
        };
        while first >= 2 && self.tokens[first - 1].kind == TokenKind::ColonColon {
            first -= 2;
        }
        names.wanted.get(&self.start(first)) == Some(&Wanted::Call)
    }

    fn fields<'a>(&self, names: &ResolvedNames, field: usize) -> Vec<Offered<'a>>
    where
        's: 'a,
    {
        let structure = names.selected.get(&field);
        let structure = structure.and_then(|structure| names.declarations.get(structure));
        structure.map_or_else(Vec::new, |structure| {
            self.declared_in(names, structure.extent, NameKind::Field)
        })
    }

    fn declared_in<'a>(
        &self,
        names: &ResolvedNames,
        extent: Span,
        kind: NameKind,
    ) -> Vec<Offered<'a>>
    where
        's: 'a,
    {
        let declared = names.declarations.range(extent.start..extent.end);
        let declared = declared.filter(|(_, declared)| declared.kind == kind);
        let mut found: Vec<_> = declared
            .map(|(&start, declared)| Offered {
                name: self.named(declared.span),
                kind,
                start,
            })
            .collect();
        found.sort_unstable_by_key(|offered| offered.name);
        found
    }

    fn members<'a>(
        &self,
        names: &ResolvedNames,
        modules: &'a [ParsedModule],
        token: usize,
    ) -> Vec<Offered<'a>> {
        let alias = token.checked_sub(2).map(|alias| self.start(alias));
        let module = alias.and_then(|alias| {
            let (_, declared) = names.uses.get(&alias)?;
            let is_import = names.declarations.get(declared)?.kind == NameKind::Import;
            let place = self.place(names, alias, token).filter(|_| is_import)?;
            Some((self.imported(*declared)?, place))
        });
        let mut members = Offers::default();
        if let Some((module, place)) = module {
            for (_, item) in items(modules, &module, place).filter(|(item, _)| item.public) {
                members.add(item, Depth::Module);
            }
        }
        members.all()
    }

    fn in_scope<'a>(
        &self,
        names: &ResolvedNames,
        modules: &'a [ParsedModule],
        at: usize,
        place: Place,
    ) -> Vec<Offered<'a>>
    where
        's: 'a,
    {
        let module = modules.iter().find(|module| module.path == self.path);
        let mut around = Vec::new();
        let mut inside = module.map(|module| &module.items[..]);
        while let Some(item) = inside.and_then(|s| s.iter().find(|s| holds(s.extent, at))) {
            around.push(item);
            inside = Some(&item.children);
        }
        let wanted = match place.wanted {
            Wanted::Role => Some(NameKind::Role),
            Wanted::Step => Some(NameKind::Step),
            _ => None,
        };
        if let Some(kind) = wanted {
            let mut declared = around.first().map_or_else(Vec::new, |item| {
                let inside = Span::new(item.span.end, item.extent.end);
                self.declared_in(names, inside, kind)
            });
            if kind == NameKind::Role {
                declared.retain(|offered| !self.is_taken(offered.name, at));
            }
            return declared;
        }
        let mut offers = Offers::default();
        for (_, item) in items(modules, self.path, place) {
            offers.add(item, Depth::Module);
        }
        let mut offer = |at: Span, kind: NameKind, depth: Depth| {
            let start = at.start;
            let fits = match (kind, place.wanted) {
                (NameKind::Line, Wanted::Type | Wanted::Call) => self.line_fits(start, place),
                _ => place.fits(kind),
            };
            if fits {
                let name = self.named(at);
                offers.add(Offered { name, kind, start }, depth);
            }
        };
        let file = self.base..self.base + self.text.len();
        for declared in names.declarations.range(file).map(|(_, declared)| declared) {
            if declared.kind == NameKind::Import {
                offer(declared.span, declared.kind, Depth::Module);
            }
        }
        for item in around {
            let inside = names.declarations.range(item.extent.start..item.extent.end);
            for (&start, declared) in inside {
                let is_nested = item.children.iter().any(|child| holds(child.extent, start));
                if !is_nested && self.is_generic(start, declared.kind) {
                    offer(declared.span, declared.kind, Depth::Generics);
                }
            }
        }
        let shared = names.shared.iter().filter_map(|shared| {
            let code = shared.code.iter().find(|code| holds(**code, at))?;
            Some((&shared.names, code))
        });
        let shared = shared.flat_map(|(names, code)| {
            let names = names.iter();
            names.map(|&(name, from)| (name, Span::new(from.max(code.start), code.end)))
        });
        let visible = shared.chain(names.visible.iter().copied());
        for (name, extent) in visible.filter(|(_, extent)| holds(*extent, at)) {
            let declared = names.declarations.get(&name.start);
            let kind = declared.map_or(NameKind::Local, |declared| declared.kind);
            let depth = match kind {
                NameKind::Line => Depth::Protocol,
                _ => Depth::Block(extent.start),
            };
            offer(name, kind, depth);
        }
        let mut offered = offers.all();
        if place.wanted == Wanted::Constant {
            offered.retain(|offered| match offered.kind {
                NameKind::Local | NameKind::Line => false,
                NameKind::Parameter => self.is_generic(offered.start, offered.kind),
                _ => true,
            });
        }
        offered
    }

    fn is_taken(&self, role: &str, start: usize) -> bool {
        let Some(at) = self.token(start) else {
            return false;
        };
        let stays = |at: &usize| {
            let kind = &self.tokens[*at].kind;
            !matches!(
                kind,
                TokenKind::Semicolon | TokenKind::LBrace | TokenKind::RBrace
            )
        };
        let before = (0..at).rev().take_while(stays);
        let after = (at + 1..self.tokens.len()).take_while(stays);
        let mut same = before
            .chain(after)
            .filter(|at| self.word(*at) == Some(role));
        same.any(|at| (self.tokens.get(at + 1)).is_none_or(|t| t.kind != TokenKind::LBracket))
    }

    fn word_before(&self, start: usize) -> Option<&str> {
        self.word(self.token(start)?.checked_sub(1)?)
    }

    fn is_generic(&self, start: usize, kind: NameKind) -> bool {
        kind == NameKind::TypeParameter
            || kind == NameKind::Parameter && self.word_before(start) == Some("const")
    }

    fn line_fits(&self, start: usize, place: Place) -> bool {
        let keyword = self.word_before(start).filter(|_| !place.starts_path);
        keyword.is_some_and(|keyword| {
            PrimitiveKind::from_keyword(keyword).is_some()
                || place.wanted == Wanted::Call && keyword == "hash"
        })
    }
}
