use milkybar_source::scan::TokenKind;

use super::Parser;
use crate::ast::{
    Bound, FuncDef, Generics, ImplConst, ImplDef, ImplType, ItemBound, ItemRule, TraitConst,
    TraitDef, TraitFn, TraitType, Type,
};
use crate::preview::TokenRole;
use crate::span::{Diagnostic, Span};
use crate::{codes, constant};

/// An `impl` block, whose functions are not yet among those of a program.
pub struct Impl {
    pub def: ImplDef,
    /// The source text between `impl` and `{`.
    pub header: String,
    pub funcs: Vec<FuncDef>,
    /// Where each function is.
    pub extents: Vec<Span>,
}

impl Parser<'_> {
    pub(super) fn at_opaque(&self) -> bool {
        self.at_word("opaque")
            && matches!(&self.tokens[self.pos + 1].kind, TokenKind::Ident(word) if word == "struct")
    }

    fn path(&mut self, what: &str) -> Result<(String, Span), Diagnostic> {
        let (mut path, start) = self.name(what)?;
        while self.eat(&TokenKind::ColonColon) {
            let (name, _) = self.name(what)?;
            path = format!("{path}::{name}");
        }
        Ok((path, start.merge(self.previous())))
    }

    /// The bounds after a colon, or none without one.
    pub(super) fn bounds(&mut self) -> Result<Vec<Bound>, Diagnostic> {
        let mut bounds = Vec::new();
        if self.eat(&TokenKind::Colon) {
            self.nested_bounds(&mut bounds, 0)?;
        }
        Ok(bounds)
    }

    fn nested_bounds(&mut self, bounds: &mut Vec<Bound>, depth: usize) -> Result<(), Diagnostic> {
        if depth > crate::parser::MAX_DEPTH {
            let message = "the bounds are nested too deeply";
            return Err(Diagnostic::error(codes::TOO_DEEP, message, self.span()));
        }
        loop {
            let (name, span) = self.path("a trait")?;
            let mut items = Vec::new();
            if self.eat(&TokenKind::Lt) {
                self.mark_previous(TokenRole::Angle);
                loop {
                    let (name, span) = self.name("an associated type")?;
                    let rule = if self.eat(&TokenKind::Assign) {
                        ItemRule::Is(self.ty()?)
                    } else {
                        self.expect(&TokenKind::Colon, "`=` or `:`")?;
                        let mut bounds = Vec::new();
                        self.nested_bounds(&mut bounds, depth + 1)?;
                        ItemRule::Implements(bounds)
                    };
                    items.push(ItemBound { name, rule, span });
                    if !self.eat(&TokenKind::Comma) {
                        break;
                    }
                }
                self.close_angle()?;
            }
            bounds.push(Bound { name, items, span });
            if !self.eat(&TokenKind::Plus) {
                return Ok(());
            }
        }
    }

    fn refuse(&self, message: &str) -> Diagnostic {
        Diagnostic::error(codes::SYNTAX, message, self.span())
    }

    pub(super) fn trait_item(&mut self, public: bool) -> Result<(), Diagnostic> {
        let (name, span) = self.item_name("a trait name")?;
        if *self.kind() == TokenKind::Lt {
            return Err(self.refuse("a trait has no parameters"));
        }
        let mut def = TraitDef {
            public,
            library: false,
            name,
            bounds: self.bounds()?,
            types: Vec::new(),
            consts: Vec::new(),
            funcs: Vec::new(),
            span,
        };
        self.expect(&TokenKind::LBrace, "`{`")?;
        while !self.eat(&TokenKind::RBrace) {
            if self.word("type") {
                let (name, span) = self.name("a type name")?;
                let bounds = self.bounds()?;
                def.types.push(TraitType { name, bounds, span });
            } else if self.word("const") {
                let (name, span) = self.name("a constant name")?;
                let kind = self.const_kind()?;
                def.consts.push(TraitConst { name, kind, span });
            } else if self.word("fn") {
                let (name, span) = self.name("a function name")?;
                if *self.kind() == TokenKind::Lt {
                    return Err(self.refuse("a function of a trait has no parameters of its own"));
                }
                let params = self.params()?;
                let ret = if self.eat(&TokenKind::Arrow) {
                    self.ty()?
                } else {
                    Type::Unit
                };
                if *self.kind() == TokenKind::LBrace {
                    return Err(self.refuse("a function of a trait has no body"));
                }
                def.funcs.push(TraitFn {
                    name,
                    params,
                    ret,
                    span,
                });
            } else {
                return Err(self.syntax("`type`, `const`, `fn` or `}` in a trait"));
            }
            self.expect(&TokenKind::Semicolon, "`;`")?;
        }
        self.module.traits.push(def);
        Ok(())
    }

    fn at_trait_path(&self) -> bool {
        let is = |at: usize, wanted: fn(&TokenKind) -> bool| {
            self.tokens.get(at).is_some_and(|t| wanted(&t.kind))
        };
        let is_name = |kind: &TokenKind| matches!(kind, TokenKind::Ident(_));
        let mut end = self.pos + 1;
        while is(end, |kind| *kind == TokenKind::ColonColon) && is(end + 1, is_name) {
            end += 2;
        }
        is(self.pos, is_name)
            && is(
                end,
                |kind| matches!(kind, TokenKind::Ident(word) if word == "for"),
            )
    }

    pub(super) fn implementation(&mut self) -> Result<(), Diagnostic> {
        let span = self.previous();
        let start = self.span();
        let params = self.generic_params()?;
        let of = if self.at_trait_path() {
            let path = self.path("a trait")?;
            self.word("for");
            Some(path)
        } else {
            None
        };
        let ty_start = self.span();
        let ty = self.ty()?;
        let ty_span = ty_start.merge(self.previous());
        let predicates = self.predicates()?;
        let header = start.merge(self.previous());
        let mut def = ImplDef {
            generics: Generics { params, predicates },
            of,
            ty,
            ty_span,
            all_fields: false,
            types: Vec::new(),
            consts: Vec::new(),
            funcs: 0..0,
            span,
        };
        let (mut funcs, mut extents) = (Vec::new(), Vec::new());
        self.expect(&TokenKind::LBrace, "`{`")?;
        while !self.eat(&TokenKind::RBrace) {
            let start = self.span();
            if self.word("type") {
                let (name, span) = self.name("a type name")?;
                self.expect(&TokenKind::Assign, "`=`")?;
                let ty = self.ty()?;
                self.expect(&TokenKind::Semicolon, "`;`")?;
                def.types.push(ImplType { name, ty, span });
            } else if self.word("const") {
                let (name, span) = self.name("a constant name")?;
                let kind = self.const_kind()?;
                self.expect(&TokenKind::Assign, "`=`")?;
                let value = self.expr()?;
                constant::check_grammar(&value)?;
                self.expect(&TokenKind::Semicolon, "`;`")?;
                def.consts.push(ImplConst {
                    name,
                    kind,
                    value,
                    span,
                });
            } else {
                let public = self.word("pub");
                if !self.word("fn") {
                    return Err(self.syntax("`type`, `const`, `fn` or `}` in an `impl`"));
                }
                let (name, at) = self.name("a function name")?;
                funcs.push(self.signature_and_body(public, name, at)?);
                extents.push(start.merge(self.previous()));
            }
        }
        let header = &self.source[header.start - self.base..header.end - self.base];
        let header = header.split_whitespace().collect::<Vec<_>>().join(" ");
        self.module.impls.push(Impl {
            def,
            header,
            funcs,
            extents,
        });
        Ok(())
    }
}
