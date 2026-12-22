use milkybar_source::scan::TokenKind;

use super::{Parser, builtin, unsupported};
use crate::codes;
use crate::preview::helper::Helper;
use crate::span::{Diagnostic, Span};

const STATE: &str = "state";
const TIME: &str = "time";

pub(super) struct Effects {
    pub span: Span,
    state: bool,
}

fn invalid(message: String, at: Span, help: &str) -> Diagnostic {
    Diagnostic::error(codes::EFFECT, message, at).with_help(help)
}

impl Parser<'_> {
    pub(super) fn helper(&mut self, role: usize) -> Result<(), Diagnostic> {
        let start = self.previous();
        let (name, at) = self.name("a helper name")?;
        if let Some(error) = builtin::redefinition(&name, at) {
            return Err(error);
        }
        self.in_protocol = false;
        self.in_helper = true;
        let parsed = self.signature_and_body(false, name, at);
        self.in_helper = false;
        self.in_protocol = true;
        let (function, effects) = parsed?;
        let contract = &function.contract;
        let unsupported_part = if function.generics.is_empty() {
            let mut clauses = contract.requires.iter().chain(&contract.ensures);
            (clauses.next()).map(|clause| ("a contract of a role helper", clause.span))
        } else {
            Some(("a parameter `<..>` of a role helper", at))
        };
        let refused = unsupported_part.map(|(part, at)| unsupported(part, at));
        self.module.unsupported.extend(refused);
        self.module.helpers.push(Helper {
            role,
            state: effects.is_some_and(|effects| effects.state),
            function,
            extent: start.merge(self.previous()),
        });
        Ok(())
    }

    pub(super) fn effects(&mut self) -> Result<Option<Effects>, Diagnostic> {
        let start = self.span();
        if !self.at_word("effects") {
            return Ok(None);
        }
        self.pos += 1;
        self.expect(&TokenKind::LParen, "`(` and the permissions of the helper")?;
        let mut names: Vec<String> = Vec::new();
        loop {
            let at = self.span();
            let TokenKind::Ident(name) = self.kind() else {
                if names.is_empty() && *self.kind() == TokenKind::RParen {
                    let message = "an `effects` list names at least one permission".to_string();
                    let help = "leave the list out for a pure helper";
                    self.module.misnamed.push(invalid(message, at, help));
                    break;
                }
                return Err(self.syntax("`state`"));
            };
            let name = name.clone();
            self.pos += 1;
            let refused = match name.as_str() {
                _ if names.contains(&name) => Some(invalid(
                    format!("`{name}` is already in the list"),
                    at,
                    "name each permission once",
                )),
                STATE => None,
                TIME => {
                    let error = unsupported("the permission `time`", at);
                    self.module.unsupported.push(error);
                    None
                }
                _ => Some(invalid(
                    format!("`{name}` is no permission of a helper"),
                    at,
                    match name.as_str() {
                        "send" | "receive" => {
                            "return the value, bind it in a step, and send it with `A -> B: value;`"
                        }
                        "random" => "draw the value in a step, and pass it as an argument",
                        _ => "a helper can have `effects(state)`",
                    },
                )),
            };
            self.module.misnamed.extend(refused);
            names.push(name);
            if !self.eat(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RParen, "`)` after the permissions")?;
        Ok(Some(Effects {
            span: start,
            state: names.iter().any(|name| name == STATE),
        }))
    }
}
