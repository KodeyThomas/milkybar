use milkybar_source::scan::TokenKind;

use super::{Parser, integer, unsupported};
use crate::ast::{Stmt, Type};
use crate::codes;
use crate::preview::{
    Claim, Goal, HeldValue, Leak, MAX_SESSIONS, Name, Network, Step, Threat, TokenRole,
};
use crate::span::{Diagnostic, Span};

type Steps = [Step<Stmt, Type>];

fn bad_setting(message: impl Into<String>, at: Span) -> Diagnostic {
    Diagnostic::error(codes::BAD_THREAT, message, at)
}

impl Parser<'_> {
    pub(super) fn threat_and_goals(
        &mut self,
        steps: &Steps,
    ) -> Result<(Option<Threat>, Vec<Goal<Stmt>>), Diagnostic> {
        let mut threat = None;
        let mut goals = Vec::new();
        loop {
            if (threat.is_some() || goals.is_empty()) && self.word("threat") {
                let block = self.threat(steps)?;
                if threat.is_some() {
                    return Err(Diagnostic::error(
                        codes::DUPLICATE_THREAT,
                        "a protocol has only one `threat` block",
                        block.extent,
                    ));
                }
                threat = Some(block);
            } else if self.word("goal") {
                goals.push(self.goal(steps)?);
            } else {
                return Ok((threat, goals));
            }
        }
    }

    fn threat(&mut self, steps: &Steps) -> Result<Threat, Diagnostic> {
        let start = self.previous();
        let mut threat = Threat {
            sessions: Vec::new(),
            network: None,
            corrupt: Vec::new(),
            leaks: Vec::new(),
            interleave: None,
            rom_programmable: None,
            extent: start,
        };
        self.expect(&TokenKind::LBrace, "`{`")?;
        while !self.eat(&TokenKind::RBrace) {
            self.setting(&mut threat, steps)?;
            self.expect(&TokenKind::Semicolon, "`;`")?;
        }
        threat.extent = start.merge(self.previous());
        Ok(threat)
    }

    fn setting(&mut self, threat: &mut Threat, steps: &Steps) -> Result<(), Diagnostic> {
        let start = self.span();
        if self.word("sessions") {
            loop {
                let role = self.named("a role name")?;
                if threat.sessions.iter().any(|(r, _)| r.text == role.text) {
                    let message = format!("a second session count for role `{}`", role.text);
                    return Err(bad_setting(message, role.span));
                }
                self.expect(&TokenKind::Assign, "`=`")?;
                threat.sessions.push((role, self.count()?));
                if !self.eat(&TokenKind::Comma) {
                    return Ok(());
                }
            }
        }
        if self.word("network") {
            let span = self.span();
            let passive = self.word("passive");
            if !passive && !self.word("active") {
                return Err(self.unknown_mode("the network is `active` or `passive`"));
            }
            let mode = Network { passive, span };
            return self.once(&mut threat.network, mode, "network", start);
        }
        if self.word("interleave") {
            return self.once(&mut threat.interleave, start, "interleave", start);
        }
        if self.word("rom") {
            if !self.word("programmable") {
                return Err(self.unknown_mode("the only `rom` setting is `programmable`"));
            }
            let extent = start.merge(self.previous());
            return self.once(&mut threat.rom_programmable, extent, "rom", start);
        }
        if self.word("corrupt") {
            loop {
                threat.corrupt.push(self.named("a role name")?);
                if !self.eat(&TokenKind::Comma) {
                    let at = self.span();
                    return self.refuse_timing(at, steps);
                }
            }
        }
        if self.word("leak") {
            let value = self.held_value()?;
            let extent = start.merge(self.previous());
            threat.leaks.push(Leak { value, extent });
            let at = self.span();
            return self.refuse_timing(at, steps);
        }
        let settings = "`sessions`, `network`, `corrupt`, `leak`, `interleave` or `rom`";
        if let TokenKind::Ident(word) = self.kind() {
            let error = bad_setting(format!("unknown threat setting `{word}`"), start);
            return Err(error.with_help(format!("expected {settings}")));
        }
        Err(self.syntax(settings))
    }

    fn once<T>(
        &self,
        setting: &mut Option<T>,
        value: T,
        word: &str,
        start: Span,
    ) -> Result<(), Diagnostic> {
        if setting.replace(value).is_some() {
            let message = format!("a second `{word}` setting");
            return Err(bad_setting(message, start.merge(self.previous())));
        }
        Ok(())
    }

    fn unknown_mode(&self, message: &str) -> Diagnostic {
        match self.kind() {
            TokenKind::Ident(_) => bad_setting(message, self.span()),
            _ => self.syntax("a mode"),
        }
    }

    fn count(&mut self) -> Result<u32, Diagnostic> {
        let token = &self.tokens[self.pos];
        let count = match &token.kind {
            TokenKind::Int { .. } if token.text.bytes().all(|b| b.is_ascii_digit()) => {
                (integer(token)?.0.to_u64())
                    .and_then(|count| u32::try_from(count).ok())
                    .filter(|count| (1..=MAX_SESSIONS).contains(count))
            }
            _ => None,
        };
        let Some(count) = count else {
            let message = format!("a session count is a decimal literal from 1 to {MAX_SESSIONS}");
            return Err(bad_setting(message, self.span()));
        };
        self.pos += 1;
        Ok(count)
    }

    fn goal(&mut self, steps: &Steps) -> Result<Goal<Stmt>, Diagnostic> {
        let start = self.previous();
        let claim = self.goal_claim(steps)?;
        self.expect(&TokenKind::Semicolon, "`;`")?;
        Ok(Goal {
            claim,
            extent: start.merge(self.previous()),
        })
    }

    fn goal_claim(&mut self, steps: &Steps) -> Result<Claim<Stmt>, Diagnostic> {
        if self.word("secrecy") {
            let value = self.held_value()?;
            self.refuse_suffix(steps)?;
            return Ok(Claim::Secrecy(value));
        }
        if self.word("agreement") {
            let verifier = self.named("a role name")?;
            self.expect_word("accepts")?;
            self.expect_word("with")?;
            let peer = self.named("a role name")?;
            self.expect_word("on")?;
            self.list()?;
            let mut values = vec![self.named("a value of both roles")?];
            while self.eat(&TokenKind::Comma) {
                values.push(self.named("a value of both roles")?);
            }
            self.expect(&TokenKind::RBrace, "`,` or `}`")?;
            return Ok(Claim::Agreement {
                verifier,
                peer,
                values,
                injective: !self.word("non_injective"),
            });
        }
        if self.word("soundness") {
            let verifier = self.named("a role name")?;
            self.expect_word("accepts")?;
            self.expect(&TokenKind::FatArrow, "`=>`")?;
            self.expect_word("knows")?;
            let value = self.held_value()?;
            return Ok(Claim::Soundness { verifier, value });
        }
        if self.word("zero_knowledge") {
            return Ok(Claim::ZeroKnowledge(self.held_value()?));
        }
        if self.word("never") {
            self.list()?;
            let cond = self.expr()?;
            self.expect(&TokenKind::RBrace, "`}`")?;
            let span = cond.span();
            return Ok(Claim::Never(Stmt::Assert { cond, span }));
        }
        let kinds = "`secrecy`, `agreement`, `soundness`, `zero_knowledge` or `never`";
        if let TokenKind::Ident(word) = self.kind() {
            let message = format!("unknown goal `{word}`");
            let error = Diagnostic::error(codes::UNKNOWN_GOAL, message, self.span());
            return Err(error.with_help(format!("expected {kinds}")));
        }
        Err(self.syntax(kinds))
    }

    fn list(&mut self) -> Result<(), Diagnostic> {
        self.expect(&TokenKind::LBrace, "`{`")?;
        self.mark_previous(TokenRole::List);
        Ok(())
    }

    fn named(&mut self, what: &str) -> Result<Name, Diagnostic> {
        let (text, span) = self.name(what)?;
        Ok(Name { text, span })
    }

    fn held_value(&mut self) -> Result<HeldValue, Diagnostic> {
        let role = self.named("a role name")?;
        self.expect(&TokenKind::Dot, "`.`")?;
        let value = self.named("a value of the role")?;
        Ok(HeldValue { role, value })
    }

    fn expect_word(&mut self, word: &str) -> Result<(), Diagnostic> {
        if self.word(word) {
            Ok(())
        } else {
            Err(self.syntax(&format!("`{word}`")))
        }
    }

    fn unfit(&self, expected: &str) -> Diagnostic {
        Diagnostic::error(
            codes::GOAL_SYNTAX,
            format!("expected {expected}"),
            self.span(),
        )
    }

    fn refuse_suffix(&mut self, steps: &Steps) -> Result<(), Diagnostic> {
        let start = self.span();
        let healing = self.word("healing");
        if !healing && !self.word("forward") {
            if self.at_word("after") {
                let error = self.unfit("`;`, `forward` or `healing`");
                return Err(
                    error.with_help("write `forward after step s` or `healing after step s`")
                );
            }
            return Ok(());
        }
        if self.at_word("after") {
            return self.refuse_timing(start, steps);
        }
        if healing {
            return Err(self.unfit("`after step` and the name of a step"));
        }
        (self.module.unsupported).push(unsupported("a `forward` goal", start));
        Ok(())
    }

    fn refuse_timing(&mut self, start: Span, steps: &Steps) -> Result<(), Diagnostic> {
        if !self.word("after") {
            return Ok(());
        }
        if !self.word("step") {
            return Err(self.unfit("`step`"));
        }
        let step = self.named("a step name")?;
        if steps.iter().all(|s| s.name != step.text) {
            self.module.misnamed.push(Diagnostic::error(
                codes::UNKNOWN_HOLDER,
                format!("unknown step `{}`", step.text),
                step.span,
            ));
        }
        let extent = start.merge(step.span);
        (self.module.unsupported).push(unsupported("a compromise after a step", extent));
        Ok(())
    }
}
