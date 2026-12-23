mod comments;
mod expr;

use std::collections::HashSet;
use std::fmt;

use milkybar_core::ast::{
    AssertStmt, BindingKind, BindingStmt, Expr, FnDecl, FnLetStmt, FnParam, GoalDecl, GoalKind,
    GroupClauses, GroupDecl, GroupSpecDecl, HashDecl, Ident, KnowsStmt, LeakDecl, LocalStmt,
    PrimDecl, Protocol, PskDecl, RoleBlock, RoleDecl, RoleItem, SendStmt, SetStmt, StepDecl,
    StepItem, ThreatDecl, TimedCorrupt, TimedGoal, VerifyDecl,
};
use milkybar_core::span::{Diagnostic, Span};
use milkybar_core::token::TokenKind;
use milkybar_core::{lexer, parser};

use comments::Comments;
pub use expr::expression;

const RESERVED: [&str; 11] = [
    "import", "as", "pub", "fn", "bool", "return", "test", "let", "assert", "true", "false",
];

const NEW_TYPES: [&str; 13] = [
    "bytes", "u8", "u16", "u32", "u64", "u128", "u256", "i8", "i16", "i32", "i64", "i128", "i256",
];

const GROUP_NAMES: [&str; 5] = ["Scalar", "Point", "hash", "hash_scalar", "inv"];

const LINE_WIDTH: usize = 88;

/// Starts the name of a binding that the expansion of a helper adds, which no source can hold.
const EXPANDED: char = '$';

/// A legacy construct that has no unified form with the same meaning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unconvertible {
    pub construct: String,
    pub span: Span,
}

impl fmt::Display for Unconvertible {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} has no unified form", self.construct)
    }
}

#[derive(Debug)]
pub enum Error {
    Source(Vec<Diagnostic>),
    Unconvertible(Unconvertible),
}

type Res<T> = Result<T, Unconvertible>;
type Lines = Vec<String>;

fn refuse<T>(construct: impl Into<String>, span: Span) -> Res<T> {
    Err(Unconvertible {
        construct: construct.into(),
        span,
    })
}

fn word(text: &str, span: Span) -> Res<&str> {
    if RESERVED.contains(&text) {
        return refuse(format!("the name `{text}`, which is reserved,"), span);
    }
    Ok(text)
}

fn name(ident: &Ident) -> Res<&str> {
    word(&ident.name, ident.span)
}

fn names(idents: &[Ident]) -> Res<String> {
    let names: Vec<&str> = idents.iter().map(name).collect::<Res<_>>()?;
    Ok(names.join(", "))
}

fn ty(text: &str, span: Span) -> Res<String> {
    Ok(match text {
        "Bool" => "bool".into(),
        "Bytes" => "Bytes<32>".into(),
        _ if NEW_TYPES.contains(&text) => {
            return refuse(format!("the undeclared legacy type `{text}`"), span);
        }
        _ => word(text, span)?.into(),
    })
}

fn declared(ident: &Ident) -> Res<String> {
    ty(&ident.name, ident.span)
}

fn after(step: Option<&Ident>) -> Res<String> {
    match step {
        Some(step) => Ok(format!(" after step {}", name(step)?)),
        None => Ok(String::new()),
    }
}

/// Converts a legacy protocol file, with its comments.
pub fn convert(source: &str) -> Result<String, Error> {
    let tokens = lexer::lex(source).map_err(Error::Source)?;
    let protocol = parser::parse_raw(&tokens).map_err(|d| Error::Source(vec![d]))?;
    let printer = Printer {
        comments: Comments::of(source, &tokens),
    };
    printer.file(&protocol).map_err(Error::Unconvertible)
}

/// Prints a legacy protocol whose helpers have not been expanded.
pub fn print(protocol: &Protocol) -> Result<String, Unconvertible> {
    let printer = Printer {
        comments: Comments::default(),
    };
    printer.file(protocol)
}

fn separate(sections: Vec<Lines>) -> Lines {
    let mut lines = Vec::new();
    for section in sections.into_iter().filter(|s| !s.is_empty()) {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.extend(section);
    }
    lines
}

fn added_group(protocol: &Protocol, printed: &[&Lines]) -> Option<String> {
    let declares = !protocol.groups.is_empty() || protocol.group_spec.is_some();
    if declares || protocol.has_ws20_decls() {
        return None;
    }
    let text = printed.iter().map(|lines| lines.join("\n"));
    let used: HashSet<String> = text
        .flat_map(|text| {
            let text = text.replace(EXPANDED, "_");
            lexer::lex(&text).expect("the legacy lexer reads converted text")
        })
        .filter_map(|token| match token.kind {
            TokenKind::Ident(name) => Some(name),
            _ => None,
        })
        .collect();
    if !GROUP_NAMES.iter().any(|&name| used.contains(name)) {
        return None;
    }
    Some(if used.contains("G") || protocol.name.name == "G" {
        "group Ristretto255 encoding ristretto255 hash sha256;".into()
    } else {
        "group G = Ristretto255;".into()
    })
}

struct Printer {
    comments: Comments,
}

impl Printer {
    fn line(&mut self, span: Span, text: String) -> Lines {
        let mut lines = self.comments.take(span);
        lines.push(text);
        lines
    }

    fn opening(&mut self, span: Span) -> Lines {
        let start = span.start;
        self.comments.take(Span::new(start, start + 1))
    }

    fn braces(&mut self, mut lines: Lines, head: &str, span: Span, mut body: Lines) -> Lines {
        body.extend(self.comments.take(span));
        match body.as_slice() {
            [] => lines.push(format!("{head} {{}}")),
            [only] if only.ends_with(';') && head.len() + only.len() < LINE_WIDTH => {
                lines.push(format!("{head} {{ {only} }}"));
            }
            _ => {
                lines.push(format!("{head} {{"));
                lines.extend(body.into_iter().map(|line| match line.as_str() {
                    "" => line,
                    _ => format!("    {line}"),
                }));
                lines.push("}".into());
            }
        }
        lines
    }

    fn file(mut self, protocol: &Protocol) -> Res<String> {
        let Protocol {
            name: title,
            groups,
            group_spec,
            prims,
            psks,
            hashes,
            fns,
            roles,
            steps,
            verifies,
            threat,
            goals,
            span,
        } = protocol;
        if let Some(clash) = fns.iter().find(|f| f.name.name == title.name) {
            return refuse("a helper named like its protocol", clash.name.span);
        }
        let header = self.opening(*span);
        let mut helpers = Vec::new();
        for f in fns {
            helpers.push(self.helper(f)?);
        }
        let mut head: Vec<(usize, Lines)> = Vec::new();
        for g in groups {
            head.push((g.span.start, self.group(g)?));
        }
        if let Some(spec) = group_spec {
            head.push((spec.span.start, self.group_spec(spec)?));
        }
        for h in hashes {
            head.push((h.span.start, self.hash(h)?));
        }
        for p in prims {
            head.push((p.span.start, self.prim(p)?));
        }
        for p in psks {
            head.push((p.span.start, self.psk(p)?));
        }
        head.sort_by_key(|(start, _)| *start);
        let mut head: Lines = head.into_iter().flat_map(|(_, lines)| lines).collect();

        let mut sections = Vec::new();
        for role in roles {
            sections.push(self.role(role)?);
        }
        for step in steps {
            sections.push(self.step(step)?);
        }
        for verify in verifies {
            sections.push(self.verify(verify)?);
        }
        if let Some(threat) = threat {
            sections.push(self.threat(threat)?);
        }
        let mut claims = Vec::new();
        for goal in goals {
            claims.extend(self.goal(goal)?);
        }
        sections.push(claims);

        let title = format!("protocol {}", name(title)?);
        let printed: Vec<&Lines> = helpers.iter().chain(&sections).collect();
        head.extend(added_group(protocol, &printed));
        sections.insert(0, head);
        let body = self.braces(Vec::new(), &title, *span, separate(sections));
        let mut file = Vec::new();
        if helpers.is_empty() {
            file.push(header.into_iter().chain(body).collect());
        } else {
            file.push(header);
            file.append(&mut helpers);
            file.push(body);
        }
        file.push(self.comments.rest());
        Ok(separate(file).join("\n") + "\n")
    }

    fn helper(&mut self, f: &FnDecl) -> Res<Lines> {
        let FnDecl {
            name: title,
            params,
            ret_ty,
            lets,
            body,
            span,
        } = f;
        let opening = self.opening(*span);
        let mut inputs = Vec::new();
        for FnParam { name: p, ty, .. } in params {
            inputs.push(format!("{}: {}", name(p)?, declared(ty)?));
        }
        let mut lines = Vec::new();
        for FnLetStmt {
            name: bound,
            ty,
            value,
            span,
        } in lets
        {
            let text = self.binding("let", bound, ty.as_ref(), value)?;
            lines.extend(self.line(*span, text));
        }
        let result = format!("return {};", expression(body)?);
        lines.extend(self.line(body.span, result));
        let head = format!(
            "fn {}({}) -> {}",
            name(title)?,
            inputs.join(", "),
            declared(ret_ty)?
        );
        Ok(self.braces(opening, &head, *span, lines))
    }

    fn group(&mut self, g: &GroupDecl) -> Res<Lines> {
        let GroupDecl {
            generator,
            curve,
            clauses,
            span,
        } = g;
        let clauses = match clauses {
            Some(clauses) => format!(" {}", Self::clauses(clauses)?),
            None => String::new(),
        };
        let text = format!("group {} = {}{clauses};", name(generator)?, name(curve)?);
        Ok(self.line(*span, text))
    }

    fn group_spec(&mut self, spec: &GroupSpecDecl) -> Res<Lines> {
        let GroupSpecDecl {
            curve,
            clauses,
            span,
        } = spec;
        let text = format!("group {} {};", name(curve)?, Self::clauses(clauses)?);
        Ok(self.line(*span, text))
    }

    fn clauses(clauses: &GroupClauses) -> Res<String> {
        let GroupClauses { encoding, hash } = clauses;
        Ok(format!("encoding {} hash {}", name(encoding)?, name(hash)?))
    }

    fn hash(&mut self, h: &HashDecl) -> Res<Lines> {
        let HashDecl {
            name: title,
            scheme,
            span,
        } = h;
        let text = format!("hash {} = {};", name(title)?, name(scheme)?);
        Ok(self.line(*span, text))
    }

    fn prim(&mut self, p: &PrimDecl) -> Res<Lines> {
        let PrimDecl {
            kind,
            name: title,
            scheme,
            span,
        } = p;
        let text = format!("{} {} = {};", kind.keyword(), name(title)?, name(scheme)?);
        Ok(self.line(*span, text))
    }

    fn psk(&mut self, p: &PskDecl) -> Res<Lines> {
        let PskDecl {
            name: title,
            ty,
            roles,
            span,
        } = p;
        let text = format!(
            "psk {}: {} shared {};",
            name(title)?,
            declared(ty)?,
            names(roles)?
        );
        Ok(self.line(*span, text))
    }

    fn role(&mut self, role: &RoleDecl) -> Res<Lines> {
        let RoleDecl {
            name: title,
            items,
            span,
        } = role;
        let opening = self.opening(*span);
        let mut lines = Vec::new();
        for item in items {
            lines.extend(match item {
                RoleItem::Knows(KnowsStmt { owner, var, span }) => {
                    let text = format!("knows {}.{};", name(owner)?, name(var)?);
                    self.line(*span, text)
                }
                RoleItem::Binding(b) => self.statement(b)?,
            });
        }
        let head = format!("role {}", name(title)?);
        Ok(self.braces(opening, &head, *span, lines))
    }

    fn statement(&mut self, b: &BindingStmt) -> Res<Lines> {
        let BindingStmt {
            kind,
            state,
            name,
            ty,
            value,
            span,
        } = b;
        let keyword = match kind {
            BindingKind::Secret => "secret",
            BindingKind::Public => "public",
            BindingKind::Nonce => "nonce",
            BindingKind::Let => "let",
        };
        let state = if *state { "state " } else { "" };
        let text = self.binding(&format!("{state}{keyword}"), name, ty.as_ref(), value)?;
        Ok(self.line(*span, text))
    }

    fn binding(
        &self,
        keyword: &str,
        bound: &Ident,
        ty: Option<&Ident>,
        value: &Expr,
    ) -> Res<String> {
        let annotation = match ty {
            Some(ty) => format!(": {}", declared(ty)?),
            None if expr::is_bare(value) => ": Scalar".into(),
            None => String::new(),
        };
        let (bound, value) = (name(bound)?, expression(value)?);
        Ok(format!("{keyword} {bound}{annotation} = {value};"))
    }

    fn step(&mut self, step: &StepDecl) -> Res<Lines> {
        let StepDecl {
            name: title,
            items,
            span,
        } = step;
        if items.is_empty() {
            return refuse("an empty step", *span);
        }
        let opening = self.opening(*span);
        let mut lines = Vec::new();
        for item in items {
            lines.extend(match item {
                StepItem::RoleBlock(block) => self.role_block(block)?,
                StepItem::Send(send) => self.send(send)?,
            });
        }
        let head = format!("step {}", name(title)?);
        Ok(self.braces(opening, &head, *span, lines))
    }

    fn role_block(&mut self, block: &RoleBlock) -> Res<Lines> {
        let RoleBlock { role, stmts, span } = block;
        if stmts.is_empty() {
            return refuse("an empty role block", *span);
        }
        let opening = self.opening(*span);
        let mut lines = Vec::new();
        for stmt in stmts {
            lines.extend(match stmt {
                LocalStmt::Binding(b) => self.statement(b)?,
                LocalStmt::Assert(a) => self.assertion(a)?,
                LocalStmt::Set(SetStmt {
                    name: field,
                    value,
                    span,
                }) => {
                    let text = format!("set {} = {};", name(field)?, expression(value)?);
                    self.line(*span, text)
                }
            });
        }
        Ok(self.braces(opening, name(role)?, *span, lines))
    }

    fn send(&mut self, send: &SendStmt) -> Res<Lines> {
        let SendStmt {
            is_reveal,
            from,
            to,
            vars,
            span,
        } = send;
        let reveal = if *is_reveal { "reveal " } else { "" };
        let route = format!("{reveal}{} -> {}", name(from)?, name(to)?);
        let mut lines = self.comments.take(*span);
        for var in vars {
            lines.push(format!("{route}: {};", name(var)?));
        }
        Ok(lines)
    }

    fn assertion(&mut self, a: &AssertStmt) -> Res<Lines> {
        let AssertStmt { expr, span } = a;
        let text = format!("assert {};", expression(expr)?);
        Ok(self.line(*span, text))
    }

    fn verify(&mut self, verify: &VerifyDecl) -> Res<Lines> {
        let VerifyDecl {
            role,
            asserts,
            span,
        } = verify;
        let opening = self.opening(*span);
        let mut lines = Vec::new();
        for a in asserts {
            lines.extend(self.assertion(a)?);
        }
        let head = match role {
            Some(role) => format!("verify {}", name(role)?),
            None => "verify".into(),
        };
        Ok(self.braces(opening, &head, *span, lines))
    }

    fn threat(&mut self, threat: &ThreatDecl) -> Res<Lines> {
        let ThreatDecl {
            sessions,
            network,
            passive,
            corrupt,
            corrupt_after,
            leaks,
            interleave,
            rom_programmable,
            span,
        } = threat;
        let mut lines = self.comments.take(*span);
        let mut settings = Vec::new();
        let mut counts = Vec::new();
        for (at, (role, count)) in sessions.iter().enumerate() {
            if sessions[..at].iter().any(|(r, _)| r.name == role.name) {
                return refuse("a second session count for one role", role.span);
            }
            counts.push(format!("{} = {count}", name(role)?));
        }
        if !counts.is_empty() {
            settings.push(format!("sessions {};", counts.join(", ")));
        }
        match (network, *passive) {
            (Some(mode), _) => settings.push(format!("network {};", name(mode)?)),
            (None, true) => settings.push("network passive;".into()),
            (None, false) => {}
        }
        if !corrupt.is_empty() {
            settings.push(format!("corrupt {};", names(corrupt)?));
        }
        for TimedCorrupt {
            role, after_step, ..
        } in corrupt_after
        {
            let timing = after(Some(after_step))?;
            settings.push(format!("corrupt {}{timing};", name(role)?));
        }
        for LeakDecl {
            owner,
            var,
            after_step,
            ..
        } in leaks
        {
            let timing = after(after_step.as_ref())?;
            settings.push(format!("leak {}.{}{timing};", name(owner)?, name(var)?));
        }
        if *interleave {
            settings.push("interleave;".into());
        }
        if *rom_programmable {
            settings.push("rom programmable;".into());
        }
        let block = self.braces(Vec::new(), "threat", *span, settings);
        lines.extend(block);
        Ok(lines)
    }

    fn goal(&mut self, goal: &GoalDecl) -> Res<Lines> {
        let GoalDecl { kind, span } = goal;
        let claim = match kind {
            GoalKind::Secrecy {
                owner,
                var,
                forward,
                timed,
            } => {
                let timing = match (forward, timed) {
                    (false, None) => String::new(),
                    (true, None) => " forward".into(),
                    (_, Some(TimedGoal { healing, step })) => {
                        let word = if *healing { "healing" } else { "forward" };
                        format!(" {word}{}", after(Some(step))?)
                    }
                };
                format!("secrecy {}.{}{timing}", name(owner)?, name(var)?)
            }
            GoalKind::Agreement {
                verifier,
                peer,
                vars,
                injective,
            } => {
                let suffix = if *injective { "" } else { " non_injective" };
                format!(
                    "agreement {} accepts with {} on {{ {} }}{suffix}",
                    name(verifier)?,
                    name(peer)?,
                    names(vars)?
                )
            }
            GoalKind::Soundness {
                verifier,
                owner,
                var,
            } => format!(
                "soundness {} accepts => knows {}.{}",
                name(verifier)?,
                name(owner)?,
                name(var)?
            ),
            GoalKind::ZeroKnowledge { owner, var } => {
                format!("zero_knowledge {}.{}", name(owner)?, name(var)?)
            }
            GoalKind::Never { expr } => format!("never {{ {} }}", expression(expr)?),
        };
        Ok(self.line(*span, format!("goal {claim};")))
    }
}
