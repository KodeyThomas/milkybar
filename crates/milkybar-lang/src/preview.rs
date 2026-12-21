use std::collections::{HashMap, HashSet};

use milkybar_source::scan::{Token, TokenKind, scan};

use crate::codes;
use crate::module::canonical;
use crate::span::{Diagnostic, SourceMap, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FunctionId(pub usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub id: FunctionId,
    pub module: String,
    pub name: String,
    pub public: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    Function(String),
    Test(String),
    Protocol(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallEdge {
    pub caller: Caller,
    pub target: FunctionId,
    pub span: Span,
}

#[derive(Debug)]
pub struct Resolved {
    pub sources: SourceMap,
    pub functions: Vec<Function>,
    pub calls: Vec<CallEdge>,
    pub root_tests: Vec<String>,
    pub root_protocol: Option<String>,
}

struct Import {
    path: String,
    alias: String,
    span: Span,
}

struct RawCall {
    caller: Caller,
    name: String,
    span: Span,
}

struct Parsed {
    imports: Vec<Import>,
    functions: Vec<(String, bool, Span)>,
    calls: Vec<RawCall>,
    tests: Vec<String>,
    protocol: Option<String>,
}

struct Module {
    aliases: HashMap<String, usize>,
    functions: HashMap<String, FunctionId>,
    calls: Vec<RawCall>,
    tests: Vec<String>,
    protocol: Option<String>,
}

struct Loader<R> {
    resolve: R,
    sources: SourceMap,
    modules: Vec<Module>,
    functions: Vec<Function>,
    done: HashMap<String, usize>,
    stack: Vec<String>,
    errors: Vec<Diagnostic>,
}

pub fn resolve(
    root: &str,
    source: impl FnMut(&str) -> Option<String>,
) -> Result<Resolved, Vec<Diagnostic>> {
    let mut loader = Loader {
        resolve: source,
        sources: SourceMap::default(),
        modules: Vec::new(),
        functions: Vec::new(),
        done: HashMap::new(),
        stack: Vec::new(),
        errors: Vec::new(),
    };
    let root_id = loader.load(root.to_string(), Span::new(0, 0));
    let mut calls = Vec::new();
    for (module_id, module) in loader.modules.iter().enumerate() {
        for call in &module.calls {
            if module_id != root_id.unwrap_or(usize::MAX)
                && matches!(call.caller, Caller::Test(_) | Caller::Protocol(_))
            {
                continue;
            }
            let target = if let Some((alias, name)) = call.name.split_once("::") {
                module
                    .aliases
                    .get(alias)
                    .and_then(|id| loader.modules[*id].functions.get(name).copied())
                    .and_then(|id| {
                        if loader.functions[id.0].public {
                            Some(id)
                        } else {
                            loader.errors.push(Diagnostic::error(
                                codes::PRIVATE_ITEM,
                                format!("`{name}` is private"),
                                call.span,
                            ));
                            None
                        }
                    })
            } else {
                module.functions.get(&call.name).copied()
            };
            if let Some(target) = target {
                calls.push(CallEdge {
                    caller: call.caller.clone(),
                    target,
                    span: call.span,
                });
            } else if !loader.errors.iter().any(|e| e.span == call.span) {
                loader.errors.push(Diagnostic::error(
                    codes::UNKNOWN_NAME,
                    format!("unresolved function `{}`", call.name),
                    call.span,
                ));
            }
        }
    }
    if !loader.errors.is_empty() {
        return Err(loader.errors);
    }
    let root = &loader.modules[root_id.expect("root was loaded")];
    Ok(Resolved {
        sources: loader.sources,
        functions: loader.functions,
        calls,
        root_tests: root.tests.clone(),
        root_protocol: root.protocol.clone(),
    })
}

impl<R: FnMut(&str) -> Option<String>> Loader<R> {
    fn load(&mut self, path: String, at: Span) -> Option<usize> {
        if let Some(&id) = self.done.get(&path) {
            return Some(id);
        }
        if self.stack.contains(&path) {
            self.errors.push(Diagnostic::error(
                codes::IMPORT_CYCLE,
                format!("import cycle through `{path}`"),
                at,
            ));
            return None;
        }
        let Some(text) = (self.resolve)(&path) else {
            self.errors.push(Diagnostic::error(
                codes::IMPORT_NOT_FOUND,
                format!("import not found: `{path}`"),
                at,
            ));
            return None;
        };
        let base = self.sources.add(&path, &text);
        let parsed = match parse(&text, base) {
            Ok(parsed) => parsed,
            Err(errors) => {
                self.errors.extend(errors);
                return None;
            }
        };
        self.stack.push(path.clone());
        let mut aliases = HashMap::new();
        for import in &parsed.imports {
            match canonical(&path, &import.path) {
                Ok(target) => {
                    if let Some(id) = self.load(target, import.span) {
                        aliases.insert(import.alias.clone(), id);
                    }
                }
                Err(reason) => {
                    self.errors
                        .push(Diagnostic::error(codes::IMPORT_PATH, reason, import.span))
                }
            }
        }
        self.stack.pop();
        let mut functions = HashMap::new();
        for (name, public, span) in parsed.functions {
            let id = FunctionId(self.functions.len());
            functions.insert(name.clone(), id);
            self.functions.push(Function {
                id,
                module: path.clone(),
                name,
                public,
                span,
            });
        }
        let id = self.modules.len();
        self.modules.push(Module {
            aliases,
            functions,
            calls: parsed.calls,
            tests: parsed.tests,
            protocol: parsed.protocol,
        });
        self.done.insert(path, id);
        Some(id)
    }
}

fn parse(source: &str, base: usize) -> Result<Parsed, Vec<Diagnostic>> {
    let tokens = scan(source).map_err(|errors| {
        errors
            .into_iter()
            .map(|e| {
                Diagnostic::error(
                    e.code,
                    e.message,
                    Span::new(e.span.start + base, e.span.end + base),
                )
            })
            .collect::<Vec<_>>()
    })?;
    let mut parsed = Parsed {
        imports: Vec::new(),
        functions: Vec::new(),
        calls: Vec::new(),
        tests: Vec::new(),
        protocol: None,
    };
    let mut names = HashSet::new();
    let mut pos = 0;
    let mut errors = Vec::new();
    while !matches!(tokens[pos].kind, TokenKind::Eof) {
        let public = ident(&tokens[pos], "pub");
        if public {
            pos += 1;
        }
        let start = pos;
        if ident(&tokens[pos], "import")
            && !public
            && let (
                Some(Token {
                    kind: TokenKind::Str(path),
                    ..
                }),
                Some(alias_token),
            ) = (tokens.get(pos + 1), tokens.get(pos + 3))
            && tokens.get(pos + 2).is_some_and(|t| ident(t, "as"))
            && let TokenKind::Ident(alias) = &alias_token.kind
            && tokens
                .get(pos + 4)
                .is_some_and(|t| matches!(t.kind, TokenKind::Semicolon))
        {
            if !names.insert(alias.clone()) {
                errors.push(Diagnostic::error(
                    codes::IMPORT_ALIAS,
                    format!("`{alias}` is already defined"),
                    span(alias_token, base),
                ));
            }
            parsed.imports.push(Import {
                path: path.clone(),
                alias: alias.clone(),
                span: span(&tokens[pos], base),
            });
            pos += 5;
            continue;
        }
        if ident(&tokens[pos], "fn")
            && let Some(Token {
                kind: TokenKind::Ident(name),
                ..
            }) = tokens.get(pos + 1)
        {
            if !names.insert(name.clone()) {
                errors.push(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("duplicate item `{name}`"),
                    span(&tokens[pos + 1], base),
                ));
            }
            if let Some((open, close)) = body(&tokens, pos + 2) {
                parsed
                    .functions
                    .push((name.clone(), public, span(&tokens[pos + 1], base)));
                calls(
                    &tokens,
                    open + 1,
                    close,
                    base,
                    Caller::Function(name.clone()),
                    &mut parsed.calls,
                );
                pos = close + 1;
                continue;
            }
        } else if ident(&tokens[pos], "test")
            && !public
            && let Some(Token {
                kind: TokenKind::Str(name),
                ..
            }) = tokens.get(pos + 1)
            && tokens
                .get(pos + 2)
                .is_some_and(|t| matches!(t.kind, TokenKind::LBrace))
            && let Some(close) = close_brace(&tokens, pos + 2)
        {
            parsed.tests.push(name.clone());
            calls(
                &tokens,
                pos + 3,
                close,
                base,
                Caller::Test(name.clone()),
                &mut parsed.calls,
            );
            pos = close + 1;
            continue;
        } else if ident(&tokens[pos], "protocol")
            && !public
            && let Some(Token {
                kind: TokenKind::Ident(name),
                ..
            }) = tokens.get(pos + 1)
            && tokens
                .get(pos + 2)
                .is_some_and(|t| matches!(t.kind, TokenKind::LBrace))
            && let Some(close) = close_brace(&tokens, pos + 2)
        {
            if parsed.protocol.replace(name.clone()).is_some() {
                errors.push(Diagnostic::error(
                    codes::DUPLICATE,
                    "only one protocol is allowed per module",
                    span(&tokens[pos + 1], base),
                ));
            }
            if !names.insert(name.clone()) {
                errors.push(Diagnostic::error(
                    codes::DUPLICATE,
                    format!("duplicate item `{name}`"),
                    span(&tokens[pos + 1], base),
                ));
            }
            calls(
                &tokens,
                pos + 3,
                close,
                base,
                Caller::Protocol(name.clone()),
                &mut parsed.calls,
            );
            pos = close + 1;
            continue;
        }
        errors.push(Diagnostic::error(
            codes::SYNTAX,
            "expected a mixed module item",
            span(&tokens[start], base),
        ));
        break;
    }
    if errors.is_empty() {
        Ok(parsed)
    } else {
        Err(errors)
    }
}

fn ident(token: &Token<'_>, expected: &str) -> bool {
    matches!(&token.kind, TokenKind::Ident(value) if value == expected)
}

fn span(token: &Token<'_>, base: usize) -> Span {
    Span::new(token.span.start + base, token.span.end + base)
}

fn body(tokens: &[Token<'_>], start: usize) -> Option<(usize, usize)> {
    let mut parens: usize = 0;
    for (pos, token) in tokens.iter().enumerate().skip(start) {
        match token.kind {
            TokenKind::LParen => parens += 1,
            TokenKind::RParen => parens = parens.checked_sub(1)?,
            TokenKind::LBrace if parens == 0 => {
                return close_brace(tokens, pos).map(|end| (pos, end));
            }
            TokenKind::Eof => break,
            _ => {}
        }
    }
    None
}

fn close_brace(tokens: &[Token<'_>], open: usize) -> Option<usize> {
    let mut depth = 0;
    for (pos, token) in tokens.iter().enumerate().skip(open) {
        match token.kind {
            TokenKind::LBrace => depth += 1,
            TokenKind::RBrace => {
                depth -= 1;
                if depth == 0 {
                    return Some(pos);
                }
            }
            TokenKind::Eof => break,
            _ => {}
        }
    }
    None
}

fn calls(
    tokens: &[Token<'_>],
    start: usize,
    end: usize,
    base: usize,
    caller: Caller,
    out: &mut Vec<RawCall>,
) {
    let mut pos = start;
    while pos < end {
        let TokenKind::Ident(name) = &tokens[pos].kind else {
            pos += 1;
            continue;
        };
        if name == "assert" {
            pos += 1;
            continue;
        }
        let (target, next) = if tokens
            .get(pos + 1)
            .is_some_and(|t| matches!(t.kind, TokenKind::ColonColon))
        {
            if let Some(Token {
                kind: TokenKind::Ident(member),
                ..
            }) = tokens.get(pos + 2)
            {
                (format!("{name}::{member}"), pos + 3)
            } else {
                pos += 1;
                continue;
            }
        } else {
            (name.clone(), pos + 1)
        };
        if tokens
            .get(next)
            .is_some_and(|t| matches!(t.kind, TokenKind::LParen))
        {
            out.push(RawCall {
                caller: caller.clone(),
                name: target,
                span: span(&tokens[pos], base),
            });
        }
        pos = next;
    }
}
