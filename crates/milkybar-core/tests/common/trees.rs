//! Saved syntax trees as text. The tests of other crates include this file with their own `ast`.
//! A tree has the fields of each type in their order, without their names. A list is in brackets,
//! an absent value is `-`, a present one starts with `+`, and a span is `start:end`.

#![allow(dead_code)]

use std::fmt::Display;
use std::str::FromStr;

use super::ast::*;
use super::span::Span;

/// A protocol of `tests/trees`, by the SHA-256 of its source.
pub struct Entry<'a> {
    pub name: &'a str,
    pub sha256: &'a str,
    /// The tree, or `refused` with the code of the first error.
    pub text: &'a str,
}

impl Entry<'_> {
    pub fn tree(&self) -> Option<Protocol> {
        let is_refused = self.text.starts_with("refused ");
        (!is_refused).then(|| {
            read(self.text).unwrap_or_else(|e| panic!("{} {}: {e}", self.name, self.sha256))
        })
    }
}

pub fn entries(saved: &str) -> Vec<Entry<'_>> {
    let sections = saved.strip_prefix("== ").expect("a first entry");
    let sections = sections.strip_suffix('\n').expect("a last line");
    (sections.split("\n== "))
        .map(|section| {
            let (head, text) = section.split_once('\n').expect("a tree");
            let (name, sha256) = head.rsplit_once(' ').expect("a digest");
            Entry { name, sha256, text }
        })
        .collect()
}

pub fn write(protocol: &Protocol) -> String {
    let mut out = String::new();
    protocol.write(&mut out);
    out
}

pub fn read(text: &str) -> Result<Protocol, String> {
    let mut from = Reader { rest: text };
    let protocol = Protocol::read(&mut from)?;
    if from.rest.is_empty() {
        Ok(protocol)
    } else {
        Err(format!("expected the end, found {}", from.shown()))
    }
}

struct Reader<'a> {
    rest: &'a str,
}

impl<'a> Reader<'a> {
    fn shown(&self) -> String {
        format!("{:?}", self.rest.chars().take(20).collect::<String>())
    }

    fn takes(&mut self, start: char) -> bool {
        let rest = self.rest.trim_start_matches([' ', '\n']);
        let found = rest.strip_prefix(start);
        self.rest = found.unwrap_or(rest);
        found.is_some()
    }

    fn expect(&mut self, start: char) -> Result<(), String> {
        if self.takes(start) {
            Ok(())
        } else {
            Err(format!("expected `{start}`, found {}", self.shown()))
        }
    }

    fn word(&mut self) -> &'a str {
        let rest = self.rest.trim_start_matches([' ', '\n']);
        let end = rest.find([' ', '\n', ']']).unwrap_or(rest.len());
        let (word, rest) = rest.split_at(end);
        self.rest = rest;
        word
    }
}

fn parsed<T: FromStr>(word: &str) -> Result<T, String> {
    word.parse().map_err(|_| format!("unexpected `{word}`"))
}

fn gap(out: &mut String) {
    if !out.is_empty() && !out.ends_with(['[', '+', '\n']) {
        out.push(' ');
    }
}

fn put(out: &mut String, word: impl Display) {
    gap(out);
    out.push_str(&word.to_string());
}

trait Saved: Sized {
    fn write(&self, out: &mut String);
    fn read(from: &mut Reader<'_>) -> Result<Self, String>;
}

macro_rules! words {
    ($($name:ident)+) => {$(
        impl Saved for $name {
            fn write(&self, out: &mut String) {
                put(out, self);
            }

            fn read(from: &mut Reader<'_>) -> Result<Self, String> {
                parsed(from.word())
            }
        }
    )+};
}

macro_rules! structs {
    ($($name:ident { $($field:ident),+ })+) => {$(
        impl Saved for $name {
            fn write(&self, out: &mut String) {
                let Self { $($field),+ } = self;
                $($field.write(out);)+
            }

            fn read(from: &mut Reader<'_>) -> Result<Self, String> {
                Ok(Self { $($field: Saved::read(from)?),+ })
            }
        }
    )+};
}

macro_rules! enums {
    ($($name:ident { $($variant:ident $(($inner:ident))? $({ $($field:ident),+ })?),+ $(,)? })+) => {
        /// The first word of each kind of node.
        pub const TAGS: &[&str] = &[$($(stringify!($variant)),+),+];

        $(impl Saved for $name {
            fn write(&self, out: &mut String) {
                match self {
                    $(Self::$variant $(($inner))? $({ $($field),+ })? => {
                        put(out, stringify!($variant));
                        $($inner.write(out);)?
                        $($($field.write(out);)+)?
                    })+
                }
            }

            fn read(from: &mut Reader<'_>) -> Result<Self, String> {
                match from.word() {
                    $(stringify!($variant) => Ok(Self::$variant
                        $(({ let $inner = Saved::read(from)?; $inner }))?
                        $({ $($field: Saved::read(from)?),+ })?
                    ),)+
                    other => Err(format!("`{other}` is no {}", stringify!($name))),
                }
            }
        })+
    };
}

words! { bool u8 u32 u64 }

structs! {
    Ident { name, span }
    PrimDecl { kind, name, scheme, span }
    HashDecl { name, scheme, span }
    PskDecl { name, ty, roles, span }
    GroupDecl { generator, curve, clauses, span }
    GroupClauses { encoding, hash }
    GroupSpecDecl { curve, clauses, span }
    RoleDecl { name, items, span }
    KnowsStmt { owner, var, span }
    BindingStmt { kind, state, name, ty, value, span }
    StepDecl { name, items, span }
    RoleBlock { role, stmts, span }
    SetStmt { name, value, span }
    SendStmt { is_reveal, from, to, vars, span }
    VerifyDecl { role, asserts, span }
    AssertStmt { expr, span }
    Expr { kind, span }
    ThreatDecl {
        sessions, network, passive, corrupt, corrupt_after, leaks, interleave, rom_programmable, span
    }
    TimedCorrupt { role, after_step, span }
    LeakDecl { owner, var, after_step, span }
    TimedGoal { healing, step }
    GoalDecl { kind, span }
}

enums! {
    PrimKind { Mac, Kdf, Aead, Sig, Kem }
    RoleItem { Knows(knows), Binding(binding) }
    BindingKind { Secret, Public, Nonce, Let }
    StepItem { RoleBlock(block), Send(send) }
    LocalStmt { Binding(binding), Assert(assert), Set(set) }
    ExprKind {
        Ident(name),
        Qualified { role, var },
        Int(value),
        String(value),
        Bytes(value),
        Bool(value),
        Slice { expr, start, end },
        Unary { op, expr },
        Binary { op, left, right },
        Call { callee, args },
    }
    UnaryOp { Neg }
    BinaryOp { Add, Sub, Mul, Concat, Eq, Neq, Lt, Le, Gt, Ge }
    GoalKind {
        Secrecy { owner, var, forward, timed },
        Agreement { verifier, peer, vars, injective },
        Soundness { verifier, owner, var },
        ZeroKnowledge { owner, var },
        Never { expr },
    }
}

/// Each field is on its own line. A saved tree is expanded, so it has no helpers left.
impl Saved for Protocol {
    fn write(&self, out: &mut String) {
        let Self {
            name,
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
        } = self;
        assert!(fns.is_empty(), "a saved tree is expanded");
        name.write(out);
        macro_rules! lines {
            ($($field:ident)+) => {$(
                out.push('\n');
                $field.write(out);
            )+};
        }
        lines!(groups group_spec prims psks hashes roles steps verifies threat goals span);
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, String> {
        Ok(Self {
            name: Saved::read(from)?,
            groups: Saved::read(from)?,
            group_spec: Saved::read(from)?,
            prims: Saved::read(from)?,
            psks: Saved::read(from)?,
            hashes: Saved::read(from)?,
            fns: Vec::new(),
            roles: Saved::read(from)?,
            steps: Saved::read(from)?,
            verifies: Saved::read(from)?,
            threat: Saved::read(from)?,
            goals: Saved::read(from)?,
            span: Saved::read(from)?,
        })
    }
}

impl Saved for Span {
    fn write(&self, out: &mut String) {
        let Self { start, end } = self;
        put(out, format_args!("{start}:{end}"));
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, String> {
        let word = from.word();
        let (start, end) = (word.split_once(':')).ok_or_else(|| format!("`{word}` is no span"))?;
        Ok(Self {
            start: parsed(start)?,
            end: parsed(end)?,
        })
    }
}

impl Saved for String {
    fn write(&self, out: &mut String) {
        gap(out);
        out.push('"');
        for c in self.chars() {
            match c {
                '\n' => out.push_str("\\n"),
                '"' | '\\' => out.extend(['\\', c]),
                _ => out.push(c),
            }
        }
        out.push('"');
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, String> {
        from.expect('"')?;
        let mut text = Self::new();
        let mut chars = from.rest.char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '"' => {
                    from.rest = &from.rest[at + 1..];
                    return Ok(text);
                }
                '\\' => match chars.next() {
                    Some((_, 'n')) => text.push('\n'),
                    Some((_, c @ ('"' | '\\'))) => text.push(c),
                    _ => return Err("a string with an unknown escape".into()),
                },
                _ => text.push(c),
            }
        }
        Err("a string without an end".into())
    }
}

impl<T: Saved> Saved for Box<T> {
    fn write(&self, out: &mut String) {
        (**self).write(out);
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, String> {
        T::read(from).map(Self::new)
    }
}

impl<T: Saved> Saved for Option<T> {
    fn write(&self, out: &mut String) {
        gap(out);
        if let Some(value) = self {
            out.push('+');
            value.write(out);
        } else {
            out.push('-');
        }
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, String> {
        if from.takes('-') {
            return Ok(None);
        }
        from.expect('+')?;
        T::read(from).map(Some)
    }
}

impl<T: Saved> Saved for Vec<T> {
    fn write(&self, out: &mut String) {
        gap(out);
        out.push('[');
        for item in self {
            item.write(out);
        }
        out.push(']');
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, String> {
        from.expect('[')?;
        let mut items = Self::new();
        while !from.takes(']') {
            items.push(T::read(from)?);
        }
        Ok(items)
    }
}

impl<A: Saved, B: Saved> Saved for (A, B) {
    fn write(&self, out: &mut String) {
        self.0.write(out);
        self.1.write(out);
    }

    fn read(from: &mut Reader<'_>) -> Result<Self, String> {
        Ok((A::read(from)?, B::read(from)?))
    }
}
