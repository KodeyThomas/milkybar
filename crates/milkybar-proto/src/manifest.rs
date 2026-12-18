//! The protocol manifest: everything a host needs to run the lowered roles without the source.

use std::fmt::{self, Write};

use milkybar_core::span::Span;
use milkybar_vm::Profile;

use crate::artifact::Artifacts;
use crate::{AssertKind, Channel, Entry, EntryKind, Generated, Ty};

pub const FORMAT: &str = "milkybar-proto-manifest-1";

/// Where `milkybar compile` writes an entry's artifact, relative to the output directory.
pub fn artifact_path(role: Option<&str>, symbol: &str) -> String {
    match role {
        Some(role) => format!("{role}/{symbol}.mbvm"),
        None => format!("{symbol}.mbvm"),
    }
}

enum J {
    Num(usize),
    Str(String),
    Bool(bool),
    Null,
    Arr(Vec<J>),
    Obj(Vec<(&'static str, J)>),
}

impl From<usize> for J {
    fn from(n: usize) -> J {
        J::Num(n)
    }
}

impl From<&str> for J {
    fn from(s: &str) -> J {
        J::Str(s.to_string())
    }
}

impl<T: Into<J>> From<Option<T>> for J {
    fn from(v: Option<T>) -> J {
        v.map_or(J::Null, Into::into)
    }
}

impl J {
    fn leaf(&self) -> bool {
        match self {
            J::Arr(items) => items.iter().all(|i| matches!(i, J::Num(_) | J::Str(_))),
            J::Obj(fields) => fields
                .iter()
                .all(|(_, v)| !matches!(v, J::Arr(_) | J::Obj(_))),
            _ => true,
        }
    }

    /// Pretty JSON; an object or array of scalars stays on one line.
    fn write(&self, out: &mut String, indent: usize) -> fmt::Result {
        let (inline, nl) = (self.leaf(), |i: usize| format!("\n{}", "  ".repeat(i)));
        let (open, sep, close) = match (inline, self) {
            (true, J::Arr(_)) => (String::new(), ", ".to_string(), String::new()),
            (true, _) => (" ".into(), ", ".into(), " ".into()),
            (false, _) => (nl(indent + 1), format!(",{}", nl(indent + 1)), nl(indent)),
        };
        match self {
            J::Num(n) => write!(out, "{n}"),
            J::Str(s) => {
                out.push('"');
                for c in s.chars() {
                    match c {
                        '"' | '\\' => write!(out, "\\{c}")?,
                        c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32)?,
                        c => out.push(c),
                    }
                }
                write!(out, "\"")
            }
            J::Bool(b) => write!(out, "{b}"),
            J::Null => write!(out, "null"),
            J::Arr(items) if items.is_empty() => write!(out, "[]"),
            J::Arr(items) => {
                write!(out, "[{open}")?;
                for (i, item) in items.iter().enumerate() {
                    out.push_str(if i == 0 { "" } else { &sep });
                    item.write(out, indent + 1)?;
                }
                write!(out, "{close}]")
            }
            J::Obj(fields) => {
                write!(out, "{{{open}")?;
                for (i, (k, v)) in fields.iter().enumerate() {
                    write!(out, "{}\"{k}\": ", if i == 0 { "" } else { &sep })?;
                    v.write(out, indent + 1)?;
                }
                write!(out, "{close}}}")
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The JSON manifest of a lowered protocol. `source` is the protocol text, for line numbers.
pub fn to_json(g: &Generated, a: &Artifacts, profile: &Profile, source: &str) -> String {
    let line = |span: Span| span.line_col(source).0;
    let ty = |t: Ty| J::from(t.name());
    let slot = |s: &crate::Slot| {
        let m = &g.messages[s.message];
        J::Obj(vec![
            ("message", s.message.into()),
            ("var", m.var.as_str().into()),
            ("type", ty(m.ty)),
            ("offset", s.offset.into()),
            ("len", m.ty.wire_len().into()),
        ])
    };
    let lowered = |role: Option<&str>, symbol: &str| {
        let l = a.get(symbol).expect("every entry is lowered");
        let rejections = l.rejection_tags.iter().filter_map(|t| {
            let site = g.assert_at(t.span.line_col(&a.source).0)?;
            let (kind, message) = match site.kind {
                AssertKind::Protocol => ("assert", None),
                AssertKind::Decode(m) => ("decode", Some(m)),
            };
            Some(J::Obj(vec![
                ("tag", J::Num(t.tag as usize)),
                ("kind", kind.into()),
                ("line", line(site.span).into()),
                ("message", message.into()),
            ]))
        });
        vec![
            ("artifact", J::Str(artifact_path(role, symbol))),
            ("artifact_sha256", J::Str(hex(&l.artifact.artifact_hash()))),
            ("rejections", J::Arr(rejections.collect())),
        ]
    };
    let entry = |role: &str, e: &Entry| {
        let (kind, step, index) = match &e.kind {
            EntryKind::Setup(n) => ("setup", None, *n),
            EntryKind::Step { step, index } => ("step", Some(step.as_str()), *index),
            EntryKind::Verify => ("verify", None, 0),
        };
        let mut fields = vec![
            ("symbol", e.symbol.as_str().into()),
            ("kind", kind.into()),
            ("step", step.into()),
            ("index", index.into()),
            ("takes_state", J::Bool(e.takes_state)),
            ("inbox_len", e.inbox_len.into()),
            ("inbox", J::Arr(e.inbox.iter().map(slot).collect())),
            ("outbox_len", e.outbox_len.into()),
            ("outbox", J::Arr(e.outbox.iter().map(slot).collect())),
            ("rand_len", (64 * e.draws.len()).into()),
            ("draws", J::Arr(e.draws.iter().map(|&d| d.into()).collect())),
        ];
        fields.extend(lowered(Some(role), &e.symbol));
        J::Obj(fields)
    };
    let roles = g.roles.iter().map(|r| {
        let state = r.state.iter().map(|v| {
            J::Obj(vec![
                ("var", v.name.as_str().into()),
                ("type", ty(v.ty)),
                ("offset", v.offset.into()),
                ("len", v.ty.state_len().into()),
            ])
        });
        J::Obj(vec![
            ("name", r.name.as_str().into()),
            ("state_len", r.state_len.into()),
            ("state", J::Arr(state.collect())),
            (
                "entries",
                J::Arr(r.entries.iter().map(|e| entry(&r.name, e)).collect()),
            ),
        ])
    });
    let messages = g.messages.iter().map(|m| {
        let (channel, step, reveal, wire) = match &m.channel {
            Channel::Wire { step, reveal, wire } => {
                ("wire", Some(step.as_str()), *reveal, Some(*wire))
            }
            Channel::Known => ("knows", None, false, None),
        };
        J::Obj(vec![
            ("from", m.from.as_str().into()),
            ("to", m.to.as_str().into()),
            ("var", m.var.as_str().into()),
            ("type", ty(m.ty)),
            ("len", m.ty.wire_len().into()),
            ("channel", channel.into()),
            ("step", step.into()),
            ("reveal", J::Bool(reveal)),
            ("wire", wire.into()),
        ])
    });
    let draws = g.draws.iter().map(|d| {
        J::Obj(vec![
            ("role", d.role.as_str().into()),
            ("var", d.var.as_str().into()),
            ("step", d.step.as_deref().into()),
            ("type", ty(d.ty)),
        ])
    });
    let schedule = g
        .schedule
        .iter()
        .map(|c| J::from(g.roles[c.role].entries[c.entry].symbol.as_str()));
    let global = g.global_verify.as_ref().map(|v| {
        let roles = v.roles.iter().map(|&r| J::from(g.roles[r].name.as_str()));
        let mut fields = vec![
            ("symbol", v.symbol.as_str().into()),
            ("roles", J::Arr(roles.collect())),
        ];
        fields.extend(lowered(None, &v.symbol));
        J::Obj(fields)
    });
    let json = J::Obj(vec![
        ("format", FORMAT.into()),
        ("protocol", g.protocol.as_str().into()),
        ("isa", "vm-isa-1".into()),
        ("gas_schedule", "mb-vm-gas-v1".into()),
        ("profile", profile.name.as_str().into()),
        ("bytes_capacity_words", (g.bytes_capacity as usize).into()),
        ("roles", J::Arr(roles.collect())),
        ("messages", J::Arr(messages.collect())),
        ("draws", J::Arr(draws.collect())),
        ("schedule", J::Arr(schedule.collect())),
        ("global_verify", global.into()),
    ]);
    let mut out = String::new();
    json.write(&mut out, 0).expect("writing to a String");
    out + "\n"
}
