//! What the generator of legacy protocols gave for the protocols inside these tests, kept so that it
//! outlives the generator. `tests/expected/provenance.txt` says where the files come from. No test
//! writes them.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fmt::{Debug, Write};
use std::path::Path;
use std::sync::Mutex;

use milkybar_proto::drive::{Abort, Session};
use milkybar_proto::{Call, Channel, Draw, GlobalVerify, Message, Role, Slot};

/// The sections of one file whose names start with one word. A section starts with `== NAME`.
pub struct Expected {
    group: String,
    unread: Mutex<BTreeMap<String, String>>,
}

impl Expected {
    pub fn read(file: &str, group: &str) -> Self {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../milkybar-proto/tests/expected")
            .join(format!("{file}.txt"));
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
        let sections = text.strip_prefix("== ").expect("a first section");
        let unread = (sections.split("\n== "))
            .filter_map(|section| {
                let (name, body) = section.split_once('\n').unwrap_or((section, ""));
                let name = name.strip_prefix(group)?.strip_prefix(' ')?;
                Some((name.to_string(), body.trim_end().to_string()))
            })
            .collect();
        Self {
            group: group.to_string(),
            unread: Mutex::new(unread),
        }
    }

    /// The section `name`, which the generator must still give.
    pub fn kept(&self, name: &str, generated: &str) -> String {
        let section = self.unread.lock().unwrap().remove(name);
        let kept = section.unwrap_or_else(|| panic!("no section `{} {name}`", self.group));
        self.compare(name, "the generator", generated, &kept);
        kept
    }

    /// Requires the section `name` of the generator and of the unified frontend.
    pub fn same(&self, name: &str, generated: &str, unified: &str) {
        let kept = self.kept(name, generated);
        self.compare(name, "the unified frontend", unified, &kept);
    }

    fn compare(&self, name: &str, from: &str, found: &str, kept: &str) {
        let (mut found, mut kept) = (found.trim_end().lines(), kept.lines());
        for line in 1.. {
            match (found.next(), kept.next()) {
                (None, None) => return,
                (found, kept) => assert_eq!(
                    found, kept,
                    "`{} {name}`, line {line}, from {from}",
                    self.group
                ),
            }
        }
    }

    /// Requires that the test read every section.
    pub fn finish(self) {
        let unread = self.unread.into_inner().unwrap();
        let names: Vec<_> = unread.keys().collect();
        assert!(names.is_empty(), "unread in `{}`: {names:?}", self.group);
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn slots(slots: &[Slot]) -> String {
    let slots: Vec<_> = (slots.iter())
        .map(|slot| format!("{} at {}", slot.message, slot.offset))
        .collect();
    format!("[{}]", slots.join(", "))
}

pub fn draws(draws: &[Draw]) -> String {
    let mut text = String::new();
    for draw in draws {
        let step = draw.step.as_deref().unwrap_or("-");
        let _ = writeln!(
            text,
            "draw {}.{}: {} bytes, step {step}",
            draw.role, draw.var, draw.len
        );
    }
    text
}

pub fn labels(role: &Role) -> String {
    let labels: Vec<_> = (role.state.iter().zip(&role.labels))
        .map(|(var, label)| {
            let secret = if label.secret { " secret" } else { "" };
            format!("{}: {:?}{secret}", var.name, label.origin)
        })
        .collect();
    format!("labels of {}: {}\n", role.name, labels.join(", "))
}

pub fn layout(
    roles: &[Role],
    messages: &[Message],
    calls: &[Call],
    global: Option<&GlobalVerify>,
) -> String {
    let mut text = String::new();
    for role in roles {
        let _ = writeln!(text, "role {}: {} bytes", role.name, role.state_len);
        for var in &role.state {
            let kept = if var.persistent { ", persistent" } else { "" };
            let _ = writeln!(
                text,
                "  {}: {} at {}{kept}",
                var.name,
                var.ty.name(),
                var.offset
            );
        }
        text += &labels(role);
        for entry in &role.entries {
            let state = if entry.takes_state { "state, " } else { "" };
            let _ = writeln!(
                text,
                "  {} {:?}: takes {state}{} of {} bytes, sends {} of {} bytes, draws {:?}",
                entry.symbol,
                entry.kind,
                slots(&entry.inbox),
                entry.inbox_len,
                slots(&entry.outbox),
                entry.outbox_len,
                entry.draws
            );
        }
    }
    for message in messages {
        let Message { from, to, var, .. } = message;
        let channel = match &message.channel {
            Channel::Wire { step, reveal, wire } => {
                let kind = if *reveal { "revealed" } else { "sent" };
                format!("{kind} as {wire} in {step}")
            }
            Channel::Known => "known".to_string(),
        };
        let ty = message.ty.name();
        let _ = writeln!(text, "message {from}.{var} to {to}: {ty}, {channel}");
    }
    for call in calls {
        let _ = writeln!(text, "run {}", roles[call.role].entries[call.entry].symbol);
    }
    if let Some(global) = global {
        let _ = writeln!(text, "check {} over {:?}", global.symbol, global.roles);
    }
    text
}

/// A session, with each assertion as `site` writes it.
pub fn session<S>(session: &Session<S>, site: impl Fn(&S) -> String) -> String {
    let mut text = String::new();
    let mut each = |what: &str, values: &[Option<Vec<u8>>]| {
        for (id, value) in values.iter().enumerate() {
            let value = value.as_deref().map_or("none".to_string(), hex);
            let _ = writeln!(text, "{what} {id}: {value}");
        }
    };
    each("state", &session.states);
    each("sent", &session.sent);
    each("delivered", &session.delivered);
    for (role, (abort, accepted)) in session.aborted.iter().zip(&session.accepted).enumerate() {
        let end = match abort {
            None => "finished".to_string(),
            Some(Abort::Blocked(message)) => format!("waits for {message}"),
            Some(Abort::Rejected(at)) => format!("rejected by {}", site(at)),
        };
        let _ = writeln!(text, "role {role}: {end}, accepted {accepted}");
    }
    match &session.global {
        None => {}
        Some(Ok(())) => text += "whole check: passed\n",
        Some(Err(at)) => {
            let _ = writeln!(text, "whole check: rejected by {}", site(at));
        }
    }
    text
}

/// A manifest without what depends on the lowered code, which may change.
pub fn without_code(manifest: &str) -> String {
    const CODE: [&str; 4] = [
        "\"artifact_sha256\"",
        "\"body_sha256\"",
        "\"function_index\"",
        "\"source_function\"",
    ];
    let lines = manifest.lines();
    (lines.filter(|line| !CODE.iter().any(|field| line.contains(field))))
        .flat_map(|line| [line, "\n"])
        .collect()
}

pub fn lines(items: &[impl Debug], what: &str) -> String {
    let lines = items.iter().map(|item| format!("{what} {item:?}\n"));
    lines.collect()
}
