//! The protocol manifest: everything a host needs to run the lowered roles without the source.

use std::fmt::{self, Write};

use milkybar_core::span::Span;
use milkybar_lang::U256;
use milkybar_lower::LoweredSet;
use milkybar_vm::Profile;
use sha2::{Digest, Sha256};

use crate::artifact::Artifacts;
use crate::{AssertKind, Channel, DRAW_LEN, Entry, EntryKind, Generated, Ty};

pub const FORMAT: &str = "milkybar-proto-manifest-5";

/// Where `milkybar compile` writes a role's artifact (`None`: the global `verify`), relative to
/// the output directory. Role names hold no `.`, so the two never collide.
pub fn artifact_path(g: &Generated, role: Option<&str>) -> String {
    match role {
        Some(role) => format!("{role}.mbvm"),
        None => format!("{}.verify_global.mbvm", g.protocol),
    }
}

enum J {
    Num(u64),
    Str(String),
    Bool(bool),
    Null,
    Arr(Vec<J>),
    Obj(Vec<(&'static str, J)>),
}

impl From<usize> for J {
    fn from(n: usize) -> J {
        J::Num(n as u64)
    }
}

impl From<u64> for J {
    fn from(n: u64) -> J {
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

/// The JSON manifest of a lowered protocol. `source` is the protocol text, for line numbers, and
/// `path` its file name, the root (and so far only) entry of the `files` table.
pub fn to_json(
    g: &Generated,
    a: &Artifacts,
    profile: &Profile,
    path: &str,
    source: &str,
) -> String {
    let line = |span: Span| span.line_col(source).0;
    let group = g.backend.profile;
    let ty = |t: Ty| J::from(t.name().as_ref());
    let slot = |s: &crate::Slot| {
        let m = &g.messages[s.message];
        J::Obj(vec![
            ("message", s.message.into()),
            ("var", m.var.as_str().into()),
            ("type", ty(m.ty)),
            ("offset", s.offset.into()),
            ("len", g.backend.wire_len(m.ty).into()),
        ])
    };
    // Each VM function's name and `function_hash`.
    let artifact = |role: Option<&str>, set: &LoweredSet| {
        let functions = set.functions.iter().map(|f| {
            let hash = set.artifact.function_hash(f.vm_index);
            J::Obj(vec![
                ("name", f.name.as_str().into()),
                ("index", f.vm_index.into()),
                ("body_sha256", J::Str(hex(&hash))),
            ])
        });
        vec![
            ("artifact", J::Str(artifact_path(g, role))),
            (
                "artifact_sha256",
                J::Str(hex(&set.artifact.artifact_hash())),
            ),
            ("functions", J::Arr(functions.collect())),
        ]
    };
    // The entry's VM function, its argument and result layout and the `assert`s in its body.
    let lowered = |symbol: &str| {
        let (_, m) = a.get(symbol).expect("every entry is lowered");
        let args = m.args.iter().map(|arg| {
            J::Obj(vec![
                ("name", arg.name.as_str().into()),
                ("type", J::Str(arg.ty.to_string())),
                ("first_word", usize::from(arg.first_word).into()),
                ("words", usize::from(arg.words).into()),
            ])
        });
        let rejections = m
            .rejection_tags
            .iter()
            .filter(|t| t.function == symbol)
            .filter_map(|t| {
                let site = g.assert_at(t.span.line_col(&a.source).0)?;
                let (kind, message) = match site.kind {
                    AssertKind::Protocol => ("assert", None),
                    AssertKind::Decode(m) => ("decode", Some(m)),
                    AssertKind::Encode(m) => ("encode", m),
                    AssertKind::Decrypt => ("decrypt", None),
                };
                Some(J::Obj(vec![
                    ("tag", t.tag.into()),
                    ("kind", kind.into()),
                    ("line", line(site.span).into()),
                    ("message", message.into()),
                    ("secret", J::Bool(site.secret)),
                ]))
            });
        vec![
            ("function_index", m.function_index.into()),
            ("source_function", m.source_function.into()),
            ("nargs", usize::from(m.nargs).into()),
            ("args", J::Arr(args.collect())),
            ("result", J::Str(m.result.wire_type().to_string())),
            ("rejections", J::Arr(rejections.collect())),
        ]
    };
    let entry = |e: &Entry| {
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
            ("rand_len", (DRAW_LEN * e.draws.len()).into()),
            ("draws", J::Arr(e.draws.iter().map(|&d| d.into()).collect())),
        ];
        fields.extend(lowered(&e.symbol));
        J::Obj(fields)
    };
    let roles = g.roles.iter().zip(&a.roles).map(|(r, set)| {
        let state = r.state.iter().zip(&r.labels).map(|(v, l)| {
            let mut fields = vec![
                ("var", v.name.as_str().into()),
                ("type", ty(v.ty)),
                ("offset", v.offset.into()),
                ("len", g.backend.state_len(v.ty).into()),
                ("label", l.origin.name().into()),
                ("secret", J::Bool(l.secret)),
            ];
            // Only a `state` binding carries the flag, so a stateless manifest is unchanged.
            if v.persistent {
                fields.push(("persistent", J::Bool(true)));
            }
            J::Obj(fields)
        });
        let mut fields = vec![
            ("name", r.name.as_str().into()),
            ("state_len", r.state_len.into()),
            ("state", J::Arr(state.collect())),
        ];
        fields.extend(set.iter().flat_map(|set| artifact(Some(&r.name), set)));
        fields.push(("entries", J::Arr(r.entries.iter().map(entry).collect())));
        J::Obj(fields)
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
            ("encoding", g.backend.encoding(m.ty).as_ref().into()),
            ("len", g.backend.wire_len(m.ty).into()),
            ("channel", channel.into()),
            ("step", step.into()),
            ("reveal", J::Bool(reveal)),
            ("wire", wire.into()),
            ("authenticated", J::Bool(m.channel == Channel::Known)),
            ("decode", m.ty.decode().into()),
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
    let global = g
        .global_verify
        .as_ref()
        .zip(a.global_verify.as_ref())
        .map(|(v, set)| {
            let roles = v.roles.iter().map(|&r| J::from(g.roles[r].name.as_str()));
            let mut fields = vec![
                ("symbol", v.symbol.as_str().into()),
                ("roles", J::Arr(roles.collect())),
            ];
            fields.extend(artifact(None, set));
            fields.extend(lowered(&v.symbol));
            J::Obj(fields)
        });
    // Lines of the compiled program (`Generated::program`), as the lowered pc map records them.
    let prelude = g.preamble_lines();
    let source_map = g.source_map.iter().map(|r| {
        J::Obj(vec![
            ("first", (prelude + r.first).into()),
            ("last", (prelude + r.last).into()),
            ("start", r.span.start.into()),
            ("end", r.span.end.into()),
            ("line", line(r.span).into()),
        ])
    });
    let names = |v: &[String]| J::Arr(v.iter().map(|n| n.as_str().into()).collect());
    let primitives = g.primitives.iter().map(|p| {
        J::Obj(vec![
            ("name", p.name.as_str().into()),
            ("kind", p.kind.into()),
            ("scheme", p.scheme.as_str().into()),
            ("module", p.module.as_str().into()),
        ])
    });
    let psks = g.psks.iter().map(|p| {
        J::Obj(vec![
            ("name", p.name.as_str().into()),
            ("type", ty(p.ty)),
            ("len", g.backend.state_len(p.ty).into()),
            ("roles", names(&p.roles)),
        ])
    });
    let goals = g.goals.iter().map(|goal| {
        J::Obj(vec![
            ("kind", goal.kind.into()),
            ("roles", names(&goal.roles)),
            ("vars", names(&goal.vars)),
            ("injective", J::Bool(goal.injective)),
            ("forward", J::Bool(goal.forward)),
            ("line", line(goal.span).into()),
        ])
    });
    let threat = g.threat.as_ref().map(|t| {
        let sessions = t.sessions.iter().map(|(role, n)| {
            J::Obj(vec![
                ("role", role.as_str().into()),
                ("sessions", u64::from(*n).into()),
            ])
        });
        let leaks = t.leaks.iter().map(|l| {
            J::Obj(vec![
                ("owner", l.owner.as_str().into()),
                ("var", l.var.as_str().into()),
                ("after_step", l.after_step.as_deref().into()),
            ])
        });
        J::Obj(vec![
            ("sessions", J::Arr(sessions.collect())),
            ("network", t.network.as_deref().into()),
            ("passive", J::Bool(t.passive)),
            ("corrupt", names(&t.corrupt)),
            ("leaks", J::Arr(leaks.collect())),
        ])
    });
    let word = |x: &U256| J::Str(x.to_hex());
    let generators = g.curve.generators.iter().map(|p| {
        J::Obj(vec![
            ("name", p.name.as_str().into()),
            ("index", p.index.into()),
            ("affine", J::Arr(p.affine.iter().map(word).collect())),
            ("encoding", J::Str(hex(&p.encoding))),
        ])
    });
    let files = [J::Obj(vec![
        ("path", path.into()),
        ("start", 0usize.into()),
        ("end", source.len().into()),
        ("sha256", J::Str(hex(&Sha256::digest(source)))),
    ])];
    let mut json = J::Obj(vec![
        ("format", FORMAT.into()),
        ("protocol", g.protocol.as_str().into()),
        ("source_sha256", J::Str(hex(&Sha256::digest(source)))),
        (
            "isa",
            J::Str(format!("vm-isa-{}", milkybar_vm::verifier::ISA_VERSION)),
        ),
        (
            "gas_schedule",
            J::Str(format!("mb-vm-gas-v{}", profile.gas_schedule_id)),
        ),
        (
            "profile",
            J::Obj(vec![
                ("name", profile.name.as_str().into()),
                ("gas_limit", profile.gas_limit.into()),
                (
                    "stack_words_per_frame",
                    profile.stack_words_per_frame.into(),
                ),
                ("call_depth", profile.call_depth.into()),
                ("memory_bytes", profile.memory_bytes.into()),
            ]),
        ),
        (
            "group",
            J::Obj(vec![
                // A protocol with no group names `none` (WS20 part a); its code still carries
                // the Ristretto255 bundle's constants, which it never calls.
                (
                    "group",
                    (if group.grouped {
                        group.group.spec().name
                    } else {
                        "none"
                    })
                    .into(),
                ),
                (
                    "encoding",
                    (if group.grouped {
                        group.encoding.spec().name
                    } else {
                        "none"
                    })
                    .into(),
                ),
                ("hash", group.hash.spec().name.into()),
                ("order", word(&g.curve.order)),
                (
                    "descriptor",
                    J::Obj(vec![
                        ("shape", g.curve.shape.into()),
                        (
                            "params",
                            J::Arr(g.curve.descriptor.iter().map(word).collect()),
                        ),
                    ]),
                ),
                ("generators", J::Arr(generators.collect())),
            ]),
        ),
        ("bytes_capacity_words", g.bytes_capacity.into()),
        (
            "randomness",
            J::Obj(vec![
                ("draw_len", DRAW_LEN.into()),
                ("Scalar", g.backend.scalar_draw.into()),
                ("Bytes", "first-32".into()),
            ]),
        ),
        ("roles", J::Arr(roles.collect())),
        ("messages", J::Arr(messages.collect())),
        ("draws", J::Arr(draws.collect())),
        ("schedule", J::Arr(schedule.collect())),
        ("global_verify", global.into()),
        ("goals", J::Arr(goals.collect())),
        ("threat", threat.into()),
        ("files", J::Arr(files.into())),
        ("source_map", J::Arr(source_map.collect())),
    ]);
    // WS20 part a's declarations, after the draws; absent without any, so other manifests keep
    // their bytes.
    if let J::Obj(fields) = &mut json
        && !(g.primitives.is_empty() && g.psks.is_empty())
    {
        let at = fields
            .iter()
            .position(|(k, _)| *k == "draws")
            .map_or(0, |i| i + 1);
        fields.insert(at, ("psks", J::Arr(psks.collect())));
        fields.insert(at, ("primitives", J::Arr(primitives.collect())));
    }
    let mut out = String::new();
    json.write(&mut out, 0).expect("writing to a String");
    out + "\n"
}
