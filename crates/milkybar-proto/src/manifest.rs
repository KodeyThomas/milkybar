use std::fmt::{self, Write};

use milkybar_core::ast::{GroupDecl, Ident};
use milkybar_core::span::Span;
use milkybar_lang::U256;
use milkybar_lang::module::relative;
use milkybar_lower::LoweredSet;
use milkybar_vm::Profile;
use sha2::{Digest, Sha256};

use crate::artifact::Artifacts;
use crate::generate::declared_curve;
use crate::plan::{Direct, Repr};
use crate::{AssertKind, Channel, DRAW_LEN, Entry, EntryKind, Generated, Primitive, Ty, slots_len};

pub const FORMAT: &str = "milkybar-proto-manifest-5";

pub fn artifact_path(protocol: &str, role: Option<&str>) -> String {
    match role {
        Some(role) => format!("{role}.mbvm"),
        None => format!("{protocol}.verify_global.mbvm"),
    }
}

enum J {
    Num(u64),
    Str(String),
    Bool(bool),
    Null,
    Arr(Vec<Self>),
    Obj(Vec<(&'static str, Self)>),
}

impl From<usize> for J {
    fn from(n: usize) -> Self {
        Self::Num(n as u64)
    }
}

impl From<u64> for J {
    fn from(n: u64) -> Self {
        Self::Num(n)
    }
}

impl From<&str> for J {
    fn from(s: &str) -> Self {
        Self::Str(s.to_string())
    }
}

impl<T: Into<Self>> From<Option<T>> for J {
    fn from(v: Option<T>) -> Self {
        v.map_or(Self::Null, Into::into)
    }
}

impl J {
    fn leaf(&self) -> bool {
        match self {
            Self::Arr(items) => items
                .iter()
                .all(|i| matches!(i, Self::Num(_) | Self::Str(_))),
            Self::Obj(fields) => fields
                .iter()
                .all(|(_, v)| !matches!(v, Self::Arr(_) | Self::Obj(_))),
            _ => true,
        }
    }

    fn write(&self, out: &mut String, indent: usize) -> fmt::Result {
        let (inline, nl) = (self.leaf(), |i: usize| format!("\n{}", "  ".repeat(i)));
        let (open, sep, close) = match (inline, self) {
            (true, Self::Arr(_)) => (String::new(), ", ".to_string(), String::new()),
            (true, _) => (" ".into(), ", ".into(), " ".into()),
            (false, _) => (nl(indent + 1), format!(",{}", nl(indent + 1)), nl(indent)),
        };
        match self {
            Self::Num(n) => write!(out, "{n}"),
            Self::Str(s) => {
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
            Self::Bool(b) => write!(out, "{b}"),
            Self::Null => write!(out, "null"),
            Self::Arr(items) if items.is_empty() => write!(out, "[]"),
            Self::Arr(items) => {
                write!(out, "[{open}")?;
                for (i, item) in items.iter().enumerate() {
                    out.push_str(if i == 0 { "" } else { &sep });
                    item.write(out, indent + 1)?;
                }
                write!(out, "{close}]")
            }
            Self::Obj(fields) => {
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

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

struct Rejection {
    span: Span,
    kind: AssertKind,
    secret: bool,
}

pub fn to_json(
    g: &Generated,
    a: &Artifacts,
    profile: &Profile,
    path: &str,
    source: &str,
) -> String {
    let rejection = |_: &str, span: milkybar_lang::Span| {
        let site = g.assert_at(span.line_col(&a.source).0)?;
        Some(Rejection {
            span: site.span,
            kind: site.kind,
            secret: site.secret,
        })
    };
    render(g, None, a, profile, &[(0, path, source)], &rejection)
}

pub fn direct_to_json(direct: &Direct, a: &Artifacts, profile: &Profile) -> Result<String, String> {
    if let Some(refused) = direct.unrecorded().first() {
        return Err(refused.message.clone());
    }
    let name = |(name, at): &(String, milkybar_lang::Span)| Ident {
        name: name.clone(),
        span: Span::new(at.start, at.end),
    };
    let groups: Vec<_> = (direct.groups.iter())
        .filter_map(|line| {
            Some(GroupDecl {
                generator: name(line.generator.as_ref()?),
                curve: name(&line.curve),
                clauses: None,
                span: Span::new(line.span.start, line.span.end),
            })
        })
        .collect();
    let curve = declared_curve(direct.backend, &groups).map_err(|d| d.message)?;
    let g = Generated {
        protocol: direct.protocol.clone(),
        roles: direct.roles.clone(),
        messages: direct.messages.clone(),
        draws: direct.draws.clone(),
        schedule: direct.schedule.clone(),
        global_verify: direct.global_verify.clone(),
        asserts: Vec::new(),
        imports: String::new(),
        libraries: String::new(),
        source: String::new(),
        source_map: Vec::new(),
        bytes_capacity: direct.bytes_capacity,
        backend: direct.backend,
        curve,
        threat: direct.recorded.threat.clone(),
        goals: direct.recorded.goals.clone(),
        primitives: (direct.primitives.iter())
            .filter_map(|line| {
                Some(Primitive {
                    name: line.name.0.clone(),
                    kind: line.kind.keyword(),
                    scheme: line.scheme.0.clone(),
                    module: line.module()?,
                })
            })
            .collect(),
        psks: direct.psks.clone(),
    };
    let rejection = |symbol: &str, span| {
        let site = direct.site(symbol, span);
        Some(Rejection {
            span: Span::new(site.span.start, site.span.end),
            kind: site.kind,
            secret: direct.secret_checks.contains(&span),
        })
    };
    let root = direct.sources().paths().next().unwrap_or_default();
    let files: Vec<_> = (direct.sources().files())
        .map(|(start, path, text)| (start, relative(root, path), text))
        .collect();
    let files: Vec<_> = (files.iter())
        .map(|(start, path, text)| (*start, path.as_str(), *text))
        .collect();
    Ok(render(&g, Some(direct), a, profile, &files, &rejection))
}

fn render(
    g: &Generated,
    direct: Option<&Direct>,
    a: &Artifacts,
    profile: &Profile,
    files: &[(usize, &str, &str)],
    rejection: &dyn Fn(&str, milkybar_lang::Span) -> Option<Rejection>,
) -> String {
    let source = files.first().map_or("", |(_, _, text)| *text);
    let line = |span: Span| span.line_col(source).0;
    let group = g.backend.profile;
    let ty = |t: Ty| J::from(t.name().as_ref());
    let message_ty = |id: usize| match direct {
        Some(direct) => J::from(direct.wire[id].name().as_ref()),
        None => ty(g.messages[id].ty),
    };
    let slot = |s: &crate::Slot| {
        let m = &g.messages[s.message];
        J::Obj(vec![
            ("message", s.message.into()),
            ("var", m.var.as_str().into()),
            ("type", message_ty(s.message)),
            ("offset", s.offset.into()),
            ("len", g.backend.wire_len(m.ty).into()),
        ])
    };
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
            ("artifact", J::Str(artifact_path(&g.protocol, role))),
            (
                "artifact_sha256",
                J::Str(hex(&set.artifact.artifact_hash())),
            ),
            ("functions", J::Arr(functions.collect())),
        ]
    };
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
                let site = rejection(symbol, t.span)?;
                let (kind, message) = match site.kind {
                    AssertKind::Protocol => ("assert", None),
                    AssertKind::Decode(m) => ("decode", Some(m)),
                    AssertKind::Encode(m) => ("encode", m),
                    AssertKind::Decrypt => ("decrypt", None),
                    AssertKind::Draw(_) => return None,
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
        let rand_len: usize = e.draws.iter().map(|&d| slots_len(g.draws[d].len)).sum();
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
            ("rand_len", rand_len.into()),
            ("draws", J::Arr(e.draws.iter().map(|&d| d.into()).collect())),
        ];
        fields.extend(lowered(&e.symbol));
        J::Obj(fields)
    };
    let roles = (g.roles.iter().zip(&a.roles).enumerate()).map(|(role, (r, set))| {
        let state = (r.state.iter().zip(&r.labels).enumerate()).map(|(id, (v, l))| {
            let state_ty = match direct {
                Some(direct) => J::from(direct.state[role][id].name().as_ref()),
                None => ty(v.ty),
            };
            let mut fields = vec![
                ("var", v.name.as_str().into()),
                ("type", state_ty),
                ("offset", v.offset.into()),
                ("len", g.backend.state_len(v.ty).into()),
                ("label", l.origin.name().into()),
                ("secret", J::Bool(l.secret)),
            ];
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
    let messages = g.messages.iter().enumerate().map(|(id, m)| {
        let encoding = match direct {
            Some(direct) => direct.wire[id].encoding().to_string(),
            None => g.backend.encoding(m.ty).into_owned(),
        };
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
            ("type", message_ty(id)),
            ("encoding", J::Str(encoding)),
            ("len", g.backend.wire_len(m.ty).into()),
            ("channel", channel.into()),
            ("step", step.into()),
            ("reveal", J::Bool(reveal)),
            ("wire", wire.into()),
            ("authenticated", J::Bool(m.channel == Channel::Known)),
            ("decode", m.ty.decode().into()),
        ])
    });
    let draws = g.draws.iter().enumerate().map(|(id, d)| {
        let drawn = match direct {
            Some(direct) => J::from(direct.drawn[id].name().as_ref()),
            None => ty(d.ty),
        };
        let mut fields = vec![
            ("role", d.role.as_str().into()),
            ("var", d.var.as_str().into()),
            ("step", d.step.as_deref().into()),
            ("type", drawn),
        ];
        if let Some(field) = direct.map(|direct| &direct.drawn[id])
            && matches!(field, Repr::Field { .. })
        {
            fields.push(("encoding", J::Str(field.encoding().to_string())));
            fields.push(("len", d.len.into()));
        }
        J::Obj(fields)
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
    let source_map = g.source_map.iter().map(|r| {
        J::Obj(vec![
            ("first", g.program_line(r.first).into()),
            ("last", g.program_line(r.last).into()),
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
    let files = files.iter().map(|&(start, path, text)| {
        J::Obj(vec![
            ("path", path.into()),
            ("start", start.into()),
            ("end", (start + text.len()).into()),
            ("sha256", J::Str(sha256_hex(text.as_bytes()))),
        ])
    });
    let mut json = J::Obj(vec![
        ("format", FORMAT.into()),
        ("protocol", g.protocol.as_str().into()),
        ("source_sha256", J::Str(sha256_hex(source.as_bytes()))),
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
        ("files", J::Arr(files.collect())),
        ("source_map", J::Arr(source_map.collect())),
    ]);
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
