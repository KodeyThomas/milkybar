use milkybar_lang::module::relative;
use milkybar_lang::preview::{Curve, Members};
use milkybar_vm::Profile;

use super::{J, artifact_path, goals, hex, primitives, sha256_hex, threat};
use crate::DRAW_LEN;
use crate::artifact::Artifacts;
use crate::events::{Entry, Limits, Policy, Route, Trigger};
use crate::plan::Events;

pub const EVENT_FORMAT_1: &str = "milkybar-event-manifest-1";
/// Version 1 with `primitives`, `goals` and `threat`.
pub const EVENT_FORMAT_2: &str = "milkybar-event-manifest-2";

/// The manifest of a protocol with handlers, for entries lowered under `profile`. It has the first
/// version unless the protocol declares something that only the second one records.
pub fn events_to_json(
    events: &Events,
    artifacts: &Artifacts,
    profile: &Profile,
) -> Result<String, String> {
    if let Some(refused) = events.unrecorded().first() {
        return Err(refused.message.clone());
    }
    let machine = &events.machine;
    let role_name = |id: usize| J::from(machine.roles[id].name.as_str());
    let member = |members: Members<Option<u64>>| match members {
        Members::Only => J::Null,
        Members::One(Some(member)) => member.into(),
        Members::One(None) => "computed".into(),
        Members::Every => "every".into(),
    };
    let route = |route: &Route| {
        vec![
            ("member", member(route.members)),
            ("type", (&*route.ty).into()),
            ("encoding", J::Str(route.encoding.to_string())),
        ]
    };
    let entry = |entry: &Entry| {
        let (_, manifest) = (artifacts.get(&entry.symbol)).expect("every entry is lowered");
        let sends = entry.sends.iter().map(|to| {
            let mut fields = vec![("to", role_name(to.role))];
            fields.extend(route(to));
            J::Obj(fields)
        });
        let draws = entry.draws.iter().enumerate().map(|(index, draw)| {
            let mut tags = manifest.rejection_tags.iter();
            let tag = tags.find(|tag| {
                tag.function == entry.symbol
                    && events
                        .draw_at(&entry.symbol, tag.span)
                        .is_some_and(|(id, _)| id == index)
            });
            J::Obj(vec![
                ("var", draw.var.as_str().into()),
                ("type", draw.ty.as_str().into()),
                ("slots", draw.slots.into()),
                ("tag", tag.map(|tag| tag.tag).into()),
            ])
        });
        vec![
            ("symbol", entry.symbol.as_str().into()),
            ("function_index", manifest.function_index.into()),
            ("takes_state", J::Bool(entry.takes_state)),
            ("takes_now", J::Bool(entry.takes_now)),
            ("takes_index", J::Bool(entry.takes_index)),
            ("takes_sender", J::Bool(entry.takes_sender)),
            ("max_sends", entry.max_sends.into()),
            ("outbox_len", entry.outbox_len.into()),
            ("sends", J::Arr(sends.collect())),
            ("max_draws", entry.max_draws.into()),
            ("draws", J::Arr(draws.collect())),
        ]
    };
    let roles = machine
        .roles
        .iter()
        .zip(&artifacts.roles)
        .map(|(role, set)| {
            let state = role.state.iter().map(|field| {
                J::Obj(vec![
                    ("var", field.name.as_str().into()),
                    ("type", field.ty.as_str().into()),
                    ("offset", field.offset.into()),
                    ("len", field.len.into()),
                    ("persistent", J::Bool(field.persistent)),
                    ("secret", J::Bool(field.secret)),
                ])
            });
            let handlers = role.handlers.iter().map(|handler| {
                let mut fields = match &handler.trigger {
                    Trigger::Timeout => vec![("on", "timeout".into())],
                    Trigger::Receive { name, from } => {
                        let mut fields = vec![
                            ("on", "receive".into()),
                            ("from", role_name(from.role)),
                            ("var", name.as_str().into()),
                        ];
                        fields.extend(route(from));
                        fields
                    }
                };
                fields.extend(entry(&handler.entry));
                J::Obj(fields)
            });
            let imports = role.imports.iter().map(|import| {
                let source = &machine.roles[import.from].state[import.source];
                J::Obj(vec![
                    ("var", role.state[import.field].name.as_str().into()),
                    ("from", role_name(import.from)),
                    ("member", member(import.members.map(Some))),
                    ("source", source.name.as_str().into()),
                ])
            });
            let artifact = set.as_ref().map(|set| {
                J::Obj(vec![
                    ("path", J::Str(artifact_path("", Some(&role.name)))),
                    ("sha256", J::Str(hex(&set.artifact.artifact_hash()))),
                ])
            });
            J::Obj(vec![
                ("name", role.name.as_str().into()),
                ("size", role.size.into()),
                ("state_len", role.state_len.into()),
                ("state", J::Arr(state.collect())),
                ("imports", J::Arr(imports.collect())),
                ("artifact", artifact.into()),
                (
                    "setup",
                    role.setup.as_ref().map(|setup| J::Obj(entry(setup))).into(),
                ),
                ("handlers", J::Arr(handlers.collect())),
            ])
        });
    let verifies = machine.verifies.iter().map(|(role, block)| {
        let mut fields = vec![("role", role_name(*role))];
        fields.extend(entry(block));
        J::Obj(fields)
    });
    let sources = events.sources();
    let root = sources.paths().next().unwrap_or_default();
    let files = sources.files().map(|(_, path, text)| {
        J::Obj(vec![
            ("path", J::Str(relative(root, path))),
            ("sha256", J::Str(sha256_hex(text.as_bytes()))),
        ])
    });
    let limits = Limits::of(profile);
    let recorded = &events.recorded;
    let is_plain =
        events.primitives.is_empty() && recorded.goals.is_empty() && recorded.threat.is_none();
    let format = if is_plain {
        EVENT_FORMAT_1
    } else {
        EVENT_FORMAT_2
    };
    let mut fields = vec![
        ("format", format.into()),
        ("protocol", machine.protocol.as_str().into()),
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
            "limits",
            J::Obj(vec![
                ("max_role_instances", limits.max_role_instances.into()),
                ("max_entry_sends", limits.max_entry_sends.into()),
                ("max_entry_draws", limits.max_entry_draws.into()),
            ]),
        ),
        (
            "policies",
            J::Arr(Policy::ALL.map(|policy| J::from(policy.name())).into()),
        ),
        ("group", events.curve().map_or("none", Curve::name).into()),
        ("draw_len", DRAW_LEN.into()),
        ("roles", J::Arr(roles.collect())),
        ("verifies", J::Arr(verifies.collect())),
    ];
    if !is_plain {
        let (_, _, source) = sources.file(0);
        let threat = recorded.threat.as_ref().map(|declared| {
            let mut fields = threat(declared);
            fields.extend([
                ("interleave", J::Bool(declared.interleave)),
                ("rom_programmable", J::Bool(declared.rom_programmable)),
            ]);
            J::Obj(fields)
        });
        fields.extend([
            ("primitives", primitives(&events.primitives)),
            ("goals", goals(&recorded.goals, source)),
            ("threat", threat.into()),
        ]);
    }
    fields.push(("files", J::Arr(files.collect())));
    let mut out = String::new();
    J::Obj(fields)
        .write(&mut out, 0)
        .expect("writing to a String");
    Ok(out + "\n")
}
