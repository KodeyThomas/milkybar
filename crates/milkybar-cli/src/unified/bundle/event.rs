use milkybar_lang::preview::Curve;
use milkybar_proto::encoding::Encoding;
use milkybar_proto::events::{
    Draw, Entry, Field, Handler, Limits, Machine, POLICY, Role, Route, Trigger,
};
use milkybar_proto::{Backend, DRAW_LEN};

use super::{Bundle, Files, Invalid, arg_lens, closed, flag, index, result_len, text, unsupported};
use crate::exec::sidecar_path;
use crate::json::Json;
use crate::lower::hex_of;

const USED_LEN: usize = 8;
const ROUTE_LEN: u64 = 4;
const WORD_LEN: usize = 8;

const ENTRY: [&str; 9] = [
    "symbol",
    "function_index",
    "takes_state",
    "takes_now",
    "max_sends",
    "outbox_len",
    "sends",
    "max_draws",
    "draws",
];

struct Owner<'a> {
    names: &'a [&'a str],
    id: usize,
    state_len: usize,
    curve: Option<Curve>,
    limits: Limits,
}

/// What an entry gets besides its state, and whether it returns that.
#[derive(Clone, Copy, PartialEq)]
enum Place<'a> {
    Setup,
    Handler(Option<&'a Encoding>),
    Verify,
}

fn role(names: &[&str], json: &Json, key: &str) -> Result<usize, String> {
    let name = text(json, key)?;
    (names.iter().position(|role| *role == name))
        .ok_or_else(|| format!("the manifest names the unknown role `{name}`"))
}

fn route(names: &[&str], curve: Option<Curve>, json: &Json, key: &str) -> Result<Route, Invalid> {
    let (ty, encoding) = (text(json, "type")?, text(json, "encoding")?);
    Ok(Route {
        role: role(names, json, key)?,
        ty: ty.to_string(),
        encoding: Encoding::parse(encoding, curve).ok_or_else(|| {
            unsupported(format!(
                "a message of type `{ty}` with the encoding `{encoding}` is not supported in a \
                 unified build"
            ))
        })?,
    })
}

impl Bundle {
    pub(super) fn add_events(&mut self, nested: &Json, files: &Files) -> Result<(), Invalid> {
        closed(
            nested,
            "the event manifest",
            &[
                "format",
                "protocol",
                "isa",
                "gas_schedule",
                "profile",
                "limits",
                "policies",
                "group",
                "draw_len",
                "roles",
                "verifies",
                "files",
            ],
        )?;
        let limits = nested.get("limits")?;
        closed(limits, "`limits`", &["max_entry_sends", "max_entry_draws"])?;
        let limits = Limits {
            max_entry_sends: limits.get("max_entry_sends")?.num()?,
            max_entry_draws: limits.get("max_entry_draws")?.num()?,
        };
        if limits != Limits::of(&self.profile) {
            return Err("the recorded `limits` do not match the profile".into());
        }
        let policies = nested.get("policies")?.arr()?;
        if policies.len() != 1 || policies[0].str()? != POLICY {
            return Err(unsupported("unsupported delivery `policies`".into()));
        }
        if index(nested, "draw_len")? != DRAW_LEN {
            return Err(unsupported("unsupported `draw_len`".into()));
        }
        let curve = match nested.get("group")?.str()? {
            "none" => None,
            name => Some(Curve::named(name).ok_or_else(|| {
                unsupported(format!(
                    "the group `{name}` is not supported in a unified build"
                ))
            })?),
        };
        self.backend = Backend::of_curve(curve);
        let declared = nested.get("roles")?.arr()?;
        let names = (declared.iter())
            .map(|role| text(role, "name"))
            .collect::<Result<Vec<_>, _>>()?;
        if (names.iter().enumerate()).any(|(at, name)| names[..at].contains(name)) {
            return Err("a role is listed twice".into());
        }
        let mut roles = Vec::with_capacity(names.len());
        for (id, json) in declared.iter().enumerate() {
            closed(
                json,
                "a role",
                &[
                    "name",
                    "state_len",
                    "state",
                    "artifact",
                    "setup",
                    "handlers",
                ],
            )?;
            let state_len = index(json, "state_len")?;
            let owner = Owner {
                names: &names,
                id,
                state_len,
                curve,
                limits,
            };
            let (artifact, _) = artifact(json)?.unzip();
            let entry = |bundle: &mut Self, json: &Json, extra: &[&str], place: Place| {
                bundle.event_entry(files, artifact, json, extra, place, &owner)
            };
            let setup = match json.get("setup")? {
                Json::Null if state_len == 0 => None,
                setup => Some(entry(self, setup, &[], Place::Setup)?),
            };
            let mut handlers: Vec<Handler> = Vec::new();
            for json in json.get("handlers")?.arr()? {
                let handler = match json.get("on")?.str()? {
                    "timeout" => Handler {
                        trigger: Trigger::Timeout,
                        entry: entry(self, json, &["on"], Place::Handler(None))?,
                    },
                    "receive" => {
                        let from = route(&names, curve, json, "from")?;
                        let extra = ["on", "from", "var", "type", "encoding"];
                        let place = Place::Handler(Some(&from.encoding));
                        Handler {
                            entry: entry(self, json, &extra, place)?,
                            trigger: Trigger::Receive {
                                name: text(json, "var")?.to_string(),
                                from,
                            },
                        }
                    }
                    other => return Err(format!("unknown handler kind `{other}`").into()),
                };
                if handlers.iter().any(|h| same(&h.trigger, &handler.trigger)) {
                    return Err(format!("`{}` handles one event twice", names[id]).into());
                }
                handlers.push(handler);
            }
            if let Some((path, digest)) = self::artifact(json)?
                && let Some(artifact) = self.artifacts.get(path)
                && hex_of(&artifact.verified.artifact_hash()) != format!("0x{digest}")
            {
                return Err(format!("`{path}` is not the artifact in the event manifest").into());
            }
            roles.push(Role {
                name: names[id].to_string(),
                state: state(json, state_len)?,
                state_len,
                setup,
                handlers,
            });
        }
        let mut verifies = Vec::new();
        for json in nested.get("verifies")?.arr()? {
            let id = role(&names, json, "role")?;
            let owner = Owner {
                names: &names,
                id,
                state_len: roles[id].state_len,
                curve,
                limits,
            };
            let (artifact, _) = artifact(&declared[id])?.unzip();
            let entry =
                self.event_entry(files, artifact, json, &["role"], Place::Verify, &owner)?;
            verifies.push((id, entry));
        }
        self.machine = Some(Machine {
            protocol: self.entry.clone(),
            roles,
            verifies,
        });
        Ok(())
    }

    fn event_entry(
        &mut self,
        files: &Files,
        artifact: Option<&str>,
        json: &Json,
        extra: &[&str],
        place: Place,
        owner: &Owner,
    ) -> Result<Entry, Invalid> {
        closed(json, "an entry", &[&ENTRY, extra].concat())?;
        let symbol = text(json, "symbol")?;
        let artifact = artifact.ok_or_else(|| format!("`{symbol}` has no artifact"))?;
        let sidecar = sidecar_path(artifact, Some(symbol));
        self.add_entry(files, artifact, &sidecar, symbol)?;
        let sends = (json.get("sends")?.arr()?.iter())
            .map(|send| {
                closed(send, "a message", &["to", "type", "encoding"])?;
                route(owner.names, owner.curve, send, "to")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut draws = Vec::new();
        for draw in json.get("draws")?.arr()? {
            closed(draw, "a draw", &["var", "type", "slots", "tag"])?;
            let slots = index(draw, "slots")?;
            if let Some(tag) = draw.get("tag")?.opt_num()? {
                let tag = (symbol.to_string(), tag);
                if slots == 0 || self.draw_tags.insert(tag, slots).is_some() {
                    return Err(format!("`{symbol}` has bad `draws`").into());
                }
            }
            draws.push(Draw {
                var: text(draw, "var")?.to_string(),
                ty: text(draw, "type")?.to_string(),
                slots,
            });
        }
        let entry = Entry {
            symbol: symbol.to_string(),
            takes_state: flag(json, "takes_state")?,
            takes_now: flag(json, "takes_now")?,
            sends,
            outbox_len: index(json, "outbox_len")?,
            draws,
            max_sends: json.get("max_sends")?.num()?,
            max_draws: json.get("max_draws")?.num()?,
        };
        let limits = owner.limits;
        if entry.max_sends > limits.max_entry_sends || entry.max_draws > limits.max_entry_draws {
            return Err(format!("`{symbol}` is over the recorded `limits`").into());
        }
        let largest = entry
            .sends
            .iter()
            .map(|to| to.encoding.storage_len() as u64);
        let largest = largest.max().map_or(0, |len| ROUTE_LEN + len);
        let fits = match entry.outbox_len.checked_sub(USED_LEN) {
            Some(len) => len as u64 <= entry.max_sends * largest,
            None => entry.outbox_len == 0,
        };
        let is_handler = matches!(place, Place::Handler(_));
        let runs_there = is_handler || (entry.sends.is_empty() && !entry.takes_now);
        if !fits
            || entry.sends.is_empty() != (entry.outbox_len == 0)
            || entry.takes_state != (owner.state_len > 0 && place != Place::Setup)
            || !runs_there
            || entry.sends.iter().any(|to| to.role == owner.id)
        {
            return Err(format!("`{symbol}` is not a valid entry of its role").into());
        }
        let manifest = &self.parts[symbol].1.manifest;
        if index(json, "function_index")? != manifest.function_index {
            return Err(format!("the manifests of `{symbol}` disagree").into());
        }
        let payload = match place {
            Place::Handler(Some(encoding)) => encoding.storage_len(),
            Place::Setup | Place::Handler(None) | Place::Verify => 0,
        };
        let draws = entry.max_draws > 0;
        let taken = [
            if entry.takes_state {
                owner.state_len
            } else {
                0
            },
            payload,
            if entry.takes_now { WORD_LEN } else { 0 },
            entry.rand_len(),
            if draws { WORD_LEN } else { 0 },
        ];
        let taken = taken.into_iter().filter(|&len| len > 0);
        let state = if place == Place::Verify {
            0
        } else {
            owner.state_len
        };
        let returned = state.checked_add(entry.outbox_len).map(|len| len as u64);
        if !arg_lens(manifest).eq(taken.map(|len| Some(len as u64)))
            || result_len(manifest) != returned
        {
            return Err(format!(
                "the manifests of `{symbol}` disagree on the bytes it takes or returns"
            )
            .into());
        }
        Ok(entry)
    }
}

fn same(a: &Trigger, b: &Trigger) -> bool {
    match (a, b) {
        (Trigger::Timeout, Trigger::Timeout) => true,
        (Trigger::Receive { from: a, .. }, Trigger::Receive { from: b, .. }) => {
            (a.role, &a.ty) == (b.role, &b.ty)
        }
        _ => false,
    }
}

/// The path and the hash of the artifact of a role, if it has entries.
fn artifact(role: &Json) -> Result<Option<(&str, &str)>, String> {
    let artifact = role.get("artifact")?;
    if *artifact == Json::Null {
        return Ok(None);
    }
    closed(artifact, "an artifact", &["path", "sha256"])?;
    Ok(Some((text(artifact, "path")?, text(artifact, "sha256")?)))
}

fn state(role: &Json, state_len: usize) -> Result<Vec<Field>, String> {
    let mut end = 0;
    let fields = (role.get("state")?.arr()?.iter())
        .map(|field| {
            closed(
                field,
                "a state field",
                &["var", "type", "offset", "len", "persistent", "secret"],
            )?;
            let field = Field {
                name: text(field, "var")?.to_string(),
                ty: text(field, "type")?.to_string(),
                offset: index(field, "offset")?,
                len: index(field, "len")?,
                persistent: flag(field, "persistent")?,
                secret: flag(field, "secret")?,
            };
            if field.offset != end {
                return Err(format!("the field `{}` has a bad `offset`", field.name));
            }
            end = (end.checked_add(field.len)).ok_or("the state is too long")?;
            Ok(field)
        })
        .collect::<Result<Vec<_>, String>>()?;
    if end == state_len {
        Ok(fields)
    } else {
        Err("a role has a bad `state_len`".into())
    }
}
