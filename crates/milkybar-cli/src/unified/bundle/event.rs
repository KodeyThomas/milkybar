mod declared;
mod earlier;

use milkybar_lang::preview::{Curve, Members};
use milkybar_proto::encoding::Encoding;
use milkybar_proto::events::{
    Draw, Entry, Field, Handler, Import, Limits, Machine, Policy, Role, Route, Trigger,
};
use milkybar_proto::manifest::EVENT_FORMAT_2;
use milkybar_proto::{Backend, DRAW_LEN};

use super::{Bundle, Files, Invalid, arg_lens, closed, flag, index, result_len, text, unsupported};
use crate::exec::sidecar_path;
use crate::json::Json;
use crate::lower::hex_of;

const USED_LEN: usize = 8;
const ROUTE_LEN: u64 = 4;
const WORD_LEN: usize = 8;

const MANIFEST: [&str; 12] = [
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
];

const LIMITS: [&str; 3] = ["max_role_instances", "max_entry_sends", "max_entry_draws"];

const ROLE: [&str; 8] = [
    "name",
    "size",
    "state_len",
    "state",
    "imports",
    "artifact",
    "setup",
    "handlers",
];

const ARTIFACT: [&str; 2] = ["path", "sha256"];

const FIELD: [&str; 6] = ["var", "type", "offset", "len", "persistent", "secret"];

const IMPORT: [&str; 4] = ["var", "from", "member", "source"];

/// What a handler for a message has besides its entry.
const RECEIVE: [&str; 6] = ["on", "from", "member", "var", "type", "encoding"];

const SEND: [&str; 4] = ["to", "member", "type", "encoding"];

const DRAW: [&str; 4] = ["var", "type", "slots", "tag"];

const ENTRY: [&str; 11] = [
    "symbol",
    "function_index",
    "takes_state",
    "takes_now",
    "takes_index",
    "takes_sender",
    "max_sends",
    "outbox_len",
    "sends",
    "max_draws",
    "draws",
];

struct Owner<'a> {
    declared: &'a [Declared<'a>],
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

/// The name of a role and the size of a family.
#[derive(Clone, Copy)]
struct Declared<'a> {
    name: &'a str,
    size: Option<u64>,
}

fn role(declared: &[Declared], json: &Json, key: &str) -> Result<usize, String> {
    let name = text(json, key)?;
    (declared.iter().position(|role| role.name == name))
        .ok_or_else(|| format!("the manifest names the unknown role `{name}`"))
}

/// The members of a role that an endpoint of the manifest names.
fn members(role: &Declared, json: &Json) -> Result<Members<Option<u64>>, String> {
    let found = match (json.get("member")?, role.size) {
        (Json::Null, None) => Some(Members::Only),
        (Json::Num(member), Some(size)) if *member < size => Some(Members::One(Some(*member))),
        (Json::Str(word), Some(_)) if word == "every" => Some(Members::Every),
        (Json::Str(word), Some(_)) if word == "computed" => Some(Members::One(None)),
        _ => None,
    };
    found.ok_or_else(|| format!("the manifest names an unknown member of `{}`", role.name))
}

fn route(
    declared: &[Declared],
    curve: Option<Curve>,
    json: &Json,
    key: &str,
) -> Result<Route, Invalid> {
    let (ty, encoding) = (text(json, "type")?, text(json, "encoding")?);
    let role = role(declared, json, key)?;
    Ok(Route {
        role,
        members: members(&declared[role], json)?,
        ty: ty.into(),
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
        let has_declarations = nested.get("format")?.str()? == EVENT_FORMAT_2;
        if !has_declarations
            && let Some(before) = earlier::layout(nested, Limits::of(&self.profile))
        {
            return Err(unsupported(format!(
                "the event manifest has the layout of a preview compiler from before {before}; \
                 rebuild from source"
            )));
        }
        let declarations = if has_declarations {
            &declared::FIELDS[..]
        } else {
            &[]
        };
        let fields = [&MANIFEST[..], declarations].concat();
        closed(nested, "the event manifest", &fields)?;
        let limits = nested.get("limits")?;
        closed(limits, "`limits`", &LIMITS)?;
        let limits = Limits {
            max_role_instances: limits.get("max_role_instances")?.num()?,
            max_entry_sends: limits.get("max_entry_sends")?.num()?,
            max_entry_draws: limits.get("max_entry_draws")?.num()?,
        };
        if limits != Limits::of(&self.profile) {
            return Err("the recorded `limits` do not match the profile".into());
        }
        let policies = nested.get("policies")?.arr()?;
        let policies = (policies.iter())
            .map(Json::str)
            .collect::<Result<Vec<_>, _>>()?;
        if policies != Policy::ALL.map(Policy::name) {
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
        let listed = nested.get("roles")?.arr()?;
        let declared = (listed.iter())
            .map(|role| {
                Ok(Declared {
                    name: text(role, "name")?,
                    size: role.get("size")?.opt_num()?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let is_repeated = |(at, role): (usize, &Declared)| {
            declared[..at]
                .iter()
                .any(|earlier| earlier.name == role.name)
        };
        if declared.iter().enumerate().any(is_repeated) {
            return Err("a role is listed twice".into());
        }
        let instances = (declared.iter())
            .map(|role| role.size.unwrap_or(1))
            .fold(0, u64::saturating_add);
        if instances > limits.max_role_instances || declared.iter().any(|r| r.size == Some(0)) {
            return Err("the number of role instances is over the recorded `limits`".into());
        }
        let mut roles = Vec::with_capacity(declared.len());
        for (id, json) in listed.iter().enumerate() {
            let name = declared[id].name;
            closed(json, "a role", &ROLE)?;
            let state_len = index(json, "state_len")?;
            let owner = Owner {
                declared: &declared,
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
                        let from = route(&declared, curve, json, "from")?;
                        let place = Place::Handler(Some(&from.encoding));
                        Handler {
                            entry: entry(self, json, &RECEIVE, place)?,
                            trigger: Trigger::Receive {
                                name: text(json, "var")?.to_string(),
                                from,
                            },
                        }
                    }
                    other => return Err(format!("unknown handler kind `{other}`").into()),
                };
                if handlers.iter().any(|h| same(&h.trigger, &handler.trigger)) {
                    return Err(format!("`{name}` handles one event twice").into());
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
                name: name.to_string(),
                size: declared[id].size,
                state: state(json, state_len)?,
                state_len,
                imports: Vec::new(),
                setup,
                handlers,
            });
        }
        for (id, json) in listed.iter().enumerate() {
            let imports = (json.get("imports")?.arr()?.iter())
                .map(|import| self::import(&declared, &roles, id, import))
                .collect::<Result<_, _>>()?;
            roles[id].imports = imports;
        }
        let mut verifies = Vec::new();
        for json in nested.get("verifies")?.arr()? {
            let id = role(&declared, json, "role")?;
            let owner = Owner {
                declared: &declared,
                id,
                state_len: roles[id].state_len,
                curve,
                limits,
            };
            let (artifact, _) = artifact(&listed[id])?.unzip();
            let entry =
                self.event_entry(files, artifact, json, &["role"], Place::Verify, &owner)?;
            verifies.push((id, entry));
        }
        let machine = Machine::new(self.entry.clone(), roles, verifies);
        if has_declarations {
            self.goals = declared::goals(nested, &machine, &self.sources)?;
        }
        self.machine = Some(machine);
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
                closed(send, "a message", &SEND)?;
                route(owner.declared, owner.curve, send, "to")
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut draws = Vec::new();
        for draw in json.get("draws")?.arr()? {
            closed(draw, "a draw", &DRAW)?;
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
            takes_index: flag(json, "takes_index")?,
            takes_sender: flag(json, "takes_sender")?,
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
        let largest = largest
            .max()
            .map_or(0, |len| ROUTE_LEN + WORD_LEN as u64 + len);
        let fits = match entry.outbox_len.checked_sub(USED_LEN) {
            Some(len) => len as u64 <= entry.max_sends * largest,
            None => entry.outbox_len == 0,
        };
        let is_handler = matches!(place, Place::Handler(_));
        let is_receiver = matches!(place, Place::Handler(Some(_)));
        let runs_there = (is_handler || (entry.sends.is_empty() && !entry.takes_now))
            && (is_receiver || !entry.takes_sender);
        let is_single = owner.declared[owner.id].size.is_none();
        if !fits
            || entry.sends.is_empty() != (entry.outbox_len == 0)
            || entry.takes_state != (owner.state_len > 0 && place != Place::Setup)
            || !runs_there
            || entry
                .sends
                .iter()
                .any(|to| to.role == owner.id && is_single)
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
            if entry.takes_index { WORD_LEN } else { 0 },
            if entry.takes_sender { WORD_LEN } else { 0 },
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
            let is_shared = match (a.members, b.members) {
                (Members::One(a), Members::One(b)) => a == b,
                _ => true,
            };
            (a.role, &a.ty) == (b.role, &b.ty) && is_shared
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
    closed(artifact, "an artifact", &ARTIFACT)?;
    Ok(Some((text(artifact, "path")?, text(artifact, "sha256")?)))
}

fn import(declared: &[Declared], roles: &[Role], id: usize, json: &Json) -> Result<Import, String> {
    closed(json, "an import", &IMPORT)?;
    let from = role(declared, json, "from")?;
    let field = |role: usize, key| {
        let name = text(json, key)?;
        (roles[role]
            .state
            .iter()
            .position(|field| field.name == name))
        .ok_or_else(|| format!("the manifest names the unknown field `{name}`"))
    };
    let (field, source) = (field(id, "var")?, field(from, "source")?);
    let (to, value) = (&roles[id].state[field], &roles[from].state[source]);
    let (members, count) = match members(&declared[from], json)? {
        Members::Every => (Members::Every, roles[from].count()),
        Members::Only => (Members::Only, 1),
        Members::One(Some(member)) => (Members::One(member), 1),
        Members::One(None) => return Err(format!("the import `{}` has no source", to.name)),
    };
    let is_copy = value.len.checked_mul(count) == Some(to.len);
    if !is_copy || to.secret || to.persistent || value.secret || value.persistent {
        return Err(format!("the import `{}` does not fit its source", to.name));
    }
    Ok(Import {
        field,
        from,
        members,
        source,
    })
}

fn state(role: &Json, state_len: usize) -> Result<Vec<Field>, String> {
    let mut end = 0;
    let fields = (role.get("state")?.arr()?.iter())
        .map(|field| {
            closed(field, "a state field", &FIELD)?;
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
