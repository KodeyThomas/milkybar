use milkybar_host::json::Json;
use milkybar_proto::events::{Limits, Policy};

use super::{ARTIFACT, DRAW, ENTRY, FIELD, IMPORT, LIMITS, MANIFEST, RECEIVE, ROLE, SEND};

/// The fields that came with role families.
const FAMILIES: [&str; 6] = [
    "max_role_instances",
    "size",
    "imports",
    "takes_index",
    "takes_sender",
    "member",
];

/// What was added to the format after the layout of `manifest`, if a preview compiler wrote that
/// layout. Only a manifest with exactly its fields counts, so a damaged one is none.
pub(super) fn layout(manifest: &Json, limits: Limits) -> Option<&'static str> {
    let replay = Json::Arr(vec![Policy::Replay.name().into()]);
    if manifest.get("policies") != Ok(&replay) {
        return None;
    }
    let layouts = [("role families", false), ("`fifo-v1`", true)];
    let found = layouts.into_iter().find(|&(_, has_families)| {
        let layout = Layout { has_families };
        layout.is_manifest(manifest, limits)
    });
    found.map(|(added, _)| added)
}

struct Layout {
    has_families: bool,
}

fn all(json: &Json, key: &str, is_item: impl Fn(&Json) -> bool) -> bool {
    matches!(json.get(key), Ok(Json::Arr(items)) if items.iter().all(is_item))
}

fn is_null_or(json: &Json, key: &str, is_value: impl Fn(&Json) -> bool) -> bool {
    json.get(key)
        .is_ok_and(|value| *value == Json::Null || is_value(value))
}

impl Layout {
    fn has(&self, field: &str) -> bool {
        self.has_families || !FAMILIES.contains(&field)
    }

    /// Whether `json` has the fields of this layout among `fields`, and no other.
    fn is_object(&self, json: &Json, fields: &[&str]) -> bool {
        let Json::Obj(found) = json else {
            return false;
        };
        let expected = || fields.iter().filter(|field| self.has(field));
        found.len() == expected().count() && expected().all(|field| found.contains_key(*field))
    }

    fn is_manifest(&self, json: &Json, limits: Limits) -> bool {
        self.is_object(json, &MANIFEST)
            && json
                .get("limits")
                .is_ok_and(|json| self.is_limits(json, limits))
            && all(json, "roles", |role| self.is_role(role))
            && all(json, "verifies", |block| self.is_entry(block, &["role"]))
    }

    fn is_limits(&self, json: &Json, limits: Limits) -> bool {
        let Limits {
            max_role_instances,
            max_entry_sends,
            max_entry_draws,
        } = limits;
        let values = [max_role_instances, max_entry_sends, max_entry_draws];
        self.is_object(json, &LIMITS)
            && (LIMITS.iter().zip(values))
                .all(|(key, value)| !self.has(key) || json.get(key) == Ok(&Json::Num(value)))
    }

    fn is_role(&self, json: &Json) -> bool {
        self.is_object(json, &ROLE)
            && all(json, "state", |field| self.is_object(field, &FIELD))
            && (!self.has_families
                || all(json, "imports", |import| self.is_object(import, &IMPORT)))
            && is_null_or(json, "artifact", |json| self.is_object(json, &ARTIFACT))
            && is_null_or(json, "setup", |setup| self.is_entry(setup, &[]))
            && all(json, "handlers", |handler| {
                match handler.get("on").and_then(Json::str) {
                    Ok("timeout") => self.is_entry(handler, &["on"]),
                    Ok("receive") => self.is_entry(handler, &RECEIVE),
                    _ => false,
                }
            })
    }

    fn is_entry(&self, json: &Json, extra: &[&str]) -> bool {
        self.is_object(json, &[&ENTRY, extra].concat())
            && all(json, "sends", |send| self.is_object(send, &SEND))
            && all(json, "draws", |draw| self.is_object(draw, &DRAW))
    }
}
