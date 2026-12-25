use std::cmp::Reverse;

use milkybar_host::json::Json;
use milkybar_lang::SourceMap;
use milkybar_lang::preview::group::without_module;
use milkybar_lang::preview::{Claim, HeldValue, Name, PrimitiveKind};
use milkybar_proto::events::{Field, Machine, Role, Trigger};

use super::super::{is_identifier, read_claims};
use super::{Invalid, closed, flag, index, text, unsupported};
use crate::unified::described;

/// What version 2 has besides the fields of version 1.
pub(super) const FIELDS: [&str; 3] = ["primitives", "goals", "threat"];

const PRIMITIVE: [&str; 4] = ["name", "kind", "scheme", "module"];

const GOAL: [&str; 6] = ["kind", "roles", "vars", "injective", "forward", "line"];

const THREAT: [&str; 7] = [
    "sessions",
    "network",
    "passive",
    "corrupt",
    "leaks",
    "interleave",
    "rom_programmable",
];

const SESSION: [&str; 2] = ["role", "sessions"];

const LEAK: [&str; 3] = ["owner", "var", "after_step"];

/// The goals of the manifest in the words of `scan`, if everything that it declares fits the
/// `machine` and the sources.
pub(super) fn goals(
    nested: &Json,
    machine: &Machine,
    sources: &SourceMap,
) -> Result<Vec<String>, Invalid> {
    check_primitives(nested.get("primitives")?.arr()?, machine, sources)?;
    let claims = read_claims(nested)?;
    let threat = nested.get("threat")?;
    if *threat != Json::Null {
        check_threat(threat, machine)?;
    }
    for (goal, claim) in nested.get("goals")?.arr()?.iter().zip(&claims) {
        closed(goal, "a goal", &GOAL)?;
        let is_agreement = matches!(claim, Claim::Agreement { .. });
        let is_injective = flag(goal, "injective")?;
        if index(goal, "line")? == 0
            || (is_injective && !is_agreement)
            || !is_possible(claim, machine)
        {
            let goal = described(claim);
            return Err(format!("the protocol cannot have the recorded goal `{goal}`").into());
        }
    }
    Ok(claims.iter().map(described).collect())
}

fn role<'m>(machine: &'m Machine, name: &str) -> Option<&'m Role> {
    machine.roles.iter().find(|role| role.name == name)
}

fn held<'m>(machine: &'m Machine, owner: &str, value: &str) -> Option<&'m Field> {
    let state = &role(machine, owner)?.state;
    state.iter().find(|field| field.name == value)
}

fn is_possible(claim: &Claim, machine: &Machine) -> bool {
    let holds =
        |HeldValue { role, value }: &HeldValue| held(machine, &role.text, &value.text).is_some();
    let accepts = |verifier: &Name| {
        let mut owners = machine.verifies.iter().map(|(id, _)| &machine.roles[*id]);
        owners.any(|role| role.name == verifier.text)
    };
    match claim {
        Claim::Secrecy { value, .. } | Claim::ZeroKnowledge(value) => holds(value),
        Claim::Soundness { verifier, value } => {
            accepts(verifier) && verifier.text != value.role.text && holds(value)
        }
        Claim::Agreement {
            verifier,
            peer,
            values,
            ..
        } => {
            let ty = |role: &Name, value: &Name| {
                held(machine, &role.text, &value.text).map(|field| &field.ty)
            };
            let is_shared = |value| {
                ty(verifier, value).is_some_and(|expected| ty(peer, value) == Some(expected))
            };
            accepts(verifier) && verifier.text != peer.text && values.iter().all(is_shared)
        }
        Claim::Never(_) => false,
    }
}

fn check_threat(threat: &Json, machine: &Machine) -> Result<(), String> {
    closed(threat, "`threat`", &THREAT)?;
    for setting in ["interleave", "rom_programmable"] {
        flag(threat, setting)?;
    }
    let known = |name: &str| {
        let unknown = || format!("`threat` names the unknown role `{name}`");
        role(machine, name).map(drop).ok_or_else(unknown)
    };
    let mut counted = Vec::new();
    for session in threat.get("sessions")?.arr()? {
        closed(session, "a session count", &SESSION)?;
        let name = text(session, "role")?;
        known(name)?;
        if counted.contains(&name) {
            return Err(format!("`threat` counts the sessions of `{name}` twice"));
        }
        counted.push(name);
    }
    for name in threat.get("corrupt")?.arr()? {
        known(name.str()?)?;
    }
    for leak in threat.get("leaks")?.arr()? {
        closed(leak, "a leak", &LEAK)?;
        let (owner, value) = (text(leak, "owner")?, text(leak, "var")?);
        if held(machine, owner, value).is_none() || *leak.get("after_step")? != Json::Null {
            return Err(format!(
                "the protocol cannot have the recorded leak of `{owner}.{value}`"
            ));
        }
    }
    Ok(())
}

fn check_primitives(
    recorded: &[Json],
    machine: &Machine,
    sources: &SourceMap,
) -> Result<(), Invalid> {
    let mut declared: Vec<(&str, PrimitiveKind)> = Vec::new();
    for primitive in recorded {
        closed(primitive, "a primitive", &PRIMITIVE)?;
        let (name, scheme) = (text(primitive, "name")?, text(primitive, "scheme")?);
        let keyword = text(primitive, "kind")?;
        let kind = PrimitiveKind::from_keyword(keyword);
        let kind = kind.filter(|kind| kind.schemes().contains(&scheme));
        let implemented = kind.and_then(|kind| Some((kind, kind.module(scheme)?)));
        let Some((kind, module)) = implemented else {
            return Err(unsupported(format!(
                "a `{keyword}` with the scheme `{scheme}` is not supported in a unified build"
            )));
        };
        let is_taken =
            declared.iter().any(|(other, _)| *other == name) || role(machine, name).is_some();
        if !is_identifier(name)
            || is_taken
            || text(primitive, "module")? != module
            || sources.paths().all(|path| path != module)
        {
            return Err(format!("the protocol cannot have the recorded primitive `{name}`").into());
        }
        declared.push((name, kind));
    }
    let is_declared = |path: &str| match path.split_once('.') {
        Some((name, item)) => {
            (declared.iter()).any(|(declared, kind)| *declared == name && kind.has_type(item))
        }
        None => true,
    };
    let mut modules: Vec<_> = (sources.paths())
        .map(|path| format!("{path}::"))
        .flat_map(|module| [without_module(&module), module])
        .filter(|module| !module.is_empty())
        .collect();
    modules.sort_unstable_by_key(|module| Reverse(module.len()));
    let is_path = |c: char| c.is_ascii_alphanumeric() || "_.".contains(c);
    for ty in stored_sent_and_drawn(machine) {
        let unqualified =
            (modules.iter()).fold(ty.to_string(), |ty, module| ty.replace(module, " "));
        let mut paths = unqualified.split(|c| !is_path(c));
        if let Some(path) = paths.find(|path| !is_declared(path)) {
            return Err(format!("no recorded primitive has the type `{path}`").into());
        }
    }
    Ok(())
}

fn stored_sent_and_drawn(machine: &Machine) -> impl Iterator<Item = &str> {
    let fields = machine.roles.iter().flat_map(|role| &role.state);
    let handlers = machine.roles.iter().flat_map(|role| &role.handlers);
    let received = handlers.filter_map(|handler| match &handler.trigger {
        Trigger::Receive { from, .. } => Some(&*from.ty),
        Trigger::Timeout => None,
    });
    let used = machine.entries().flat_map(|entry| {
        let sent = entry.sends.iter().map(|to| &*to.ty);
        sent.chain(entry.draws.iter().map(|draw| draw.ty.as_str()))
    });
    (fields.map(|field| field.ty.as_str()))
        .chain(received)
        .chain(used)
}
