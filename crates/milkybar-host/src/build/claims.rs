use milkybar_lang::Span;
use milkybar_lang::preview::{Claim, Compromise, HeldValue, MAX_SESSIONS, Name};

use super::{Invalid, flag, text, unsupported};
use crate::json::Json;

pub(super) fn read_claims(nested: &Json) -> Result<Vec<Claim>, Invalid> {
    let threat = nested.get("threat")?;
    if *threat != Json::Null && !is_known_threat(threat).unwrap_or(false) {
        return Err(unsupported(
            "this `threat` is not supported in a unified build".into(),
        ));
    }
    let roles = nested.get("roles")?.arr()?.iter();
    let roles = roles.map(|role| role.get("name")?.str());
    let roles = roles.collect::<Result<Vec<_>, String>>()?;
    let goals = nested.get("goals")?.arr()?.iter().map(|goal| {
        let known = recorded_claim(goal, &roles).ok().flatten();
        known.ok_or_else(|| {
            unsupported("one of the `goals` is not supported in a unified build".into())
        })
    });
    goals.collect()
}

fn is_known_threat(threat: &Json) -> Result<bool, String> {
    for role in threat.get("corrupt")?.arr()? {
        role.str()?;
    }
    for session in threat.get("sessions")?.arr()? {
        text(session, "role")?;
        if !(1..=u64::from(MAX_SESSIONS)).contains(&session.get("sessions")?.num()?) {
            return Ok(false);
        }
    }
    for leak in threat.get("leaks")?.arr()? {
        text(leak, "owner")?;
        text(leak, "var")?;
        if *leak.get("after_step")? != Json::Null {
            text(leak, "after_step")?;
        }
    }
    let passive = flag(threat, "passive")?;
    Ok(match threat.get("network")? {
        Json::Null => !passive,
        network => network.str()? == if passive { "passive" } else { "active" },
    })
}

/// What a recorded goal says. There is none for an unknown form, or for names that a protocol with
/// the `declared` roles cannot have.
fn recorded_claim(goal: &Json, declared: &[&str]) -> Result<Option<Claim>, String> {
    let names = |key| -> Result<Vec<Name>, String> {
        let names = goal.get(key)?.arr()?.iter().map(|name| {
            Ok(Name {
                text: name.str()?.to_string(),
                span: Span::new(0, 0),
            })
        });
        names.collect()
    };
    let held = |role: &Name, value: &Name| HeldValue {
        role: role.clone(),
        value: value.clone(),
    };
    let (roles, vars) = (names("roles")?, names("vars")?);
    let is_name = |name: &Name| is_identifier(&name.text);
    let is_role = |name: &Name| declared.contains(&name.text.as_str());
    if !(roles.iter().all(is_role) && roles.iter().chain(&vars).all(is_name)) {
        return Ok(None);
    }
    let forward = flag(goal, "forward")?;
    let claim = match (goal.get("kind")?.str()?, &roles[..], &vars[..]) {
        ("secrecy", [role], [value]) => Claim::Secrecy {
            value: held(role, value),
            compromise: forward.then_some(Compromise::Forward { after_step: None }),
        },
        _ if forward => return Ok(None),
        ("zero_knowledge", [role], [value]) => Claim::ZeroKnowledge(held(role, value)),
        ("soundness", [verifier, role], [value]) => Claim::Soundness {
            verifier: verifier.clone(),
            value: held(role, value),
        },
        ("agreement", [verifier, peer], [_, ..]) => Claim::Agreement {
            verifier: verifier.clone(),
            peer: peer.clone(),
            values: vars,
            injective: flag(goal, "injective")?,
        },
        _ => return Ok(None),
    };
    Ok(Some(claim))
}

/// A goal in the words of the engine.
pub fn described(claim: &Claim) -> String {
    let held = |held: &HeldValue| format!("{}.{}", held.role.text, held.value.text);
    match claim {
        Claim::Secrecy { value, compromise } => {
            let mode = match compromise {
                None => String::new(),
                Some(Compromise::Forward { after_step: None }) => " forward".into(),
                Some(Compromise::Forward {
                    after_step: Some(step),
                }) => format!(" forward after step {}", step.text),
                Some(Compromise::Healing { after_step }) => {
                    format!(" healing after step {}", after_step.text)
                }
            };
            format!("secrecy {}{mode}", held(value))
        }
        Claim::Agreement {
            verifier,
            peer,
            values,
            injective,
        } => {
            let values: Vec<_> = values.iter().map(|value| value.text.as_str()).collect();
            format!(
                "agreement {} accepts with {} on {{{}}}{}",
                verifier.text,
                peer.text,
                values.join(", "),
                if *injective { "" } else { " non_injective" }
            )
        }
        Claim::Soundness { verifier, value } => {
            format!(
                "soundness {} accepts => knows {}",
                verifier.text,
                held(value)
            )
        }
        Claim::ZeroKnowledge(value) => format!("zero_knowledge {}", held(value)),
        Claim::Never(_) => "never { .. }".into(),
    }
}

pub fn is_identifier(name: &str) -> bool {
    let valid = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    !name.starts_with(|c: char| c.is_ascii_digit()) && !name.is_empty() && name.bytes().all(valid)
}
