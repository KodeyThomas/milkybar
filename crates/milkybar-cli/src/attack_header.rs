//! The model `milkybar attack` checks under: assumptions no `threat` setting
//! changes yet, then the threat settings in effect, each undeclared one marked
//! `(default)`.

use milkybar_core::ast::Protocol;

const MODEL: &str = "model: sessions run one after another, never interleaved; role-level values are long-term, drawn once and shared by every session; `knows` is an authenticated channel the attacker cannot tamper with";

const INTERLEAVED: &str = "model: sessions interleave, so a delivery may copy what another session sent, earlier or later; role-level values are long-term, drawn once and shared by every session; `knows` is an authenticated channel the attacker cannot tamper with";

/// The header lines; `sessions` is the count the engine ran.
pub(crate) fn lines(proto: &Protocol, sessions: usize) -> [String; 2] {
    let t = proto.threat.as_ref();
    let list = |names: Vec<String>| -> String {
        if names.is_empty() {
            "none (default)".into()
        } else {
            names.join(", ")
        }
    };
    let counts = t.map_or(&[][..], |t| &t.sessions);
    let sessions = match counts {
        [] => format!(
            "sessions {sessions} (default: a HOLDS from the search covers {sessions} session; declare `threat {{ sessions <Role> = N; }}` for more)"
        ),
        _ if counts.iter().all(|(_, n)| *n as usize == sessions) => format!("sessions {sessions}"),
        _ => {
            let declared: Vec<String> = counts
                .iter()
                .map(|(r, n)| format!("{} = {n}", r.name))
                .collect();
            format!(
                "sessions {sessions} (collapsed from {}: every role runs {sessions}; an ATTACK must hold under the declared counts, and agreement with a peer that runs fewer is never HOLDS)",
                declared.join(", ")
            )
        }
    };
    let network = match t.and_then(|t| t.network.as_ref()) {
        Some(mode) => mode.name.clone(),
        None => "active (default)".into(),
    };
    let corrupt = t
        .map(|t| {
            let timed = t
                .corrupt_after
                .iter()
                .map(|c| format!("{} after step {}", c.role.name, c.after_step.name));
            t.corrupt
                .iter()
                .map(|c| c.name.clone())
                .chain(timed)
                .collect()
        })
        .unwrap_or_default();
    let leaks = t
        .map(|t| {
            t.leaks
                .iter()
                .map(|l| match &l.after_step {
                    Some(s) => format!("{}.{} after step {}", l.owner.name, l.var.name, s.name),
                    None => format!("{}.{}", l.owner.name, l.var.name),
                })
                .collect()
        })
        .unwrap_or_default();
    [
        if t.is_some_and(|t| t.interleave) {
            INTERLEAVED
        } else {
            MODEL
        }
        .into(),
        format!(
            "threat: {sessions}, network {network}, corrupt {}, leaks {}{}",
            list(corrupt),
            list(leaks),
            if t.is_some_and(|t| t.rom_programmable) {
                ", rom programmable (an analysis abstraction: never HOLDS; attack README §4.6)"
            } else {
                ""
            }
        ),
    ]
}
