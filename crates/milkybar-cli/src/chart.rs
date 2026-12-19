//! An `ATTACK` trace as a message sequence chart, for a terminal: one lane per
//! role and one for the attacker, an arrow per delivery and a marker per
//! attacker computation, with each row's label on the right.

use milkybar_core::attack::{AttackClaim, AttackTrace, WireAction};

/// What a cell is drawn in: plain, the attacker's red, or the claim's bold red.
#[derive(Clone, Copy, PartialEq)]
enum Ink {
    Plain,
    Attacker,
    Claim,
}

impl Ink {
    fn sgr(self) -> &'static str {
        match self {
            Ink::Plain => "",
            Ink::Attacker => "\x1b[31m",
            Ink::Claim => "\x1b[1;31m",
        }
    }
}

/// The chart's glyphs: box drawing on a UTF-8 terminal, else ASCII.
struct Glyphs {
    lane: char,
    line: char,
    cross: char,
    right: char,
    left: char,
    compute: char,
    drop: char,
    claim: char,
}

const UNICODE: Glyphs = Glyphs {
    lane: '│',
    line: '─',
    cross: '┼',
    right: '▶',
    left: '◀',
    compute: '◆',
    drop: '✕',
    claim: '★',
};

const ASCII: Glyphs = Glyphs {
    lane: '|',
    line: '-',
    cross: '+',
    right: '>',
    left: '<',
    compute: '*',
    drop: 'x',
    claim: '!',
};

struct Chart {
    names: Vec<String>,
    slot: usize,
    glyphs: &'static Glyphs,
    color: bool,
    rows: Vec<String>,
}

impl Chart {
    fn lane(&self, name: &str) -> usize {
        self.names.iter().position(|n| n == name).unwrap_or(0)
    }

    fn x(&self, lane: usize) -> usize {
        lane * self.slot + self.slot / 2
    }

    fn blank(&self) -> Vec<(char, Ink)> {
        let mut cells = vec![(' ', Ink::Plain); self.x(self.names.len() - 1) + 1];
        for lane in 0..self.names.len() {
            cells[self.x(lane)].0 = self.glyphs.lane;
        }
        cells
    }

    /// The row's cells, then its label in `label_ink`.
    fn push(&mut self, cells: Vec<(char, Ink)>, label: &str, label_ink: Ink) {
        let mut row = String::new();
        let mut ink = Ink::Plain;
        for (c, i) in cells {
            if self.color && i != ink {
                row += if ink == Ink::Plain { "" } else { "\x1b[0m" };
                row += i.sgr();
                ink = i;
            }
            row.push(c);
        }
        if self.color && ink != Ink::Plain {
            row += "\x1b[0m";
        }
        row += "  ";
        match (self.color, label_ink) {
            (true, Ink::Plain) | (false, _) => row += label,
            (true, ink) => row += &format!("{}{label}\x1b[0m", ink.sgr()),
        }
        self.rows.push(row.trim_end().to_string());
    }

    fn arrow(&mut self, from: usize, to: usize, label: &str, ink: Ink) {
        let mut cells = self.blank();
        let (a, b) = (self.x(from), self.x(to));
        for cell in &mut cells[a.min(b) + 1..a.max(b)] {
            let c = if cell.0 == self.glyphs.lane {
                self.glyphs.cross
            } else {
                self.glyphs.line
            };
            *cell = (c, ink);
        }
        let head = if a < b {
            (b - 1, self.glyphs.right)
        } else {
            (b + 1, self.glyphs.left)
        };
        cells[head.0] = (head.1, ink);
        self.push(cells, label, Ink::Plain);
    }

    fn mark(&mut self, lane: usize, glyph: char, label: &str, ink: Ink) {
        let mut cells = self.blank();
        cells[self.x(lane)] = (glyph, ink);
        self.push(cells, label, ink);
    }
}

/// The chart's rows, without indentation; `unicode` picks the glyphs.
pub fn draw(trace: &AttackTrace, unicode: bool, color: bool) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let claim_roles = match &trace.claim {
        AttackClaim::SecrecyDerived { owner, .. } => vec![owner],
        AttackClaim::AgreementViolated { verifier, peer, .. } => vec![verifier, peer],
        AttackClaim::SoundnessForged { verifier, .. } => vec![verifier],
        AttackClaim::NoExtractor {
            verifier, owner, ..
        } => vec![verifier, owner],
    };
    let roles = trace.wires.iter().flat_map(|w| [&w.from, &w.to]);
    for role in roles.chain(claim_roles) {
        if !names.contains(role) {
            names.push(role.clone());
        }
    }
    // Role names are identifiers, so a parenthesised name cannot collide.
    let attacker = if names.iter().any(|n| n == "attacker") {
        "(attacker)"
    } else {
        "attacker"
    };
    names.push(attacker.to_string());
    let widest = names.iter().map(|n| n.chars().count()).max().unwrap_or(0);
    let mut chart = Chart {
        slot: (widest + 3).max(8),
        names,
        glyphs: if unicode { &UNICODE } else { &ASCII },
        color,
        rows: Vec::new(),
    };
    let adv = chart.names.len() - 1;

    let mut header = String::new();
    for (lane, name) in chart.names.iter().enumerate() {
        let start = chart.x(lane).saturating_sub(name.chars().count() / 2);
        header += &" ".repeat(start.saturating_sub(header.chars().count()));
        header += name;
    }
    chart.rows.push(match color {
        true => format!("\x1b[1m{header}\x1b[0m"),
        false => header,
    });

    let mut at = None;
    for w in &trace.wires {
        if at != Some((w.session, &w.step)) {
            at = Some((w.session, &w.step));
            chart.push(
                chart.blank(),
                &format!("session {} [{}]", w.session, w.step),
                Ink::Plain,
            );
        }
        let (from, to) = (chart.lane(&w.from), chart.lane(&w.to));
        let (v, reveal) = (&w.var, if w.reveal { " (reveal)" } else { "" });
        if w.action == WireAction::Honest {
            chart.arrow(from, to, &format!("{v}{reveal}"), Ink::Plain);
            continue;
        }
        if w.injected {
            let why = format!("{} had stopped: nothing to intercept", w.from);
            chart.mark(adv, chart.glyphs.compute, &why, Ink::Attacker);
        } else {
            let intercepted = format!("{v}{reveal}, intercepted");
            chart.arrow(from, adv, &intercepted, Ink::Attacker);
        }
        if w.delivered.is_none() {
            chart.mark(adv, chart.glyphs.drop, &format!("drops {v}"), Ink::Attacker);
            continue;
        }
        let computed = match &w.action {
            WireAction::Honest => unreachable!("drawn above"),
            WireAction::Replay { from_session } => {
                format!("replays {v} from session {from_session}")
            }
            WireAction::Chosen => format!("chooses {v}'"),
            WireAction::Offset => format!("{v}' = {v} +1 / +G"),
            WireAction::Identity => format!("{v}' = zero/identity"),
            WireAction::Derived { description } => description.clone(),
        };
        chart.mark(adv, chart.glyphs.compute, &computed, Ink::Attacker);
        chart.arrow(adv, to, &format!("{v}'{reveal}"), Ink::Attacker);
    }

    let (lane, claim) = match &trace.claim {
        AttackClaim::SecrecyDerived {
            owner,
            var,
            session,
            ..
        } => {
            let of = session.map_or(String::new(), |s| format!(" of session {s}"));
            (adv, format!("derives {owner}.{var}{of}"))
        }
        AttackClaim::AgreementViolated {
            verifier,
            peer,
            session,
            injective,
            ..
        } => {
            let distinct = if *injective { " distinct" } else { "" };
            let why = format!("no{distinct} {peer} session ran with its values");
            (
                chart.lane(verifier),
                format!("{verifier} accepts in session {session}; {why}"),
            )
        }
        AttackClaim::SoundnessForged { verifier, session } => (
            chart.lane(verifier),
            format!("{verifier} accepts in session {session}, with no one knowing the witness"),
        ),
        AttackClaim::NoExtractor {
            verifier,
            owner,
            var,
        } => (
            chart.lane(verifier),
            format!("{verifier}'s accepting transcripts do not determine {owner}.{var}"),
        ),
    };
    chart.mark(lane, chart.glyphs.claim, &claim, Ink::Claim);
    chart.rows
}

#[cfg(test)]
mod tests {
    use milkybar_core::attack::{AttackClaim, AttackTrace, WireAction, WireEvent};
    use milkybar_core::runtime::Value;

    use super::draw;

    fn wire(step: &str, from: &str, to: &str, var: &str, action: WireAction) -> WireEvent {
        WireEvent {
            session: 0,
            slot: 0,
            step: step.into(),
            from: from.into(),
            to: to.into(),
            var: var.into(),
            reveal: false,
            action,
            sent: Value::Bool(true),
            delivered: Some(Value::Bool(true)),
            injected: false,
        }
    }

    fn trace() -> AttackTrace {
        let mut dropped = wire("respond", "Prover", "Verifier", "t", WireAction::Chosen);
        dropped.delivered = None;
        let mut injected = wire("respond", "Prover", "Verifier", "u", WireAction::Offset);
        (injected.session, injected.injected, injected.reveal) = (1, true, true);
        AttackTrace {
            sessions: 2,
            draws: Vec::new(),
            wires: vec![
                wire("commit", "Prover", "Verifier", "R", WireAction::Honest),
                wire("commit", "Verifier", "Prover", "c", WireAction::Honest),
                wire(
                    "respond",
                    "Prover",
                    "Verifier",
                    "s",
                    WireAction::Derived {
                        description: "s' = 0".into(),
                    },
                ),
                dropped,
                injected,
            ],
            claim: AttackClaim::SoundnessForged {
                verifier: "Verifier".into(),
                session: 1,
            },
        }
    }

    #[test]
    fn unicode_chart_snapshot() {
        assert_eq!(
            draw(&trace(), true, false),
            [
                "  Prover    Verifier   attacker",
                "     │          │          │  session 0 [commit]",
                "     │─────────▶│          │  R",
                "     │◀─────────│          │  c",
                "     │          │          │  session 0 [respond]",
                "     │──────────┼─────────▶│  s, intercepted",
                "     │          │          ◆  s' = 0",
                "     │          │◀─────────│  s'",
                "     │──────────┼─────────▶│  t, intercepted",
                "     │          │          ✕  drops t",
                "     │          │          │  session 1 [respond]",
                "     │          │          ◆  Prover had stopped: nothing to intercept",
                "     │          │          ◆  u' = u +1 / +G",
                "     │          │◀─────────│  u' (reveal)",
                "     │          ★          │  Verifier accepts in session 1, with no one knowing the witness",
            ]
        );
    }

    #[test]
    fn ascii_chart_snapshot() {
        let ascii = draw(&trace(), false, false);
        assert_eq!(ascii[2], "     |--------->|          |  R");
        assert_eq!(ascii[5], "     |----------+--------->|  s, intercepted");
        assert_eq!(ascii[6], "     |          |          *  s' = 0");
        assert_eq!(ascii[9], "     |          |          x  drops t");
        assert_eq!(ascii[13], "     |          |<---------|  u' (reveal)");
        assert_eq!(ascii[14].get(..17), Some("     |          !"));
        assert!(ascii.iter().all(|r| r.is_ascii()), "{ascii:#?}");
    }

    #[test]
    fn colored_chart_snapshot() {
        let color = draw(&trace(), false, true);
        assert_eq!(color[0], "\x1b[1m  Prover    Verifier   attacker\x1b[0m");
        assert_eq!(color[2], "     |--------->|          |  R");
        assert_eq!(
            color[5],
            "     |\x1b[31m----------+--------->\x1b[0m|  s, intercepted"
        );
        assert_eq!(
            color[6],
            "     |          |          \x1b[31m*\x1b[0m  \x1b[31ms' = 0\x1b[0m"
        );
        assert_eq!(
            color[14],
            "     |          \x1b[1;31m!\x1b[0m          |  \x1b[1;31mVerifier accepts in session 1, with no one knowing the witness\x1b[0m"
        );
    }

    /// The claim's lanes are drawn even when no wire names them.
    #[test]
    fn claim_roles_get_lanes() {
        let mut t = trace();
        t.claim = AttackClaim::NoExtractor {
            verifier: "Judge".into(),
            owner: "Prover".into(),
            var: "x".into(),
        };
        let rows = draw(&t, true, false);
        assert_eq!(rows[0], "  Prover    Verifier     Judge    attacker");
        assert!(
            rows[14]
                .ends_with("★          │  Judge's accepting transcripts do not determine Prover.x")
        );
    }
}
