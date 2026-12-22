use std::time::Duration;

use milkybar_core::attack::{GoalResult, PROOF_RULE, Verdict};

use crate::confirm_vm::Replay;
use crate::engine::Disagreement;
use crate::style::{self, AMBER, BOLD, CYAN, DIM, GREEN, RED, Style};
use crate::{chart, engine, tty};

pub struct View<'a> {
    pub name: &'a str,
    pub fields: Vec<(&'static str, String)>,
    pub notes: Vec<String>,
    pub source: &'a str,
    pub full_values: bool,
    pub elapsed: Duration,
    pub path: &'a str,
    pub rerun: &'a str,
    pub gas_detail: bool,
}

pub type Row<'a> = (
    &'a GoalResult,
    Option<&'a (Replay, u16)>,
    Option<&'a Disagreement>,
);

const KEY: usize = 10;
const BODY: usize = 8;
const BOUNDS: &str = "no attack found within bounds";

impl View<'_> {
    pub fn print(&self, rows: &[Row<'_>]) {
        let st = Style::detect();
        println!(
            "{} {}",
            st.paint(DIM, "protocol"),
            st.paint(BOLD, self.name)
        );
        for (key, value) in &self.fields {
            self.pair(st, CYAN, key, value);
        }
        for note in &self.notes {
            self.pair(st, AMBER, "note", note);
        }
        let mut tally = [0usize; 5];
        let mut proved = 0usize;
        for &(r, replay, differ) in rows {
            let (label, slot) = match &r.verdict {
                Verdict::Holds(_) => ("HOLDS", 0),
                Verdict::Violated { .. } => ("VIOLATED", 1),
                Verdict::Unknown(_) => ("UNKNOWN", 2),
                Verdict::Unsupported(_) => ("UNSUPPORTED", 3),
                Verdict::Vacuous(_) => ("VACUOUS", 4),
            };
            tally[slot] += 1;
            let line = r.span.line_col(self.source).0;
            let at = st.paint(DIM, &format!("{}:{line}", self.path));
            let basis = match &r.verdict {
                Verdict::Holds(m) if m.contains(PROOF_RULE) => {
                    proved += 1;
                    format!("  {}", st.paint(GREEN, "proof rule"))
                }
                Verdict::Holds(_) => format!("  {}", st.paint(AMBER, "bounded search")),
                _ => String::new(),
            };
            println!("\n  {} {}{basis}  {at}", st.badge(label), r.goal);
            let ink = Style::verdict_ink(label);
            match &r.verdict {
                Verdict::Holds(m)
                | Verdict::Unknown(m)
                | Verdict::Unsupported(m)
                | Verdict::Vacuous(m) => self.reason(st, ink, m),
                Verdict::Violated { summary, .. } => self.reason(st, ink, summary),
            }
            if let Some(d) = differ {
                let what = if d.conflict { "CONFLICT" } else { "differ" };
                let text = format!(
                    "engines {what}: ast {} ({}); vm {} ({})",
                    engine::kind(&d.ast),
                    engine::reason(&d.ast),
                    engine::kind(&d.vm),
                    engine::reason(&d.vm)
                );
                self.reason(st, if d.conflict { RED } else { AMBER }, &text);
            }
            if let Verdict::Violated {
                derivation,
                attack_trace,
                ..
            } = &r.verdict
            {
                if let Some((replay, isa)) = replay {
                    self.replay(st, replay, *isa);
                }
                if !derivation.is_empty() {
                    section(st, "attacker derives");
                    for d in derivation {
                        println!("        {d}");
                    }
                }
                section(st, "trace");
                for row in chart::draw(attack_trace, st.unicode, st.color) {
                    println!("        {row}");
                }
            }
        }
        self.summary(st, tally, proved);
        if tally[1] > 0 {
            let g = |unicode, ascii| if st.unicode { unicode } else { ascii };
            let legend = format!(
                "{} attacker action {dot} {} attacker computes {dot} {} dropped {dot} {} wrongly accepted",
                st.paint(RED, g("──▶", "-->")),
                st.paint(RED, g("◆", "*")),
                st.paint(RED, g("✕", "x")),
                st.paint(crate::style::ALERT, g("★", "!")),
                dot = st.dot()
            );
            println!(
                "  {}{legend}",
                st.paint(DIM, &format!("{:<KEY$}", "legend"))
            );
        }
        println!(
            "  {}{}",
            st.paint(DIM, &format!("{:<KEY$}", "rerun")),
            st.paint(DIM, self.rerun)
        );
    }

    fn text(&self, st: Style, text: &str) -> String {
        if self.full_values {
            text.to_string()
        } else {
            st.shorten_hex(text)
        }
    }

    fn pair(&self, st: Style, ink: &str, key: &str, value: &str) {
        let width = style::width().saturating_sub(2 + KEY).max(20);
        let mut aside = false;
        for (i, line) in style::wrap(&self.text(st, value), width).iter().enumerate() {
            let key = if i == 0 { key } else { "" };
            let split = match line.find("(default") {
                _ if aside => 0,
                Some(at) => at,
                None => line.len(),
            };
            aside |= split < line.len();
            println!(
                "  {}{}{}",
                st.paint(ink, &format!("{key:<KEY$}")),
                &line[..split],
                st.paint(DIM, &line[split..])
            );
        }
    }

    fn reason(&self, st: Style, ink: &str, message: &str) {
        let message = self.text(st, message);
        let (head, rest) = match message.split_once(": ") {
            Some((head, rest)) if head.len() <= 40 && !head.contains(['{', '(']) => {
                (Some(head), rest)
            }
            _ => (None, message.as_str()),
        };
        let gutter = st.paint(ink, st.gutter());
        let width = style::width().saturating_sub(BODY).max(20);
        let wrapped = |lead: &str, text: &str| {
            let pad = " ".repeat(lead.chars().count());
            for (i, line) in style::wrap(text, width - pad.len()).iter().enumerate() {
                let lead = if i == 0 { lead } else { &pad };
                println!("      {gutter} {}{line}", st.paint(DIM, lead));
            }
        };
        if let Some(head) = head {
            println!("      {gutter} {}", st.paint(BOLD, head));
        }
        if head == Some(BOUNDS) {
            let bullet = format!("{} ", st.dot());
            for part in split_top(rest, ',') {
                let part = part.strip_prefix("and ").unwrap_or(part);
                wrapped(&bullet, &group_numbers(part));
            }
            return;
        }
        for clause in rest.split("; ") {
            let Some((before, values, after)) = bindings(clause) else {
                wrapped("", clause);
                continue;
            };
            wrapped("", before);
            let key = values.iter().map(|(k, _)| k.chars().count()).max();
            let key = key.unwrap_or(0);
            for (k, v) in values {
                println!(
                    "      {gutter}     {} {v}",
                    st.paint(CYAN, &format!("{k:<key$}"))
                );
            }
            if !after.is_empty() {
                wrapped("", after);
            }
        }
    }

    fn replay(&self, st: Style, replay: &Replay, isa: u16) {
        section(st, "replay");
        let Replay::Confirmed { sha256, gas, steps } = replay else {
            let ink = match replay {
                Replay::NotReproduced(_) => RED,
                _ => AMBER,
            };
            let width = style::width().saturating_sub(BODY).max(20);
            for line in style::wrap(&replay.line(isa), width) {
                println!("        {}", st.paint(ink, &line));
            }
            return;
        };
        let dot = st.dot();
        println!(
            "        {} on vm-isa-{isa} {}",
            st.paint(GREEN, "confirmed"),
            st.paint(
                DIM,
                &format!(
                    "{dot} artifact {} {dot} gas {}",
                    self.text(st, sha256),
                    style::group_digits(*gas)
                )
            )
        );
        let grouped = by_session(steps);
        let steps: Vec<_> = if self.gas_detail {
            steps.iter().map(|(s, g)| (s.as_str(), *g)).collect()
        } else {
            grouped.iter().map(|(s, g)| (s.as_str(), *g)).collect()
        };
        for bar in tty::gas_bars(&steps, None) {
            println!("        {bar}");
        }
    }

    fn summary(&self, st: Style, tally: [usize; 5], proved: usize) {
        let labels = [
            ("holds", GREEN, true),
            ("violated", RED, true),
            ("unknown", AMBER, true),
            ("unsupported", DIM, false),
            ("vacuous", DIM, false),
        ];
        let parts: Vec<String> = labels
            .iter()
            .zip(tally)
            .filter(|((_, _, always), n)| *always || *n > 0)
            .map(|((name, ink, _), n)| {
                let ink = if n > 0 { ink } else { DIM };
                let count = st.paint(ink, &format!("{n} {name}"));
                if *name == "holds" && n > 0 {
                    let split = format!("({proved} proof rule, {} bounded)", n - proved);
                    format!("{count} {}", st.paint(DIM, &split))
                } else {
                    count
                }
            })
            .collect();
        let sep = format!(" {} ", st.paint(DIM, st.dot()));
        let time = st.paint(DIM, &format!("in {:.1}s", self.elapsed.as_secs_f64()));
        println!("\n  {}  {time}", parts.join(&sep));
    }
}

fn section(st: Style, title: &str) {
    println!("      {}", st.paint(DIM, title));
}

fn by_session(steps: &[(String, u64)]) -> Vec<(String, u64)> {
    let mut groups: Vec<(String, u64)> = Vec::new();
    for (name, gas) in steps {
        let group = name
            .rsplit_once(" (")
            .and_then(|(_, s)| s.strip_suffix(')'))
            .filter(|s| s.starts_with("session "))
            .unwrap_or("setup");
        match groups.iter_mut().find(|(g, _)| g == group) {
            Some((_, total)) => *total += gas,
            None => groups.push((group.to_string(), *gas)),
        }
    }
    groups
}

fn split_top(text: &str, sep: char) -> Vec<&str> {
    let (mut parts, mut depth, mut start) = (Vec::new(), 0usize, 0);
    for (i, c) in text.char_indices() {
        match c {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => depth = depth.saturating_sub(1),
            c if c == sep && depth == 0 => {
                parts.push(text[start..i].trim());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    parts.push(text[start..].trim());
    parts
}

type Bindings<'a> = (&'a str, Vec<(&'a str, &'a str)>, &'a str);

fn bindings(clause: &str) -> Option<Bindings<'_>> {
    let open = clause.find('{')?;
    let close = open + clause[open..].find('}')?;
    let values: Vec<_> = split_top(&clause[open + 1..close], ',')
        .into_iter()
        .map(|part| part.split_once(" = "))
        .collect::<Option<_>>()?;
    (values.len() >= 2).then(|| (clause[..open].trim(), values, clause[close + 1..].trim()))
}

fn group_numbers(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(|c: char| c.is_ascii_digit()) {
        let run = rest[start..]
            .find(|c: char| !c.is_ascii_digit())
            .map_or(rest.len(), |n| start + n);
        out += &rest[..start];
        match rest[start..run].parse::<u64>() {
            Ok(n) if run - start > 4 => out += &style::group_digits(n),
            _ => out += &rest[start..run],
        }
        rest = &rest[run..];
    }
    out + rest
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_gas_groups_by_session() {
        let steps = [
            ("P_setup", 1),
            ("V_setup", 2),
            ("P_step_commit_0 (session 0)", 10),
            ("V_verify (session 0)", 20),
            ("P_step_commit_0 (session 1)", 100),
        ]
        .map(|(n, g)| (n.to_string(), g));
        assert_eq!(
            by_session(&steps),
            [("setup", 3), ("session 0", 30), ("session 1", 100)].map(|(n, g)| (n.to_string(), g))
        );
    }

    #[test]
    fn split_top_ignores_nested_separators() {
        assert_eq!(
            split_top("a (b, c), d {e, f}, g", ','),
            ["a (b, c)", "d {e, f}", "g"]
        );
    }

    #[test]
    fn bindings_need_two_assignments() {
        let (before, values, after) =
            bindings("V accepted with {X = Point(ab), c = Scalar(cd)} but no P ran").unwrap();
        assert_eq!(before, "V accepted with");
        assert_eq!(values, [("X", "Point(ab)"), ("c", "Scalar(cd)")]);
        assert_eq!(after, "but no P ran");
        assert!(bindings("transcripts of {s*G == R + c*X} with one").is_none());
        assert!(bindings("on {X, R, c, s}").is_none());
    }

    #[test]
    fn only_long_decimal_words_are_grouped() {
        assert_eq!(
            group_numbers("33333333 work units (100000000 split), 8000 configuration(s)"),
            "33,333,333 work units (100,000,000 split), 8000 configuration(s)"
        );
    }
}
