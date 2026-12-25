use crate::style::{ALERT, BOLD, CYAN, DIM, GREEN, RED, Style};

struct Send<'a> {
    step: &'a str,
    from: &'a str,
    to: &'a str,
    kind: &'a str,
    var: &'a str,
    value: &'a str,
}

fn send(line: &str) -> Option<Send<'_>> {
    let (step, rest) = line.strip_prefix("  [")?.split_once("] ")?;
    let (head, value) = rest.split_once(": ")?;
    let mut words = head.split(' ');
    let (from, arrow, to) = (words.next()?, words.next()?, words.next()?);
    let (kind, var) = (words.next()?, words.next()?);
    (arrow == "->" && words.next().is_none()).then_some(Send {
        step,
        from,
        to,
        kind,
        var,
        value,
    })
}

pub fn render(stdout: &str, full_values: bool) -> String {
    let st = Style::detect();
    let text = |s: &str| {
        if full_values {
            s.to_string()
        } else {
            st.shorten_hex(s)
        }
    };
    let sends: Vec<_> = stdout.lines().filter_map(send).collect();
    let width =
        |f: for<'a> fn(&Send<'a>) -> &'a str| sends.iter().map(|s| f(s).len()).max().unwrap_or(0);
    let (step, from, to, var) = (
        width(|s| s.step),
        width(|s| s.from),
        width(|s| s.to),
        width(|s| s.var),
    );
    let arrow = if st.unicode { "→" } else { "->" };
    let (tick, cross) = if st.unicode {
        ("✓", "✗")
    } else {
        ("ok", "FAIL")
    };
    let mut out = String::new();
    let mut checks = false;
    for line in stdout.lines() {
        let row = if let Some(name) = line.strip_prefix("protocol ") {
            format!("{} {}", st.paint(DIM, "protocol"), st.paint(BOLD, name))
        } else if let Some(number) = line.strip_prefix("session ") {
            format!("\n{} {}", st.paint(DIM, "session"), st.paint(BOLD, number))
        } else if let Some(s) = send(line) {
            let value = match s.value.split_once("  (TAMPERED, sent ") {
                Some((got, sent)) => format!(
                    "{}  {}",
                    st.paint(RED, &text(got)),
                    st.paint(
                        ALERT,
                        &format!(
                            "TAMPERED, sent {}",
                            text(sent.strip_suffix(')').unwrap_or(sent))
                        )
                    )
                ),
                None if matches!(s.value, "DROPPED" | "NOT SENT") => st.paint(ALERT, s.value),
                None => text(s.value),
            };
            let reveal = if s.kind == "reveal" { " reveal" } else { "" };
            format!(
                "  {}  {:<from$} {arrow} {:<to$}  {}  {value}{}",
                st.paint(DIM, &format!("{:<step$}", s.step)),
                s.from,
                s.to,
                st.paint(CYAN, &format!("{:<var$}", s.var)),
                st.paint(DIM, reveal),
            )
        } else if let Some(role) = line
            .strip_prefix("  role ")
            .and_then(|l| l.strip_suffix(':'))
        {
            format!("\n  {} {}", st.paint(DIM, "role"), st.paint(BOLD, role))
        } else if let Some((name, value)) =
            line.strip_prefix("    ").and_then(|l| l.split_once(" = "))
        {
            format!("    {}  {}", st.paint(CYAN, name), text(value))
        } else if let Some((check, status)) = line
            .strip_prefix("  ")
            .and_then(|l| l.rsplit_once(": "))
            .filter(|(_, s)| matches!(*s, "PASS" | "FAIL" | "NOT RUN"))
        {
            let gap = if checks { "" } else { "\n" };
            checks = true;
            let (mark, ink) = match status {
                "PASS" => (tick, GREEN),
                "FAIL" => (cross, ALERT),
                _ => ("-", DIM),
            };
            format!(
                "{gap}  {} {check}  {}",
                st.paint(ink, mark),
                st.paint(ink, status)
            )
        } else {
            line.to_string()
        };
        out += &row;
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_parse_and_other_lines_do_not() {
        let s = send("  [commit] Prover -> Verifier send R: Point(ab)").unwrap();
        assert_eq!(
            (s.step, s.from, s.to, s.kind, s.var, s.value),
            ("commit", "Prover", "Verifier", "send", "R", "Point(ab)")
        );
        assert!(send("  verify Verifier line 37: PASS").is_none());
        assert!(send("    R = Point(ab)").is_none());
    }
}
