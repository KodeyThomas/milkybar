pub const BOLD: &str = "1";
pub const DIM: &str = "2";
pub const RED: &str = "31";
pub const GREEN: &str = "32";
pub const AMBER: &str = "33";
pub const CYAN: &str = "36";
pub const ALERT: &str = "1;31";
pub const RESET: &str = "\x1b[0m";

#[derive(Clone, Copy)]
pub struct Style {
    pub color: bool,
    pub unicode: bool,
}

impl Style {
    pub fn detect() -> Self {
        Self {
            color: crate::diag::use_color(),
            unicode: crate::tty::unicode(),
        }
    }

    pub fn open(sgr: &str) -> String {
        format!("\x1b[{sgr}m")
    }

    pub fn paint(self, sgr: &str, text: &str) -> String {
        if self.color && !sgr.is_empty() {
            format!("\x1b[{sgr}m{text}{RESET}")
        } else {
            text.to_string()
        }
    }

    pub fn badge(self, label: &str) -> String {
        if !self.color {
            return format!("{:<13}", format!("[{label}]"));
        }
        let bg = match label {
            "HOLDS" => "42",
            "VIOLATED" => "41",
            "UNKNOWN" => "43",
            _ => "47",
        };
        self.paint(&format!("1;30;{bg}"), &format!(" {label:<11} "))
    }

    pub fn verdict_ink(label: &str) -> &'static str {
        match label {
            "HOLDS" => GREEN,
            "VIOLATED" => RED,
            "UNKNOWN" => AMBER,
            _ => DIM,
        }
    }

    pub fn dot(self) -> &'static str {
        if self.unicode { "·" } else { "-" }
    }

    pub fn gutter(self) -> &'static str {
        if self.unicode { "│" } else { "|" }
    }

    pub fn ellipsis(self) -> &'static str {
        if self.unicode { "…" } else { ".." }
    }

    pub fn shorten_hex(self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut run = String::new();
        let flush = |run: &mut String, out: &mut String| {
            if run.len() >= 32 {
                *out += &run[..8];
                *out += self.ellipsis();
                *out += &run[run.len() - 4..];
            } else {
                *out += run;
            }
            run.clear();
        };
        for c in text.chars() {
            if c.is_ascii_hexdigit() && !c.is_ascii_uppercase() {
                run.push(c);
            } else {
                flush(&mut run, &mut out);
                out.push(c);
            }
        }
        flush(&mut run, &mut out);
        out
    }
}

pub fn width() -> usize {
    std::env::var("COLUMNS")
        .ok()
        .and_then(|c| c.parse().ok())
        .map_or(96, |c: usize| c.clamp(60, 100))
}

pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split_whitespace() {
        let line = lines.last_mut().expect("one line");
        let used = line.chars().count();
        if used == 0 {
            line.push_str(word);
        } else if used + 1 + word.chars().count() <= width {
            line.push(' ');
            line.push_str(word);
        } else {
            lines.push(word.to_string());
        }
    }
    lines
}

pub fn group_digits(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Style = Style {
        color: false,
        unicode: false,
    };
    const RICH: Style = Style {
        color: true,
        unicode: true,
    };

    #[test]
    fn badges_snapshot() {
        let all = ["HOLDS", "VIOLATED", "UNKNOWN", "UNSUPPORTED", "VACUOUS"];
        assert_eq!(
            all.map(|l| PLAIN.badge(l)),
            [
                "[HOLDS]      ",
                "[VIOLATED]   ",
                "[UNKNOWN]    ",
                "[UNSUPPORTED]",
                "[VACUOUS]    "
            ]
        );
        assert_eq!(
            all.map(|l| RICH.badge(l)),
            [
                "\x1b[1;30;42m HOLDS       \x1b[0m",
                "\x1b[1;30;41m VIOLATED    \x1b[0m",
                "\x1b[1;30;43m UNKNOWN     \x1b[0m",
                "\x1b[1;30;47m UNSUPPORTED \x1b[0m",
                "\x1b[1;30;47m VACUOUS     \x1b[0m"
            ]
        );
    }

    #[test]
    fn paint_is_a_no_op_without_color() {
        assert_eq!(PLAIN.paint(RED, "x"), "x");
        assert_eq!(RICH.paint(RED, "x"), "\x1b[31mx\x1b[0m");
        assert_eq!(RICH.paint("", "x"), "x");
    }

    #[test]
    fn long_hex_is_shortened_and_short_hex_kept() {
        let hex = "fa10a4d2f5cc975ce8fd6a9ffca629946fa771a9af2e4564ad3196b37cfbff4a";
        assert_eq!(
            RICH.shorten_hex(&format!("X = Point({hex}), c = 0xdeadbeef")),
            "X = Point(fa10a4d2…ff4a), c = 0xdeadbeef"
        );
        assert_eq!(PLAIN.shorten_hex(hex), "fa10a4d2..ff4a");
        assert_eq!(PLAIN.shorten_hex("accepted, decade"), "accepted, decade");
    }

    #[test]
    fn wrap_breaks_on_words_and_keeps_long_ones() {
        assert_eq!(wrap("aa bb cc", 5), ["aa bb", "cc"]);
        assert_eq!(wrap("abcdefgh ij", 4), ["abcdefgh", "ij"]);
        assert_eq!(wrap("", 4), [""]);
    }

    #[test]
    fn digits_are_grouped_in_threes() {
        assert_eq!(group_digits(0), "0");
        assert_eq!(group_digits(999), "999");
        assert_eq!(group_digits(6_588_292), "6,588,292");
    }
}
