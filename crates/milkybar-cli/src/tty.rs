//! Terminal graphics: verdict badges on stdout and a progress line on stderr.
//!
//! Both are drawn only when their stream is a terminal; anywhere else (a pipe,
//! a file, CI) the output is the plain text, byte for byte. Color follows
//! `--color` and `NO_COLOR` (see [`crate::diag`]); glyphs fall back to ASCII
//! when the locale is not UTF-8.

use std::io::{IsTerminal, Write};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Test-only hook: when set, stdout and stderr count as terminals.
const FORCE_TTY: &str = "MILKYBAR_TEST_FORCE_TTY";

fn forced() -> bool {
    std::env::var_os(FORCE_TTY).is_some()
}

fn stdout_is_tty() -> bool {
    forced() || std::io::stdout().is_terminal()
}

pub fn stderr_is_tty() -> bool {
    forced() || std::io::stderr().is_terminal()
}

/// Whether the terminal takes UTF-8: the first set of `LC_ALL`, `LC_CTYPE`
/// and `LANG` names it. Unset everywhere means the C locale, so ASCII.
fn unicode() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
        .is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("utf-8") || v.contains("utf8")
        })
}

fn render_badge(label: &str, color: bool) -> String {
    if !color {
        return format!("{:<13}", format!("[{label}]"));
    }
    // Bold black on a background; the label, not the color, carries the meaning.
    let bg = match label {
        "HOLDS" => "42",
        "ATTACK" => "41",
        "UNKNOWN" => "43",
        _ => "47",
    };
    format!("\x1b[1;30;{bg}m {label:<11} \x1b[0m")
}

/// The verdict line: `line N: GOAL  LABEL` when piped, the badge first on a terminal.
pub fn verdict_line(line: usize, goal: &str, label: &str) -> String {
    if stdout_is_tty() {
        let badge = render_badge(label, crate::diag::use_color());
        format!("  {badge} line {line}: {goal}")
    } else {
        format!("  line {line}: {goal}  {label}")
    }
}

/// A live status line on stderr, redrawn at most ten times a second and
/// cleared when dropped. Inert unless stderr is a terminal (and not `TERM=dumb`).
pub struct Progress(Option<(Sender<()>, JoinHandle<()>)>);

impl Progress {
    pub fn start(message: impl Into<String>) -> Progress {
        if !stderr_is_tty() || std::env::var("TERM").is_ok_and(|t| t == "dumb") {
            return Progress(None);
        }
        let message = message.into();
        let (unicode, color) = (unicode(), crate::diag::use_color());
        let (stop, stopped) = mpsc::channel();
        let draw = thread::spawn(move || {
            let start = Instant::now();
            let mut stderr = std::io::stderr();
            for tick in 0.. {
                let line = frame(tick, start.elapsed(), &message, unicode, color);
                let _ = write!(stderr, "\r\x1b[2K{line}");
                let _ = stderr.flush();
                match stopped.recv_timeout(Duration::from_millis(100)) {
                    Err(RecvTimeoutError::Timeout) => {}
                    _ => break,
                }
            }
            let _ = write!(stderr, "\r\x1b[2K");
            let _ = stderr.flush();
        });
        Progress(Some((stop, draw)))
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if let Some((stop, draw)) = self.0.take() {
            let _ = stop.send(());
            let _ = draw.join();
        }
    }
}

fn frame(tick: usize, elapsed: Duration, message: &str, unicode: bool, color: bool) -> String {
    const BRAILLE: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    const ASCII: [char; 4] = ['|', '/', '-', '\\'];
    let spin = if unicode {
        BRAILLE[tick % BRAILLE.len()]
    } else {
        ASCII[tick % ASCII.len()]
    };
    let secs = elapsed.as_secs_f64();
    if color {
        format!("\x1b[36m{spin}\x1b[0m {message}  \x1b[2m{secs:.1}s\x1b[0m")
    } else {
        format!("{spin} {message}  {secs:.1}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn badges_snapshot() {
        let all = ["HOLDS", "ATTACK", "UNKNOWN", "UNSUPPORTED", "VACUOUS"];
        let plain: Vec<String> = all.iter().map(|l| render_badge(l, false)).collect();
        assert_eq!(
            plain,
            [
                "[HOLDS]      ",
                "[ATTACK]     ",
                "[UNKNOWN]    ",
                "[UNSUPPORTED]",
                "[VACUOUS]    "
            ]
        );
        let colored: Vec<String> = all.iter().map(|l| render_badge(l, true)).collect();
        assert_eq!(
            colored,
            [
                "\x1b[1;30;42m HOLDS       \x1b[0m",
                "\x1b[1;30;41m ATTACK      \x1b[0m",
                "\x1b[1;30;43m UNKNOWN     \x1b[0m",
                "\x1b[1;30;47m UNSUPPORTED \x1b[0m",
                "\x1b[1;30;47m VACUOUS     \x1b[0m"
            ]
        );
    }

    #[test]
    fn progress_frames_snapshot() {
        let t = Duration::from_millis(1300);
        assert_eq!(frame(0, t, "searching", true, false), "⠋ searching  1.3s");
        assert_eq!(frame(11, t, "searching", true, false), "⠙ searching  1.3s");
        // ASCII fallback.
        assert_eq!(frame(0, t, "searching", false, false), "| searching  1.3s");
        assert_eq!(frame(3, t, "searching", false, false), "\\ searching  1.3s");
        assert_eq!(
            frame(1, t, "searching", false, true),
            "\x1b[36m/\x1b[0m searching  \x1b[2m1.3s\x1b[0m"
        );
    }
}
