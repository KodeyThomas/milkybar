use std::io::{IsTerminal, Write};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::style::{ALERT, BOLD, CYAN, DIM, GREEN, RED, Style};

const FORCE_TTY: &str = "MILKYBAR_TEST_FORCE_TTY";

fn forced() -> bool {
    std::env::var_os(FORCE_TTY).is_some()
}

pub fn stdout_is_tty() -> bool {
    forced() || std::io::stdout().is_terminal()
}

pub fn stderr_is_tty() -> bool {
    forced() || std::io::stderr().is_terminal()
}

pub fn unicode() -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
        .is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("utf-8") || v.contains("utf8")
        })
}

fn glyph(st: Style, unicode: &'static str, ascii: &'static str) -> &'static str {
    if st.unicode { unicode } else { ascii }
}

fn detail(st: Style, detail: &str) -> String {
    let grouped: String = detail
        .split(' ')
        .map(|w| {
            let digits = w.trim_end_matches(',');
            match digits.parse::<u64>() {
                Ok(n) if digits.len() > 4 => {
                    format!("{}{}", crate::style::group_digits(n), &w[digits.len()..])
                }
                _ => w.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    st.paint(DIM, &grouped)
}

pub fn pass(name: &str, note: &str) {
    if !stdout_is_tty() {
        return println!("ok: {name} ({note})");
    }
    let st = Style::detect();
    let mark = st.paint(GREEN, glyph(st, "✓", "ok"));
    println!("  {mark} {name}  {}", detail(st, note));
}

pub fn fail(name: &str, note: &str) {
    if !stdout_is_tty() {
        return println!("FAIL {name} ({note})");
    }
    let st = Style::detect();
    let mark = st.paint(ALERT, glyph(st, "✗", "FAIL"));
    println!("  {mark} {name}  {}", st.paint(RED, note));
}

pub fn file_failed(path: &str, why: &str) {
    if !stdout_is_tty() {
        return println!("FAIL {path}: {why}");
    }
    let st = Style::detect();
    let mark = st.paint(ALERT, glyph(st, "✗", "FAIL"));
    println!(
        "\n{}\n  {mark} {}",
        st.paint(BOLD, path),
        st.paint(RED, why)
    );
}

pub fn file_header(path: &str) {
    if stdout_is_tty() {
        println!("\n{}", Style::detect().paint(BOLD, path));
    } else {
        println!("== {path} ==");
    }
}

pub fn tally(parts: &[(usize, &str, &str)], elapsed: Duration) -> String {
    let st = Style::detect();
    let sep = format!(" {} ", st.paint(DIM, st.dot()));
    let parts: Vec<String> = parts
        .iter()
        .map(|&(n, name, ink)| st.paint(if n > 0 { ink } else { DIM }, &format!("{n} {name}")))
        .collect();
    let time = st.paint(DIM, &format!("in {:.1}s", elapsed.as_secs_f64()));
    format!("  {}  {time}", parts.join(&sep))
}

pub struct Progress(Option<(Sender<()>, JoinHandle<()>)>);

impl Progress {
    pub fn start(message: impl Into<String>) -> Self {
        if !stderr_is_tty() || std::env::var("TERM").is_ok_and(|t| t == "dumb") {
            return Self(None);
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
        Self(Some((stop, draw)))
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
    let style = Style { color, unicode };
    format!(
        "{} {message}  {}",
        style.paint(CYAN, &spin.to_string()),
        style.paint(DIM, &format!("{secs:.1}s"))
    )
}

pub fn gas_bars(rows: &[(&str, u64)], limit: Option<u64>) -> Vec<String> {
    let (unicode, color) = (unicode(), crate::diag::use_color());
    let scale = limit.unwrap_or_else(|| rows.iter().map(|r| r.1).max().unwrap_or(0));
    let name_width = rows.iter().map(|r| r.0.chars().count()).max().unwrap_or(0);
    let gas_width = rows
        .iter()
        .map(|r| r.1.to_string().len())
        .max()
        .unwrap_or(0);
    rows.iter()
        .map(|&(name, gas)| {
            let bar = render_bar(gas, scale, unicode, color);
            let row = format!("{name:<name_width$} {bar} {gas:>gas_width$}");
            match limit.filter(|&l| l > 0) {
                None => row,
                Some(limit) => match gas as f64 * 100.0 / limit as f64 {
                    p if gas > 0 && p < 0.01 => format!("{row}  <0.01% of the limit"),
                    p => format!("{row}  {p:.2}% of the limit"),
                },
            }
        })
        .collect()
}

fn render_bar(gas: u64, scale: u64, unicode: bool, color: bool) -> String {
    const WIDTH: u64 = 24;
    let steps = if unicode { 8 } else { 1 };
    let filled = match scale {
        0 => 0,
        s => (u128::from(gas.min(s)) * u128::from(WIDTH * steps)).div_ceil(u128::from(s)) as u64,
    };
    let (full, part) = (filled / steps, filled % steps);
    let mut fill = (if unicode { "█" } else { "#" }).repeat(full as usize);
    if part > 0 {
        fill.push([' ', '▏', '▎', '▍', '▌', '▋', '▊', '▉'][part as usize]);
    }
    let empty = WIDTH as usize - full as usize - usize::from(part > 0);
    let rest = (if unicode { " " } else { "." }).repeat(empty);
    let (open, close) = if unicode { ('▕', '▏') } else { ('[', ']') };
    let fill = Style { color, unicode }.paint(CYAN, &fill);
    format!("{open}{fill}{rest}{close}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bars_snapshot() {
        assert_eq!(render_bar(3, 8, true, false), "▕█████████               ▏");
        assert_eq!(
            render_bar(1, 100, true, false),
            format!("▕▎{}▏", " ".repeat(23))
        );
        assert_eq!(
            render_bar(5, 7, true, false),
            format!("▕{}▎{}▏", "█".repeat(17), " ".repeat(6))
        );
        assert_eq!(
            render_bar(0, 0, true, false),
            format!("▕{}▏", " ".repeat(24))
        );
        assert_eq!(
            render_bar(1, 1000, false, false),
            format!("[#{}]", ".".repeat(23))
        );
        assert_eq!(
            render_bar(1, 2, false, false),
            format!("[{}{}]", "#".repeat(12), ".".repeat(12))
        );
        assert_eq!(
            render_bar(2, 2, false, true),
            format!("[\x1b[36m{}\x1b[0m]", "#".repeat(24))
        );
    }

    #[test]
    fn progress_frames_snapshot() {
        let t = Duration::from_millis(1300);
        assert_eq!(frame(0, t, "searching", true, false), "⠋ searching  1.3s");
        assert_eq!(frame(11, t, "searching", true, false), "⠙ searching  1.3s");
        assert_eq!(frame(0, t, "searching", false, false), "| searching  1.3s");
        assert_eq!(frame(3, t, "searching", false, false), "\\ searching  1.3s");
        assert_eq!(
            frame(1, t, "searching", false, true),
            "\x1b[36m/\x1b[0m searching  \x1b[2m1.3s\x1b[0m"
        );
    }
}
