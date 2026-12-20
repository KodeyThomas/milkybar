//! The flag parser every subcommand shares (WS19 M3). `main` parses the whole command line
//! against the command's [`Spec`] before any file is read, so an unknown command or flag, a flag
//! without its value and a missing or extra operand all exit 1 with the command's usage, as does
//! every usage error a command finds later through [`usage`]. Flags and operands may come in any
//! order; a flag's value is always the next argument, even when it starts with `-`.

use std::process;

/// The flags and operands of one command.
struct Spec {
    /// Flags that take no value.
    switches: &'static [&'static str],
    /// Flags that take the next argument as their value; any of them may repeat.
    options: &'static [&'static str],
    /// The fewest and the most operands (files, actions, codes).
    operands: (usize, usize),
}

const fn spec(
    switches: &'static [&'static str],
    options: &'static [&'static str],
    operands: (usize, usize),
) -> Spec {
    Spec {
        switches,
        options,
        operands,
    }
}

/// The spec of `cmd`; `lang audit` is its own command.
fn spec_of(cmd: &str, args: &[String]) -> Option<Spec> {
    let one = (1, 1);
    Some(match cmd {
        "lex" | "parse" | "check" | "explain" => spec(&[], &[], one),
        "run" => spec(
            &["--unchecked", "--trace"],
            &["--tamper", "--drop", "--seed", "--engine"],
            one,
        ),
        "vm-run" => spec(
            &["--unchecked", "--trace"],
            &[
                "--profile",
                "--gas",
                "--isa",
                "--tamper",
                "--drop",
                "--seed",
            ],
            one,
        ),
        "attack" => spec(
            &["--json", "--confirm-vm", "--no-confirm-vm"],
            &[
                "--profile",
                "--gas",
                "--isa",
                "--budget",
                "--seed",
                "--engine",
            ],
            one,
        ),
        "lang" if args.first().is_some_and(|a| a == "audit") => {
            spec(&[], &["--secret"], (2, usize::MAX))
        }
        "lang" => spec(
            &["--secrecy"],
            &["--fuel", "--mem", "--depth", "--bundle"],
            (2, 2),
        ),
        "compile" => spec(
            &["--emit-source-only"],
            &["--profile", "--gas", "--isa", "--out"],
            one,
        ),
        "fuzz" => spec(
            &["--unchecked"],
            &[
                "--profile",
                "--gas",
                "--isa",
                "--role",
                "--iterations",
                "--seed",
                "--replay",
            ],
            one,
        ),
        "lower" => spec(
            &["--allow-over-hard-cap"],
            &[
                "--entry",
                "--profile",
                "--gas",
                "--isa",
                "--mem",
                "--stack",
                "--depth",
                "--bytes-arg",
                "--bytes-result",
                "--arg",
                "--out",
                "--fuel",
                "--interp-mem",
                "--interp-depth",
                "--secret-arg",
                "--samples",
                "--seed",
                "--bundle",
            ],
            // `lower help` prints the usage; `parse_args` asks for the file.
            (1, 2),
        ),
        _ => return None,
    })
}

/// A parsed command line: the operands, and the flags in the order given.
#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    pub operands: Vec<String>,
    flags: Vec<(&'static str, Option<String>)>,
}

impl Args {
    /// Every flag in command-line order, with its value (`None` for a switch).
    pub fn flags(&self) -> impl Iterator<Item = (&'static str, Option<&str>)> {
        self.flags.iter().map(|(f, v)| (*f, v.as_deref()))
    }

    /// Whether the switch or option `flag` was given.
    pub fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|(f, _)| *f == flag)
    }

    /// The value of the last `flag` given.
    pub fn value(&self, flag: &str) -> Option<&str> {
        self.flags()
            .filter(|(f, _)| *f == flag)
            .last()
            .and_then(|(_, v)| v)
    }
}

/// Parse `args`, everything after the command name, against `cmd`'s spec.
fn try_parse(cmd: &str, args: &[String]) -> Result<Args, String> {
    let spec = spec_of(cmd, args).ok_or_else(|| format!("unknown command '{cmd}'"))?;
    let (mut operands, mut flags) = (Vec::new(), Vec::new());
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if !arg.starts_with('-') || arg == "-" {
            operands.push(arg.clone());
        } else if let Some(&flag) = spec.switches.iter().find(|&&f| f == arg) {
            flags.push((flag, None));
        } else if let Some(&flag) = spec.options.iter().find(|&&f| f == arg) {
            let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            flags.push((flag, Some(value.clone())));
        } else {
            return Err(format!("unknown flag '{arg}'"));
        }
    }
    let (min, max) = spec.operands;
    if operands.len() < min {
        return Err("missing operand".to_string());
    }
    if let Some(extra) = operands.get(max) {
        return Err(format!("unexpected argument '{extra}'"));
    }
    Ok(Args { operands, flags })
}

/// Parse `args`, everything after the command name, against `cmd`'s spec, or exit 1.
pub fn parse(cmd: &str, args: &[String]) -> Args {
    try_parse(cmd, args).unwrap_or_else(|e| usage(cmd, &e))
}

/// A usage error: the message, then `cmd`'s usage lines (every command's for an unknown one),
/// and exit 1.
pub fn usage(cmd: &str, message: &str) -> ! {
    // The usage lines end at the first line of the description, indented by two spaces.
    let synopsis = crate::help(cmd).map_or_else(crate::usage, |help| {
        help.lines()
            .take_while(|l| !l.starts_with("  ") || l.starts_with("       "))
            .collect::<Vec<_>>()
            .join("\n")
    });
    eprintln!("error: {message}\n{synopsis}");
    process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(cmd: &str, args: &[&str]) -> Result<Args, String> {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        try_parse(cmd, &args)
    }

    #[test]
    fn flags_and_operands_in_any_order() {
        let a = parse("run", &["--tamper", "x", "f.mb", "--trace", "--drop", "-y"]).unwrap();
        assert_eq!(a.operands, ["f.mb"]);
        let flags: Vec<_> = a.flags().collect();
        assert_eq!(
            flags,
            [
                ("--tamper", Some("x")),
                ("--trace", None),
                ("--drop", Some("-y"))
            ]
        );
        assert!(a.has("--trace") && !a.has("--unchecked"));
        assert_eq!(a.value("--tamper"), Some("x"));
    }

    #[test]
    fn the_last_value_wins() {
        let a = parse("vm-run", &["f.mb", "--gas", "1", "--gas", "2"]).unwrap();
        assert_eq!(a.value("--gas"), Some("2"));
        assert_eq!(a.value("--profile"), None);
    }

    #[test]
    fn usage_errors() {
        for (cmd, args, err) in [
            ("nope", &["f.mb"][..], "unknown command 'nope'"),
            ("check", &["f.mb", "--trace"], "unknown flag '--trace'"),
            ("run", &["f.mb", "--seed"], "--seed needs a value"),
            ("check", &[], "missing operand"),
            ("check", &["a.mb", "b.mb"], "unexpected argument 'b.mb'"),
            ("lang", &["check"], "missing operand"),
            ("lang", &["audit"], "missing operand"),
            (
                "lang",
                &["check", "f.mb", "--secret", "a.b"],
                "unknown flag '--secret'",
            ),
            (
                "lower",
                &["run", "f.mb", "--bogus"],
                "unknown flag '--bogus'",
            ),
        ] {
            assert_eq!(parse(cmd, args), Err(err.to_string()), "{cmd} {args:?}");
        }
    }

    #[test]
    fn lang_audit_takes_many_files() {
        let a = parse("lang", &["audit", "a.mb", "--secret", "f.k", "b.mb"]).unwrap();
        assert_eq!(a.operands, ["audit", "a.mb", "b.mb"]);
        assert_eq!(a.value("--secret"), Some("f.k"));
    }

    #[test]
    fn a_lone_dash_is_an_operand() {
        assert_eq!(parse("check", &["-"]).unwrap().operands, ["-"]);
    }
}
