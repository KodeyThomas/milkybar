use std::fmt::Write as _;
use std::process;

use crate::diag::Color;
use crate::secrets::ALLOW_SECRETS;
use crate::unified::LANGUAGE_NAMES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Programs,
    VmTools,
    Diagnostics,
}

impl Group {
    const ALL: [Self; 3] = [Self::Programs, Self::VmTools, Self::Diagnostics];

    fn heading(self) -> &'static str {
        match self {
            Self::Programs => "Programs",
            Self::VmTools => "VM tools",
            Self::Diagnostics => "Diagnostics",
        }
    }
}

pub struct Flag {
    pub name: &'static str,
    pub value: Option<&'static str>,
    pub desc: &'static str,
    pub hidden: bool,
    pub repeatable: bool,
}

pub struct Command {
    pub group: Group,
    pub path: &'static [&'static str],
    pub summary: &'static str,
    pub operands_syntax: &'static str,
    pub operands: (usize, usize),
    pub flags: &'static [Flag],
    pub shared: &'static [Flag],
    pub notes: &'static str,
}

impl Command {
    fn full_name(&self) -> String {
        self.path.join(" ")
    }

    fn all_flags(&self) -> impl Iterator<Item = &'static Flag> {
        self.flags.iter().chain(self.shared)
    }

    fn find_flag(&self, name: &str) -> Option<&'static Flag> {
        self.all_flags().find(|f| f.name == name)
    }

    fn synopsis(&self) -> String {
        let mut out = format!("Usage: milkybar {}", self.full_name());
        if !self.operands_syntax.is_empty() {
            let _ = write!(out, " {}", self.operands_syntax);
        }
        if self.all_flags().any(|f| !f.hidden) {
            out.push_str(" [options]");
        }
        out
    }
}

const fn switch(name: &'static str, desc: &'static str) -> Flag {
    Flag {
        name,
        value: None,
        desc,
        hidden: false,
        repeatable: false,
    }
}

const fn hidden_switch(name: &'static str, desc: &'static str) -> Flag {
    Flag {
        name,
        value: None,
        desc,
        hidden: true,
        repeatable: false,
    }
}

const fn opt(name: &'static str, value: &'static str, desc: &'static str) -> Flag {
    Flag {
        name,
        value: Some(value),
        desc,
        hidden: false,
        repeatable: false,
    }
}

const fn rep_opt(name: &'static str, value: &'static str, desc: &'static str) -> Flag {
    Flag {
        name,
        value: Some(value),
        desc,
        hidden: false,
        repeatable: true,
    }
}

const STDIN_FILENAME_FLAG: Flag = opt(
    "--stdin-filename",
    "PATH",
    "logical file path when reading from `-` (stdin)",
);

const JSON_FLAG: Flag = switch(
    "--json",
    "emit JSON Lines v2 on stdout and progress on stderr",
);

/// A seed gives every value that a command draws.
const SEED_HELP: &str = "0x plus 64 lowercase hex digits; printed to stderr, and as sensitive as every secret of the run";

const PROFILE_FLAG: Flag = opt(
    "--profile",
    "P",
    "VM profile: default (default) or researcher",
);

const GAS_FLAG: Flag = opt(
    "--gas",
    "N",
    "gas limit (required with --profile researcher)",
);

const CONTRACTS_FLAG: Flag = switch(
    "--contracts",
    "evaluate the `requires` and `ensures` clauses of every function that is called",
);

const PROJECT_FLAG: Flag = opt(
    "--project",
    "FILE",
    "take roots and options from project FILE; operands are targets (default: all)",
);

const PROJECT_TARGET_FLAG: Flag = opt(
    "--project",
    "FILE",
    "take root and options from project FILE; the operand is a target (default: the only one)",
);

const LOWER_PROFILE_FLAGS: &[Flag] = &[
    opt("--profile", "P", "required: default, researcher, or custom"),
    opt("--gas", "N", "gas limit (researcher, custom)"),
    opt("--mem", "N", "memory limit in bytes (custom)"),
    opt("--stack", "N", "stack limit (custom)"),
    opt("--depth", "N", "call-depth limit (custom)"),
    switch(
        "--allow-over-hard-cap",
        "allow limits above hard caps (custom)",
    ),
];

const COMMANDS: &[Command] = &[
    Command {
        group: Group::Programs,
        path: &["check"],
        summary: "Check a program: types, effects and secrecy",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            JSON_FLAG,
            STDIN_FILENAME_FLAG,
            switch("--all", "also lower and verify every VM entry"),
            switch(
                "--contracts",
                "lower the entries with their contracts evaluated (with --all)",
            ),
            opt(
                "--profile",
                "P",
                "VM profile for --all: default (default) or researcher",
            ),
            opt(
                "--gas",
                "N",
                "gas limit (required with --profile researcher)",
            ),
            opt(
                "--project",
                "FILE",
                "take roots and options from project FILE; operands are targets",
            ),
        ],
        shared: &[],
        notes: "Parse, resolve, type-check, check effects and check secrecy, including the secrecy of the\ncode generated for each role. Exits 1 on any error. --all then lowers every role entry, `pub fn`,\n`test` and `property` under the profile and verifies the artifacts, so a file that passes\na plain check can still fail there. Nothing is executed or written, and no protocol verdict\nis given.",
    },
    Command {
        group: Group::Programs,
        path: &["test"],
        summary: "Run the root's `test` blocks and properties",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            PROJECT_FLAG,
            JSON_FLAG,
            STDIN_FILENAME_FLAG,
            PROFILE_FLAG,
            GAS_FLAG,
            CONTRACTS_FLAG,
            switch(
                "--interpreter",
                "run on the reference interpreter instead of the VM",
            ),
            opt("--fuel", "N", "interpreter fuel limit (with --interpreter)"),
            opt(
                "--mem",
                "N",
                "interpreter memory limit in bytes (with --interpreter)",
            ),
            opt(
                "--depth",
                "N",
                "interpreter call-depth limit (with --interpreter)",
            ),
            opt(
                "--max-cases",
                "N",
                "cases to run per property before it is incomplete (default 65536)",
            ),
            opt(
                "--samples",
                "N",
                "draw N inputs per property at random instead of running every input",
            ),
            opt(
                "--sampler",
                "ID",
                "how --samples draws (default and only choice: uniform-v1)",
            ),
            opt(
                "--seed",
                "HEX",
                "0x plus 64 lowercase hex digits; makes --samples repeatable (default: random); printed, and as sensitive as every secret input",
            ),
        ],
        shared: &[],
        notes: "Make every check of `check`, lower and verify the root's tests and properties,\nthen run them in source order, tests first. A property runs on every input in order until\none fails or --max-cases have run, and passes only if every input completes. With --samples\nit runs on N drawn inputs instead, and passes as sampled if one is admissible and none fails.\nWith --contracts a false `requires` or `ensures` clause is a failure; without it, contracts\nare only type-checked and show nothing.\nTests and properties of imported modules and the protocol do not run. Exits 1 if a\ncheck or a test fails, if a property fails or is incomplete, or if the root has neither.",
    },
    Command {
        group: Group::Programs,
        path: &["run"],
        summary: "Run a protocol on the VM (one session)",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt("--profile", "P", "VM profile: default or researcher"),
            opt(
                "--gas",
                "N",
                "gas limit (required with --profile researcher)",
            ),
            rep_opt("--tamper", "VAR", "corrupt every message carrying VAR"),
            rep_opt("--drop", "VAR", "drop every message carrying VAR"),
            switch("--trace", "print each role's bindings, without the secrets"),
            switch(ALLOW_SECRETS, "print the secrets too (with --trace)"),
            switch(
                "--full-values",
                "print points, scalars and digests in full on a terminal",
            ),
            opt("--seed", "HEX", SEED_HELP),
            switch("--json", "emit JSON Lines v2 on stdout"),
            opt(
                "--stdin-filename",
                "PATH",
                "logical file path when reading from `-`",
            ),
            switch(
                "--contracts",
                "evaluate the contracts of the functions called",
            ),
            opt(
                "--events",
                "FILE",
                "replay the events in FILE on a protocol with handlers",
            ),
            opt(
                "--event-limit",
                "N",
                "events to dispatch before the run is incomplete (with --events, default 10000)",
            ),
            opt(
                "--policy",
                "P",
                "replay-v1 only prints sent messages, fifo-v1 also delivers them (with --events, default replay-v1)",
            ),
            opt(
                "--project",
                "FILE",
                "take root and options from project FILE; the operand is a target",
            ),
        ],
        shared: &[],
        notes: "Make every check of `check`, lower and verify the root's protocol, then run one session on\nthe VM and check every assert. Exits 1 if one fails or a role traps, 3 if the VM runs out of\ngas. `test` blocks do not run. Given a directory written by `build`, validate the selected\nbuild and run it without its sources; --trace then is not available. --tamper delivers another value of the same type. A name that no step\nsends is an error. --seed fixes the values the roles draw. Without it, a seed is taken and\nprinted to stderr only if they draw. With --contracts a false `requires` or `ensures` clause\nrejects the entry like a false assert; a build directory keeps the mode it was built with.\n\nA protocol with handlers needs --events. The events run by tick and then in the order of the\nfile. Each message that a handler sends is only printed, unless --policy fifo-v1 delivers it\nat the same tick, after the events of the file at that tick.\nVerification runs after the last event. Exits 1 if a role rejects it, if an event is\nrejected or has no handler, or if events are left at --event-limit. --tamper,\n--drop and --trace need a protocol with steps.\nA successful run is not a protocol verdict.\n\nThe seed gives every secret of the run to whoever has the source, so share it as you would\nshare them. Two runs with one seed that differ in a message can give a secret away without it:\nfrom two answers to different challenges, anybody can compute the key of a Schnorr prover.",
    },
    Command {
        group: Group::Programs,
        path: &["debug"],
        summary: "Open one session in the debugger or export its trace",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[opt(
            "--out",
            "TRACE.json",
            "export JSON instead of opening the debugger; never replace an existing file",
        )],
        shared: &[],
        notes: "Run one VM session under the default profile and open a local page in your browser.\nThe printed path stays in temporary storage. No server is started. Use --out on headless\nmachines to write milkybar-debug-1 JSON instead. The trace contains names, opcodes,\nsource positions and message sizes, not values, stack words, seed or source text.\nA failed entry is still recorded. Launch or export errors exit 1.",
    },
    Command {
        group: Group::Programs,
        path: &["build"],
        summary: "Build the protocol or a `pub fn` into an output directory",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            PROJECT_FLAG,
            opt(
                "--out",
                "DIR",
                "output directory (required without --project)",
            ),
            opt(
                "--entry",
                "NAME",
                "root protocol or `pub fn` to build (default: the protocol)",
            ),
            JSON_FLAG,
            STDIN_FILENAME_FLAG,
            PROFILE_FLAG,
            GAS_FLAG,
            CONTRACTS_FLAG,
        ],
        shared: &[],
        notes: "Make every check of `check`, lower and verify the selected entry, then write an\nimmutable build to DIR/NAME/builds/ and select it in DIR/NAME/current. A failure leaves the\nselected build unchanged. Neither tests nor the protocol run. With --contracts the build\nevaluates contracts whenever it runs, and records that it does.",
    },
    Command {
        group: Group::Programs,
        path: &["scan"],
        summary: "Search for attacks on every goal",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt(
                "--engine",
                "E",
                "ast (default), vm (symbolic VM at vm-isa-2), or both",
            ),
            opt(
                "--budget",
                "N",
                "attacker configurations to search (default 20000)",
            ),
            opt("--seed", "HEX", SEED_HELP),
            switch(
                ALLOW_SECRETS,
                "print the secrets of the sessions under attack",
            ),
            switch(
                "--json",
                "one JSON object per goal (see crates/milkybar-cli/README.md)",
            ),
            switch(
                "--no-confirm-vm",
                "skip the VM replay (--confirm-vm, the default, is a no-op)",
            ),
            switch(
                "--full-values",
                "print points, scalars and digests in full on a terminal",
            ),
            switch(
                "--gas-detail",
                "show replay gas per entry, not per session, on a terminal",
            ),
            hidden_switch("--confirm-vm", "replay attacks on the VM (default, no-op)"),
            opt("--profile", "P", "replay VM profile: default or researcher"),
            opt(
                "--gas",
                "N",
                "replay gas limit (required with --profile researcher)",
            ),
        ],
        shared: &[],
        notes: "Search for an attack on every goal. Exits 0 if every goal HOLDS or is VACUOUS, 1 on an\nerror, 2 on any VIOLATED, 3 otherwise (UNKNOWN, UNSUPPORTED or no goals), 4 when the VM\ncannot reproduce an attack, and 5 when --engine both finds conflicting verdicts.\nEach VIOLATED is replayed on the lowered roles; a protocol that does not compile keeps its\nverdict, marked unconfirmed. If the protocol declares a primitive or a `psk`, an attack that\nthe VM does not confirm is UNKNOWN instead, also with --no-confirm-vm.\n\nThe root is resolved and type-checked first, and a failure exits 1 without a verdict.\nA secrecy error of `check` does not stop the scan. If the protocol uses a construct that the\nengine cannot read, such as an integer or `if`, every goal is UNSUPPORTED and names it. So is every goal of a protocol with handlers, where any error stops the scan.\n\nThe report shows <secret> in place of a secret value; --dangerously-allow-secrets shows it.\nThe seed gives every secret of the run to whoever has the source, so share it as you would\nshare them.",
    },
    Command {
        group: Group::Programs,
        path: &["fuzz"],
        summary: "Fuzz one role's lowered implementation on the VM",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt("--role", "R", "role to fuzz"),
            opt("--profile", "P", "VM profile: default or researcher"),
            opt(
                "--gas",
                "N",
                "gas limit (required with --profile researcher)",
            ),
            opt("--iterations", "N", "fuzzing iterations"),
            opt("--seed", "HEX", "seed"),
            opt("--replay", "SCRIPT", "replay a saved script"),
            switch("--unchecked", "fuzz despite static errors"),
        ],
        shared: &[],
        notes: "Fuzz one role's lowered implementation on the VM. Exits 1 on an error, 2 on a finding,\n3 when the protocol cannot be fuzzed.",
    },
    Command {
        group: Group::Programs,
        path: &["audit"],
        summary: "List secret flows and explicit releases",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[PROJECT_TARGET_FLAG, STDIN_FILENAME_FLAG],
        shared: &[],
        notes: "Make every check of `check`, then list each release of role state and each sink a\nsecret reaches in the functions and role entries.",
    },
    Command {
        group: Group::Programs,
        path: &["inspect"],
        summary: "Print the typed definitions and the protocol plan",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            PROJECT_TARGET_FLAG,
            switch("--ir", "print the typed program and plan (required)"),
            STDIN_FILENAME_FLAG,
        ],
        shared: &[],
        notes: "Make every check of `check`, then print the result.",
    },
    Command {
        group: Group::Programs,
        path: &["fmt"],
        summary: "Lay out source without changing its tokens",
        operands_syntax: "<file.mb>...",
        operands: (1, usize::MAX),
        flags: &[
            opt(
                "--project",
                "FILE",
                "take roots from project FILE, with their imports; operands are targets (default: all)",
            ),
            switch(
                "--check",
                "write nothing, and print the path of each file that would change",
            ),
        ],
        shared: &[],
        notes: "Rewrite each file in the one layout of the unified language, which has no options and wraps\nno long line. Tokens and comments stay as they are. `-` reads standard input and writes\nthe result to standard output. A file only has to parse: its imports are not read, and no\nother check is made. A file that does not parse is reported and stays unchanged, and the\nothers are still formatted. With --project the files are the roots of the selected targets\nand the modules they import from the directory of the project file. Exits 1 if a file could not be formatted, or if --check finds\none that would change.",
    },
    Command {
        group: Group::Programs,
        path: &["lsp"],
        summary: "Show diagnostics in an editor (LSP on stdin and stdout)",
        operands_syntax: "",
        operands: (0, 0),
        flags: &[],
        shared: &[],
        notes: "Speak the Language Server Protocol 3.17 on standard input and output. The editor starts\nthis command. For the text on screen it shows what `check` reports, and it finds\ndocument symbols, definitions of functions and their calls, and formats a document as `fmt`\ndoes. It checks the open files and the\ntargets of `milkybar.json` in the folder that the editor opens. No test, property or session\nruns, no file is written, and no protocol verdict is given. Exits 0 after `shutdown` and\n`exit`, 1 without `shutdown`, and 2 if a message header is malformed.",
    },
    Command {
        group: Group::VmTools,
        path: &["lower", "exec"],
        summary: "Execute a compiled artifact with its manifest",
        operands_syntax: "<artifact.mbvm>",
        operands: (1, 1),
        flags: &[
            opt(
                "--entry",
                "NAME",
                "entry name (<artifact>.<NAME>.manifest.json)",
            ),
            rep_opt("--arg", "VALUE", "positional argument value"),
        ],
        shared: LOWER_PROFILE_FLAGS,
        notes: "Execute a compiled artifact with its sidecar manifest.",
    },
    Command {
        group: Group::VmTools,
        path: &["lower", "ct"],
        summary: "Check constant-time behavior across samples",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt("--entry", "NAME", "entry function name (required)"),
            rep_opt(
                "--secret-arg",
                "NAME",
                "mark a parameter secret (replaces qualifiers)",
            ),
            rep_opt("--arg", "NAME=VALUE", "pin a public parameter value"),
            opt("--samples", "N", "number of samples"),
            opt("--seed", "N", "PRNG seed"),
            rep_opt(
                "--bytes-arg",
                "NAME=K",
                "bytes parameter width in 32-byte words",
            ),
            opt("--bytes-result", "K", "bytes result width in 32-byte words"),
        ],
        shared: LOWER_PROFILE_FLAGS,
        notes: "Check an entry for secret-dependent branches and memory addresses across samples.\nExits 0 if no leak observed, 1 on an error, 2 on a leak, 3 if a sample traps or exhausts gas.",
    },
    Command {
        group: Group::Diagnostics,
        path: &["explain"],
        summary: "Explain a diagnostic code, such as L0203",
        operands_syntax: "<CODE>",
        operands: (1, 1),
        flags: &[],
        shared: &[],
        notes: "",
    },
];

const GROUPS: &[&str] = &["lower"];

fn find_command(path: &[&str]) -> Option<&'static Command> {
    COMMANDS.iter().find(|c| c.path == path)
}

fn is_group(name: &str) -> bool {
    GROUPS.contains(&name)
}

fn group_commands(group: &str) -> impl Iterator<Item = &'static Command> {
    COMMANDS
        .iter()
        .filter(move |c| c.path.len() == 2 && c.path[0] == group)
}

fn group_summary(group: &str) -> &'static str {
    match group {
        "lower" => "Execute or constant-time-check VM artifacts",
        _ => "",
    }
}

pub fn root_help() -> String {
    let mut out = String::from(
        "Milkybar -- cryptographic protocol & implementation verifier\n\n\
         Usage: milkybar [--color <auto|always|never>] <command> [args]\n",
    );
    let width = COMMANDS
        .iter()
        .map(|c| c.full_name().len() + 1 + c.operands_syntax.len())
        .max()
        .unwrap_or(0)
        + 2;
    for group in Group::ALL {
        let _ = writeln!(out, "\n{}:", group.heading());
        for cmd in COMMANDS.iter().filter(|c| c.group == group) {
            let label = format!("{} {}", cmd.full_name(), cmd.operands_syntax);
            let _ = writeln!(out, "  {label:<width$}{}", cmd.summary);
        }
    }
    let _ = writeln!(
        out,
        "\nGlobal options:\n  {:<width$}Colorize terminal diagnostics (default: auto)\n  {:<width$}Print the version and language names, and exit\n  {:<width$}Show help\n\n\
         Examples:\n  milkybar check examples/goals/schnorr.mb\n  milkybar test examples/lang/modmul256.mb\n\n\
         Run `milkybar help <command>` or `milkybar <command> --help` for details.",
        "--color <auto|always|never>", "--version", "-h, --help",
    );
    out.trim_end().to_string()
}

pub fn group_help(group: &str) -> Option<String> {
    if !is_group(group) {
        return None;
    }
    let mut out = format!(
        "Usage: milkybar {group} <action> [args]\n\n{}\n\nActions:\n",
        group_summary(group)
    );
    let width = group_commands(group)
        .map(|c| c.path[1].len() + 1 + c.operands_syntax.len())
        .max()
        .unwrap_or(0)
        + 2;
    for cmd in group_commands(group) {
        let label = format!("{} {}", cmd.path[1], cmd.operands_syntax);
        let _ = writeln!(out, "  {label:<width$}{}", cmd.summary);
    }
    let _ = write!(
        out,
        "\nRun `milkybar help {group} <action>` or `milkybar {group} <action> --help` for details."
    );
    Some(out)
}

pub fn command_help(cmd: &Command) -> String {
    let mut out = cmd.synopsis();
    let _ = write!(out, "\n\n{}", cmd.summary);
    if !cmd.notes.is_empty() {
        let _ = write!(out, "\n\n{}", cmd.notes);
    }
    let visible: Vec<&Flag> = cmd.all_flags().filter(|f| !f.hidden).collect();
    if !visible.is_empty() {
        out.push_str("\n\nOptions:");
        let label_of = |f: &Flag| match f.value {
            Some(v) if f.repeatable => format!("{} {v}...", f.name),
            Some(v) => format!("{} {v}", f.name),
            None => f.name.to_string(),
        };
        let width = visible.iter().map(|f| label_of(f).len()).max().unwrap_or(0) + 2;
        for f in visible {
            let label = label_of(f);
            let _ = write!(out, "\n  {label:<width$}{}", f.desc);
        }
    }
    out
}

pub fn synopsis(topic: &str) -> String {
    let parts: Vec<&str> = topic.split_whitespace().collect();
    if let Some(cmd) = find_command(&parts) {
        return cmd.synopsis();
    }
    if parts.len() == 1 && is_group(parts[0]) {
        return format!("Usage: milkybar {} <action> [args]", parts[0]);
    }
    "Usage: milkybar [--color <auto|always|never>] <command> [args]".to_string()
}

fn help_for_topic(topic: &[&str]) -> Option<String> {
    match topic {
        [] => Some(root_help()),
        [single] if is_group(single) => group_help(single),
        _ => find_command(topic).map(command_help),
    }
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b_chars: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b_chars.len()).collect();
    let mut curr = vec![0usize; b_chars.len() + 1];
    for (i, ac) in a.chars().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in b_chars.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b_chars.len()]
}

fn unique_suggestion<S: AsRef<str>>(
    typed: &str,
    candidates: impl Iterator<Item = S>,
) -> Option<String> {
    let mut best = 3usize;
    let mut match_name: Option<String> = None;
    let mut tied = false;
    for cand in candidates {
        let name = cand.as_ref();
        let d = edit_distance(typed, name);
        if d == 0 || d > 2 {
            continue;
        }
        if d < best {
            best = d;
            match_name = Some(name.to_string());
            tied = false;
        } else if d == best {
            tied = true;
        }
    }
    if tied { None } else { match_name }
}

fn suggest_topic(typed: &str) -> Option<String> {
    let all = COMMANDS
        .iter()
        .map(Command::full_name)
        .chain(GROUPS.iter().map(std::string::ToString::to_string));
    unique_suggestion(typed, all)
}

fn suggest_action(group: &str, typed: &str) -> Option<String> {
    let actions = group_commands(group).map(|c| c.path[1]);
    unique_suggestion(typed, actions).map(|a| format!("{group} {a}"))
}

fn with_suggestion(msg: String, suggestion: Option<String>) -> String {
    match suggestion {
        Some(s) => format!("{msg}\n\ndid you mean '{s}'?"),
        None => msg,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Args {
    pub operands: Vec<String>,
    flags: Vec<(&'static str, Option<String>)>,
}

impl Args {
    pub fn flags(&self) -> impl Iterator<Item = (&'static str, Option<&str>)> {
        self.flags.iter().map(|(f, v)| (*f, v.as_deref()))
    }

    pub fn has(&self, flag: &str) -> bool {
        self.flags.iter().any(|(f, _)| *f == flag)
    }

    pub fn value(&self, flag: &str) -> Option<&str> {
        self.flags()
            .filter(|(f, _)| *f == flag)
            .last()
            .and_then(|(_, v)| v)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Run {
        cmd: &'static str,
        args: Args,
        color: Option<Color>,
    },
    Help {
        text: String,
        color: Option<Color>,
    },
    Version {
        color: Option<Color>,
    },
}

#[derive(Debug, PartialEq, Eq)]
struct CliError {
    message: String,
    synopsis: Option<String>,
}

fn take_color_at(args: &[String], idx: &mut usize) -> Result<Option<Color>, String> {
    let cur = &args[*idx];
    let raw = if cur == "--color" {
        *idx += 1;
        args.get(*idx).map(|s| {
            *idx += 1;
            s.as_str()
        })
    } else if let Some(rest) = cur.strip_prefix("--color=") {
        *idx += 1;
        Some(rest)
    } else {
        return Ok(None);
    };
    match raw.and_then(Color::parse) {
        Some(c) => Ok(Some(c)),
        None => Err("--color needs auto, always or never".to_string()),
    }
}

fn take_leading_color(args: &[String], idx: &mut usize) -> Result<Option<Color>, String> {
    let mut color = None;
    while *idx < args.len() {
        match take_color_at(args, idx)? {
            Some(c) => color = Some(c),
            None => break,
        }
    }
    Ok(color)
}

fn is_flag_name(arg: &str) -> bool {
    let name = arg.strip_prefix("--");
    name.is_some_and(|name| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
}

fn unknown_flag_message(cmd: &Command, flag: &str) -> String {
    if cmd.path.len() == 2 {
        let owners: Vec<String> = group_commands(cmd.path[0])
            .filter(|c| c.path != cmd.path && c.find_flag(flag).is_some())
            .map(|c| format!("`{}`", c.full_name()))
            .collect();
        if !owners.is_empty() {
            return format!("`{flag}` can only apply to {}", owners.join(", "));
        }
    }
    format!("unknown flag '{flag}'")
}

fn parse_for_command(
    cmd: &'static Command,
    tail: &[String],
    initial_color: Option<Color>,
    prefix_action: Option<&str>,
) -> Result<Invocation, CliError> {
    let mut operands = Vec::new();
    if let Some(action) = prefix_action {
        operands.push(action.to_string());
    }
    let mut flags = Vec::new();
    let mut color = initial_color;
    let mut saw_help = false;
    let mut first_error: Option<String> = None;
    let mut idx = 0;
    // What stands in the wrong place there may be a secret argument of the entry.
    let is_quiet = cmd.path == ["lower", "exec"];

    while idx < tail.len() {
        if let Some(c) = take_color_at(tail, &mut idx).map_err(|message| CliError {
            message,
            synopsis: None,
        })? {
            color = Some(c);
            continue;
        }
        let arg = &tail[idx];
        idx += 1;
        if matches!(arg.as_str(), "-h" | "--help") {
            saw_help = true;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            operands.push(arg.clone());
        } else if let Some(flag) = cmd.find_flag(arg) {
            if flag.value.is_some() {
                let value = tail.get(idx).ok_or_else(|| CliError {
                    message: format!("{} needs a value", flag.name),
                    synopsis: Some(cmd.synopsis()),
                })?;
                idx += 1;
                flags.push((flag.name, Some(value.clone())));
            } else {
                flags.push((flag.name, None));
            }
        } else if first_error.is_none() {
            first_error = Some(if is_quiet && !is_flag_name(arg) {
                format!("unknown flag at argument {idx} after `{}`", cmd.full_name())
            } else {
                unknown_flag_message(cmd, arg)
            });
        }
    }

    if saw_help {
        return Ok(Invocation::Help {
            text: command_help(cmd),
            color,
        });
    }
    if let Some(message) = first_error {
        return Err(CliError {
            message,
            synopsis: Some(cmd.synopsis()),
        });
    }
    let user_operands = usize::from(prefix_action.is_some());
    let count = operands.len() - user_operands;
    let (min, max) = if flags.iter().any(|(flag, _)| *flag == "--project") {
        (0, usize::MAX)
    } else {
        cmd.operands
    };
    if count < min {
        return Err(CliError {
            message: "missing operand".to_string(),
            synopsis: Some(cmd.synopsis()),
        });
    }
    if count > max {
        let extra = &operands[user_operands + max];
        let at = tail.iter().rposition(|arg| arg == extra);
        return Err(CliError {
            message: match at.filter(|_| is_quiet) {
                Some(at) => {
                    let (at, cmd) = (at + 1, cmd.full_name());
                    format!("unexpected argument {at} after `{cmd}` (a value needs --arg)")
                }
                None => format!("unexpected argument '{extra}'"),
            },
            synopsis: Some(cmd.synopsis()),
        });
    }
    Ok(Invocation::Run {
        cmd: cmd.path[0],
        args: Args { operands, flags },
        color,
    })
}

fn parse_help_topic(tail: &[String], initial_color: Option<Color>) -> Result<Invocation, CliError> {
    let mut color = initial_color;
    let mut parts = Vec::new();
    let mut idx = 0;
    while idx < tail.len() {
        if let Some(c) = take_color_at(tail, &mut idx).map_err(|message| CliError {
            message,
            synopsis: None,
        })? {
            color = Some(c);
            continue;
        }
        let arg = &tail[idx];
        idx += 1;
        if matches!(arg.as_str(), "-h" | "--help") {
            continue;
        }
        parts.push(arg.as_str());
    }
    if let Some(text) = help_for_topic(&parts) {
        return Ok(Invocation::Help { text, color });
    }
    let joined = parts.join(" ");
    Err(CliError {
        message: with_suggestion(
            format!("unknown help topic '{joined}'"),
            suggest_topic(&joined),
        ),
        synopsis: None,
    })
}

fn try_parse_invocation(argv: &[String]) -> Result<Invocation, CliError> {
    let mut idx = 1;
    let color = take_leading_color(argv, &mut idx).map_err(|message| CliError {
        message,
        synopsis: None,
    })?;
    let Some(cmd_name) = argv.get(idx).map(String::as_str) else {
        return Err(CliError {
            message: String::new(),
            synopsis: Some(root_help()),
        });
    };
    idx += 1;

    match cmd_name {
        "-h" | "--help" => {
            return Ok(Invocation::Help {
                text: root_help(),
                color,
            });
        }
        "--version" => return Ok(Invocation::Version { color }),
        "help" => return parse_help_topic(&argv[idx..], color),
        _ => {}
    }

    if is_group(cmd_name) {
        let color = take_leading_color(argv, &mut idx)
            .map_err(|message| CliError {
                message,
                synopsis: None,
            })?
            .or(color);
        let Some(action) = argv.get(idx).map(String::as_str) else {
            return Err(CliError {
                message: format!("missing `{cmd_name}` action"),
                synopsis: group_help(cmd_name),
            });
        };
        idx += 1;
        if matches!(action, "-h" | "--help") {
            return Ok(Invocation::Help {
                text: group_help(cmd_name).expect("known group"),
                color,
            });
        }
        if action == "help" {
            let mut topic = vec![cmd_name.to_string()];
            topic.extend(argv[idx..].iter().cloned());
            return parse_help_topic(&topic, color);
        }
        let Some(cmd) = find_command(&[cmd_name, action]) else {
            return Err(CliError {
                message: with_suggestion(
                    format!("unknown `{cmd_name}` action '{action}'"),
                    suggest_action(cmd_name, action),
                ),
                synopsis: group_help(cmd_name),
            });
        };
        return parse_for_command(cmd, &argv[idx..], color, Some(action));
    }

    let Some(cmd) = find_command(&[cmd_name]) else {
        return Err(CliError {
            message: with_suggestion(
                format!("unknown command '{cmd_name}'"),
                suggest_topic(cmd_name),
            ),
            synopsis: Some(synopsis("")),
        });
    };
    parse_for_command(cmd, &argv[idx..], color, None)
}

pub fn parse_cli(argv: &[String]) -> (&'static str, Args) {
    match try_parse_invocation(argv) {
        Ok(Invocation::Run { cmd, args, color }) => {
            crate::diag::set_color(color.unwrap_or(Color::Auto));
            (cmd, args)
        }
        Ok(Invocation::Help { text, color }) => {
            crate::diag::set_color(color.unwrap_or(Color::Auto));
            println!("{}", paint_help(&text));
            process::exit(0);
        }
        Ok(Invocation::Version { color }) => {
            crate::diag::set_color(color.unwrap_or(Color::Auto));
            println!("milkybar {}", env!("CARGO_PKG_VERSION"));
            println!("language: {}", LANGUAGE_NAMES.join(", "));
            process::exit(0);
        }
        Err(err) => {
            if !err.message.is_empty() {
                eprintln!("error: {}", err.message);
            }
            if let Some(syn) = err.synopsis {
                eprintln!("{syn}");
            }
            process::exit(1);
        }
    }
}

pub fn usage(topic: &str, message: &str) -> ! {
    eprintln!("error: {message}\n{}", synopsis(topic));
    process::exit(1);
}

fn paint_help(text: &str) -> String {
    use crate::style::{BOLD, CYAN, DIM, Style};

    let st = Style::detect();
    if !crate::tty::stdout_is_tty() || !st.color {
        return text.to_string();
    }
    let mut examples = false;
    text.lines()
        .map(|line| {
            let body = line.trim_start();
            let indent = &line[..line.len() - body.len()];
            if indent.is_empty() {
                examples = body == "Examples:";
                return match body.split_once(": ") {
                    Some(("Usage", rest)) => format!("{} {rest}", st.paint(BOLD, "Usage:")),
                    _ if body.ends_with(':') => st.paint(BOLD, body),
                    _ => line.to_string(),
                };
            }
            if examples {
                return format!("{indent}{}", st.paint(CYAN, body));
            }
            let gap = body.find("  ").or_else(|| body.find("> ").map(|i| i + 1));
            match gap {
                Some(gap) if indent.len() <= 4 => {
                    let (name, about) = body.split_at(gap);
                    let name: Vec<String> = name
                        .split(' ')
                        .map(|word| {
                            let operand = word.starts_with('<')
                                || word.chars().all(|c| c.is_ascii_uppercase() || c == '.');
                            st.paint(if operand { DIM } else { CYAN }, word)
                        })
                        .collect();
                    format!("{indent}{}{about}", name.join(" "))
                }
                _ => line.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invoke(args: &[&str]) -> Result<Invocation, CliError> {
        let mut argv = vec!["milkybar".to_string()];
        argv.extend(args.iter().map(std::string::ToString::to_string));
        try_parse_invocation(&argv)
    }

    #[test]
    fn flags_and_operands_in_any_order() {
        let Invocation::Run { cmd, args, color } =
            invoke(&["run", "--tamper", "x", "f.mb", "--trace", "--drop", "-y"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(cmd, "run");
        assert_eq!(color, None);
        assert_eq!(args.operands, ["f.mb"]);
        let flags: Vec<_> = args.flags().collect();
        assert_eq!(
            flags,
            [
                ("--tamper", Some("x")),
                ("--trace", None),
                ("--drop", Some("-y"))
            ]
        );
        assert!(args.has("--trace") && !args.has("--json"));
        assert_eq!(args.value("--tamper"), Some("x"));
    }

    #[test]
    fn the_last_value_wins() {
        let Invocation::Run { args, .. } =
            invoke(&["run", "f.mb", "--gas", "1", "--gas", "2"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(args.value("--gas"), Some("2"));
        assert_eq!(args.value("--profile"), None);
    }

    #[test]
    fn option_values_are_not_misread_as_global_flags() {
        let Invocation::Run { args, color, .. } = invoke(&[
            "lower",
            "exec",
            "missing.mbvm",
            "--entry",
            "f",
            "--profile",
            "default",
            "--arg",
            "--help",
        ])
        .unwrap() else {
            panic!("expected Run, not Help");
        };
        assert_eq!(args.value("--arg"), Some("--help"));
        assert_eq!(color, None);

        let Invocation::Run { args, color, .. } = invoke(&[
            "run",
            "missing.mb",
            "--tamper",
            "--color=never",
            "--color",
            "always",
        ])
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(args.value("--tamper"), Some("--color=never"));
        assert_eq!(color, Some(Color::Always));
    }

    #[test]
    fn color_before_and_after_command_last_wins() {
        let Invocation::Run { color, args, .. } =
            invoke(&["--color", "never", "check", "--color=always", "f.mb"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(color, Some(Color::Always));
        assert_eq!(args.operands, ["f.mb"]);

        let err = invoke(&["check", "f.mb", "--color", "sometimes"]).unwrap_err();
        assert_eq!(err.message, "--color needs auto, always or never");
    }

    #[test]
    fn usage_errors() {
        for (args, err) in [
            (&["nope", "f.mb"][..], "unknown command 'nope'"),
            (&["check", "f.mb", "--trace"], "unknown flag '--trace'"),
            (&["run", "f.mb", "--seed"], "--seed needs a value"),
            (&["check"], "missing operand"),
            (&["check", "a.mb", "b.mb"], "unexpected argument 'b.mb'"),
            (&["fmt"], "missing operand"),
            (&["lower", "exec"], "missing operand"),
            (
                &["lower", "exec", "f.mbvm", "--samples", "2"],
                "`--samples` can only apply to `lower ct`",
            ),
            (
                &["lower", "exec", "f.mbvm", "--bogus"],
                "unknown flag '--bogus'",
            ),
            (&["check", "f.mb", "--unified"], "unknown flag '--unified'"),
            (&["lang", "check", "f.mb"], "unknown command 'lang'"),
        ] {
            assert_eq!(invoke(args).unwrap_err().message, err, "{args:?}");
        }
    }

    #[test]
    fn suggestions_are_unique_and_bounded() {
        assert_eq!(suggest_topic("chek").as_deref(), Some("check"));
        assert_eq!(suggest_topic("lower exc").as_deref(), Some("lower exec"));
        assert_eq!(suggest_topic("scna").as_deref(), Some("scan"));
        assert_eq!(suggest_topic("frobnicate"), None);
        assert_eq!(
            suggest_action("lower", "exc").as_deref(),
            Some("lower exec")
        );
    }

    #[test]
    fn fmt_takes_many_files() {
        let Invocation::Run { args, .. } = invoke(&["fmt", "a.mb", "--check", "b.mb"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(args.operands, ["a.mb", "b.mb"]);
        assert!(args.has("--check"));
    }

    #[test]
    fn a_lone_dash_is_an_operand() {
        let Invocation::Run { args, .. } = invoke(&["check", "-"]).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(args.operands, ["-"]);
    }
}
