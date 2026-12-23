use std::fmt::Write as _;
use std::process;

use crate::diag::Color;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Protocols,
    Implementations,
    Unified,
    VmTools,
    Diagnostics,
}

impl Group {
    const ALL: [Self; 5] = [
        Self::Protocols,
        Self::Implementations,
        Self::Unified,
        Self::VmTools,
        Self::Diagnostics,
    ];

    fn heading(self) -> &'static str {
        match self {
            Self::Protocols => "Protocols",
            Self::Implementations => "Implementations",
            Self::Unified => "Unified language (preview)",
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

const fn hidden_opt(name: &'static str, value: &'static str, desc: &'static str) -> Flag {
    Flag {
        name,
        value: Some(value),
        desc,
        hidden: true,
        repeatable: false,
    }
}

const JSON_FLAG: Flag = switch("--json", "emit structured JSON Lines diagnostics on stdout");

const STDIN_FILENAME_FLAG: Flag = opt(
    "--stdin-filename",
    "PATH",
    "logical file path when reading from `-` (stdin)",
);

const UNIFIED_FLAG: Flag = switch(
    "--unified",
    "read the file as the unified language preview (required)",
);

const UNIFIED_JSON_FLAG: Flag = switch(
    "--json",
    "emit unified JSON Lines v2 on stdout and progress on stderr",
);

const UNIFIED_PROFILE_FLAG: Flag = opt(
    "--profile",
    "P",
    "VM profile: default (default) or researcher",
);

const UNIFIED_GAS_FLAG: Flag = opt(
    "--gas",
    "N",
    "gas limit (required with --profile researcher)",
);

const UNIFIED_CONTRACTS_FLAG: Flag = switch(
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
        group: Group::Protocols,
        path: &["check"],
        summary: "Run the static analyzer",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            JSON_FLAG,
            STDIN_FILENAME_FLAG,
            switch(
                "--unified",
                "check a unified language root (preview); --json then emits JSON Lines v2",
            ),
            switch(
                "--all",
                "also lower and verify every VM entry (with --unified)",
            ),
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
                "take roots and options from project FILE; operands are targets (with --unified)",
            ),
        ],
        shared: &[],
        notes: "Exits 1 on any error.\n\nWith --unified: parse, resolve, type-check, check effects and check secrecy, including the\nsecrecy of the code generated for each role. --all then lowers every role entry, `pub fn`,\n`test` and `property` under the profile and verifies the artifacts, so a file that passes\na plain check can still fail there. Nothing is executed or written, and no protocol verdict\nis given.",
    },
    Command {
        group: Group::Protocols,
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
            switch("--unchecked", "run despite static errors"),
            switch("--trace", "print each role's bindings"),
            switch(
                "--full-values",
                "print points, scalars and digests in full on a terminal",
            ),
            opt(
                "--seed",
                "HEX",
                "0x plus 64 lowercase hex digits; printed to stderr",
            ),
            hidden_opt("--engine", "E", "execution engine (only `vm` is accepted)"),
            switch(
                "--unified",
                "run a unified language root or build directory (preview)",
            ),
            switch(
                "--json",
                "emit unified JSON Lines v2 on stdout (with --unified)",
            ),
            opt(
                "--stdin-filename",
                "PATH",
                "logical file path when reading from `-` (with --unified)",
            ),
            switch(
                "--contracts",
                "evaluate the contracts of the functions called (with --unified)",
            ),
            opt(
                "--events",
                "FILE",
                "replay the events in FILE on a protocol with handlers (with --unified)",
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
                "take root and options from project FILE; the operand is a target (with --unified)",
            ),
        ],
        shared: &[],
        notes: "Run the protocol's lowered roles on the VM, one session on concrete values, and check\nevery assert. Exits 1 if one fails or a role traps, 3 if the VM runs out of gas.\n\nWith --unified: make every check of `check --unified`, lower and verify the root's\nprotocol, then run one session. `test` blocks do not run. Given a directory written by\n`build --unified`, validate the selected build and run it without its sources; --trace then\nis not available. --tamper delivers another value of the same type. A name that no step\nsends is an error. --seed fixes the values the roles draw. Without it, a seed is taken and\nprinted to stderr only if they draw. With --contracts a false `requires` or `ensures` clause\nrejects the entry like a false assert; a build directory keeps the mode it was built with.\n\nA protocol with handlers needs --events. The events run by tick and then in the order of the\nfile. Each message that a handler sends is only printed, unless --policy fifo-v1 delivers it\nat the same tick, after the events of the file at that tick.\nVerification runs after the last event. Exits 1 if a role rejects it, if an event is\nrejected or has no handler, or if events are left at --event-limit. --tamper,\n--drop and --trace need a protocol with steps.\nA successful run is not a protocol verdict.",
    },
    Command {
        group: Group::Protocols,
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
            opt(
                "--seed",
                "HEX",
                "0x plus 64 lowercase hex digits; printed to stderr",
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
            switch(
                "--unified",
                "scan the protocol of a unified language root (preview)",
            ),
            opt("--profile", "P", "replay VM profile: default or researcher"),
            opt(
                "--gas",
                "N",
                "replay gas limit (required with --profile researcher)",
            ),
        ],
        shared: &[],
        notes: "Search for an attack on every goal. Exits 0 if every goal HOLDS or is VACUOUS, 1 on an\nerror, 2 on any VIOLATED, 3 otherwise (UNKNOWN, UNSUPPORTED or no goals), 4 when the VM\ncannot reproduce an attack, and 5 when --engine both finds conflicting verdicts.\nEach VIOLATED is replayed on the lowered roles; a protocol that does not compile keeps its\nverdict, marked unconfirmed.\n\nWith --unified: resolve and type-check the root first, and exit 1 without a verdict if that\nfails. A secrecy error of `check --unified` does not stop the scan. If the protocol uses a\nconstruct that the engine cannot read, such as an integer or `if`, every goal is UNSUPPORTED\nand names it. So is every goal of a protocol with handlers, where any error stops the scan.",
    },
    Command {
        group: Group::Protocols,
        path: &["compile"],
        summary: "Lower every role to verified VM artifacts",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt("--profile", "P", "VM profile: default or researcher"),
            opt(
                "--gas",
                "N",
                "gas limit (required with --profile researcher)",
            ),
            switch(
                "--emit-source-only",
                "stop after generating type-checked source",
            ),
            switch(
                "--legacy-sidecars",
                "write self-contained milkybar-lower-manifest-2 sidecars, without shared source maps",
            ),
            opt("--out", "DIR", "output directory"),
        ],
        shared: &[],
        notes: "Generate the implementation of every role and lower each entry to a verified artifact.",
    },
    Command {
        group: Group::Protocols,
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
            switch(
                "--unified",
                "read the file as the unified language (preview)",
            ),
        ],
        shared: &[],
        notes: "Fuzz one role's lowered implementation on the VM. Exits 1 on an error, 2 on a finding,\n3 when the protocol cannot be fuzzed.",
    },
    Command {
        group: Group::Protocols,
        path: &["vm-run"],
        summary: "Run lowered roles on the VM with an explicit profile",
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
            opt(
                "--seed",
                "HEX",
                "0x plus 64 lowercase hex digits; printed to stderr",
            ),
            switch("--unchecked", "run despite static errors"),
            switch("--trace", "print each role's bindings"),
            switch(
                "--full-values",
                "print points, scalars and digests in full on a terminal",
            ),
        ],
        shared: &[],
        notes: "`milkybar run` on the lowered roles, one session on the VM, printing the same lines.\nExits as `run` does.",
    },
    Command {
        group: Group::Protocols,
        path: &["lex"],
        summary: "Print the tokens of a protocol",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[],
        shared: &[],
        notes: "",
    },
    Command {
        group: Group::Protocols,
        path: &["parse"],
        summary: "Print the syntax tree of a protocol",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[],
        shared: &[],
        notes: "",
    },
    Command {
        group: Group::Implementations,
        path: &["lang", "check"],
        summary: "Type-check an implementation-language file",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            switch("--secrecy", "fail on secrecy warnings and print counts"),
            JSON_FLAG,
            STDIN_FILENAME_FLAG,
        ],
        shared: &[],
        notes: "Fails on a secret reaching a sink.",
    },
    Command {
        group: Group::Implementations,
        path: &["lang", "run"],
        summary: "Run `test` blocks in the interpreter",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt("--fuel", "N", "interpreter fuel limit"),
            opt("--mem", "N", "interpreter memory limit (bytes)"),
            opt("--depth", "N", "interpreter call-depth limit"),
        ],
        shared: &[],
        notes: "",
    },
    Command {
        group: Group::Implementations,
        path: &["lang", "test"],
        summary: "Compile, check secrecy, and run `test` blocks on the VM",
        operands_syntax: "<file.mb>...",
        operands: (1, usize::MAX),
        flags: &[
            opt("--profile", "P", "VM profile: default or researcher"),
            opt(
                "--gas",
                "N",
                "gas limit (required with --profile researcher)",
            ),
            switch(
                "--interpreter",
                "run tests on the reference interpreter instead of the VM",
            ),
            opt(
                "--fuel",
                "N",
                "interpreter fuel limit (requires --interpreter)",
            ),
            opt(
                "--mem",
                "N",
                "interpreter memory limit in bytes (requires --interpreter)",
            ),
            opt(
                "--depth",
                "N",
                "interpreter call-depth limit (requires --interpreter)",
            ),
        ],
        shared: &[],
        notes: "Compile each root file once, check secrecy, and run its root `test` blocks on vm-isa-2\nin source order (or on the reference interpreter with --interpreter). Continues across\nfiles; exits 1 if any root fails to compile, fails secrecy, has no `test` blocks, or has\na failing test.",
    },
    Command {
        group: Group::Implementations,
        path: &["lang", "ir"],
        summary: "Print typed IR",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[],
        shared: &[],
        notes: "",
    },
    Command {
        group: Group::Implementations,
        path: &["lang", "audit"],
        summary: "List `declassify` sites and secret sinks",
        operands_syntax: "<file.mb>...",
        operands: (1, usize::MAX),
        flags: &[rep_opt("--secret", "FN.PARAM", "mark a parameter `secret`")],
        shared: &[],
        notes: "Compile the files as one program and list every `declassify` and every sink a secret\nreaches, one per line. Exits 1 on an error.",
    },
    Command {
        group: Group::Unified,
        path: &["test"],
        summary: "Run the root's `test` blocks and properties",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            UNIFIED_FLAG,
            PROJECT_FLAG,
            UNIFIED_JSON_FLAG,
            STDIN_FILENAME_FLAG,
            UNIFIED_PROFILE_FLAG,
            UNIFIED_GAS_FLAG,
            UNIFIED_CONTRACTS_FLAG,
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
                "0x plus 64 lowercase hex digits; makes --samples repeatable (default: random)",
            ),
        ],
        shared: &[],
        notes: "Make every check of `check --unified`, lower and verify the root's tests and properties,\nthen run them in source order, tests first. A property runs on every input in order until\none fails or --max-cases have run, and passes only if every input completes. With --samples\nit runs on N drawn inputs instead, and passes as sampled if one is admissible and none fails.\nWith --contracts a false `requires` or `ensures` clause is a failure; without it, contracts\nare only type-checked and show nothing.\nTests and properties of imported modules and the protocol do not run. Exits 1 if a\ncheck or a test fails, if a property fails or is incomplete, or if the root has neither.",
    },
    Command {
        group: Group::Unified,
        path: &["build"],
        summary: "Build the protocol or a `pub fn` into an output directory",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            UNIFIED_FLAG,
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
            UNIFIED_JSON_FLAG,
            STDIN_FILENAME_FLAG,
            UNIFIED_PROFILE_FLAG,
            UNIFIED_GAS_FLAG,
            UNIFIED_CONTRACTS_FLAG,
        ],
        shared: &[],
        notes: "Make every check of `check --unified`, lower and verify the selected entry, then write an\nimmutable build to DIR/NAME/builds/ and select it in DIR/NAME/current. A failure leaves the\nselected build unchanged. Neither tests nor the protocol run. With --contracts the build\nevaluates contracts whenever it runs, and records that it does.",
    },
    Command {
        group: Group::Unified,
        path: &["audit"],
        summary: "List secret flows and explicit releases",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[UNIFIED_FLAG, PROJECT_TARGET_FLAG, STDIN_FILENAME_FLAG],
        shared: &[],
        notes: "Make every check of `check --unified`, then list each release of role state and each sink a\nsecret reaches in the functions and role entries.",
    },
    Command {
        group: Group::Unified,
        path: &["inspect"],
        summary: "Print the typed definitions and the protocol plan",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            UNIFIED_FLAG,
            PROJECT_TARGET_FLAG,
            switch("--ir", "print the typed program and plan (required)"),
            STDIN_FILENAME_FLAG,
        ],
        shared: &[],
        notes: "Make every check of `check --unified`, then print the result.",
    },
    Command {
        group: Group::Unified,
        path: &["fmt"],
        summary: "Lay out source without changing its tokens",
        operands_syntax: "<file.mb>...",
        operands: (1, usize::MAX),
        flags: &[
            UNIFIED_FLAG,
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
        group: Group::Unified,
        path: &["lsp"],
        summary: "Show diagnostics in an editor (LSP on stdin and stdout)",
        operands_syntax: "",
        operands: (0, 0),
        flags: &[switch(
            "--unified",
            "read the open files as the unified language preview (required)",
        )],
        shared: &[],
        notes: "Speak the Language Server Protocol 3.17 on standard input and output. The editor starts\nthis command. For the text on screen it shows what `check --unified` reports, and it finds\ndocument symbols, definitions of functions and their calls, and formats a document as `fmt`\ndoes. It checks the open files and the\ntargets of `milkybar.json` in the folder that the editor opens. No test, property or session\nruns, no file is written, and no protocol verdict is given. Exits 0 after `shutdown` and\n`exit`, 1 without `shutdown`, and 2 if a message header is malformed.",
    },
    Command {
        group: Group::VmTools,
        path: &["lower", "compile"],
        summary: "Lower an entry to a verified artifact and manifest",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt("--entry", "NAME", "entry function name (required)"),
            opt("--out", "ARTIFACT", "output artifact path (required)"),
            rep_opt(
                "--bytes-arg",
                "NAME=K",
                "bytes parameter width in 32-byte words",
            ),
            opt("--bytes-result", "K", "bytes result width in 32-byte words"),
        ],
        shared: LOWER_PROFILE_FLAGS,
        notes: "Lower an entry to a verified vm-isa-2 artifact and sidecar manifest.",
    },
    Command {
        group: Group::VmTools,
        path: &["lower", "run"],
        summary: "Lower and execute an entry on the VM",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt("--entry", "NAME", "entry function name (required)"),
            rep_opt("--arg", "VALUE", "positional argument value"),
            rep_opt(
                "--bytes-arg",
                "NAME=K",
                "bytes parameter width in 32-byte words",
            ),
            opt("--bytes-result", "K", "bytes result width in 32-byte words"),
        ],
        shared: LOWER_PROFILE_FLAGS,
        notes: "Lower and execute an entry on the reference VM.",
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
            switch(
                "--unified",
                "read the file as the unified language (preview)",
            ),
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
        group: Group::VmTools,
        path: &["lower", "run-tests"],
        summary: "Run `test` blocks differentially (interpreter vs VM)",
        operands_syntax: "<file.mb>",
        operands: (1, 1),
        flags: &[
            opt("--fuel", "N", "interpreter fuel limit"),
            opt("--interp-mem", "N", "interpreter memory limit (bytes)"),
            opt("--interp-depth", "N", "interpreter call-depth limit"),
        ],
        shared: LOWER_PROFILE_FLAGS,
        notes: "Run `test` blocks differentially between the interpreter and the VM.",
    },
    Command {
        group: Group::Diagnostics,
        path: &["explain"],
        summary: "Explain a diagnostic code, such as M0004",
        operands_syntax: "<CODE>",
        operands: (1, 1),
        flags: &[],
        shared: &[],
        notes: "",
    },
];

const GROUPS: &[&str] = &["lang", "lower"];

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
        "lang" => "Type-check, run, inspect, or audit implementation-language files",
        "lower" => "Lower, execute, test, or constant-time-check VM artifacts",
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
        "\nGlobal options:\n  {:<width$}Colorize terminal diagnostics (default: auto)\n  {:<width$}Print the version and exit\n  {:<width$}Show help\n\n\
         Examples:\n  milkybar check examples/goals/schnorr.mb\n  milkybar lang check examples/lang/modmul256.mb\n\n\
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
            first_error = Some(unknown_flag_message(cmd, arg));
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
        return Err(CliError {
            message: format!("unexpected argument '{extra}'"),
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
        assert!(args.has("--trace") && !args.has("--unchecked"));
        assert_eq!(args.value("--tamper"), Some("x"));
    }

    #[test]
    fn the_last_value_wins() {
        let Invocation::Run { args, .. } =
            invoke(&["vm-run", "f.mb", "--gas", "1", "--gas", "2"]).unwrap()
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
            "run",
            "missing.mb",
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
            (&["lang", "check"], "missing operand"),
            (&["lang", "audit"], "missing operand"),
            (
                &["lang", "check", "f.mb", "--secret", "a.b"],
                "`--secret` can only apply to `lang audit`",
            ),
            (
                &["lower", "run", "f.mb", "--bogus"],
                "unknown flag '--bogus'",
            ),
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
        assert_eq!(
            suggest_action("lang", "chck").as_deref(),
            Some("lang check")
        );
    }

    #[test]
    fn lang_audit_takes_many_files() {
        let Invocation::Run { args, .. } =
            invoke(&["lang", "audit", "a.mb", "--secret", "f.k", "b.mb"]).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(args.operands, ["audit", "a.mb", "b.mb"]);
        assert_eq!(args.value("--secret"), Some("f.k"));
    }

    #[test]
    fn a_lone_dash_is_an_operand() {
        let Invocation::Run { args, .. } = invoke(&["check", "-"]).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(args.operands, ["-"]);
    }
}
