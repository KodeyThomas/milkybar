mod bundle;
mod events;
mod fuzz;
pub mod project;
mod property;
mod report;
mod scan;
mod session;

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write;
use std::path::Path;
use std::process;
use std::slice;
use std::time::Instant;

use milkybar_core::codes;
use milkybar_core::drbg::parse_seed_arg;
use milkybar_host::build::sidecar::{map_path, sidecar_path};
use milkybar_host::build::{
    self, BYTECODE, ENTRY_MANIFEST, Kind, PROTOCOL_MANIFEST, RoleNonce, SOURCE_MAP, described,
    unsupported,
};
use milkybar_host::json::escaped;
use milkybar_lang::ir::Blame;
use milkybar_lang::preview::{self, Checked, Loaded, group};
use milkybar_lang::property::{Domain, Sampler, UNIFORM_V1};
use milkybar_lang::value::Value;
use milkybar_lang::wide::DEFAULT_INTEGER_BITS;
use milkybar_lang::{
    Diagnostic, InterpOptions, OpenCalls, Severity, SourceMap, Span, audit, contract, ir, module,
    pretty_type, secrecy,
};
use milkybar_lower::{
    LowerError, LowerErrorKind, Lowered, LoweredSet, LoweredTestDriver, Lowerer, Manifest,
    flat_entry,
};
use milkybar_proto::artifact::Artifacts;
use milkybar_proto::encoding::Encoding;
use milkybar_proto::events::{Limits, Policy, Supply};
use milkybar_proto::manifest::{artifact_path, direct_to_json, events_to_json};
use milkybar_proto::plan::{Direct, Events, Oversized, Program, Rejected};
use milkybar_proto::{AssertKind, Backend};
use milkybar_source::Stage;
use milkybar_vm::verifier::{ISA_VERSION, RejectReason};
use milkybar_vm::{Outcome, Profile, VerifiedArtifact};

use crate::exec::{ArtifactSidecar, sidecar_json};
use crate::flags::{Args, usage};
use crate::lower::hex_of;
use crate::options::{faults, named_profile};
use crate::timing::{phase, work_counts};
use crate::tty::print_gas;
pub use fuzz::fuzz;
pub use scan::scan;

use bundle::{Draft, Payload};
use property::{Cases, Engine, Sampling, evaluate};
use report::{Finding, Report, Status};
use session::{Entries, Entry, Faults, MAX_SESSIONS, Runnable, describe_stop, own_rejections};

const ANALYSIS: [Stage; 5] = [
    Stage::Parse,
    Stage::Resolve,
    Stage::Type,
    Stage::Effects,
    Stage::Secrecy,
];

const MAX_CASES: u64 = 65_536;

enum Action<'a> {
    Check(Option<Profile>),
    Test {
        profile: Option<Profile>,
        interpreter: InterpOptions,
        max_cases: u64,
        samples: Option<Samples>,
    },
    Build {
        entry: Option<&'a str>,
        out: &'a Path,
        profile: Profile,
    },
    Run {
        profile: Profile,
        session: session::Request,
        supply: Option<Supply>,
    },
    Audit,
    Inspect,
}

struct Samples {
    requested: u64,
    seed: Option<[u8; 32]>,
}

impl Action<'_> {
    fn max_integer_bits(&self) -> u64 {
        let profile = match self {
            Self::Check(profile) | Self::Test { profile, .. } => profile.as_ref(),
            Self::Build { profile, .. } | Self::Run { profile, .. } => Some(profile),
            Self::Audit | Self::Inspect => None,
        };
        profile.map_or(DEFAULT_INTEGER_BITS, Profile::max_integer_bits)
    }

    fn stages(&self, loaded: Option<&Loaded>) -> Vec<Stage> {
        let (tests, properties) = loaded.map_or((0, 0), |l| (l.root_tests, l.root_properties));
        let after: &[Stage] = match self {
            Self::Check(None) | Self::Inspect => &[],
            Self::Audit => &[Stage::Lower],
            Self::Check(Some(_)) => &[Stage::Lower, Stage::Verify],
            Self::Test { profile: None, .. } => &[],
            Self::Test { .. } => &[Stage::Lower, Stage::Verify],
            Self::Build { .. } => &[Stage::Lower, Stage::Verify, Stage::Publish],
            Self::Run { .. } => &[Stage::Lower, Stage::Verify, Stage::Execute],
        };
        let mut stages = [&ANALYSIS, after].concat();
        if matches!(self, Self::Test { .. }) {
            stages.extend((tests > 0 || properties == 0).then_some(Stage::Test));
            stages.extend((properties > 0).then_some(Stage::Property));
        }
        stages
    }
}

fn refuse_profile(cmd: &str, args: &Args, why: &str) {
    if args.has("--profile") || args.has("--gas") {
        usage(cmd, &format!("`--profile` and `--gas` {why}"));
    }
}

fn positive(cmd: &str, args: &Args, flag: &str) -> Option<u64> {
    args.value(flag).map(|raw| {
        let count = raw.parse().ok().filter(|n| *n > 0);
        count.unwrap_or_else(|| {
            usage(
                cmd,
                &format!("{flag} needs a positive integer, got `{raw}`"),
            )
        })
    })
}

fn sessions(cmd: &str, args: &Args) -> usize {
    let Some(count) = positive(cmd, args, "--sessions") else {
        return 1;
    };
    let allowed = usize::try_from(count).ok().filter(|n| *n <= MAX_SESSIONS);
    allowed.unwrap_or_else(|| {
        let message = format!("--sessions takes at most {MAX_SESSIONS}, got `{count}`");
        usage(cmd, &message)
    })
}

fn supply(cmd: &str, args: &Args) -> Option<Supply> {
    let limit = positive(cmd, args, "--event-limit");
    let policy = args.value("--policy").map(|name| {
        Policy::named(name).unwrap_or_else(|| {
            let known = Policy::ALL.map(|policy| format!("`{}`", policy.name()));
            let message = format!("--policy needs {}, got `{name}`", known.join(" or "));
            usage(cmd, &message)
        })
    });
    let Some(file) = args.value("--events") else {
        let limits = ["--event-limit", "--policy"];
        if let Some((flag, _)) = args.flags().find(|(flag, _)| limits.contains(flag)) {
            usage(cmd, &format!("`{flag}` needs --events"));
        }
        return None;
    };
    let stepped = ["--tamper", "--drop", "--trace", "--sessions"];
    if let Some((flag, _)) = args.flags().find(|(flag, _)| stepped.contains(flag)) {
        usage(cmd, &format!("`{flag}` cannot be used with --events"));
    }
    Some(events::load(file, policy, limit).unwrap_or_else(|e| usage(cmd, &e)))
}

struct Request<'a> {
    command: &'a str,
    path: &'a str,
    stdin_filename: Option<&'a str>,
    library: bool,
    action: Action<'a>,
    contracts: bool,
    json: bool,
}

impl<'a> Request<'a> {
    fn from_flags(cmd: &'a str, args: &'a Args) -> Self {
        let path = args.operands[0].as_str();
        if args.has("--stdin-filename") && path != "-" {
            usage(cmd, "--stdin-filename can only be used with `-`");
        }
        if args.has("--library") && module::std_file(path).is_none() {
            usage(cmd, &format!("the library has no module `{path}`"));
        }
        let out = args.value("--out").map(Path::new);
        Self::new(cmd, args, path, args.value("--entry"), out, || {
            named_profile(cmd, args)
        })
    }

    fn new(
        cmd: &'a str,
        args: &'a Args,
        path: &'a str,
        entry: Option<&'a str>,
        out: Option<&'a Path>,
        profile: impl Fn() -> Profile,
    ) -> Self {
        let seed = args.value("--seed").map(|raw| {
            parse_seed_arg(raw)
                .unwrap_or_else(|_| usage(cmd, "--seed needs 0x plus 64 lowercase hex digits"))
        });
        let contracts = args.has("--contracts");
        let action = match cmd {
            "check" if args.has("--all") => Action::Check(Some(profile())),
            "check" => {
                refuse_profile(cmd, args, "need --all");
                if contracts {
                    usage(cmd, "`--contracts` needs --all");
                }
                Action::Check(None)
            }
            "test" => {
                let count = |flag| positive(cmd, args, flag);
                let (max_cases, samples) = (count("--max-cases"), count("--samples"));
                let sampler = args.value("--sampler");
                if let Some(unknown) = sampler.filter(|id| *id != UNIFORM_V1) {
                    let message =
                        format!("unknown sampler `{unknown}`; the sampler is `{UNIFORM_V1}`");
                    usage(cmd, &message);
                }
                if samples.is_none() && (sampler.is_some() || seed.is_some()) {
                    usage(cmd, "`--sampler` and `--seed` need --samples");
                }
                if samples.is_some() && max_cases.is_some() {
                    usage(
                        cmd,
                        "`--max-cases` limits an enumeration and cannot be used with --samples",
                    );
                }
                let interpreter = args.has("--interpreter");
                let limits = ["--fuel", "--mem", "--depth"];
                if interpreter {
                    refuse_profile(cmd, args, "cannot be used with --interpreter");
                } else if let Some(limit) = limits.into_iter().find(|flag| args.has(flag)) {
                    usage(cmd, &format!("`{limit}` needs --interpreter"));
                }
                let [fuel, mem, depth] = limits.map(count);
                let defaults = InterpOptions::default();
                Action::Test {
                    profile: (!interpreter).then(profile),
                    interpreter: InterpOptions {
                        fuel: fuel.unwrap_or(defaults.fuel),
                        mem_bytes: mem.unwrap_or(defaults.mem_bytes),
                        call_depth: depth.map_or(defaults.call_depth, |depth| {
                            u32::try_from(depth).unwrap_or(u32::MAX)
                        }),
                        isa: ISA_VERSION,
                    },
                    max_cases: max_cases.unwrap_or(MAX_CASES),
                    samples: samples.map(|requested| Samples { requested, seed }),
                }
            }
            "build" => Action::Build {
                entry,
                out: out.unwrap_or_else(|| usage(cmd, "missing --out DIR")),
                profile: profile(),
            },
            "run" => Action::Run {
                profile: profile(),
                session: session::Request {
                    sessions: sessions(cmd, args),
                    seed,
                    faults: faults(args),
                    trace: args.has("--trace"),
                    full_values: args.has("--full-values"),
                },
                supply: supply(cmd, args),
            },
            "audit" => Action::Audit,
            "inspect" if args.has("--ir") => Action::Inspect,
            "inspect" => usage(cmd, "missing --ir"),
            _ => unreachable!("`flags` knows every command"),
        };
        Self {
            command: cmd,
            path,
            stdin_filename: args.value("--stdin-filename"),
            library: args.has("--library"),
            action,
            contracts,
            json: args.has("--json"),
        }
    }

    fn fulfil(&self) -> i32 {
        let max_integer_bits = self.action.max_integer_bits();
        let (root, loaded) = if self.library {
            let loaded = preview::check_within(self.path, max_integer_bits, |path| {
                module::std_file(path).into()
            });
            (self.path.to_string(), Ok(loaded))
        } else {
            load(self.path, self.stdin_filename, max_integer_bits)
        };
        let stages = self.action.stages(loaded.as_ref().ok());
        let mut report = Report::begin(self.command, &root, stages, self.json);
        match loaded {
            Ok(loaded) => perform(&mut report, &self.action, self.contracts, &root, loaded),
            Err(message) => {
                report.settle(Stage::Parse, &[unread(message)], &SourceMap::default());
            }
        }
        work_counts();
        report.finish()
    }
}

/// The name of the root and its checked modules, or why it cannot be read.
fn load(
    path: &str,
    stdin_filename: Option<&str>,
    max_integer_bits: u64,
) -> (String, Result<Loaded, String>) {
    let input = crate::root::read_input(path, stdin_filename);
    let display = stdin_filename.unwrap_or(if path == "-" {
        crate::root::STDIN_DISPLAY
    } else {
        path
    });
    let root = crate::root::logical_root(display.to_string());
    let started = Instant::now();
    let loaded = input.map(|(_, text)| {
        preview::check_within(&root, max_integer_bits, |path| {
            crate::root::module_text(&root, &text, path)
        })
    });
    phase("check", started);
    (root, loaded)
}

pub fn main(cmd: &str, args: &Args) -> ! {
    if let Some(file) = args.value("--project") {
        project::main(cmd, args, file);
    }
    let request = Request::from_flags(cmd, args);
    let path = Path::new(request.path);
    let status = match &request.action {
        Action::Run {
            session, supply, ..
        } if path.is_dir() => {
            refuse_profile(
                cmd,
                args,
                "cannot change a finished build, which records its own profile",
            );
            if request.contracts {
                usage(
                    cmd,
                    "`--contracts` cannot change a finished build, which records its own mode",
                );
            }
            if session.trace {
                usage(
                    cmd,
                    "`--trace` needs the source, since a build does not record the types that a role holds",
                );
            }
            run_build(path, request.json, session, supply.as_ref())
        }
        _ => request.fulfil(),
    };
    process::exit(status)
}

pub fn unread(message: String) -> Finding {
    Finding::unplaced(Status::Failed, codes::UNREADABLE_FILE, message)
}

fn source_finding(d: Diagnostic) -> Finding {
    let status = match d.code {
        codes::LANG_UNSUPPORTED | codes::NOT_COMPILABLE => Status::Unsupported,
        codes::LANG_LIMIT => Status::Limited,
        _ => Status::Failed,
    };
    Finding::at(status, d)
}

pub type Findings = Vec<(Stage, Finding)>;

fn planned(d: Diagnostic) -> (Stage, Finding) {
    (preview::stage_after_parsing(d.code), source_finding(d))
}

fn analyse(
    root: &str,
    loaded: Loaded,
    plan: fn(&str, SourceMap, Checked) -> Result<Program, Rejected>,
) -> Result<(Program, Findings), (SourceMap, Findings)> {
    let stage = |d: &Diagnostic| loaded.stage(d);
    let stages: Vec<_> = match &loaded.checked {
        Ok(checked) => checked.program.warnings.iter().map(stage).collect(),
        Err(errors) => errors.iter().map(stage).collect(),
    };
    let staged = |ds: Vec<Diagnostic>| stages.into_iter().zip(ds.into_iter().map(source_finding));
    match loaded.checked {
        Ok(checked) => {
            let mut findings: Findings = staged(checked.program.warnings.clone()).collect();
            let leaks = secrecy::check(&checked.audited()).into_iter();
            findings.extend(leaks.map(|d| (Stage::Secrecy, source_finding(d))));
            match plan(root, loaded.sources, checked) {
                Ok(program) => {
                    let found = program.plan().into_iter();
                    let found = found.flat_map(|plan| plan.leaks.iter().chain(&plan.warnings));
                    findings.extend(found.cloned().map(planned));
                    Ok((program, findings))
                }
                Err(rejected) => {
                    let errors = rejected.diagnostics.into_iter();
                    findings.extend(errors.map(planned));
                    Err((rejected.sources, findings))
                }
            }
        }
        Err(errors) => Err((loaded.sources, staged(errors).collect())),
    }
}

/// The code generated for the roles of a protocol.
enum Roles<'a> {
    Steps(Box<Direct<'a>>),
    Handlers(Box<Events<'a>>),
}

impl<'a> Roles<'a> {
    fn of(program: &'a Program) -> Result<Option<Self>, Vec<Diagnostic>> {
        Ok(match program.events()? {
            Some(events) => Some(Self::Handlers(events.into())),
            None => program.direct()?.map(|direct| Self::Steps(direct.into())),
        })
    }

    fn with_contracts(self) -> Self {
        match self {
            Self::Steps(direct) => Self::Steps(direct.with_contracts().into()),
            Self::Handlers(events) => Self::Handlers(events.with_contracts().into()),
        }
    }

    fn program(&self) -> &ir::Program {
        match self {
            Self::Steps(direct) => direct.program(),
            Self::Handlers(events) => events.program(),
        }
    }

    fn unrecorded(&self) -> &[Diagnostic] {
        match self {
            Self::Steps(direct) => direct.unrecorded(),
            Self::Handlers(events) => events.unrecorded(),
        }
    }

    fn names(&self) -> Vec<&str> {
        match self {
            Self::Steps(direct) => direct.roles.iter().map(|r| r.name.as_str()).collect(),
            Self::Handlers(events) => (events.machine.roles.iter())
                .map(|r| r.name.as_str())
                .collect(),
        }
    }

    /// Where each message that the entry `symbol` receives is sent. A handler has no such place,
    /// because it can receive what several statements send.
    fn sent_to(&self, symbol: &str) -> Vec<Span> {
        let Self::Steps(direct) = self else {
            return Vec::new();
        };
        let mut entries = direct.roles.iter().flat_map(|role| &role.entries);
        let entry = entries.find(|entry| entry.symbol == symbol);
        (entry.into_iter().flat_map(|entry| &entry.inbox))
            .map(|slot| direct.message_span(slot.message))
            .collect()
    }

    fn over_limit(&self, profile: &Profile) -> Vec<Diagnostic> {
        match self {
            Self::Steps(_) => Vec::new(),
            Self::Handlers(events) => events.over_limit(Limits::of(profile), profile.name.as_str()),
        }
    }

    fn lower(&self, profile: &Profile) -> Result<Artifacts, Vec<LowerError>> {
        match self {
            Self::Steps(direct) => direct.lower(profile),
            Self::Handlers(events) => events.lower(profile),
        }
    }

    fn oversized(&self, error: &LowerError) -> Option<Oversized> {
        match self {
            Self::Steps(direct) => direct.oversized(error),
            Self::Handlers(_) => None,
        }
    }

    fn manifest(&self, artifacts: &Artifacts, profile: &Profile) -> Result<String, String> {
        match self {
            Self::Steps(direct) => direct_to_json(direct, artifacts, profile),
            Self::Handlers(events) => events_to_json(events, artifacts, profile),
        }
    }
}

/// The code generated for the role entries, if there is a protocol and it can be generated, and
/// why it cannot. What that code leaks is added to `findings`.
fn role_entries<'a>(
    program: &'a Program,
    findings: &mut Findings,
) -> (Option<Roles<'a>>, Vec<Finding>) {
    let (direct, refused) = match Roles::of(program) {
        Ok(direct) => (direct, Vec::new()),
        Err(errors) => (None, errors),
    };
    let (leaks, unlowered): (Vec<_>, Vec<_>) =
        (refused.into_iter()).partition(|d| milkybar_lang::codes::is_secrecy(d.code));
    if let Some(Roles::Handlers(events)) = &direct {
        let warnings = events.warnings().iter().cloned();
        findings.extend(warnings.map(|d| (Stage::Secrecy, source_finding(d))));
    }
    let has_steps = program.plan().is_some();
    findings.extend(leaks.into_iter().map(|mut d| {
        if has_steps {
            d.message += " (in the code generated for a role entry)";
        }
        (Stage::Secrecy, source_finding(d))
    }));
    (direct, unlowered.into_iter().map(source_finding).collect())
}

/// Reports why a tool that is no command of the unified stream does not take a root.
fn refuse(tool: &str, root: &str, findings: Findings, sources: &SourceMap) -> ! {
    let mut report = Report::begin(tool, root, ANALYSIS.to_vec(), false);
    settle_analysis(&mut report, findings, sources);
    process::exit(report.finish())
}

fn unchecked_entry(mut finding: Finding) -> (Stage, Finding) {
    finding.diagnostic.severity = Severity::Warning;
    let message = &mut finding.diagnostic.message;
    message.insert_str(0, "the secrecy of the role entries is unchecked: ");
    (Stage::Secrecy, finding)
}

/// Everything that a `check` without `--all` finds, with the program if it could be planned and
/// its sources otherwise.
pub fn plain_check(root: &str, loaded: Loaded) -> (Result<Program, SourceMap>, Findings) {
    match analyse(root, loaded, Program::new) {
        Ok((program, mut findings)) => {
            let (_, unlowered) = role_entries(&program, &mut findings);
            findings.extend(unlowered.into_iter().map(unchecked_entry));
            (Ok(program), findings)
        }
        Err((sources, findings)) => (Err(sources), findings),
    }
}

/// The program of a root whose functions a tool runs one at a time, after every check that a
/// `check` without `--all` makes.
pub fn functions(path: &str, max_integer_bits: u64) -> Program {
    let (root, loaded) = load(path, None, max_integer_bits);
    let loaded = loaded.unwrap_or_else(|message| {
        let unread = vec![(Stage::Parse, unread(message))];
        refuse("lower ct", &root, unread, &SourceMap::default())
    });
    match plain_check(&root, loaded) {
        (Ok(program), findings) if findings.iter().all(|(_, f)| !f.is_error()) => {
            for (_, finding) in &findings {
                finding.print(program.sources());
            }
            program
        }
        (Ok(program), findings) => refuse("lower ct", &root, findings, program.sources()),
        (Err(sources), findings) => refuse("lower ct", &root, findings, &sources),
    }
}

fn check(report: &mut Report, root: &str, loaded: Loaded) {
    let started = Instant::now();
    match plain_check(root, loaded) {
        (Ok(program), findings) => {
            if settle_analysis(report, findings, program.sources()) {
                phase("analyse", started);
                leave_goals_unchecked(report, root, &program);
                leave_unchecked(report, program.checked());
                leave_contracts_unchecked(report, program.checked());
            }
        }
        (Err(sources), findings) => {
            settle_analysis(report, findings, &sources);
        }
    }
}

fn settle_analysis(report: &mut Report, findings: Findings, sources: &SourceMap) -> bool {
    let mut stages: [Vec<Finding>; ANALYSIS.len()] = Default::default();
    for (stage, finding) in findings {
        let at = ANALYSIS.iter().position(|s| *s == stage);
        stages[at.expect("an analysis stage")].push(finding);
    }
    let mut passed = true;
    for (stage, findings) in ANALYSIS.into_iter().zip(&stages) {
        passed &= report.settle(stage, findings, sources);
    }
    passed
}

enum Target<'a> {
    Protocol,
    Function(&'a str),
}

fn exported(checked: &Checked) -> impl Iterator<Item = &str> {
    let root = checked.functions.iter().filter(|f| !is_imported(f));
    root.filter(|f| f.public && !f.generic)
        .map(|f| f.name.as_str())
}

fn is_imported(f: &preview::Function) -> bool {
    f.ir_name != f.name
}

fn select<'a>(action: &Action<'a>, checked: &Checked) -> Result<Target<'a>, Finding> {
    let entry = match action {
        Action::Build { entry, .. } => *entry,
        Action::Run { .. } => None,
        _ => return Ok(Target::Protocol),
    };
    let protocol = checked.protocol.as_ref().map(|p| p.name.as_str());
    let nothing = |message| Finding::unplaced(Status::Failed, codes::NO_SELECTION, message);
    if let (Action::Run { supply, .. }, Some(protocol)) = (action, &checked.protocol) {
        takes_events(&protocol.name, protocol.event_driven, supply.as_ref())?;
    }
    match (entry, protocol) {
        (None, Some(_)) => Ok(Target::Protocol),
        (None, None) if matches!(action, Action::Run { .. }) => {
            Err(nothing("the root module has no protocol to run".into()))
        }
        (None, None) => {
            let names: Vec<_> = exported(checked).map(|f| format!("`{f}`")).collect();
            let names = if names.is_empty() {
                "it exports no function either".to_string()
            } else {
                format!("select a function with --entry: {}", names.join(", "))
            };
            Err(nothing(format!("the root module has no protocol; {names}")))
        }
        (Some(name), Some(protocol)) if name == protocol => Ok(Target::Protocol),
        (Some(name), _) => {
            let mut functions = checked.functions.iter();
            match functions.find(|f| f.name == name && !is_imported(f)) {
                Some(f) if f.generic => Err(nothing(format!(
                    "`{name}` is generic; select a function that fixes its parameters"
                ))),
                Some(f) if f.public => Ok(Target::Function(name)),
                Some(f) => Err(source_finding(
                    Diagnostic::error(
                        codes::PRIVATE_ITEM,
                        format!("`{name}` is private, so it cannot be built"),
                        f.span,
                    )
                    .with_help("mark it `pub`"),
                )),
                None => Err(nothing(format!(
                    "the root module has no protocol or function `{name}`"
                ))),
            }
        }
    }
}

/// Refuses events for a protocol with steps, and a protocol with handlers without events.
fn takes_events(name: &str, has_handlers: bool, supply: Option<&Supply>) -> Result<(), Finding> {
    let message = match (has_handlers, supply) {
        (true, None) => {
            format!("the protocol `{name}` has handlers; supply its events with `--events FILE`")
        }
        (false, Some(_)) => {
            format!("the protocol `{name}` has no handlers, so it takes no `--events`")
        }
        _ => return Ok(()),
    };
    Err(Finding::unplaced(
        Status::Failed,
        codes::NO_SELECTION,
        message,
    ))
}

/// Names the goals of the protocol, which only `scan` looks at.
fn leave_goals_unchecked(report: &mut Report, root: &str, program: &Program) {
    let Some(protocol) = &program.checked().protocol else {
        return;
    };
    let goals = protocol.goals.iter().map(|goal| described(&goal.claim));
    let file = if root == crate::root::STDIN_DISPLAY {
        "-"
    } else {
        root
    };
    let is_analysed = (program.plan()).is_some_and(|plan| plan.unrepresented.is_empty());
    let what = if is_analysed {
        "looks for attacks on these goals"
    } else {
        "reports these goals as UNSUPPORTED"
    };
    report.leave_goals(goals.collect(), format!("`milkybar scan {file}` {what}"));
}

fn leave_unchecked(report: &Report, checked: &Checked) {
    for property in &checked.properties {
        report.progress(format!("unchecked: property {}", property.name));
    }
}

fn leave_contracts_unchecked(report: &Report, checked: &Checked) {
    let mut names: Vec<_> = (checked.program.funcs.iter())
        .filter(|f| !f.contract.is_empty())
        .map(ir::FuncDef::declared_name)
        .collect();
    names.sort_unstable();
    names.dedup();
    for name in names {
        report.progress(format!("unchecked: contract of {name}"));
    }
}

fn perform(report: &mut Report, action: &Action, contracts: bool, root: &str, loaded: Loaded) {
    if matches!(action, Action::Check(None)) {
        return check(report, root, loaded);
    }
    let started = Instant::now();
    let (program, mut findings) = match analyse(root, loaded, Program::new) {
        Ok(analysed) => analysed,
        Err((sources, findings)) => {
            settle_analysis(report, findings, &sources);
            return;
        }
    };
    let (sources, checked) = (program.sources(), program.checked());
    if let (Action::Run { session, .. }, Some(plan)) = (action, program.plan()) {
        let reused = plan.nonces_reused_in(session.sessions);
        findings.extend(reused.map(|d| (Stage::Secrecy, source_finding(d))));
    }
    let (direct, mut unlowered) = role_entries(&program, &mut findings);
    let target = select(action, checked).unwrap_or_else(|refusal| {
        findings.push((Stage::Resolve, refusal));
        Target::Protocol
    });
    let needs_entries = match action {
        Action::Check(_) => true,
        Action::Build { .. } => matches!(target, Target::Protocol),
        Action::Run { .. } | Action::Audit => true,
        Action::Test { .. } | Action::Inspect => false,
    };
    if !needs_entries {
        findings.extend(unlowered.drain(..).map(unchecked_entry));
    }
    let audited = checked.audited();
    let print_audit = |direct: Option<&Roles>| {
        let mut programs = vec![&*audited];
        programs.extend(direct.map(Roles::program));
        let imported = checked.imported_releases();
        print!("{}", audit::report(sources, &programs, &imported, &[]));
    };
    if !settle_analysis(report, findings, sources) {
        if matches!(action, Action::Audit) {
            print_audit(direct.as_ref());
        }
        return;
    }
    phase("analyse", started);
    if matches!(
        action,
        Action::Check(_) | Action::Build { .. } | Action::Run { .. }
    ) {
        leave_goals_unchecked(report, root, &program);
        leave_unchecked(report, checked);
    }
    let evaluates = match action {
        Action::Check(_) => false,
        Action::Test { .. } | Action::Build { .. } | Action::Run { .. } => contracts,
        Action::Audit | Action::Inspect => true,
    };
    if !evaluates {
        leave_contracts_unchecked(report, checked);
    }
    let (executed, direct) = if contracts {
        let enforced = contract::enforce(checked.with_properties().into_owned());
        (Cow::Owned(enforced), direct.map(Roles::with_contracts))
    } else {
        (checked.with_properties(), direct)
    };
    let compiler = Compiler {
        checked,
        program: &executed,
        contracts,
        sources,
        direct: direct.as_ref(),
    };
    match action {
        Action::Check(None) => unreachable!("a plain check needs no compiler"),
        Action::Check(Some(profile)) => compiler.check(report, unlowered, profile),
        Action::Test {
            profile,
            interpreter,
            max_cases,
            samples,
        } => {
            let samples = samples.as_ref();
            compiler.test(report, profile.as_ref(), interpreter, *max_cases, samples);
        }
        Action::Build { out, profile, .. } => match target {
            Target::Protocol => compiler.build_protocol(report, unlowered, profile, out),
            Target::Function(name) => compiler.build_function(report, name, profile, out),
        },
        Action::Run {
            profile,
            session,
            supply,
        } => compiler.run(report, unlowered, profile, session, supply.as_ref()),
        Action::Audit => {
            if !report.settle(Stage::Lower, &unlowered, sources) {
                return;
            }
            print_audit(direct.as_ref());
        }
        Action::Inspect => print!("{program}"),
    }
}

struct Lowering<'a> {
    started: Instant,
    program: &'a ir::Program,
    profile: &'a Profile,
    lower: Vec<Finding>,
    verify: Vec<Finding>,
}

impl<'a> Lowering<'a> {
    fn new(program: &'a ir::Program, profile: &'a Profile, lower: Vec<Finding>) -> Self {
        Self {
            started: Instant::now(),
            program,
            profile,
            lower,
            verify: Vec::new(),
        }
    }

    fn accept<T>(&mut self, lowered: Result<T, Vec<LowerError>>, at: Span) -> Option<T> {
        match lowered {
            Ok(lowered) => Some(lowered),
            Err(errors) => {
                for error in &errors {
                    self.reject(error, error.source_span().unwrap_or(at));
                }
                None
            }
        }
    }

    fn reject(&mut self, error: &LowerError, at: Span) {
        use LowerErrorKind as Kind;
        let status = match &error.kind {
            Kind::Verification(reason) => {
                let finding = self.unverified(reason, Some(at));
                self.verify.push(finding);
                return;
            }
            Kind::TooManyParameters(_)
            | Kind::EntryWordsTooLarge { .. }
            | Kind::FunctionWordsTooLarge { .. }
            | Kind::LayoutTooLarge { .. } => Status::Limited,
            Kind::UnsupportedType { .. }
            | Kind::UnsupportedExpression(_)
            | Kind::UnsupportedPlace(_)
            | Kind::MissingEntryCapacity(_)
            | Kind::PrimSignature(_) => Status::Unsupported,
            _ => Status::Failed,
        };
        let message = match &error.kind {
            Kind::UnsupportedType { what, ty } => {
                let ty = group::without_module(&pretty_type(self.program, ty));
                format!("unsupported {what} `{ty}`")
            }
            Kind::MissingEntryCapacity(what) => {
                format!("unsupported entry {what}: a `bytes` has no fixed length")
            }
            kind => kind.to_string(),
        };
        let error = Diagnostic::error(codes::NOT_LOWERED, message, at);
        self.lower.push(Finding::at(status, error));
    }

    fn exceeded(&mut self, error: &LowerError, entry: &Oversized) {
        let message = format!(
            "`{}` needs {} stack words, but the `{}` profile allows {} per frame; `{}` of type \
             `{}` takes {} of them",
            entry.entry,
            entry.words,
            self.profile.name.as_str(),
            self.profile.stack_words_per_frame.min(u16::MAX.into()),
            entry.value,
            entry.ty,
            entry.value_words,
        );
        let (code, stage) = if matches!(error.kind, LowerErrorKind::Verification(_)) {
            (codes::INVALID_ARTIFACT, &mut self.verify)
        } else {
            (codes::NOT_LOWERED, &mut self.lower)
        };
        let error = Diagnostic::error(code, message, entry.span).with_help(
            "an entry holds the state and the draws of its role and the messages it receives or sends",
        );
        stage.push(Finding::at(Status::Limited, error));
    }

    fn unverified(&self, reason: &RejectReason, span: Option<Span>) -> Finding {
        let over_limit = matches!(
            reason,
            RejectReason::StackOverflow { .. }
                | RejectReason::CallResultStackOverflow { .. }
                | RejectReason::DeclaredMaxStackTooLarge { .. }
                | RejectReason::NargsTooLarge { .. }
                | RejectReason::NretsTooLarge { .. }
        );
        let (status, message) = if over_limit {
            let message = format!(
                "{reason}; the `{}` profile allows {} stack words per frame",
                self.profile.name.as_str(),
                self.profile.stack_words_per_frame
            );
            (Status::Limited, message)
        } else {
            (Status::Failed, reason.to_string())
        };
        Finding::placed_if(status, codes::INVALID_ARTIFACT, message, span)
    }

    fn verify(
        &mut self,
        bytes: &[u8],
        artifact: &VerifiedArtifact,
        entries: impl IntoIterator<Item = usize>,
    ) {
        let verified = milkybar_vm::verify(bytes, self.profile, None);
        for entry in entries {
            let checked = (verified.as_ref().map_err(Clone::clone))
                .and_then(|verified| verified.check_top_entry(entry).map(|()| verified));
            let finding = match checked {
                Ok(verified) if verified.artifact_hash() == artifact.artifact_hash() => continue,
                Ok(_) => Finding::unplaced(
                    Status::Failed,
                    codes::INVALID_ARTIFACT,
                    "the re-verified artifact differs from the lowered one",
                ),
                Err(reason) => self.unverified(&reason, None),
            };
            self.verify.push(finding);
        }
    }

    fn verify_set(&mut self, set: &LoweredSet) {
        let entries = set.entries.iter().map(|entry| entry.function_index);
        self.verify(&set.bytes, &set.artifact, entries);
    }

    fn verify_one(&mut self, lowered: &Lowered) {
        self.verify(&lowered.bytes, &lowered.artifact, [lowered.entry]);
    }

    fn settle(self, report: &mut Report, sources: &SourceMap) -> bool {
        phase("lower", self.started);
        let lowered = report.settle(Stage::Lower, &self.lower, sources);
        report.settle(Stage::Verify, &self.verify, sources) && lowered
    }
}

struct Compiler<'a> {
    checked: &'a Checked,
    /// The functions, tests and properties to run, which evaluate their contracts if
    /// `contracts` is set.
    program: &'a ir::Program,
    contracts: bool,
    sources: &'a SourceMap,
    direct: Option<&'a Roles<'a>>,
}

impl Compiler<'_> {
    fn protocol(&self, lowering: &mut Lowering) -> Option<Artifacts> {
        let protocol = self.checked.protocol.as_ref()?;
        let direct = self.direct?;
        let over_limit = direct.over_limit(lowering.profile);
        if !over_limit.is_empty() {
            lowering
                .lower
                .extend(over_limit.into_iter().map(source_finding));
            return None;
        }
        let artifacts = match direct.lower(lowering.profile) {
            Ok(artifacts) => artifacts,
            Err(errors) => {
                let mut exceeded = false;
                for error in &errors {
                    match direct.oversized(error) {
                        Some(entry) if !exceeded => {
                            lowering.exceeded(error, &entry);
                            exceeded = true;
                        }
                        Some(_) => {}
                        None => {
                            lowering.reject(error, error.source_span().unwrap_or(protocol.span));
                        }
                    }
                }
                return None;
            }
        };
        for set in artifacts.all() {
            lowering.verify_set(set);
        }
        Some(artifacts)
    }

    fn function(&self, lowering: &mut Lowering, lowerer: &Lowerer, name: &str) -> Option<Lowered> {
        let span = lowerer.program().function(name)?.span;
        let lowered = lowerer.function(name, lowering.profile);
        let lowered = lowering.accept(lowered, span)?;
        lowering.verify_one(&lowered);
        Some(lowered)
    }

    fn first_property(&self) -> usize {
        self.checked.program.funcs.len()
    }

    fn property_functions(&self) -> &[ir::FuncDef] {
        &self.program.funcs[self.first_property()..][..self.checked.properties.len()]
    }

    fn is_enumerable(&self, inputs: &[(String, ir::Type)]) -> bool {
        Domain::new(self.program, inputs).is_ok()
    }

    fn is_sampled(&self, inputs: &[(String, ir::Type)]) -> bool {
        Sampler::new(self.program, inputs).is_ok()
    }

    fn with_flat_properties(
        &self,
        has_cases: impl Fn(&[(String, ir::Type)]) -> bool,
    ) -> Cow<'_, ir::Program> {
        let mut program = Cow::Borrowed(self.program);
        for (at, property) in (self.first_property()..).zip(self.property_functions()) {
            let is_taken = |input: &_| has_cases(slice::from_ref(input));
            if let Some(flat) = flat_entry(property, self.program, is_taken) {
                program.to_mut().funcs[at] = flat;
            }
        }
        program
    }

    fn properties(
        &self,
        lowering: &mut Lowering,
        lowerer: &Lowerer,
        selected: impl Fn(&ir::FuncDef) -> bool,
    ) -> HashMap<&str, Lowered> {
        (self.property_functions().iter())
            .filter(|property| selected(property))
            .filter_map(|property| {
                let lowered = self.function(lowering, lowerer, &property.name)?;
                Some((property.name.as_str(), lowered))
            })
            .collect()
    }

    fn tests(lowering: &mut Lowering, lowerer: &Lowerer) -> Vec<(LoweredTestDriver, Lowered)> {
        let mut lowered = Vec::new();
        for mut test in lowerer.test_drivers(lowering.profile) {
            let driver = std::mem::replace(&mut test.driver, Err(Vec::new()));
            if let Some(driver) = lowering.accept(driver, test.span) {
                lowering.verify_one(&driver);
                lowered.push((test, driver));
            }
        }
        lowered
    }

    fn check(&self, report: &mut Report, unlowered: Vec<Finding>, profile: &Profile) {
        let mut lowering = Lowering::new(&self.checked.program, profile, unlowered);
        self.protocol(&mut lowering);
        let program = self.with_flat_properties(|inputs| self.is_enumerable(inputs));
        let lowerer = Lowerer::new(&program);
        for name in exported(self.checked) {
            self.function(&mut lowering, &lowerer, name);
        }
        Self::tests(&mut lowering, &lowerer);
        self.properties(&mut lowering, &lowerer, |_| true);
        lowering.settle(report, self.sources);
    }

    fn test(
        &self,
        report: &mut Report,
        profile: Option<&Profile>,
        interpreter: &InterpOptions,
        max_cases: u64,
        samples: Option<&Samples>,
    ) {
        let program = self.program;
        let selects_tests = !program.tests.is_empty();
        let properties = self.property_functions();
        if !selects_tests && properties.is_empty() {
            if profile.is_some() {
                report.skip(Stage::Lower, "the root module has no tests or properties");
                report.skip(Stage::Verify, "the root module has no tests or properties");
            }
            let nothing = Finding::unplaced(
                Status::Failed,
                codes::NO_SELECTION,
                "the root module has no `test` blocks or properties to run",
            );
            report.settle(Stage::Test, &[nothing], self.sources);
            return;
        }
        let mut gas = Vec::new();
        let (results, engine) = match profile {
            None => (
                self.interpret_tests(interpreter),
                Engine::Interpreter(program, interpreter),
            ),
            Some(profile) => {
                let mut lowering = Lowering::new(&self.checked.program, profile, Vec::new());
                let sampling = samples.is_some();
                let flat = self.with_flat_properties(|inputs| {
                    if sampling {
                        self.is_sampled(inputs)
                    } else {
                        self.is_enumerable(inputs)
                    }
                });
                let lowerer = Lowerer::new(&flat);
                let tests = Self::tests(&mut lowering, &lowerer);
                let lowered = self.properties(&mut lowering, &lowerer, |property| {
                    !sampling || self.is_sampled(&property.params)
                });
                if !lowering.settle(report, self.sources) {
                    leave_unchecked(report, self.checked);
                    return;
                }
                let started = Instant::now();
                let results = (tests.iter())
                    .map(|(test, driver)| {
                        let mut used = 0;
                        let outcome =
                            execute("the test", test.span, driver, &[], profile, &mut used);
                        let note = outcome.map(|_| {
                            gas.push((test.name.clone(), used));
                            format!("gas {used}")
                        });
                        (test.name.clone(), note)
                    })
                    .collect();
                phase("execute", started);
                let engine = Engine::Vm {
                    lowered,
                    structs: &program.structs,
                    profile,
                };
                (results, engine)
            }
        };
        let total = results.len();
        let mut failures = Vec::new();
        for (name, outcome) in results {
            match outcome {
                Ok(note) => report.test(&name, true, &note),
                Err(finding) => {
                    report.test(&name, false, &finding.diagnostic.message);
                    failures.push(finding);
                }
            }
        }
        let gas: Vec<_> = gas
            .iter()
            .map(|(name, gas)| (name.as_str(), *gas))
            .collect();
        report.test_gas(&gas);
        if selects_tests {
            report.settle(Stage::Test, &failures, self.sources);
        }
        let failed = failures.len();
        let mut summary = format!(
            "summary: {} test(s) passed, {failed} failed",
            total - failed
        );
        if !properties.is_empty() {
            let cases = match samples {
                None => Cases::Enumerated { limit: max_cases },
                Some(&Samples { requested, seed }) => Cases::Sampled(Sampling {
                    requested,
                    seed: crate::resolve_seed(seed),
                }),
            };
            let findings: Vec<_> = (properties.iter())
                .filter_map(|property| {
                    evaluate(report, program, property, &cases, self.contracts, &engine).err()
                })
                .collect();
            report.settle(Stage::Property, &findings, self.sources);
            let selected = properties.len();
            let succeeded = selected - findings.len();
            let _ = match &cases {
                Cases::Enumerated { .. } => {
                    write!(
                        summary,
                        "; {succeeded} of {selected} property(s) exhaustive"
                    )
                }
                Cases::Sampled(sampling) => write!(
                    summary,
                    "; {succeeded} of {selected} property(s) sampled by {UNIFORM_V1} with seed {}",
                    hex_of(&sampling.seed)
                ),
            };
        }
        if self.contracts {
            summary.push_str("; contracts evaluated");
        }
        report.progress(summary);
    }

    fn interpret_tests(&self, options: &InterpOptions) -> Vec<(String, Result<String, Finding>)> {
        let program = self.program;
        let results = milkybar_lang::run_tests(program, options);
        (program.tests.iter().zip(results))
            .map(|(test, result)| {
                let outcome = interpreted("the test", test.span, &result.outcome);
                (result.name, outcome)
            })
            .collect()
    }

    fn run(
        &self,
        report: &mut Report,
        unlowered: Vec<Finding>,
        profile: &Profile,
        session: &session::Request,
        supply: Option<&Supply>,
    ) {
        let mut lowering = Lowering::new(&self.checked.program, profile, unlowered);
        let artifacts = self.protocol(&mut lowering);
        if !lowering.settle(report, self.sources) {
            return;
        }
        let (Some(roles), Some(artifacts)) = (self.direct, artifacts) else {
            unreachable!("a selected protocol that passes `lower` has artifacts")
        };
        let findings = match (roles, supply) {
            (Roles::Steps(direct), _) => {
                let ran = self.run_steps(report, direct, &artifacts, profile, session);
                let Some(findings) = ran else {
                    return;
                };
                findings
            }
            (Roles::Handlers(events), Some(supply)) => {
                run_events(report, events, &artifacts, profile, session, supply)
            }
            (Roles::Handlers(_), None) => {
                unreachable!("a protocol with handlers is selected with its events")
            }
        };
        report.settle(Stage::Execute, &findings, self.sources);
    }

    fn run_steps(
        &self,
        report: &mut Report,
        direct: &Direct,
        artifacts: &Artifacts,
        profile: &Profile,
        session: &session::Request,
    ) -> Option<Vec<Finding>> {
        let unencodable = artifacts.all().flat_map(|set| &set.entries).flat_map(|m| {
            own_rejections(m).filter_map(|tag| match direct.site(&m.symbol, tag.span).kind {
                AssertKind::Encode(Some(message)) => Some(((m.symbol.as_str(), tag.tag), message)),
                _ => None,
            })
        });
        let runnable = Runnable {
            protocol: &direct.protocol,
            sources: self.sources,
            schedule: direct.session(),
            entries: entries(artifacts),
            draw_lens: direct.draws.iter().map(|d| d.len).collect(),
            draw_sites: direct.draw_sites().collect(),
            unencodable: unencodable.collect(),
            sent: (0..direct.messages.len())
                .map(|message| (message, direct.message_span(message)))
                .collect(),
        };
        let encoding = |message| direct.message_encoding(message);
        run_sessions(report, &runnable, profile, session, encoding, Some(direct))
    }

    fn build_protocol(
        &self,
        report: &mut Report,
        mut unlowered: Vec<Finding>,
        profile: &Profile,
        out: &Path,
    ) {
        let unrecorded = self.direct.iter().flat_map(|direct| direct.unrecorded());
        unlowered.extend(unrecorded.cloned().map(source_finding));
        let mut lowering = Lowering::new(&self.checked.program, profile, unlowered);
        let artifacts = self.protocol(&mut lowering);
        if !lowering.settle(report, self.sources) {
            return;
        }
        let (Some(direct), Some(artifacts)) = (self.direct, artifacts) else {
            unreachable!("a selected protocol that passes `lower` has artifacts")
        };
        let Some(protocol) = &self.checked.protocol else {
            unreachable!("a protocol with artifacts is declared")
        };
        let protocol = protocol.name.as_str();
        let started = Instant::now();
        let mut files = Vec::new();
        let sets = direct.names().into_iter().map(Some).zip(&artifacts.roles);
        for (role, set) in sets.chain([(None, &artifacts.global_verify)]) {
            let Some(set) = set else { continue };
            let path = artifact_path(protocol, role);
            let sent = |m: &Manifest| direct.sent_to(&m.symbol);
            let (shared, map) = ArtifactSidecar::with_site_map(
                self.sources,
                set.sites(),
                &set.rejection_tags,
                set.entries.iter().flat_map(sent),
            );
            files.push(Payload {
                path: map_path(&path),
                kind: SOURCE_MAP,
                bytes: map.into_bytes(),
            });
            for m in &set.entries {
                files.push(Payload {
                    path: sidecar_path(&path, Some(&m.symbol)),
                    kind: ENTRY_MANIFEST,
                    bytes: sidecar_json(&shared, m, &self.root_name(), &sent(m)).into_bytes(),
                });
            }
            files.push(Payload {
                path,
                kind: BYTECODE,
                bytes: set.bytes.clone(),
            });
        }
        let manifest = format!("{protocol}.manifest.json");
        let published = direct.manifest(&artifacts, profile).and_then(|json| {
            files.push(Payload {
                path: manifest.clone(),
                kind: PROTOCOL_MANIFEST,
                bytes: json.into_bytes(),
            });
            let draft = Draft {
                entry: protocol,
                kind: Kind::Protocol,
                profile,
                contracts: self.contracts,
                sources: self.sources,
                files,
                manifest,
            };
            publish(report, &draft, out)
        });
        phase("emit", started);
        self.settle_publication(report, published);
    }

    fn build_function(&self, report: &mut Report, name: &str, profile: &Profile, out: &Path) {
        let checked = &self.checked.program;
        let secret = checked
            .function(name)
            .filter(|_| secrecy::returns_secret(checked, name));
        let unplaced = secret.map(|f| {
            source_finding(
                Diagnostic::error(
                    codes::LANG_UNSUPPORTED,
                    format!("the result of `{name}` may be secret, and a build cannot record that"),
                    f.span,
                )
                .with_help("release the result with `declassify`, or build a function that does"),
            )
        });
        let mut lowering = Lowering::new(checked, profile, unplaced.into_iter().collect());
        let lowered = self.function(&mut lowering, &Lowerer::new(self.program), name);
        if !lowering.settle(report, self.sources) {
            return;
        }
        let started = Instant::now();
        let lowered = lowered.expect("a function that passes `lower` has an artifact");
        let path = format!("{name}.mbvm");
        let manifest = sidecar_path(&path, None);
        let (shared, map) = ArtifactSidecar::with_site_map(
            self.sources,
            lowered.sites(),
            &lowered.rejection_tags,
            [],
        );
        let sidecar = sidecar_json(&shared, &lowered.manifest, &self.root_name(), &[]);
        let draft = Draft {
            entry: name,
            kind: Kind::Function,
            profile,
            contracts: self.contracts,
            sources: self.sources,
            files: vec![
                Payload {
                    path: map_path(&path),
                    kind: SOURCE_MAP,
                    bytes: map.into_bytes(),
                },
                Payload {
                    path,
                    kind: BYTECODE,
                    bytes: lowered.bytes,
                },
                Payload {
                    path: manifest.clone(),
                    kind: ENTRY_MANIFEST,
                    bytes: sidecar.into_bytes(),
                },
            ],
            manifest,
        };
        let published = publish(report, &draft, out);
        phase("emit", started);
        self.settle_publication(report, published);
    }

    fn root_name(&self) -> String {
        let root = self.sources.paths().next().unwrap_or_default();
        milkybar_lang::module::relative(root, root)
    }

    fn settle_publication(&self, report: &mut Report, published: Result<(), String>) {
        let findings: Vec<_> = (published.err().into_iter())
            .map(|e| Finding::unplaced(Status::Failed, codes::NOT_PUBLISHED, e))
            .collect();
        report.settle(Stage::Publish, &findings, self.sources);
    }
}

fn entries(artifacts: &Artifacts) -> Entries<'_> {
    (artifacts.all())
        .flat_map(|set| {
            set.entries.iter().map(|manifest| {
                let entry = Entry {
                    manifest,
                    code: set.sites(),
                    has_sites: true,
                };
                (manifest.symbol.as_str(), entry)
            })
        })
        .collect()
}

fn run_events(
    report: &Report,
    events: &Events,
    artifacts: &Artifacts,
    profile: &Profile,
    session: &session::Request,
    supply: &Supply,
) -> Vec<Finding> {
    let manifests = artifacts.all().flat_map(|set| &set.entries);
    let draws = manifests.flat_map(|m| {
        own_rejections(m).filter_map(|tag| {
            let (_, slots) = events.draw_at(&tag.function, tag.span)?;
            Some(((m.symbol.as_str(), tag.tag), slots))
        })
    });
    let runnable = events::Runnable {
        machine: &events.machine,
        sources: events.sources(),
        entries: entries(artifacts),
        draws: draws.collect(),
        backend: Backend::of_curve(events.curve()),
    };
    let run = runnable.run(profile, session.seed, supply);
    report.transcript(&run.transcript, session.full_values);
    runnable.findings(run.troubles, profile)
}

fn publish(report: &Report, draft: &Draft, out: &Path) -> Result<(), String> {
    let build = draft.publish(out)?;
    report.progress(format!("built {}: {}", draft.entry, build.display()));
    Ok(())
}

fn blamed(blame: Option<Blame>) -> Option<(String, Option<Span>)> {
    let (what, at) = match blame? {
        Blame::Call(at) => ("called here", at?),
        Blame::Return(at) => ("returned here", at),
    };
    Some((what.to_string(), Some(at)))
}

/// Whether the calls that were open tell where `outcome` was reached. The whole run spends gas.
fn has_open_calls(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Trap { .. } | Outcome::Revert { .. })
}

fn called_from(mut finding: Finding, open: OpenCalls) -> Finding {
    if let Some(operator) = open.operator {
        blame_operator(&mut finding.diagnostic, operator);
    }
    finding.calls = open.sites;
    finding
}

fn blame_operator(error: &mut Diagnostic, operator: Span) {
    let stopped = std::mem::replace(&mut error.span, operator);
    error.notes.retain(|(_, at)| *at != Some(operator));
    if stopped != operator && stopped.start < stopped.end {
        let what = "the implementation of the operator stopped here".to_string();
        error.notes.insert(0, (what, Some(stopped)));
    }
}

fn false_assertion(span: Span, blame: Option<Blame>, open: OpenCalls) -> Finding {
    let clause = blame.map_or("assertion", Blame::clause);
    let message = format!("the {clause} is false");
    let mut error = Diagnostic::error(codes::ENTRY_REJECTED, message, span);
    error.notes.extend(blamed(blame));
    called_from(Finding::at(Status::Failed, error), open)
}

fn interpreted(
    what: &str,
    declared: Span,
    outcome: &milkybar_lang::Outcome,
) -> Result<String, Finding> {
    use milkybar_lang::{Outcome, TrapKind};

    let (status, message, span, open) = match outcome {
        Outcome::Ok { fuel_used, .. } => return Ok(format!("fuel {fuel_used}")),
        Outcome::Reject {
            span, blame, open, ..
        } => return Err(false_assertion(*span, *blame, open.clone())),
        Outcome::Trap {
            kind, span, open, ..
        } => {
            let status = match kind {
                TrapKind::CallDepth | TrapKind::MemoryLimit => Status::Limited,
                _ => Status::Failed,
            };
            let message = format!("{what} trapped: {}", kind.name());
            (status, message, *span, open.clone())
        }
        Outcome::OutOfGas { fuel_used, .. } => {
            let message = format!("{what} ran out of fuel after {fuel_used}");
            (Status::Limited, message, declared, OpenCalls::default())
        }
    };
    let error = Diagnostic::error(codes::VM_STOPPED, message, span);
    Err(called_from(Finding::at(status, error), open))
}

/// Runs one entry on the VM and sets the gas it used.
fn execute(
    what: &str,
    declared: Span,
    lowered: &Lowered,
    input: &[Value],
    profile: &Profile,
    gas: &mut u64,
) -> Result<Value, Finding> {
    let fault = |message: String| Finding::unplaced(Status::Failed, codes::VM_STOPPED, message);
    let words = (lowered.manifest.encode_args(input)).map_err(|e| fault(e.to_string()))?;
    let outcome = (lowered.artifact)
        .execute(lowered.entry, &words, profile)
        .map_err(|e| fault(e.to_string()))?;
    *gas = outcome.gas_used();
    let trapped = match &outcome {
        Outcome::Success { output, .. } => {
            let result = lowered.manifest.decode_result(output);
            return result.map_err(|e| fault(e.to_string()));
        }
        Outcome::Revert { output, origin, .. } => {
            let tag = lowered.manifest.rejection_tag_from_output(*origin, output);
            return Err(tag.map_or_else(
                || fault(format!("{what} reverted without a rejection tag")),
                |tag| {
                    let open = lowered.open_calls(&words, profile);
                    false_assertion(tag.span, tag.blame, open)
                },
            ));
        }
        Outcome::Trap { pc, .. } => lowered.span_at(*pc),
        Outcome::OutOfGas { .. } => None,
    };
    let (status, message) = describe_stop(what, &outcome, profile);
    let span = trapped.unwrap_or(declared);
    let stopped = Finding::at(status, Diagnostic::error(codes::VM_STOPPED, message, span));
    Err(if has_open_calls(&outcome) {
        called_from(stopped, lowered.open_calls(&words, profile))
    } else {
        stopped
    })
}

/// Runs the sessions, prints the transcript and trace of each, and returns what failed. Without a
/// run, the `execute` stage has failed because a fault that the user asked for has nothing to
/// change.
fn run_sessions(
    report: &mut Report,
    runnable: &Runnable,
    profile: &Profile,
    session: &session::Request,
    encoding: impl Fn(usize) -> Encoding,
    traced: Option<&Direct>,
) -> Option<Vec<Finding>> {
    let faults = match Faults::new(&session.faults, &runnable.schedule, encoding) {
        Ok(faults) => faults,
        Err(message) => {
            let nothing = Finding::unplaced(Status::Failed, codes::NO_SELECTION, message);
            report.settle(Stage::Execute, &[nothing], &SourceMap::default());
            return None;
        }
    };
    let traced = traced.filter(|_| session.trace);
    let several = session.sessions > 1;
    let mut findings = Vec::new();
    let mut number = 0;
    runnable.run(profile, session, &faults, traced, &mut |run| {
        number += 1;
        let mut text = String::new();
        if number == 1 {
            let _ = writeln!(text, "protocol {}", runnable.protocol);
        }
        if several {
            let _ = writeln!(text, "session {number} of {}", session.sessions);
        }
        text += &run.transcript;
        report.transcript(&text, session.full_values);
        if session.trace {
            if several {
                eprintln!("session {number} gas:");
            }
            let gas: Vec<_> = (run.gas.iter())
                .map(|(symbol, gas)| (symbol.as_str(), *gas))
                .collect();
            print_gas(&gas);
        }
        let mut found = runnable.findings(&run.troubles, profile);
        if several {
            for finding in &mut found {
                let message = &mut finding.diagnostic.message;
                message.insert_str(0, &format!("session {number}: "));
            }
        }
        findings.extend(found);
    });
    Some(findings)
}

fn unchecked_nonce(shared: &RoleNonce, session: &session::Request) -> Finding {
    let RoleNonce {
        nonce,
        role,
        masked,
    } = shared;
    let count = session.sessions;
    let message = format!(
        "nonce `{nonce}` is declared at role level, so all {count} sessions of `{role}` would reuse it, and it may mask `{masked}` (key-recovery risk); declare it inside the step that uses it, or build with `sessions {role} = 2` in the `threat` block to have it checked"
    );
    Finding::unplaced(Status::Failed, codes::NONCE_REUSE, message)
}

fn run_build(dir: &Path, json: bool, session: &session::Request, supply: Option<&Supply>) -> i32 {
    let stages = vec![Stage::Verify, Stage::Execute];
    let mut report = Report::begin("run", &dir.to_string_lossy(), stages, json);
    let nowhere = SourceMap::default();
    let opened = build::open(dir).and_then(|bundle| match bundle.kind {
        Kind::Protocol => Ok(bundle),
        Kind::Function => Err(unsupported(format!(
            "`{}` is a function build and has no session to run",
            bundle.entry
        ))),
    });
    let mut bundle = match opened {
        Ok(bundle) => bundle,
        Err(e) => {
            let message = escaped(&e.message);
            let invalid = Finding::unplaced(e.status.into(), codes::INVALID_ARTIFACT, message);
            report.settle(Stage::Verify, &[invalid], &nowhere);
            return report.finish();
        }
    };
    report.settle(Stage::Verify, &[], &nowhere);
    let has_handlers = bundle.machine.is_some();
    if let Err(refused) = takes_events(&bundle.entry, has_handlers, supply) {
        report.settle(Stage::Execute, &[refused], &nowhere);
        return report.finish();
    }
    if let Some(shared) = bundle.role_nonce.as_ref().filter(|_| session.sessions > 1) {
        report.settle(
            Stage::Execute,
            &[unchecked_nonce(shared, session)],
            &nowhere,
        );
        return report.finish();
    }
    let help = format!(
        "`milkybar scan` needs the source `{}`, which a build does not hold",
        bundle.root()
    );
    report.leave_goals(std::mem::take(&mut bundle.goals), help);
    let findings = if let Some((runnable, supply)) = events::Runnable::built(&bundle).zip(supply) {
        let run = runnable.run(&bundle.profile, session.seed, supply);
        report.transcript(&run.transcript, session.full_values);
        runnable.findings(run.troubles, &bundle.profile)
    } else {
        let runnable = Runnable::built(&bundle);
        let encoding = |message| bundle.message_encoding(message);
        let ran = run_sessions(
            &mut report,
            &runnable,
            &bundle.profile,
            session,
            encoding,
            None,
        );
        let Some(findings) = ran else {
            return report.finish();
        };
        findings
    };
    report.settle(Stage::Execute, &findings, &bundle.sources);
    report.finish()
}

#[cfg(test)]
mod tests {
    use milkybar_lower::{EntryShape, Manifest};

    use super::*;

    const ENTRIES: &str = "fn flip(x: bool) -> bool { return !x; }
fn width(data: bytes) -> u64 { return len(data); }
fn first(x: bool) -> bool { return flip(x); }
fn second(x: bool) -> bool { return width(b\"ab\") == 2u64 && flip(x); }";

    #[test]
    fn every_entry_of_a_set_is_verified_as_it_would_be_alone() {
        let loaded = preview::check(milkybar_lang::module::SOURCE, |_| Some(ENTRIES.into()));
        let program = loaded.checked.unwrap().program;
        let profile = Profile::default_profile();
        let entries = ["first", "second"].map(|name| (name, EntryShape::new()));
        let mut set = Lowerer::new(&program).entries(&entries, &profile).unwrap();
        let messages = |set: &LoweredSet| -> Vec<String> {
            let mut lowering = Lowering::new(&program, &profile, Vec::new());
            lowering.verify_set(set);
            (lowering.verify.iter())
                .map(|finding| finding.diagnostic.message.clone())
                .collect()
        };
        assert_eq!(messages(&set), Vec::<String>::new());

        let index = |name: &str| (set.functions.iter()).position(|f| f.name == name).unwrap();
        let functions = [
            index("flip"),
            index("width"),
            set.functions.len(),
            set.entries[0].function_index,
        ];
        let template = set.entries[0].clone();
        set.entries = (functions.iter())
            .map(|&function_index| Manifest {
                function_index,
                ..template.clone()
            })
            .collect();
        let alone: Vec<String> = (functions.iter())
            .filter_map(|&entry| milkybar_vm::verify(&set.bytes, &profile, Some(entry)).err())
            .map(|reason| reason.to_string())
            .collect();
        assert_eq!(alone.len(), 3, "{alone:?}");
        assert_eq!(messages(&set), alone);

        set.bytes[0] ^= 1;
        let damaged = RejectReason::BadMagic.to_string();
        assert_eq!(messages(&set), vec![damaged; functions.len()]);
    }
}
