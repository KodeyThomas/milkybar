use std::cell::OnceCell;
use std::collections::HashMap;
use std::fmt::{self, Debug, Display};
use std::num::NonZero;
use std::thread;

use milkybar_convert::{expression, print};
use milkybar_core::ast::{Protocol, StepItem};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::{analyzer, lexer, parser, span};
use milkybar_lang::{Diagnostic, InterpOptions, Severity, Span, codes};
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::{self, Abort, Executor, Interp, Session, Stop, interpret};
use milkybar_proto::plan::{Direct, Global, Program, Sequence, legacy};
use milkybar_proto::{
    AssertKind, AssertSite, Channel, DRAW_LEN, Draw, EntryKind, Message, Role, generate,
};
use milkybar_source::scan::scan;
use milkybar_vm::Profile;
use milkybar_vm::verifier::ISA_VERSION;
use rand_core::RngCore;

use crate::frontend::{Settled, unavailable};

const SEED: [u8; 32] = [0x5a; 32];

struct Pair {
    legacy: &'static str,
    unified: &'static str,
    reason: &'static str,
}

const PAIRED: [Pair; 6] = [
    Pair {
        legacy: "M0304",
        unified: codes::UNKNOWN_NAME,
        reason: "a role body resolves its names as a function body does",
    },
    Pair {
        legacy: "M0302",
        unified: codes::DUPLICATE,
        reason: "a role body declares its names as a function body does",
    },
    Pair {
        legacy: "M0107",
        unified: codes::EFFECT,
        reason: "a function draws nothing in either language, and the unified one calls a draw an effect",
    },
    Pair {
        legacy: "M0305",
        unified: codes::RECURSION,
        reason: "a helper is a function of the module, whose calls the language checks for cycles",
    },
    Pair {
        legacy: "M0401",
        unified: codes::TYPE_MISMATCH,
        reason: "an argument of a helper is checked as one of any function",
    },
    Pair {
        legacy: "M0403",
        unified: codes::ARITY,
        reason: "the arguments of a helper are counted as those of any function",
    },
];

type Ends = (String, String);

#[derive(Debug, PartialEq, Eq)]
pub struct Schedule {
    entries: Vec<(String, EntryKind, usize, usize)>,
    messages: Vec<(Option<String>, bool, Ends, Ends)>,
    draws: Vec<Ends>,
}

pub fn schedule<C>(sequence: &Sequence<C>) -> Schedule {
    let ends = |binding: usize| {
        let binding = &sequence.bindings[binding];
        (sequence.roles[binding.role].clone(), binding.name.clone())
    };
    Schedule {
        entries: (sequence.transitions.iter())
            .map(|t| {
                let role = sequence.roles[t.role].clone();
                (role, t.kind.clone(), t.receives.len(), t.draws.len())
            })
            .collect(),
        messages: (sequence.messages.iter())
            .map(|m| (m.step.clone(), m.reveal, ends(m.source), ends(m.target)))
            .collect(),
        draws: (sequence.draws.iter())
            .map(|drawn| ends(drawn.binding().unwrap()))
            .collect(),
    }
}

fn whole_check<C>(
    sequence: &Sequence<C>,
    global: Option<&Global<C>>,
) -> Option<(Vec<Ends>, usize)> {
    let global = global?;
    let reads = global.reads.iter().map(|&id| {
        let binding = &sequence.bindings[id];
        (sequence.roles[binding.role].clone(), binding.name.clone())
    });
    Some((reads.collect(), global.asserts.len()))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    code: &'static str,
    error: bool,
    name: String,
    statement: String,
}

impl Finding {
    pub fn new(source: &str, code: &'static str, error: bool, start: usize, end: usize) -> Self {
        let name = source.get(start..end).unwrap_or_default();
        Self {
            code,
            error,
            name: printed(name),
            statement: statement(source, start),
        }
    }
}

/// An expression without the parentheses that it does not need, and any other text word by word.
fn printed(text: &str) -> String {
    let holder = format!("protocol P {{ verify {{ assert {text}; }} }}");
    let parsed = (lexer::lex(&holder).ok()).and_then(|tokens| parser::parse_raw(&tokens).ok());
    (parsed.iter().flat_map(|p| &p.verifies))
        .flat_map(|verify| &verify.asserts)
        .find_map(|assert| expression(&assert.expr).ok())
        .unwrap_or_else(|| text.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// The blocks around `at`, and the number of the statement in the innermost one. Each name that a
/// legacy send lists counts as a statement.
fn statement(source: &str, at: usize) -> String {
    let (before, rest) = source.split_at(at.min(source.len()));
    let declared = (rest.strip_prefix("fn ")).or_else(|| before.ends_with("fn ").then_some(rest));
    if let Some(header) = declared {
        let name = header.split('(').next().unwrap_or_default();
        return format!("function {name}");
    }
    let tokens = scan(source).unwrap_or_else(|d| panic!("{d:?}: {source}"));
    let mut seen: Vec<String> = Vec::new();
    let mut open = vec![("file".to_string(), 1)];
    let mut words: Vec<&str> = Vec::new();
    for token in tokens.iter().take_while(|t| t.span.start < at) {
        let (block, count) = open.last_mut().expect("the file is open");
        match token.text {
            "{" => {
                let path = match words[..] {
                    ["fn", name, ..] => format!("function {name}"),
                    _ => format!("{block} / {}", words.join(" ")),
                };
                let nth = seen.iter().filter(|p| **p == path).count();
                open.push((format!("{path} #{}", nth + 1), 1));
                seen.push(path);
            }
            "}" => {
                open.pop();
            }
            ";" => *count += 1,
            "," if words.contains(&"->") => {
                *count += 1;
                continue;
            }
            word => {
                words.push(word);
                continue;
            }
        }
        words.clear();
    }
    let (block, count) = open.last().expect("the file is open");
    format!("{block}, statement {count}")
}

pub fn unified_findings(source: &str, settled: &Settled) -> Vec<Finding> {
    let found: &[Diagnostic] = match settled {
        Ok(program) => program.plan().map_or(&[], |plan| &plan.warnings),
        Err(errors) => errors,
    };
    (found.iter())
        .map(|d| {
            let error = d.severity == Severity::Error;
            Finding::new(source, d.code, error, d.span.start, d.span.end)
        })
        .collect()
}

fn same<T: PartialEq + Debug>(what: &str, old: &T, new: &T) -> Result<(), String> {
    if old == new {
        Ok(())
    } else {
        Err(format!("{what} was {old:?} and is {new:?}"))
    }
}

fn error(found: &[Finding], secrecy: bool) -> Option<&Finding> {
    (found.iter()).find(|f| f.error && codes::is_secrecy(f.code) == secrecy)
}

fn same_acceptance(old: &[Finding], new: &[Finding]) -> Result<(), String> {
    for secrecy in [false, true] {
        match (error(old, secrecy), error(new, secrecy)) {
            (None, None) => {}
            (Some(_), Some(_)) if secrecy => {}
            (Some(old), Some(new))
                if (old.code == new.code
                    || (PAIRED.iter()).any(|p| (p.legacy, p.unified) == (old.code, new.code)))
                    && old.statement == new.statement =>
            {
                return Ok(());
            }
            (old, new) => {
                let pairs = PAIRED.map(|p| format!("{} for {}, {}", p.unified, p.legacy, p.reason));
                return Err(format!(
                    "the first error was {old:?} and is {new:?}; codes may differ only as {}",
                    pairs.join("; ")
                ));
            }
        }
    }
    Ok(())
}

fn warns_about_goals(found: &Finding) -> bool {
    [codes::SESSION_COUNTS, codes::SECRECY_OF_PUBLIC].contains(&found.code)
}

/// An error of an earlier stage leaves the secrecy unreported in a unified file.
fn same_secrecy(old: &[Finding], new: &[Finding]) -> Result<(), String> {
    fn secrecy(found: &[Finding]) -> Vec<&Finding> {
        (found.iter())
            .filter(|f| codes::is_secrecy(f.code) || warns_about_goals(f))
            .collect()
    }
    if error(new, false).is_some() {
        return Ok(());
    }
    same("the secrecy report", &secrecy(old), &secrecy(new))
}

fn same_lines(what: &str, old: &[String], new: &[String]) -> Result<(), String> {
    for (old, new) in old.iter().zip(new) {
        same(what, old, new)?;
    }
    same(&format!("the length of {what}"), &old.len(), &new.len())
}

/// Every delivery, how each role ends, and the check over all roles.
fn transcript<S>(
    session: Session<S>,
    messages: &[Message],
    roles: &[Role],
    site: impl Fn(S) -> String,
) -> Vec<String> {
    let deliveries = messages.iter().zip(session.delivered).map(|(m, value)| {
        let value = value.map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let (channel, from, to, name) = (&m.channel, &m.from, &m.to, &m.var);
        format!("{channel:?} {from} -> {to} {name}: {value:?}")
    });
    let mut lines: Vec<String> = deliveries.collect();
    let ends = session.aborted.into_iter().zip(session.accepted);
    for (role, (stop, accepted)) in roles.iter().zip(ends) {
        let end = match stop {
            Some(Abort::Rejected(at)) => format!("stopped by {}", site(at)),
            Some(Abort::Blocked(message)) => format!("waits for message {message}"),
            None => format!("finished, accepted: {accepted}"),
        };
        lines.push(format!("{}: {end}", role.name));
    }
    let global = session.global.map(|result| result.map_err(site));
    lines.push(format!("all roles: {global:?}"));
    lines
}

fn slots(draws: &[Draw]) -> Vec<[u8; DRAW_LEN]> {
    let mut rng = Sha256CtrDrbg::new(SEED);
    (draws.iter())
        .map(|draw| {
            let mut slot = [0; DRAW_LEN];
            rng.fill_bytes(&mut slot[..draw.len]);
            slot
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Network {
    Honest,
    Changes(usize),
    Withholds(usize),
}

impl Network {
    fn deliver(self) -> impl FnMut(usize, &[u8]) -> Option<Vec<u8>> {
        move |message, sent| {
            let mut bytes = sent.to_vec();
            match self {
                Self::Withholds(target) if target == message => return None,
                Self::Changes(target) if target == message => bytes[0] ^= 1,
                _ => {}
            }
            Some(bytes)
        }
    }
}

fn options() -> InterpOptions {
    InterpOptions {
        fuel: u64::MAX / 2,
        mem_bytes: 1 << 32,
        isa: ISA_VERSION,
        ..InterpOptions::default()
    }
}

type Called<S> = Result<Vec<u8>, Stop<S>>;

/// Sessions with one seed repeat every entry before the message that differs.
struct Remembered<F, S> {
    call: F,
    results: HashMap<(String, Vec<Vec<u8>>), Called<S>>,
}

impl<S: Clone, F: FnMut(&str, &[&[u8]]) -> Called<S>> Remembered<F, S> {
    fn new(call: F) -> Self {
        Self {
            call,
            results: HashMap::new(),
        }
    }

    fn get(&mut self, symbol: &str, args: &[&[u8]]) -> Called<S> {
        let key = (symbol.into(), args.iter().map(|a| a.to_vec()).collect());
        (self.results.entry(key))
            .or_insert_with(|| (self.call)(symbol, args))
            .clone()
    }
}

impl<F: FnMut(&str, &[&[u8]]) -> Called<usize>> Executor for Remembered<F, usize> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Called<usize> {
        self.get(symbol, args)
    }
}

struct Recording {
    network: Network,
    what: String,
    lines: Vec<String>,
}

struct Recorded {
    schedule: Schedule,
    whole_check: Option<(Vec<Ends>, usize)>,
    sessions: Vec<Recording>,
}

/// Both languages refuse to run a protocol whose scheme has no implementation for the VM.
fn same_refusal(protocol: &Protocol, new: &str, missing: &Diagnostic) -> Result<(), String> {
    let scheme = &new[missing.span.start..missing.span.end];
    match generate(protocol) {
        Err(d) if d.code == missing.code && d.message.contains(scheme) => Ok(()),
        Err(d) => Err(format!("`{scheme}` was refused with: {}", d.message)),
        Ok(_) => Err(format!("`{scheme}` was run and is refused")),
    }
}

/// Runs the legacy protocol with an honest network, and for each message with one that changes its
/// first bit and one that withholds it.
fn record(old: &str, protocol: &Protocol) -> Result<Recorded, String> {
    let plan = legacy::translate(protocol).map_err(|d| d.message)?;
    let generated = generate(protocol).map_err(|d| d.message)?;
    let sent: Vec<_> = (protocol.steps.iter().flat_map(|step| &step.items))
        .filter_map(|item| match item {
            StepItem::Send(send) => Some(&send.vars),
            StepItem::RoleBlock(_) => None,
        })
        .flatten()
        .collect();
    let old_site = |site: AssertSite| {
        let start = match site.kind {
            AssertKind::Decode(message) => match generated.messages[message].channel {
                Channel::Wire { wire, .. } => sent[wire].span.start,
                Channel::Known => site.span.start,
            },
            _ => site.span.start,
        };
        format!("{:?} at {}", site.kind, statement(old, start))
    };
    let mut interp = Interp::new(&generated, options())?;
    let mut exec = Remembered::new(|symbol: &str, args: &[&[u8]]| interp.call(symbol, args));
    let slots = slots(&generated.draws);
    let sent_by_a_step =
        (generated.messages.iter().enumerate()).filter(|(_, m)| m.channel != Channel::Known);
    let faults = sent_by_a_step.flat_map(|(id, m)| {
        [
            (
                Network::Changes(id),
                format!("the session with another `{}`", m.var),
            ),
            (
                Network::Withholds(id),
                format!("the session without `{}`", m.var),
            ),
        ]
    });
    let sessions = [(Network::Honest, "the session".to_string())]
        .into_iter()
        .chain(faults)
        .map(|(network, what)| {
            let session = drive::run(&generated, &mut exec, &slots, &mut network.deliver())
                .map_err(|fault| format!("{what} was a fault: {fault}"))?;
            let lines = transcript(session, &generated.messages, &generated.roles, old_site);
            Ok(Recording {
                network,
                what,
                lines,
            })
        });
    Ok(Recorded {
        schedule: schedule(&plan.sequence),
        whole_check: whole_check(&plan.sequence, plan.global.as_ref()),
        sessions: sessions.collect::<Result<_, String>>()?,
    })
}

fn same_sessions(
    recorded: &Recorded,
    new: &str,
    direct: &Direct,
    exec: impl FnMut(&str, &[&[u8]]) -> Called<Span>,
) -> Result<(), String> {
    let mut exec = Remembered::new(exec);
    let slots = slots(&direct.draws);
    for Recording {
        network,
        what,
        lines,
    } in &recorded.sessions
    {
        let session = direct
            .run_with(
                |symbol, args| exec.get(symbol, args),
                &mut |draw| Ok(slots[draw]),
                &mut network.deliver(),
            )
            .map_err(|fault| format!("{what} is a fault: {fault}"))?;
        let after = transcript(session, &direct.messages, &direct.roles, |site| {
            format!("{:?} at {}", site.kind, statement(new, site.span.start))
        });
        same_lines(what, lines, &after)?;
    }
    Ok(())
}

fn same_run(recorded: &Recorded, new: &str, program: &Program) -> Result<(), String> {
    let plan = program.plan().expect("a protocol has a plan");
    same(
        "the schedule",
        &recorded.schedule,
        &schedule(&plan.sequence),
    )?;
    same(
        "the check over all roles",
        &recorded.whole_check,
        &whole_check(&plan.sequence, plan.global.as_ref()),
    )?;
    let direct = program.direct().ok().flatten().expect("a settled protocol");
    let options = options();
    same_sessions(recorded, new, &direct, |symbol, args| {
        interpret(direct.program(), &options, symbol, args)
    })
}

fn same_vm_run(recorded: &Recorded, new: &str, program: &Program) -> Result<(), String> {
    let direct = program.direct().ok().flatten().expect("a settled protocol");
    let profile = Profile::default_profile();
    let artifacts =
        (direct.lower(&profile)).map_err(|errors| format!("not lowered: {errors:?}"))?;
    let mut vm = Vm::new(&artifacts, profile);
    same_sessions(recorded, new, &direct, |symbol, args| {
        vm.execute(symbol, args)
    })
}

/// Printing splits the sends and writes the type of a binding of literals.
fn same_engine_input(protocol: &Protocol, program: &Program) -> Result<(), String> {
    let plan = program.plan().expect("a protocol has a plan");
    let lines = |protocol| {
        let text = print(protocol).map_err(|e| format!("{e} in the engine input"))?;
        Ok::<_, String>(text.lines().map(str::to_string).collect::<Vec<_>>())
    };
    let (before, after) = (lines(protocol)?, lines(&plan.engine_input)?);
    same_lines("the engine input", &before, &after)
}

/// What `judge` finds in each of `roots`, which are shared out over all cores.
pub fn judge_all<T: Sync, F: Send>(roots: &[T], judge: impl Fn(&T) -> F + Sync) -> Vec<F> {
    let workers = thread::available_parallelism().map_or(1, NonZero::get);
    let share = |worker| {
        let roots = roots.iter().skip(worker).step_by(workers);
        roots.map(&judge).collect::<Vec<_>>()
    };
    thread::scope(|scope| {
        let running: Vec<_> = (0..workers)
            .map(|worker| scope.spawn(move || share(worker)))
            .collect();
        (running.into_iter())
            .flat_map(|worker| worker.join().expect("a judge does not panic"))
            .collect()
    })
}

/// A legacy protocol, analysed and run once for all texts that are compared with it.
pub struct Legacy {
    source: String,
    protocol: Option<Protocol>,
    findings: Vec<Finding>,
    recorded: OnceCell<Result<Recorded, String>>,
}

impl Legacy {
    pub fn new(source: String) -> Self {
        let (protocol, found) = match parser::parse_str(&source) {
            Ok(protocol) => {
                let found = analyzer::analyze(&protocol);
                (Some(protocol), found)
            }
            Err(errors) => (None, errors),
        };
        let findings = (found.iter())
            .map(|d| {
                let error = d.severity == span::Severity::Error;
                Finding::new(&source, d.code, error, d.span.start, d.span.end)
            })
            .collect();
        Self {
            source,
            protocol,
            findings,
            recorded: OnceCell::new(),
        }
    }

    /// The code of the first error, if one of them is not about secrecy.
    #[allow(dead_code)]
    pub fn refusal(&self) -> Option<&'static str> {
        error(&self.findings, false).map(|found| found.code)
    }

    /// The protocol, if it has no errors.
    pub fn accepted(&self) -> Option<&Protocol> {
        (self.protocol.as_ref()).filter(|_| self.findings.iter().all(|f| !f.error))
    }
}

#[derive(Debug)]
pub struct Difference {
    root: String,
    pub stage: &'static str,
    what: String,
}

impl Display for Difference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}: {}", self.root, self.stage, self.what)
    }
}

/// As `compare` without the runs, but `analysed` is the program of `new` even if it leaks a secret,
/// so that the engine input of an attacked protocol is compared too.
#[allow(dead_code)]
pub fn compare_analysis(
    root: &str,
    old: &Legacy,
    new: &str,
    settled: &Settled,
    analysed: Option<&Program>,
) -> Vec<Difference> {
    let after = unified_findings(new, settled);
    let mut stages = vec![
        ("check", same_acceptance(&old.findings, &after)),
        ("secrecy", same_secrecy(&old.findings, &after)),
    ];
    if let (Some(protocol), Some(program)) = (&old.protocol, analysed) {
        stages.push(("scan", same_engine_input(protocol, program)));
    }
    differences(root, stages)
}

fn differences(root: &str, stages: Vec<(&'static str, Result<(), String>)>) -> Vec<Difference> {
    (stages.into_iter())
        .filter_map(|(stage, result)| {
            result.err().map(|what| Difference {
                root: root.into(),
                stage,
                what,
            })
        })
        .collect()
}

/// Every stage in which `new`, whose result is `settled`, differs from the legacy protocol.
pub fn compare(root: &str, old: &Legacy, new: &str, settled: &Settled) -> Vec<Difference> {
    let after = unified_findings(new, settled);
    let mut stages = vec![
        ("check", same_acceptance(&old.findings, &after)),
        ("secrecy", same_secrecy(&old.findings, &after)),
    ];
    if let (Some(protocol), Ok(program)) = (old.accepted(), settled) {
        if let Some(missing) = unavailable(program) {
            stages.push(("run", same_refusal(protocol, new, &missing)));
        } else {
            match (old.recorded).get_or_init(|| record(&old.source, protocol)) {
                Ok(recorded) => stages.extend([
                    ("run", same_run(recorded, new, program)),
                    ("vm", same_vm_run(recorded, new, program)),
                ]),
                Err(reason) => stages.push(("run", Err(reason.clone()))),
            }
        }
        stages.push(("scan", same_engine_input(protocol, program)));
    }
    differences(root, stages)
}
