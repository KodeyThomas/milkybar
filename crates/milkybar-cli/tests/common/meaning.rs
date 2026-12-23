use std::cell::OnceCell;
use std::collections::HashMap;
use std::fmt::{self, Debug, Display};
use std::slice;

use milkybar_convert::{expression, print};
use milkybar_core::ast::{Protocol, StepItem};
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::{analyzer, lexer, parser, span};
use milkybar_lang::{Diagnostic, InterpOptions, Severity, Span, codes};
use milkybar_proto::artifact::Vm;
use milkybar_proto::drive::{self, Abort, Executor, Interp, Session, Stop, interpret};
use milkybar_proto::plan::{Direct, Global, Program, Sequence, Site, legacy};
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

impl Schedule {
    fn lines(&self) -> Vec<String> {
        let entries = self.entries.iter().map(|(role, kind, receives, draws)| {
            format!("entry of {role}: {kind:?}, receives {receives}, draws {draws}")
        });
        let messages = self.messages.iter().map(|(step, reveal, from, to)| {
            let step = step.as_ref().map_or_else(
                || "known before the steps".into(),
                |step| format!("step {step}"),
            );
            let revealed = if *reveal { ", revealed" } else { "" };
            format!(
                "message {} to {}: {step}{revealed}",
                dotted(from),
                dotted(to)
            )
        });
        let draws = (self.draws.iter()).map(|draw| format!("draw {}", dotted(draw)));
        entries.chain(messages).chain(draws).collect()
    }
}

fn dotted((role, name): &Ends) -> String {
    format!("{role}.{name}")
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

fn whole_check<C>(sequence: &Sequence<C>, global: Option<&Global<C>>) -> String {
    let Some(global) = global else {
        return "check over all roles: none".into();
    };
    let reads = global.reads.iter().map(|&id| {
        let binding = &sequence.bindings[id];
        format!("{}.{}", sequence.roles[binding.role], binding.name)
    });
    format!(
        "check over all roles: {} assertion(s), reads {}",
        global.asserts.len(),
        reads.collect::<Vec<_>>().join(", ")
    )
}

/// The order in which the entries run, the messages are sent and the values are drawn.
fn order<C>(sequence: &Sequence<C>, global: Option<&Global<C>>, draws: &[Draw]) -> Vec<String> {
    let mut lines = schedule(sequence).lines();
    lines.push(whole_check(sequence, global));
    let drawn = (draws.iter()).map(|d| format!("random bytes of {}.{}: {}", d.role, d.var, d.len));
    lines.extend(drawn);
    lines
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
    site: &impl Fn(S) -> String,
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

const SESSION: &str = "session ";

/// Runs a protocol with an honest network, and for each message of a step with one that changes
/// its first bit and one that withholds it. `line` gets the transcript of the honest session, and
/// of any other session each line that differs from it, with its number.
fn sessions<S>(
    messages: &[Message],
    roles: &[Role],
    site: impl Fn(S) -> String,
    mut run: impl FnMut(&mut drive::Network) -> Result<Session<S>, String>,
    line: &mut dyn FnMut(String) -> Result<(), String>,
) -> Result<(), String> {
    let mut ran = |network: Network, what: &str| {
        let session = run(&mut network.deliver());
        let session = session.map_err(|fault| format!("{what} is a fault: {fault}"))?;
        Ok::<_, String>(transcript(session, messages, roles, &site))
    };
    let what = format!("{SESSION}without a fault");
    let honest = ran(Network::Honest, &what)?;
    line(what)?;
    honest.iter().cloned().try_for_each(&mut *line)?;
    let sent = (messages.iter().enumerate()).filter(|(_, m)| m.channel != Channel::Known);
    for (id, message) in sent {
        for (network, fault) in [
            (Network::Changes(id), "changed"),
            (Network::Withholds(id), "withheld"),
        ] {
            let what = format!("{SESSION}with message {id}, `{}`, {fault}", message.var);
            let lines = ran(network, &what)?;
            line(what)?;
            for (at, (before, after)) in honest.iter().zip(lines).enumerate() {
                if *before != after {
                    line(format!("{at} {after}"))?;
                }
            }
        }
    }
    Ok(())
}

/// The lines of a record that a run has yet to give.
struct Expected<'a> {
    lines: slice::Iter<'a, String>,
    session: &'a str,
}

impl<'a> Expected<'a> {
    fn new(recorded: &'a [String]) -> Self {
        Self {
            lines: recorded.iter(),
            session: "the order",
        }
    }

    fn next(&mut self, after: &str) -> Result<(), String> {
        let before = self.lines.next();
        match before {
            Some(before) if before == after => {
                if before.starts_with(SESSION) {
                    self.session = before;
                }
                Ok(())
            }
            _ => Err(format!("{}: was {before:?} and is {after:?}", self.session)),
        }
    }

    fn finish(mut self) -> Result<(), String> {
        match self.lines.next() {
            Some(before) => Err(format!("{}: `{before}` is missing", self.session)),
            None => Ok(()),
        }
    }
}

const REFUSED: &str = "refused";

/// Both languages refuse to run a protocol whose scheme has no implementation for the VM.
fn same_refusal(recorded: &[String], new: &str, missing: &Diagnostic) -> Result<(), String> {
    let scheme = &new[missing.span.start..missing.span.end];
    let refusal = format!("{REFUSED} {}: ", missing.code);
    match recorded {
        [line] if line.starts_with(&refusal) && line.contains(scheme) => Ok(()),
        _ => Err(format!(
            "`{scheme}` is refused and was not: {:?}",
            recorded.first()
        )),
    }
}

/// The order and the sessions of the legacy protocol, or why it was not run.
fn record(old: &str, protocol: &Protocol) -> Result<Vec<String>, String> {
    let generated = match generate(protocol) {
        Ok(generated) => generated,
        Err(d) => return Ok(vec![format!("{REFUSED} {}: {}", d.code, d.message)]),
    };
    let plan = legacy::translate(protocol).map_err(|d| d.message)?;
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
    let mut lines = order(&plan.sequence, plan.global.as_ref(), &generated.draws);
    sessions(
        &generated.messages,
        &generated.roles,
        old_site,
        |network| drive::run(&generated, &mut exec, &slots, network),
        &mut |line| {
            lines.push(line);
            Ok(())
        },
    )?;
    Ok(lines)
}

fn same_sessions(
    recorded: &[String],
    new: &str,
    program: &Program,
    direct: &Direct,
    exec: impl FnMut(&str, &[&[u8]]) -> Called<Span>,
) -> Result<(), String> {
    let plan = program.plan().expect("a protocol has a plan");
    let mut expected = Expected::new(recorded);
    (order(&plan.sequence, plan.global.as_ref(), &direct.draws).iter())
        .try_for_each(|line| expected.next(line))?;
    let mut exec = Remembered::new(exec);
    let slots = slots(&direct.draws);
    sessions(
        &direct.messages,
        &direct.roles,
        |site: Site| format!("{:?} at {}", site.kind, statement(new, site.span.start)),
        |network| {
            direct.run_with(
                |symbol, args| exec.get(symbol, args),
                &mut |draw| Ok(slots[draw]),
                network,
            )
        },
        &mut |line| expected.next(&line),
    )?;
    expected.finish()
}

fn same_run(recorded: &[String], new: &str, program: &Program) -> Result<(), String> {
    let direct = program.direct().ok().flatten().expect("a settled protocol");
    let options = options();
    same_sessions(recorded, new, program, &direct, |symbol, args| {
        interpret(direct.program(), &options, symbol, args)
    })
}

fn same_vm_run(recorded: &[String], new: &str, program: &Program) -> Result<(), String> {
    let direct = program.direct().ok().flatten().expect("a settled protocol");
    let profile = Profile::default_profile();
    let artifacts =
        (direct.lower(&profile)).map_err(|errors| format!("not lowered: {errors:?}"))?;
    let mut vm = Vm::new(&artifacts, profile);
    same_sessions(recorded, new, program, &direct, |symbol, args| {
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

/// A legacy protocol, analysed and run once for all texts that are compared with it.
pub struct Legacy {
    source: String,
    protocol: Option<Protocol>,
    findings: Vec<Finding>,
    recorded: OnceCell<Result<Vec<String>, String>>,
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

    /// The same protocol, whose texts are compared with `recorded` instead of a new run.
    #[allow(dead_code)]
    pub fn with_sessions(self, recorded: Vec<String>) -> Self {
        Self {
            recorded: Ok(recorded).into(),
            ..self
        }
    }

    /// The code of the first error, if one of them is not about secrecy.
    #[allow(dead_code)]
    pub fn refusal(&self) -> Option<&'static str> {
        error(&self.findings, false).map(|found| found.code)
    }

    #[allow(dead_code)]
    pub fn sessions(&self) -> Result<Vec<String>, String> {
        let protocol = self.accepted().ok_or("it has errors")?;
        record(&self.source, protocol)
    }

    /// Runs the protocol and compares its order and its sessions with `kept`. A protocol with
    /// errors has none.
    #[allow(dead_code)]
    pub fn same_as_kept(&self, kept: Option<&[String]>) -> Result<(), String> {
        match (self.accepted(), kept) {
            (Some(protocol), Some(kept)) => {
                let mut expected = Expected::new(kept);
                (record(&self.source, protocol)?.iter())
                    .try_for_each(|line| expected.next(line))?;
                expected.finish()
            }
            (None, None) => Ok(()),
            (Some(_), None) => Err("it runs and has no kept sessions".into()),
            (None, Some(_)) => Err("it has errors and kept sessions".into()),
        }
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
        let recorded = (old.recorded).get_or_init(|| record(&old.source, protocol));
        match (recorded, unavailable(program)) {
            (Ok(recorded), Some(missing)) => {
                stages.push(("run", same_refusal(recorded, new, &missing)));
            }
            (Ok(recorded), None) => stages.extend([
                ("run", same_run(recorded, new, program)),
                ("vm", same_vm_run(recorded, new, program)),
            ]),
            (Err(reason), _) => stages.push(("run", Err(reason.clone()))),
        }
        stages.push(("scan", same_engine_input(protocol, program)));
    }
    differences(root, stages)
}
