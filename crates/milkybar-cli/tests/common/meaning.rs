use std::fmt::Debug;
use std::num::NonZero;
use std::thread;

use milkybar_convert::print;
use milkybar_core::ast::StepItem;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_core::{analyzer, parser, span};
use milkybar_lang::{Diagnostic, InterpOptions, Severity, codes};
use milkybar_proto::drive::{self, Abort, Interp, Session, interpret};
use milkybar_proto::plan::{Global, Program, Sequence, legacy};
use milkybar_proto::{
    AssertKind, AssertSite, Channel, DRAW_LEN, Draw, EntryKind, Message, Role, generate,
};
use milkybar_source::scan::scan;
use milkybar_vm::verifier::ISA_VERSION;
use rand_core::RngCore;

use crate::frontend::Settled;

const SEED: [u8; 32] = [0x5a; 32];

const PAIRED: [(&str, &str); 2] = [("M0304", codes::UNKNOWN_NAME), ("M0302", codes::DUPLICATE)];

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
        draws: sequence.draws.iter().map(|&draw| ends(draw)).collect(),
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
struct Finding {
    code: &'static str,
    error: bool,
    name: String,
    statement: String,
}

impl Finding {
    fn new(source: &str, code: &'static str, error: bool, start: usize, end: usize) -> Self {
        let name = source.get(start..end).unwrap_or_default();
        let name = name.replace(['(', ')'], " ");
        Self {
            code,
            error,
            name: name.split_whitespace().collect::<Vec<_>>().join(" "),
            statement: statement(source, start),
        }
    }
}

/// The blocks around `at`, and the number of the statement in the innermost one. Each name that a
/// legacy send lists counts as a statement.
fn statement(source: &str, at: usize) -> String {
    let tokens = scan(source).unwrap_or_else(|d| panic!("{d:?}: {source}"));
    let mut seen: Vec<String> = Vec::new();
    let mut open = vec![("file".to_string(), 1)];
    let mut words: Vec<&str> = Vec::new();
    for token in tokens.iter().take_while(|t| t.span.start < at) {
        let (block, count) = open.last_mut().expect("the file is open");
        match token.text {
            "{" => {
                let path = format!("{block} / {}", words.join(" "));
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

fn legacy_findings(source: &str) -> Vec<Finding> {
    let found = match parser::parse_str(source) {
        Ok(protocol) => analyzer::analyze(&protocol),
        Err(errors) => errors,
    };
    (found.iter())
        .map(|d| {
            let error = d.severity == span::Severity::Error;
            Finding::new(source, d.code, error, d.span.start, d.span.end)
        })
        .collect()
}

fn unified_findings(source: &str, settled: &Settled) -> Vec<Finding> {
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
                if (old.code == new.code || PAIRED.contains(&(old.code, new.code)))
                    && old.statement == new.statement =>
            {
                return Ok(());
            }
            (old, new) => return Err(format!("the first error was {old:?} and is {new:?}")),
        }
    }
    Ok(())
}

fn warns_about_goals(found: &Finding) -> bool {
    [codes::SESSION_COUNTS, codes::SECRECY_OF_PUBLIC].contains(&found.code)
}

/// An error of an earlier stage leaves the secrecy unreported in a unified file.
fn same_secrecy(old: Vec<Finding>, new: Vec<Finding>) -> Result<(), String> {
    if error(&new, false).is_some() {
        return Ok(());
    }
    let secrecy = |found: Vec<Finding>| -> Vec<Finding> {
        (found.into_iter())
            .filter(|f| codes::is_secrecy(f.code) || warns_about_goals(f))
            .collect()
    };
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

fn deliver(changed: Option<usize>) -> impl FnMut(usize, &[u8]) -> Option<Vec<u8>> {
    move |message, sent| {
        let mut bytes = sent.to_vec();
        if changed == Some(message) {
            bytes[0] ^= 1;
        }
        Some(bytes)
    }
}

/// Compares an honest session, and one session for each message in which its first bit changes.
fn same_run(old: &str, new: &str, program: &Program) -> Result<(), String> {
    let protocol = parser::parse_str(old).expect("an accepted protocol parses");
    let before = legacy::translate(&protocol).map_err(|d| d.message)?;
    let after = program.plan().expect("a protocol has a plan");
    same(
        "the schedule",
        &schedule(&before.sequence),
        &schedule(&after.sequence),
    )?;
    same(
        "the check over all roles",
        &whole_check(&before.sequence, before.global.as_ref()),
        &whole_check(&after.sequence, after.global.as_ref()),
    )?;

    let generated = generate(&protocol).map_err(|d| d.message)?;
    let direct = program.direct().ok().flatten().expect("a settled protocol");
    let options = InterpOptions {
        fuel: u64::MAX / 2,
        mem_bytes: 1 << 32,
        isa: ISA_VERSION,
        ..InterpOptions::default()
    };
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
    let mut interp = Interp::new(&generated, options)?;
    let (old_slots, new_slots) = (slots(&generated.draws), slots(&direct.draws));
    let mut sessions = |changed: Option<usize>| {
        let before = drive::run(&generated, &mut interp, &old_slots, &mut deliver(changed));
        let before = before
            .map(|session| transcript(session, &generated.messages, &generated.roles, old_site));
        let after = direct.run_with(
            |symbol, args| interpret(direct.program(), &options, symbol, args),
            &mut |draw| Ok(new_slots[draw]),
            &mut deliver(changed),
        );
        let after = after.map(|session| {
            transcript(session, &direct.messages, &direct.roles, |site| {
                format!("{:?} at {}", site.kind, statement(new, site.span.start))
            })
        });
        (before, after)
    };
    let (before, after) = sessions(None);
    same_lines("the session", &before?, &after?)?;
    for (id, message) in direct.messages.iter().enumerate() {
        if message.channel != Channel::Known {
            let (before, after) = sessions(Some(id));
            let what = format!("the session with another `{}`", message.var);
            match (before, after) {
                (Ok(before), Ok(after)) => same_lines(&what, &before, &after)?,
                (before, after) => same(&what, &before.ok(), &after.ok())?,
            }
        }
    }
    Ok(())
}

/// Printing splits the sends and writes the type of a binding of literals.
fn same_engine_input(old: &str, program: &Program) -> Result<(), String> {
    let protocol = parser::parse_str(old).expect("an accepted protocol parses");
    let plan = program.plan().expect("a protocol has a plan");
    let lines = |protocol| {
        let text = print(protocol).map_err(|e| format!("{e} in the engine input"))?;
        Ok::<_, String>(text.lines().map(str::to_string).collect::<Vec<_>>())
    };
    let (before, after) = (lines(&protocol)?, lines(&plan.engine_input)?);
    same_lines("the engine input", &before, &after)
}

/// What `judge` finds in `roots`, which are shared out over all cores.
pub fn judge_all<T: Sync, F: Send>(roots: &[T], judge: impl Fn(&T) -> Option<F> + Sync) -> Vec<F> {
    let workers = thread::available_parallelism().map_or(1, NonZero::get);
    let share = |worker| {
        let roots = roots.iter().skip(worker).step_by(workers);
        roots.filter_map(&judge).collect::<Vec<_>>()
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

/// Compares the legacy protocol `old` with `new`, whose result is `settled`. An error starts with
/// the root and the stage that differ.
pub fn compare(path: &str, old: &str, new: &str, settled: &Settled) -> Result<(), String> {
    let at = |stage| move |difference| format!("{path}: {stage}: {difference}");
    let (before, after) = (legacy_findings(old), unified_findings(new, settled));
    same_acceptance(&before, &after).map_err(at("check"))?;
    same_secrecy(before, after).map_err(at("secrecy"))?;
    if let Ok(program) = settled {
        same_run(old, new, program).map_err(at("run"))?;
        same_engine_input(old, program).map_err(at("scan"))?;
    }
    Ok(())
}
