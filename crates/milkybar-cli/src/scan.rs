use std::env;
use std::process;
use std::sync::Arc;
use std::time::Instant;

use milkybar_core::ast::Protocol;
use milkybar_core::attack::{self, AttackOptions, AttackReport, GoalResult, Verdict};
use milkybar_core::drbg::{Sha256CtrDrbg, parse_seed_arg};
use milkybar_core::span::{Diagnostic, Span};
use milkybar_proto::schemes::LangSchemes;

use crate::confirm_vm::{self, Compiled, ConfirmVm, Replay};
use crate::engine::{self, Disagreement, Engine};
use crate::flags::{Args, usage};
use crate::{attack_header, attack_json, attack_view, tty};

const UNDECIDED: i32 = 3;
const ENGINE_CONFLICT: i32 = 5;

pub struct Request<'a> {
    args: &'a Args,
    started: Instant,
    seed: Option<[u8; 32]>,
    search: Search,
}

pub struct Search {
    pub vm: Option<ConfirmVm>,
    pub budget: Option<usize>,
    pub engine: Engine,
}

/// The verdict on every goal, with the replay of each attack.
pub struct Found {
    pub report: AttackReport,
    pub replays: Vec<Option<(Replay, u16)>>,
    disagreements: Vec<Option<Disagreement>>,
}

impl<'a> Request<'a> {
    pub fn from_flags(args: &'a Args) -> Self {
        let usage = |m: &str| -> ! { usage("scan", m) };
        let started = Instant::now();
        let vm = ConfirmVm::from_flags(args);
        let budget = args.value("--budget").map(|v| {
            let budget = v.parse().ok().filter(|&n| n > 0);
            budget.unwrap_or_else(|| usage("--budget needs a positive integer"))
        });
        let seed = args.value("--seed").map(|v| {
            parse_seed_arg(v)
                .unwrap_or_else(|_| usage("--seed needs 0x plus 64 lowercase hex digits"))
        });
        let engine = args.value("--engine").map_or(Engine::Ast, |v| {
            Engine::parse(v).unwrap_or_else(|| usage("--engine needs ast, vm or both"))
        });
        Self {
            args,
            started,
            seed,
            search: Search { vm, budget, engine },
        }
    }
}

/// A protocol to scan, and what its frontend knows about it.
pub struct Subject<'a> {
    pub path: &'a str,
    pub source: &'a str,
    pub protocol: &'a Protocol,
    /// The secrecy errors, which do not stop a scan.
    pub errors: Vec<Diagnostic>,
    /// Why the engine cannot read this protocol.
    pub unsupported: Option<String>,
    /// Gives the names of `protocol` in a text the spelling of `source`.
    pub as_written: fn(&mut String),
    pub compile: &'a dyn Fn(&milkybar_vm::Profile) -> Result<Compiled, String>,
}

struct Row<'a> {
    result: &'a GoalResult,
    replay: Option<&'a (Replay, u16)>,
    differ: Option<&'a Disagreement>,
}

impl Search {
    pub fn options(&self, protocol: &Protocol) -> AttackOptions {
        let mut options = AttackOptions::default();
        if let Some(budget) = self.budget {
            options.budget = budget;
        }
        if !protocol.prims.is_empty() || !protocol.psks.is_empty() {
            match LangSchemes::new() {
                Ok(s) => options.schemes = Some(Arc::new(s)),
                Err(e) => eprintln!("warning: the lib/lang schemes do not compile ({e})"),
            }
        }
        options
    }

    /// Searches for an attack on every goal and replays those it finds, under the names of
    /// `Subject::protocol`. An error is why the engine cannot read the protocol.
    pub fn run(
        &mut self,
        subject: &Subject,
        options: &AttackOptions,
        seed: [u8; 32],
    ) -> Result<Found, Vec<Diagnostic>> {
        let (mut report, disagreements) = if let Some(why) = &subject.unsupported {
            let verdict = Verdict::Unsupported(why.clone());
            let report = AttackReport::unsearched(subject.protocol, &verdict);
            let none = report.results.iter().map(|_| None).collect();
            (report, none)
        } else {
            self.search(subject, options, seed)?
        };
        let vm = &mut self.vm;
        let replays: Vec<_> = (report.results.iter())
            .map(|r| match (&r.verdict, vm.as_mut()) {
                (Verdict::Violated { attack_trace, .. }, Some(vm)) => {
                    let replay = vm.confirm(subject.compile, subject.source, attack_trace);
                    Some((replay, vm.isa()))
                }
                _ => None,
            })
            .collect();
        if report.replay_required {
            for (r, replay) in report.results.iter_mut().zip(&replays) {
                confirm_vm::require_replay(&mut r.verdict, replay.as_ref());
            }
        }
        Ok(Found {
            report,
            replays,
            disagreements,
        })
    }

    fn search(
        &self,
        subject: &Subject,
        options: &AttackOptions,
        seed: [u8; 32],
    ) -> Result<(AttackReport, Vec<Option<Disagreement>>), Vec<Diagnostic>> {
        let (protocol, engine) = (subject.protocol, self.engine);
        let profile = (self.vm.as_ref()).map_or_else(milkybar_vm::Profile::default_profile, |vm| {
            vm.profile().clone()
        });
        let rng = || Sha256CtrDrbg::new(seed);
        let on_vm = || engine::vm_report(protocol, subject.compile, &profile, options, &mut rng());
        let searched = {
            let goals = protocol.goals.len();
            let _progress = tty::Progress::start(format!(
                "searching {goals} goal(s), budget {}",
                options.budget
            ));
            if engine == Engine::Vm {
                on_vm()
            } else {
                attack::attack(protocol, options, &mut rng())
            }
        };
        let report = match searched {
            Ok(report) => report,
            Err(_) if !subject.errors.is_empty() => return Err(subject.errors.clone()),
            Err(d) => return Err(vec![d]),
        };
        if engine != Engine::Both {
            let none = report.results.iter().map(|_| None).collect();
            return Ok((report, none));
        }
        match on_vm() {
            Ok(other) if engine::same_goals(&report.results, &other.results) => {
                Ok(engine::merge(report, &other))
            }
            Ok(_) => {
                eprintln!("error: the engines report different goals");
                process::exit(1);
            }
            Err(d) => Err(vec![d]),
        }
    }
}

impl Found {
    /// Gives every name the spelling of the source.
    pub fn rename(&mut self, as_written: fn(&mut String)) {
        self.report.notes.iter_mut().for_each(as_written);
        for result in &mut self.report.results {
            as_written(&mut result.goal);
            result.verdict.rename(as_written);
        }
        for (replay, _) in self.replays.iter_mut().flatten() {
            replay.rename(as_written);
        }
        for differ in self.disagreements.iter_mut().flatten() {
            differ.ast.rename(as_written);
            differ.vm.rename(as_written);
        }
    }
}

impl Request<'_> {
    pub fn fulfil(mut self, subject: &Subject) -> ! {
        let options = self.search.options(subject.protocol);
        let seed = crate::resolve_seed(self.seed);
        let mut found = (self.search.run(subject, &options, seed))
            .unwrap_or_else(|errors| crate::exit_with(&errors, subject.path, subject.source));
        found.rename(subject.as_written);
        let Found {
            report,
            replays,
            disagreements,
        } = found;
        let engine = self.search.engine;
        let conflicts = engine::conflicts(&disagreements);
        let rows: Vec<_> = (report.results.iter().zip(&replays))
            .zip(&disagreements)
            .map(|((result, replay), differ)| Row {
                result,
                replay: replay.as_ref(),
                differ: differ.as_ref(),
            })
            .collect();
        if self.args.has("--json") {
            print_json(subject, &report, &rows, engine);
        } else if tty::stdout_is_tty() {
            self.print_view(subject, &report, &rows, seed);
        } else {
            print_text(subject, &report, &rows, engine);
        }
        if let Some(vm) = &self.search.vm {
            vm.exit_if_not_reproduced();
        }
        if conflicts > 0 {
            eprintln!(
                "error: the AST and VM engines conflict on {conflicts} goal(s): one proves what the other attacks"
            );
            process::exit(ENGINE_CONFLICT);
        }
        process::exit(exit_code(&report))
    }

    /// Reports every goal of a protocol without an engine input as unsupported, and exits.
    pub fn undecided(
        &self,
        path: &str,
        source: &str,
        name: &str,
        goals: impl Iterator<Item = (String, Span)>,
        why: &str,
    ) -> ! {
        let results: Vec<_> = goals
            .map(|(goal, span)| GoalResult {
                goal,
                span,
                verdict: Verdict::Unsupported(why.into()),
            })
            .collect();
        let note = results.is_empty().then_some(why);
        let engine = (self.search.engine != Engine::Ast).then(|| self.search.engine.name());
        let rows = results.iter().map(|result| Row {
            result,
            replay: None,
            differ: None,
        });
        if self.args.has("--json") {
            if let Some(note) = note {
                eprintln!("note: {note}");
            }
            rows.for_each(|row| print_json_row(source, &row, self.search.engine));
        } else if tty::stdout_is_tty() {
            let rerun: Vec<String> = env::args().skip(1).collect();
            let rows: Vec<attack_view::Row<'_>> =
                results.iter().map(|result| (result, None, None)).collect();
            attack_view::View {
                name,
                fields: (engine.into_iter())
                    .map(|engine| ("engine", engine.to_string()))
                    .collect(),
                notes: note.into_iter().map(str::to_string).collect(),
                source,
                full_values: self.args.has("--full-values"),
                elapsed: self.started.elapsed(),
                path,
                rerun: &format!("milkybar {}", rerun.join(" ")),
                gas_detail: self.args.has("--gas-detail"),
            }
            .print(&rows);
        } else {
            println!("protocol {name}");
            if let Some(engine) = engine {
                println!("  engine: {engine}");
            }
            if let Some(note) = note {
                println!("  note: {note}");
            }
            rows.for_each(|row| print_text_row(source, &row));
        }
        process::exit(UNDECIDED)
    }

    fn print_view(&self, subject: &Subject, report: &AttackReport, rows: &[Row], seed: [u8; 32]) {
        let mut fields = attack_header::fields(subject.protocol, report.sessions);
        for (_, field) in &mut fields {
            (subject.as_written)(field);
        }
        if self.search.engine != Engine::Ast {
            fields.push(("engine", self.search.engine.name().to_string()));
        }
        let mut rerun: Vec<String> = env::args().skip(1).collect();
        if self.seed.is_none() {
            let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
            rerun.push(format!("--seed 0x{hex}"));
        }
        let rows: Vec<attack_view::Row<'_>> = (rows.iter())
            .map(|row| (row.result, row.replay, row.differ))
            .collect();
        attack_view::View {
            name: &subject.protocol.name.name,
            fields,
            notes: (static_errors(subject).into_iter())
                .chain(report.notes.iter().cloned())
                .collect(),
            source: subject.source,
            full_values: self.args.has("--full-values"),
            elapsed: self.started.elapsed(),
            path: subject.path,
            rerun: &format!("milkybar {}", rerun.join(" ")),
            gas_detail: self.args.has("--gas-detail"),
        }
        .print(&rows);
    }
}

fn static_errors(subject: &Subject) -> Option<String> {
    let count = subject.errors.len();
    (count > 0).then(|| {
        format!("the static analyzer reports {count} error(s); run `milkybar check` for details")
    })
}

fn header(subject: &Subject, report: &AttackReport) -> [String; 2] {
    let mut lines = attack_header::lines(subject.protocol, report.sessions);
    lines.iter_mut().for_each(subject.as_written);
    lines
}

fn print_json(subject: &Subject, report: &AttackReport, rows: &[Row], engine: Engine) {
    for h in header(subject, report) {
        eprintln!("note: {h}");
    }
    if !subject.errors.is_empty() {
        let count = subject.errors.len();
        eprintln!("note: the static analyzer reports {count} error(s)");
    }
    for n in &report.notes {
        eprintln!("note: {n}");
    }
    for row in rows {
        print_json_row(subject.source, row, engine);
    }
}

fn print_json_row(source: &str, row: &Row, engine: Engine) {
    let line = row.result.span.line_col(source).0;
    let goal = attack_json::goal(line, row.result, row.replay);
    println!("{}", attack_json::with_engine(goal, engine, row.differ));
}

fn print_text(subject: &Subject, report: &AttackReport, rows: &[Row], engine: Engine) {
    println!("protocol {}", subject.protocol.name.name);
    for h in header(subject, report) {
        println!("  {h}");
    }
    if engine != Engine::Ast {
        println!("  engine: {}", engine.name());
    }
    for n in static_errors(subject).iter().chain(&report.notes) {
        println!("  note: {n}");
    }
    for row in rows {
        print_text_row(subject.source, row);
    }
}

fn print_text_row(source: &str, row: &Row) {
    let r = row.result;
    let (line, _) = r.span.line_col(source);
    let differ = row.differ.map(|d| {
        let what = if d.conflict { "CONFLICT" } else { "differ" };
        format!(
            "\n      engines {what}: ast {} ({}); vm {} ({})",
            engine::kind(&d.ast),
            engine::reason(&d.ast),
            engine::kind(&d.vm),
            engine::reason(&d.vm)
        )
    });
    println!(
        "  line {line}: {}  {}\n      {}{}",
        r.goal,
        engine::kind(&r.verdict),
        engine::reason(&r.verdict),
        differ.unwrap_or_default()
    );
    if let Verdict::Violated {
        trace, derivation, ..
    } = &r.verdict
    {
        if let Some((replay, isa)) = row.replay {
            println!("      vm: {}", replay.line(*isa));
        }
        for d in derivation {
            println!("        attacker derivation: {d}");
        }
        for t in trace {
            println!("        {t}");
        }
    }
}

fn exit_code(report: &AttackReport) -> i32 {
    let open = |r: &GoalResult| matches!(r.verdict, Verdict::Unknown(_) | Verdict::Unsupported(_));
    if report.has_attack() {
        2
    } else if report.results.is_empty() || report.results.iter().any(open) {
        UNDECIDED
    } else {
        0
    }
}
