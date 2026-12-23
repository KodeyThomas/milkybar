//! The tests of the generated text and those of the roles that `Program::for_replay` records read
//! their protocols here. The tests of other crates include this file.

#![allow(dead_code)]

use std::num::NonZero;
use std::path::{Path, PathBuf};
use std::thread;

use milkybar_core::analyzer;
use milkybar_core::ast::Protocol;
use milkybar_core::group::{self, twin};
use milkybar_core::parser::parse_str;
use milkybar_core::span::Severity;
use milkybar_lang::{InterpOptions, Span, codes, ir, module, preview};
use milkybar_proto::artifact::{self, Artifacts, Vm};
use milkybar_proto::drive::{self, Executor, Interp, Stop};
use milkybar_proto::plan::Program;
use milkybar_proto::{Generated, generate};
use milkybar_vm::Profile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frontend {
    Legacy,
    Unified,
}

/// Runs a test on both frontends. The captured output of a failure ends with the one that fails.
pub fn on_both(test: impl Fn(Frontend)) {
    for frontend in [Frontend::Legacy, Frontend::Unified] {
        eprintln!("frontend: {frontend:?}");
        test(frontend);
    }
}

impl Frontend {
    /// The protocol of `source`, also if it leaks a secret.
    pub fn read(self, source: &str) -> Result<Root, String> {
        match self {
            Self::Legacy => (parse_str(source))
                .map(|protocol| Root::Legacy(Box::new(protocol)))
                .map_err(|errors| format!("{errors:?}")),
            Self::Unified => Root::unified(load(source, module::std_file)?),
        }
    }
}

pub enum Root {
    Legacy(Box<Protocol>),
    Unified(Box<Program>),
}

impl Root {
    /// The protocol of `program`, if the engine input holds it exactly.
    pub fn unified(program: Program) -> Result<Self, String> {
        let plan = program.plan().ok_or("no protocol plan")?;
        match plan.unrepresented.first() {
            Some(missing) => Err(format!("the engine cannot read {}", missing.construct)),
            None => Ok(Self::Unified(Box::new(program))),
        }
    }

    pub fn protocol(&self) -> &Protocol {
        match self {
            Self::Legacy(protocol) => protocol,
            Self::Unified(program) => &program.plan().expect("a protocol plan").engine_input,
        }
    }

    pub fn has_errors(&self) -> bool {
        match self {
            Self::Legacy(protocol) => (analyzer::analyze(protocol).iter())
                .any(|diagnostic| diagnostic.severity == Severity::Error),
            Self::Unified(program) => !program.plan().expect("a protocol plan").leaks.is_empty(),
        }
    }

    pub fn lower(&self, profile: &Profile) -> Result<(Generated, Artifacts), String> {
        match self {
            Self::Legacy(protocol) => {
                let record = generate(protocol).map_err(|error| error.message)?;
                let artifacts = artifact::lower(&record, profile)?;
                Ok((record, artifacts))
            }
            Self::Unified(program) => program.for_replay(profile),
        }
    }

    /// As `lower`, with a line for each assertion. `drive::run` and `host_output` tell assertions
    /// apart by their lines in the generated text, which a unified record does not have.
    pub fn numbered(&self, profile: &Profile) -> Result<(Generated, Artifacts), String> {
        let (mut record, artifacts) = self.lower(profile)?;
        if let Self::Unified(_) = self {
            for (site, line) in record.asserts.iter_mut().zip(1..) {
                site.line = line;
            }
        }
        Ok((record, artifacts))
    }

    /// As `numbered`, or none for a protocol that no VM runs, such as one with an ECDSA signature.
    /// Every other one must lower.
    pub fn lowered(&self, profile: &Profile) -> Option<(Generated, Artifacts)> {
        let is_refused = || match self {
            Self::Legacy(protocol) => generate(protocol).is_err(),
            Self::Unified(program) => (program.direct())
                .is_err_and(|errors| errors.iter().any(|d| d.code == codes::NOT_COMPILABLE)),
        };
        match self.numbered(profile) {
            Ok(lowered) => Some(lowered),
            Err(why) => {
                assert!(is_refused(), "does not lower: {why}");
                None
            }
        }
    }

    /// The record of the roles that `interpreter` runs, from one that `numbered` gives. Only the
    /// roles of a replay, which `Program::for_replay` lowers for the VM, also hold the parts of
    /// each inlined call. The interpreter runs those of `Program::direct`, which do not.
    pub fn interpreted(&self, record: &Generated) -> Result<Generated, String> {
        let mut record = record.clone();
        if let Self::Unified(program) = self {
            let direct = program.direct().map_err(|errors| format!("{errors:?}"))?;
            let roles = direct.ok_or("no protocol")?.roles;
            for (role, own) in record.roles.iter_mut().zip(roles) {
                for (entry, own) in role.entries.iter_mut().zip(own.entries) {
                    entry.takes_state = own.takes_state;
                }
                (role.state, role.state_len, role.labels) = (own.state, own.state_len, own.labels);
            }
        }
        Ok(record)
    }

    /// The roles on the interpreter. `record` is from `interpreted`, or from `numbered` for roles
    /// that call no function.
    pub fn interpreter<'a>(
        &self,
        record: &'a Generated,
        options: InterpOptions,
    ) -> Result<Box<dyn Executor + 'a>, String> {
        match self {
            Self::Legacy(_) => Ok(Box::new(Interp::new(record, options)?)),
            Self::Unified(program) => {
                let direct = program.direct().map_err(|errors| format!("{errors:?}"))?;
                Ok(Box::new(Interpreted {
                    record,
                    program: direct.ok_or("no protocol")?.program().clone(),
                    options,
                }))
            }
        }
    }

    /// The roles on the VM. `record` and `artifacts` are from `numbered`.
    pub fn vm<'a>(
        &self,
        record: &'a Generated,
        artifacts: &'a Artifacts,
        profile: Profile,
    ) -> Box<dyn Executor + 'a> {
        let vm = Vm::new(artifacts, profile);
        match self {
            Self::Legacy(_) => Box::new(vm),
            Self::Unified(_) => Box::new(Compiled { record, vm }),
        }
    }
}

struct Interpreted<'a> {
    record: &'a Generated,
    program: ir::Program,
    options: InterpOptions,
}

impl Executor for Interpreted<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        drive::interpret(&self.program, &self.options, symbol, args)
            .map_err(|stop| stop.map(|span| line(self.record, symbol, span)))
    }
}

struct Compiled<'a> {
    record: &'a Generated,
    vm: Vm<'a>,
}

impl Executor for Compiled<'_> {
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Result<Vec<u8>, Stop> {
        (self.vm.execute(symbol, args))
            .map_err(|stop| stop.map(|span| line(self.record, symbol, span)))
    }
}

fn line(record: &Generated, symbol: &str, span: Span) -> usize {
    (record.asserts_of(symbol))
        .find(|site| (site.span.start, site.span.end) == (span.start, span.end))
        .map_or(0, |site| site.line)
}

/// The program of `source` with the library that `library` gives, also if it leaks a secret or
/// draws inside a larger expression.
pub fn load(source: &str, library: impl Fn(&str) -> Option<String>) -> Result<Program, String> {
    let mut loaded = preview::check("main.mb", |path| match path {
        "main.mb" => Some(source.to_string()),
        _ => library(path),
    });
    let misplaced = loaded.with_misplaced_draws.take();
    let checked = match (loaded.checked, misplaced) {
        (Ok(checked), _) | (Err(_), Some(checked)) => checked,
        (Err(errors), None) => return Err(format!("{errors:?}")),
    };
    Program::with_leaks("main.mb", loaded.sources, checked)
        .map_err(|rejected| format!("{:?}", rejected.diagnostics))
}

/// What `judge` finds in each of `items`, which are shared out over all cores.
pub fn in_parallel<T: Sync, R: Send>(items: &[T], judge: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let workers = thread::available_parallelism().map_or(4, NonZero::get);
    let share = |worker| {
        let items = items.iter().skip(worker).step_by(workers);
        items.map(&judge).collect::<Vec<_>>()
    };
    thread::scope(|scope| {
        let running: Vec<_> = (0..workers)
            .map(|worker| scope.spawn(move || share(worker)))
            .collect();
        (running.into_iter())
            .flat_map(|worker| worker.join().unwrap())
            .collect()
    })
}

fn walk(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() && !path.ends_with("lang") {
            walk(&path, found);
        } else if path.extension().is_some_and(|e| e == "mb") {
            found.push(path);
        }
    }
}

/// The path and the unified text of every example.
pub fn examples() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut paths = Vec::new();
    walk(&root.join("examples"), &mut paths);
    paths.sort();
    (paths.iter())
        .map(|path| {
            let name = path.strip_prefix(&root).unwrap().display().to_string();
            (name, std::fs::read_to_string(path).unwrap())
        })
        .collect()
}

/// Every example over Ristretto255 or without a group, over secp256k1.
pub fn twins() -> Vec<(String, String)> {
    (examples().into_iter())
        .filter_map(|(name, text)| {
            let over_secp256k1 = twin(&text, group::Profile::SECP256K1)?;
            (over_secp256k1 != text).then(|| (format!("{name}@secp256k1"), over_secp256k1))
        })
        .collect()
}
