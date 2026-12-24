use std::collections::HashMap;
use std::fmt::Write;

use milkybar_core::codes;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_lang::property::{
    Case, Coverage, Domain, End, Sampler, describe, filter, takes_secret,
};
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, Diagnostic, InterpOptions, ir, measured_call, pretty_labelled_type, pretty_type,
};
use milkybar_lower::{Lowered, flat_args};
use milkybar_vm::Profile;
use rand_core::RngCore;

use super::report::{Bounds, Finding, PropertyResult, Report, Status};
use super::{execute, interpreted, source_finding};

/// The most gas that the search for a smaller input uses, in all its runs together.
const SEARCH_GAS: u64 = 1_000_000_000;
/// The same for `--interpreter`, which counts fuel.
const SEARCH_FUEL: u64 = 100_000_000;

pub enum Engine<'a> {
    Interpreter(&'a ir::Program, &'a InterpOptions),
    Vm {
        lowered: HashMap<&'a str, Lowered>,
        structs: &'a [ir::StructDef],
        profile: &'a Profile,
    },
}

impl Engine<'_> {
    fn run(&self, property: &ir::FuncDef, input: &[Value]) -> Result<Case, Finding> {
        self.run_within(&mut { u64::MAX }, property, input)
    }

    /// Limits a run to the gas or fuel that is `left`, and takes off what it used.
    fn run_within(
        &self,
        left: &mut u64,
        property: &ir::FuncDef,
        input: &[Value],
    ) -> Result<Case, Finding> {
        let mut used = 0;
        let result = match self {
            Self::Interpreter(program, options) => {
                let fuel = options.fuel.min(*left);
                let options = InterpOptions { fuel, ..**options };
                let input = input.to_vec();
                let result = measured_call(program, &property.name, input, &options, &mut used);
                *left -= used;
                match result {
                    Ok(result) => result,
                    Err(CallFailure::Exit(outcome)) => {
                        let stopped = interpreted("it", property.span, &outcome);
                        return Err(stopped.expect_err("an exit is no result"));
                    }
                    Err(other) => unreachable!("a checked property is callable: {other:?}"),
                }
            }
            Self::Vm {
                lowered,
                structs,
                profile,
            } => {
                let args = flat_args(&property.params, structs, input);
                let entry = &lowered[property.name.as_str()];
                let gas_limit = profile.gas_limit.min(*left);
                let profile = Profile {
                    gas_limit,
                    ..(*profile).clone()
                };
                let result = execute("it", property.span, entry, &args, &profile, &mut used);
                *left -= used;
                result?
            }
        };
        Ok(Case::from_result(&result).expect("a property returns `()` or a `bool`"))
    }

    fn search_limit(&self) -> u64 {
        match self {
            Self::Interpreter(..) => SEARCH_FUEL,
            Self::Vm { .. } => SEARCH_GAS,
        }
    }
}

pub struct Sampling {
    pub requested: u64,
    pub seed: [u8; 32],
}

pub enum Cases {
    Enumerated { limit: u64 },
    Sampled(Sampling),
}

fn bounds<'p>(
    program: &ir::Program,
    property: &'p ir::FuncDef,
    domain: &Domain,
) -> Vec<Bounds<'p>> {
    let labels = property.labels.params.iter().copied();
    let labels = labels.chain(std::iter::repeat(None));
    (property.params.iter().zip(labels).zip(domain.bounds()))
        .map(|(((name, ty), label), [first, last])| Bounds {
            name,
            ty: pretty_labelled_type(program, ty, label),
            first,
            last,
        })
        .collect()
}

fn smaller_failure(
    sampler: &Sampler,
    program: &ir::Program,
    property: &ir::FuncDef,
    (input, failure): (&[Value], &Finding),
    engine: &Engine,
) -> Option<String> {
    let (params, labels) = (&property.params, &property.labels.params);
    let structs = &program.structs;
    let admits = filter(property).map(ir::Expr::span);
    let is_in_filter = admits.is_some_and(|admits| {
        (failure.sites()).any(|site| admits.start <= site.start && site.end <= admits.end)
    });
    if failure.status != Status::Failed || is_in_filter || takes_secret(params, labels, structs) {
        return None;
    }
    let mut left = engine.search_limit();
    let smaller = sampler.shrink(input, |input| {
        left > 0
            && (engine.run_within(&mut left, property, input))
                .is_err_and(|found| found.repeats(failure))
    })?;
    Some(describe(params, labels, structs, &smaller))
}

pub fn evaluate(
    report: &Report,
    program: &ir::Program,
    property: &ir::FuncDef,
    cases: &Cases,
    contracts: bool,
    engine: &Engine,
) -> Result<(), Finding> {
    let params = &property.params;
    let run = |input: &[Value]| engine.run(property, input);
    let (mut size, mut enumerated, mut smaller) = (None, None, None);
    let (sampling, covered) = match cases {
        Cases::Enumerated { limit } => {
            let covered = Domain::new(program, params).map(|domain| {
                size = domain.size();
                enumerated = Some(bounds(program, property, &domain));
                domain.enumerate(*limit, run)
            });
            (None, covered)
        }
        Cases::Sampled(sampling) => {
            size = Some(sampling.requested.into());
            let covered = Sampler::new(program, params).map(|sampler| {
                let mut stream = Sha256CtrDrbg::new(sampling.seed);
                let fill = |bytes: &mut [u8]| stream.fill_bytes(bytes);
                let covered = sampler.sample(sampling.requested, fill, run);
                if let End::Stopped { input, error } = &covered.end {
                    smaller = smaller_failure(&sampler, program, property, (input, error), engine);
                }
                covered
            });
            (Some(sampling), covered)
        }
    };
    let mut result = PropertyResult {
        name: &property.name,
        outcome: "unchecked",
        domain: enumerated,
        sampling,
        attempted: 0,
        excluded: 0,
        completed: 0,
        contracts,
        reason: None,
        smaller_input: smaller.as_deref(),
    };
    let Coverage {
        attempted,
        excluded,
        completed,
        end,
    } = match covered {
        Ok(coverage) => coverage,
        Err((name, ty)) => {
            let ty = pretty_type(program, ty);
            let chosen = sampling.map_or("enumerated", |_| "sampled");
            let reason = format!("inputs like `{name}: {ty}` cannot be {chosen}");
            result.reason = Some(&reason);
            report.property(&result);
            return Err(source_finding(Diagnostic::error(
                codes::LANG_UNSUPPORTED,
                format!("property `{}` is unchecked: {reason}", property.name),
                property.span,
            )));
        }
    };
    (result.attempted, result.excluded, result.completed) = (attempted, excluded, completed);
    let total = size.map_or_else(|| "at least 2^128".to_string(), |size| size.to_string());
    let mut counts = format!("{completed} of {total} case(s) completed");
    if excluded > 0 {
        let _ = write!(counts, ", {excluded} excluded");
    }
    let (reason, mut finding) = match end {
        End::Exhaustive | End::Sampled => {
            result.outcome = sampling.map_or("exhaustive", |_| "sampled");
            report.property(&result);
            return Ok(());
        }
        End::NoAdmissibleSample => {
            result.outcome = "incomplete";
            result.reason = Some("no_admissible_sample");
            report.property(&result);
            let message = format!(
                "property `{}` is incomplete: the filter excluded all {excluded} sample(s)",
                property.name
            );
            let error = Diagnostic::error(codes::PROPERTY_INCOMPLETE, message, property.span)
                .with_help("nothing was checked; raise `--samples` or widen the `where` filter");
            return Err(Finding::at(Status::Incomplete, error));
        }
        End::Empty => {
            let reason = format!("the filter excluded all {excluded} case(s)");
            result.outcome = "empty_domain";
            result.reason = Some(&reason);
            report.property(&result);
            let message = format!("property `{}` has an empty domain: {reason}", property.name);
            let error = Diagnostic::error(codes::PROPERTY_EMPTY, message, property.span)
                .with_help("nothing was checked; widen the `where` filter or the input types");
            return Err(Finding::at(Status::Incomplete, error));
        }
        End::CaseLimit => {
            let error = Diagnostic::error(codes::PROPERTY_INCOMPLETE, "", property.span);
            let help = match size.and_then(|size| u64::try_from(size).ok()) {
                Some(size) => format!("`--max-cases {size}` covers every input"),
                None => "no case limit covers this domain; use narrower input types".to_string(),
            };
            let finding = Finding::at(Status::Incomplete, error.with_help(help));
            ("the case limit was reached".to_string(), finding)
        }
        End::Stopped { input, error } => {
            let message = &error.diagnostic.message;
            let reason = if input.is_empty() {
                message.clone()
            } else {
                format!(
                    "for {}, {message}",
                    describe(params, &property.labels.params, &program.structs, &input)
                )
            };
            (reason, error)
        }
    };
    if finding.status == Status::Limited {
        finding.status = Status::Incomplete;
    }
    let reason = format!("{reason}; {counts}");
    result.outcome = finding.status.as_str();
    result.reason = Some(&reason);
    report.property(&result);
    let diagnostic = &mut finding.diagnostic;
    let ended = if finding.status == Status::Failed {
        "failed"
    } else {
        "is incomplete"
    };
    diagnostic.message = format!("property `{}` {ended}: {reason}", property.name);
    if diagnostic.span != property.span {
        let declared = format!("`{}` is declared here", property.name);
        diagnostic.notes.push((declared, Some(property.span)));
    }
    if let Some(input) = &smaller {
        let note = format!("a smaller input fails at the same site: {input}");
        diagnostic.notes.push((note, None));
    }
    Err(finding)
}
