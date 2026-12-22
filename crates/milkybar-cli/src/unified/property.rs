use std::collections::HashMap;
use std::fmt::Write;

use milkybar_core::codes;
use milkybar_core::drbg::Sha256CtrDrbg;
use milkybar_lang::property::{Case, Coverage, Domain, End, Sampler, describe};
use milkybar_lang::value::Value;
use milkybar_lang::{
    CallFailure, Diagnostic, InterpOptions, call_function, ir, pretty_labelled_type, pretty_type,
};
use milkybar_lower::{Lowered, flat_args};
use milkybar_vm::Profile;
use rand_core::RngCore;

use super::report::{Bounds, Finding, PropertyResult, Report, Status};
use super::{execute, interpreted, source_finding};

pub enum Engine<'a> {
    Interpreter(&'a ir::Program),
    Vm {
        lowered: HashMap<&'a str, Lowered>,
        structs: &'a [ir::StructDef],
        profile: &'a Profile,
    },
}

impl Engine<'_> {
    pub fn run(&self, property: &ir::FuncDef, input: &[Value]) -> Result<Case, Finding> {
        let result = match self {
            Self::Interpreter(program) => {
                let options = InterpOptions::default();
                match call_function(program, &property.name, input.to_vec(), &options) {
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
                execute("it", property.span, entry, &args, profile)?.result
            }
        };
        Ok(Case::from_result(&result).expect("a property returns `()` or a `bool`"))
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

pub fn evaluate(
    report: &Report,
    program: &ir::Program,
    property: &ir::FuncDef,
    cases: &Cases,
    contracts: bool,
    run: &mut dyn FnMut(&[Value]) -> Result<Case, Finding>,
) -> Result<(), Finding> {
    let params = &property.params;
    let (mut size, mut enumerated) = (None, None);
    let (sampling, covered) = match cases {
        Cases::Enumerated { limit } => {
            let covered = Domain::new(params, &program.structs).map(|domain| {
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
                sampler.sample(sampling.requested, |bytes| stream.fill_bytes(bytes), run)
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
    Err(finding)
}
