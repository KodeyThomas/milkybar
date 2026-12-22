use milkybar_core::codes;
use milkybar_lang::property::{Domain, End, Enumeration};
use milkybar_lang::value::Value;
use milkybar_lang::{CallFailure, Diagnostic, InterpOptions, call_function, ir, pretty_type};
use milkybar_lower::Lowered;
use milkybar_vm::Profile;

use super::report::{Finding, PropertyResult, Report, Status};
use super::{execute, interpreted, source_finding};

pub enum Engine<'a> {
    Interpreter(&'a ir::Program),
    Vm(Vec<Option<Lowered>>, &'a Profile),
}

impl Engine<'_> {
    pub fn run(
        &self,
        index: usize,
        property: &ir::FuncDef,
        input: &[Value],
    ) -> Result<(), Finding> {
        let result = match self {
            Self::Interpreter(program) => {
                let options = InterpOptions::default();
                match call_function(program, &property.name, input.to_vec(), &options) {
                    Ok(_) => return Ok(()),
                    Err(CallFailure::Exit(outcome)) => interpreted("it", property.span, &outcome),
                    Err(other) => unreachable!("a checked property is callable: {other:?}"),
                }
            }
            Self::Vm(lowered, profile) => {
                let lowered = lowered[index].as_ref();
                let lowered = lowered.expect("a property with a domain is lowered");
                execute("it", property.span, lowered, input, profile)
            }
        };
        result.map(drop)
    }
}

pub fn evaluate(
    report: &Report,
    program: &ir::Program,
    property: &ir::FuncDef,
    max_cases: u64,
    run: &mut dyn FnMut(&[Value]) -> Result<(), Finding>,
) -> Result<(), Finding> {
    let mut result = PropertyResult {
        name: &property.name,
        outcome: "exhaustive",
        attempted: 0,
        completed: 0,
        reason: None,
    };
    let domain = match Domain::new(&property.params) {
        Ok(domain) => domain,
        Err((name, ty)) => {
            let ty = pretty_type(program, ty);
            let reason = format!("the input `{name}: {ty}` cannot be enumerated");
            result.outcome = "unchecked";
            result.reason = Some(&reason);
            report.property(&result);
            let message = format!("property `{}` is unchecked: {reason}", property.name);
            let error = Diagnostic::error(codes::LANG_UNSUPPORTED, message, property.span);
            return Err(source_finding(error.with_help(
                "take `bool` and integer inputs and build the value from them",
            )));
        }
    };
    let Enumeration {
        attempted,
        completed,
        end,
    } = domain.enumerate(max_cases, run);
    (result.attempted, result.completed) = (attempted, completed);
    let size = domain.size();
    let total = size.map_or_else(|| "at least 2^128".to_string(), |size| size.to_string());
    let (reason, mut finding) = match end {
        End::Exhaustive => {
            report.property(&result);
            return Ok(());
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
                format!("for {}, {message}", domain.describe(&input))
            };
            (reason, error)
        }
    };
    if finding.status == Status::Limited {
        finding.status = Status::Incomplete;
    }
    let reason = format!("{reason}; {completed} of {total} case(s) completed");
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
