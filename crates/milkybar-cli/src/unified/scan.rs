use std::process;

use milkybar_core::{codes, span};
use milkybar_lang::codes::is_secrecy;
use milkybar_lang::wide::DEFAULT_INTEGER_BITS;
use milkybar_lang::{Diagnostic, Severity, SourceMap};
use milkybar_proto::plan::{Plan, Program, as_written};
use milkybar_source::Stage;

use super::report::{Finding, Report, Status};
use super::{ANALYSIS, Findings, analyse, role_entries, settle_analysis, unread};
use crate::confirm_vm::NotCompiled;
use crate::flags::Args;
use crate::scan::{Request, Subject};

pub fn main(args: &Args) -> ! {
    let request = Request::from_flags(args);
    let (root, loaded) = super::load(&args.operands[0], None, DEFAULT_INTEGER_BITS);
    let refuse = |findings: Findings, sources: &SourceMap| -> ! {
        let mut report = Report::begin("scan", &root, ANALYSIS.to_vec(), false);
        settle_analysis(&mut report, findings, sources);
        process::exit(report.finish())
    };
    let analysed = match loaded {
        Ok(mut loaded) => {
            if let Some(checked) = loaded.with_misplaced_draws.take() {
                loaded.checked = Ok(checked);
            }
            analyse(&root, loaded, Program::with_leaks)
        }
        Err(message) => Err((SourceMap::default(), vec![(Stage::Parse, unread(message))])),
    };
    let (program, mut findings) = match analysed {
        Ok(analysed) => analysed,
        Err((sources, findings)) => refuse(findings, &sources),
    };
    let sources = program.sources();
    role_entries(&program, &mut findings);
    let Some(plan) = program.plan() else {
        let protocol = program.checked().protocol.as_ref();
        findings.push(match protocol.filter(|p| p.event_driven) {
            Some(protocol) => {
                let message = "no analysis exists for a protocol with handlers";
                let at = protocol.handlers.first().map_or(protocol.span, |h| h.span);
                let error = Diagnostic::error(codes::LANG_UNSUPPORTED, message, at);
                (Stage::Effects, Finding::at(Status::Unsupported, error))
            }
            None => {
                let message = "the root module has no protocol to scan";
                let nothing = Finding::unplaced(Status::Failed, codes::NO_SELECTION, message);
                (Stage::Resolve, nothing)
            }
        });
        refuse(findings, sources)
    };
    let errors = || {
        let found = findings.iter().map(|(_, finding)| &finding.diagnostic);
        found.filter(|d| d.severity == Severity::Error)
    };
    if errors().any(|d| !is_secrecy(d.code)) {
        refuse(findings, sources);
    }
    let errors = errors().map(|d| {
        let at = span::Span::new(d.span.start, d.span.end);
        span::Diagnostic {
            discipline: true,
            ..span::Diagnostic::error(d.code, d.message.clone(), at)
        }
    });
    let source = sources.files().next().map_or("", |(_, _, text)| text);
    request.fulfil(&Subject {
        path: &root,
        source,
        protocol: &plan.engine_input,
        errors: errors.collect(),
        check: "milkybar check --unified",
        unsupported: unsupported(plan, sources),
        as_written,
        compile: &|profile| program.for_replay(profile).map_err(NotCompiled::Lowered),
    })
}

fn unsupported(plan: &Plan, sources: &SourceMap) -> Option<String> {
    let (first, others) = plan.unrepresented.split_first()?;
    let line = crate::root::site(sources, first.span).line();
    let mut why = format!("no analysis exists for {} at line {line}", first.construct);
    if !others.is_empty() {
        why += &format!(", nor for {} other construct(s)", others.len());
    }
    Some(why)
}
