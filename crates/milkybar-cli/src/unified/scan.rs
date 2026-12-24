use milkybar_core::{codes, span};
use milkybar_lang::codes::is_secrecy;
use milkybar_lang::preview::{Checked, Claim, Compromise, HeldValue};
use milkybar_lang::wide::DEFAULT_INTEGER_BITS;
use milkybar_lang::{Severity, SourceMap};
use milkybar_proto::plan::{Plan, Program, as_written};
use milkybar_source::Stage;

use super::report::{Finding, Status};
use super::{Findings, analyse, refuse, role_entries, unread};
use crate::flags::Args;
use crate::scan::{Request, Subject};
use crate::secrets::{self, ALLOW_SECRETS, Shown};

pub fn scan(args: &Args) -> ! {
    let request = Request::from_flags(args);
    let allows_secrets = args.has(ALLOW_SECRETS);
    if allows_secrets {
        secrets::warn();
    }
    let (root, loaded) = super::load(&args.operands[0], None, DEFAULT_INTEGER_BITS);
    let refuse =
        |findings: Findings, sources: &SourceMap| -> ! { refuse("scan", &root, findings, sources) };
    let analysed = match loaded {
        Ok(mut loaded) => {
            let misplaced = loaded.with_misplaced_draws.take();
            if let Some(checked) = misplaced.filter(|checked| !has_handlers(checked)) {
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
    let source = sources.files().next().map_or("", |(_, _, text)| text);
    let Some(plan) = program.plan() else {
        let Some(protocol) = &program.checked().protocol else {
            let message = "the root module has no protocol to scan";
            let nothing = Finding::unplaced(Status::Failed, codes::NO_SELECTION, message);
            findings.push((Stage::Resolve, nothing));
            refuse(findings, sources);
        };
        if findings.iter().any(|(_, finding)| finding.is_error()) {
            refuse(findings, sources);
        }
        let goals = protocol.goals.iter().map(|goal| {
            let at = span::Span::new(goal.extent.start, goal.extent.end);
            (described(&goal.claim), at)
        });
        let why = "no analysis exists for a protocol with handlers";
        request.undecided(&root, source, &protocol.name, goals, why);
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
    request.fulfil(&Subject {
        path: &root,
        source,
        protocol: &plan.engine_input,
        errors: errors.collect(),
        unsupported: unsupported(plan, sources),
        as_written,
        compile: &|profile| program.for_replay(profile),
        shown: Shown::new(allows_secrets, plan),
    })
}

fn has_handlers(checked: &Checked) -> bool {
    (checked.protocol.as_ref()).is_some_and(|protocol| protocol.event_driven)
}

/// A goal in the words of the engine.
pub fn described(claim: &Claim) -> String {
    let held = |held: &HeldValue| format!("{}.{}", held.role.text, held.value.text);
    match claim {
        Claim::Secrecy { value, compromise } => {
            let mode = match compromise {
                None => String::new(),
                Some(Compromise::Forward { after_step: None }) => " forward".into(),
                Some(Compromise::Forward {
                    after_step: Some(step),
                }) => format!(" forward after step {}", step.text),
                Some(Compromise::Healing { after_step }) => {
                    format!(" healing after step {}", after_step.text)
                }
            };
            format!("secrecy {}{mode}", held(value))
        }
        Claim::Agreement {
            verifier,
            peer,
            values,
            injective,
        } => {
            let values: Vec<_> = values.iter().map(|value| value.text.as_str()).collect();
            format!(
                "agreement {} accepts with {} on {{{}}}{}",
                verifier.text,
                peer.text,
                values.join(", "),
                if *injective { "" } else { " non_injective" }
            )
        }
        Claim::Soundness { verifier, value } => {
            format!(
                "soundness {} accepts => knows {}",
                verifier.text,
                held(value)
            )
        }
        Claim::ZeroKnowledge(value) => format!("zero_knowledge {}", held(value)),
        Claim::Never(_) => "never { .. }".into(),
    }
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
