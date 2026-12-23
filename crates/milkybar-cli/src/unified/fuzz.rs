use std::process;

use milkybar_core::codes;
use milkybar_fuzz::no_wire_message;
use milkybar_lang::codes::is_secrecy;
use milkybar_lang::preview::{Action, Protocol};
use milkybar_lang::{SourceMap, Span};
use milkybar_proto::plan::{Program, as_written};
use milkybar_source::Stage;

use super::report::{Finding, Status};
use super::{analyse, load, refuse, role_entries, unread};
use crate::fuzz::{CANNOT_FUZZ, ERROR, Request};
use crate::options::fail;

/// Whether `role` is a role of `protocol` to which no step sends anything.
fn is_idle(protocol: &Protocol, role: &str) -> bool {
    let actions = || protocol.steps.iter().flat_map(|step| &step.actions);
    (protocol.roles.iter().position(|r| r.name == role)).is_some_and(|id| {
        !actions().any(|action| matches!(action, Action::Send(send) if send.to.id == id))
    })
}

/// Fuzzes a role of a unified root. With `unchecked` its messages may leak. An inverse of zero
/// behind a call then stops only a role that has a delivery to fuzz.
pub fn fuzz(path: &str, unchecked: bool, request: Request) {
    let (root, loaded) = load(path, None, request.profile.max_integer_bits());
    let plan = if unchecked {
        Program::with_leaks
    } else {
        Program::new
    };
    let mut without_delivery = false;
    let analysed = match loaded {
        Ok(mut loaded) => {
            if let Some(checked) = loaded.with_misplaced_draws.take().filter(|_| unchecked) {
                loaded.checked = Ok(checked);
            }
            let protocol = loaded.checked.as_ref().ok();
            let protocol = protocol.and_then(|checked| checked.protocol.as_ref());
            without_delivery = protocol.is_some_and(|p| is_idle(p, request.role()));
            analyse(&root, loaded, plan)
        }
        Err(message) => Err((SourceMap::default(), vec![(Stage::Parse, unread(message))])),
    };
    let (program, mut findings) = analysed.unwrap_or_else(|(sources, findings)| {
        let is_waived = |code| is_secrecy(code) || code == codes::INV_ZERO;
        let mut errors = findings.iter().filter(|(_, finding)| finding.is_error());
        if unchecked && without_delivery && errors.all(|(_, f)| is_waived(f.diagnostic.code)) {
            let why = format!("cannot fuzz: {}", no_wire_message(request.role()));
            fail(&why, CANNOT_FUZZ)
        }
        refuse("fuzz", &root, findings, &sources)
    });
    let sources = program.sources();
    let (_, unlowered) = role_entries(&program, &mut findings);
    let stops = |f: &Finding| f.is_error() && !(unchecked && is_secrecy(f.diagnostic.code));
    if findings.iter().any(|(_, finding)| stops(finding)) {
        refuse("fuzz", &root, findings, sources);
    }
    let mut unlowered = unlowered.iter();
    if let Some(refused) = unlowered.find(|f| f.diagnostic.code == codes::NOT_COMPILABLE) {
        refused.print(sources);
        process::exit(ERROR);
    }
    let unavailable = |what: &str, at: Span| -> ! {
        let line = crate::root::site(sources, at).line();
        let why = format!("cannot fuzz: the reference runtime has no {what}, as at line {line}");
        fail(&why, CANNOT_FUZZ)
    };
    let Some(plan) = program.plan() else {
        let protocol = program.checked().protocol.as_ref();
        if let Some(protocol) = protocol.filter(|p| p.event_driven) {
            let at = protocol.handlers.first().map_or(protocol.span, |h| h.span);
            unavailable("handlers", at);
        }
        let message = "the root module has no protocol to fuzz";
        let nothing = Finding::unplaced(Status::Failed, codes::NO_SELECTION, message);
        findings.push((Stage::Resolve, nothing));
        refuse("fuzz", &root, findings, sources)
    };
    if let Some(first) = plan.unrepresented.first() {
        unavailable(&first.construct, first.span);
    }
    let (g, artifacts) = (program.for_replay(&request.profile))
        .unwrap_or_else(|e| fail(&format!("lowering failed: {e}"), CANNOT_FUZZ));
    request.fulfil(&plan.engine_input, &g, &artifacts, as_written);
}
