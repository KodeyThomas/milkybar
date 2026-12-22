use std::process;

use milkybar_core::codes;
use milkybar_lang::codes::is_secrecy;
use milkybar_lang::{SourceMap, Span};
use milkybar_proto::plan::{Program, as_written};
use milkybar_source::Stage;

use super::report::{Finding, Status};
use super::{analyse, load, refuse, role_entries, unread};
use crate::fuzz::{CANNOT_FUZZ, ERROR, Request};
use crate::vm_run::fail;

/// Fuzzes a role of a unified root. With `unchecked` its messages may leak.
pub fn fuzz(path: &str, unchecked: bool, request: Request) {
    let (root, loaded) = load(path, None, request.profile.max_integer_bits());
    let plan = if unchecked {
        Program::with_leaks
    } else {
        Program::new
    };
    let analysed = match loaded {
        Ok(mut loaded) => {
            if let Some(checked) = loaded.with_misplaced_draws.take().filter(|_| unchecked) {
                loaded.checked = Ok(checked);
            }
            analyse(&root, loaded, plan)
        }
        Err(message) => Err((SourceMap::default(), vec![(Stage::Parse, unread(message))])),
    };
    let (program, mut findings) =
        analysed.unwrap_or_else(|(sources, findings)| refuse("fuzz", &root, findings, &sources));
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
        if let Some(handler) = protocol.and_then(|p| p.handlers.first()) {
            unavailable("handlers", handler.span);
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
