//! What the legacy generator gives now, for as long as it exists. The kept records outlive it.

use milkybar_core::ast::{Protocol, StepItem};
use milkybar_proto::drive::{self, Executor, Interp};
use milkybar_proto::plan::legacy;
use milkybar_proto::{AssertKind, AssertSite, Channel, generate};

use crate::meaning::{
    Called, Expected, Legacy, REFUSED, Remembered, options, order, sessions, slots, statement,
};

impl<F: FnMut(&str, &[&[u8]]) -> Called<drive::Rejection>> Executor
    for Remembered<F, drive::Rejection>
{
    fn call(&mut self, symbol: &str, args: &[&[u8]]) -> Called<drive::Rejection> {
        self.get(symbol, args)
    }
}

/// The order and the sessions of the legacy protocol, or why it was not run.
fn record(old: &str, protocol: &Protocol) -> Result<Vec<String>, String> {
    let generated = match generate(protocol) {
        Ok(generated) => generated,
        Err(d) => return Ok(vec![format!("{REFUSED} {}: {}", d.code, d.message)]),
    };
    let plan = legacy::translate(protocol).map_err(|d| d.message)?;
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
    let mut interp = Interp::new(&generated, options())?;
    let mut exec = Remembered::new(|symbol: &str, args: &[&[u8]]| interp.call(symbol, args));
    let slots = slots(&generated.draws);
    let mut lines = order(&plan.sequence, plan.global.as_ref(), &generated.draws);
    sessions(
        &generated.messages,
        &generated.roles,
        old_site,
        |network| drive::run(&generated, &mut exec, &slots, network),
        &mut |line| {
            lines.push(line);
            Ok(())
        },
    )?;
    Ok(lines)
}

/// Runs the protocol and compares its order and its sessions with `kept`. A protocol with errors
/// has none.
pub fn same_as_kept(old: &Legacy, kept: Option<&[String]>) -> Result<(), String> {
    match (old.accepted(), kept) {
        (Some(protocol), Some(kept)) => {
            let mut expected = Expected::new(kept);
            (record(old.source(), protocol)?.iter()).try_for_each(|line| expected.next(line))?;
            expected.finish()
        }
        (None, None) => Ok(()),
        (Some(_), None) => Err("it runs and has no kept sessions".into()),
        (None, Some(_)) => Err("it has errors and kept sessions".into()),
    }
}
