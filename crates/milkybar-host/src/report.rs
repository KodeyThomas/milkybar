use std::fmt::Write;

use milkybar_core::ast::{LocalStmt, Protocol, StepItem};
use milkybar_core::span::Span;
use milkybar_proto::drive::Abort;
use milkybar_proto::{AssertKind, Channel, Ty};

use crate::{Host, Run};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    pub stdout: String,
    pub failed: usize,
    pub ok: bool,
}

struct Check {
    scope: String,
    span: Span,
}

fn checks(proto: &Protocol) -> Vec<Check> {
    let steps = proto.steps.iter().flat_map(|step| {
        step.items.iter().flat_map(move |item| match item {
            StepItem::RoleBlock(rb) => rb
                .stmts
                .iter()
                .filter_map(|s| match s {
                    LocalStmt::Assert(a) => Some(Check {
                        scope: format!("{}::{}", step.name.name, rb.role.name),
                        span: a.span,
                    }),
                    LocalStmt::Binding(_) | LocalStmt::Set(_) => None,
                })
                .collect(),
            StepItem::Send(_) => Vec::new(),
        })
    });
    let verifies = proto.verifies.iter().flat_map(|v| {
        let scope = v
            .role
            .as_ref()
            .map_or("verify".to_string(), |r| format!("verify {}", r.name));
        v.asserts.iter().map(move |a| Check {
            scope: scope.clone(),
            span: a.span,
        })
    });
    steps.chain(verifies).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn display(ty: Ty, b: &[u8]) -> String {
    match ty {
        Ty::Scalar => format!("Scalar({})", hex(b)),
        Ty::Point => format!("Point({})", hex(b)),
        Ty::Bytes(_) => format!("Bytes({})", hex(b)),
        Ty::Bool if b[0] <= 1 => (b[0] == 1).to_string(),
        Ty::Bool => format!("Bool({})", hex(b)),
        Ty::Counter => match <[u8; 8]>::try_from(b) {
            Ok(c) => format!("Counter({})", u64::from_be_bytes(c)),
            Err(_) => format!("Counter({})", hex(b)),
        },
    }
}

pub fn wire_line(out: &mut String, head: &str, delivered: Option<&str>, sent: &str) {
    let _ = match delivered {
        None => writeln!(out, "{head}: DROPPED"),
        Some(d) if d != sent => writeln!(out, "{head}: {d}  (TAMPERED, sent {sent})"),
        Some(d) => writeln!(out, "{head}: {d}"),
    };
}

pub fn check_line(out: &mut String, source: &str, scope: &str, span: Span, status: &str) {
    let line = span.line_col(source).0;
    let _ = writeln!(out, "  {scope} line {line}: {status}");
}

pub fn host_output(
    host: &Host,
    proto: &Protocol,
    source: &str,
    run: &Run,
    trace: bool,
) -> Result<Output, String> {
    let g = host.g;
    let s = run.sessions.first().ok_or("the run has no session")?;
    for (role, abort) in g.roles.iter().zip(&s.aborted) {
        if let Some(Abort::Blocked(m)) = abort
            && s.sent[*m].is_some()
        {
            let var = &g.messages[*m].var;
            return Err(format!(
                "`{var}` was dropped: {} cannot continue",
                role.name
            ));
        }
    }
    let mut out = format!("protocol {}\n", proto.name.name);
    let mut wire: Vec<_> = g
        .messages
        .iter()
        .enumerate()
        .filter_map(|(i, m)| match &m.channel {
            Channel::Wire { step, reveal, wire } => Some((*wire, i, step, *reveal, m)),
            Channel::Known => None,
        })
        .collect();
    wire.sort_by_key(|w| w.0);
    for (_, i, step, reveal, m) in wire {
        let kind = if reveal { "reveal" } else { "send" };
        let head = format!("  [{step}] {} -> {} {kind} {}", m.from, m.to, m.var);
        let Some(sent) = &s.sent[i] else {
            let _ = writeln!(out, "{head}: NOT SENT");
            continue;
        };
        let delivered = s.delivered[i].as_ref().map(|d| display(m.ty, d));
        wire_line(&mut out, &head, delivered.as_deref(), &display(m.ty, sent));
    }
    if trace {
        let mut roles: Vec<_> = g.roles.iter().zip(&s.states).collect();
        roles.sort_by(|a, b| a.0.name.cmp(&b.0.name));
        for (role, state) in roles {
            let _ = writeln!(out, "  role {}:", role.name);
            let Some(state) = state else { continue };
            let mut vars: Vec<_> = role.state.iter().collect();
            vars.sort_by(|a, b| a.name.cmp(&b.name));
            for v in vars {
                let raw = &state[v.offset..v.offset + g.backend.state_len(v.ty)];
                let wire = match v.ty {
                    Ty::Point => host
                        .artifacts
                        .point_wire(raw)
                        .map_err(|e| format!("{}.{}: {e}", role.name, v.name))?,
                    _ => raw.to_vec(),
                };
                let _ = writeln!(out, "    {} = {}", v.name, display(v.ty, &wire));
            }
        }
    }
    let mut used = vec![false; g.asserts.len()];
    let mut failed = 0;
    for c in checks(proto) {
        let i = (0..g.asserts.len())
            .find(|&i| {
                !used[i] && g.asserts[i].kind == AssertKind::Protocol && g.asserts[i].span == c.span
            })
            .ok_or_else(|| {
                format!(
                    "no assertion of an entry for the check at line {}",
                    c.span.line_col(source).0
                )
            })?;
        used[i] = true;
        let site = &g.asserts[i];
        let entry = &site.entry;
        let step = (run.step(Some(0), entry)).or_else(|| run.step(None, entry));
        let status = match step.map(|st| &st.rejected) {
            None => "NOT RUN",
            Some(None) => "PASS",
            // An entry makes its assertions in the order of the record.
            Some(Some(stopped)) => match g.asserts.iter().position(|a| a == stopped) {
                Some(at) if i == at => "FAIL",
                Some(at) if i < at => "PASS",
                _ => "NOT RUN",
            },
        };
        failed += (status == "FAIL") as usize;
        check_line(&mut out, source, &c.scope, c.span, status);
    }
    Ok(Output {
        stdout: out,
        failed,
        ok: s.all_accepted(g) && failed == 0,
    })
}
