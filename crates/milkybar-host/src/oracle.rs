//! The AST runtime as a test oracle (WS18 M5), behind `feature = "oracle"`. Every product path
//! runs on the VM; tests check it against `run` here. Only `dev-dependencies` may enable `oracle`.

use std::fmt::Write;

use crate::report::{Output, check_line, wire_line};
use milkybar_core::ast::Protocol;
use milkybar_core::span::Diagnostic;
use milkybar_core::term::{Value, generator};

pub use milkybar_core::runtime::{CheckResult, RunOptions, RunReport, run};

/// Each declared generator's name and point, as every run uses it.
pub fn generator_points(proto: &Protocol) -> Result<Vec<(String, Value)>, Diagnostic> {
    let profile = proto.group_profile()?;
    Ok(proto
        .groups
        .iter()
        .enumerate()
        .map(|(index, g)| {
            let point = Value::Point(generator(profile, index, g));
            (g.generator.name.clone(), point)
        })
        .collect())
}

/// `milkybar run`'s output for a runtime report, as `host_output` prints a host run.
pub fn runtime_output(proto: &Protocol, source: &str, r: &RunReport, trace: bool) -> Output {
    let mut out = format!("protocol {}\n", proto.name.name);
    for m in &r.wire {
        let kind = if m.revealed { "reveal" } else { "send" };
        let head = format!("  [{}] {} -> {} {kind} {}", m.step, m.from, m.to, m.var);
        let delivered = m.delivered.as_ref().map(Value::display);
        wire_line(&mut out, &head, delivered.as_deref(), &m.sent.display());
    }
    if trace {
        for (role, vars) in &r.roles {
            let _ = writeln!(out, "  role {role}:");
            for (k, v) in vars {
                let _ = writeln!(out, "    {k} = {}", v.display());
            }
        }
    }
    for c in &r.checks {
        let status = if c.passed { "PASS" } else { "FAIL" };
        check_line(&mut out, source, &c.scope, c.span, status);
    }
    let failed = r.checks.iter().filter(|c| !c.passed).count();
    Output {
        stdout: out,
        failed,
        ok: failed == 0,
    }
}
