//! The timing oracle: the gas of a `verify` rejection, by which secret-dependent check failed.

use std::collections::{BTreeMap, BTreeSet};

use milkybar_host::Host;
use milkybar_proto::Generated;

use crate::{Case, Class, Finding, Fuzzer, Trial};

/// Lines of [`Generated::program`] holding an `assert` of the `verify` entry that reads a secret
/// of its role ([`milkybar_proto::AssertSite::secret`]).
pub(crate) fn secret_lines(g: &Generated, host: &Host, verify: Option<&str>) -> BTreeSet<usize> {
    g.asserts
        .iter()
        .filter(|a| a.secret && verify.is_some() && host.entry_of(a) == verify)
        .map(|a| crate::program_line(g, a.line))
        .collect()
}

/// Within one pool session (so with the role's secrets fixed): a secret-dependent check whose
/// rejections cost different gas, and secret-dependent checks that cost different gas from each
/// other when they fail.
pub(crate) fn findings(f: &Fuzzer, cases: &[Case], trials: &[Trial]) -> Vec<Finding> {
    let mut by: BTreeMap<(usize, usize), Vec<(u64, usize)>> = BTreeMap::new();
    for (i, (c, t)) in cases.iter().zip(trials).enumerate() {
        if let Some((line, gas)) = t.rejection.filter(|r| f.secret_lines.contains(&r.0)) {
            by.entry((c.session, line)).or_default().push((gas, i));
        }
    }
    let finding = |summary: String, at: &[usize]| Finding {
        class: Class::Timing,
        summary,
        cases: at.iter().map(|&i| cases[i].clone()).collect(),
    };
    let mut out = Vec::new();
    let mut varies = BTreeSet::new();
    for ((session, line), v) in &by {
        let (lo, hi) = (v.iter().min().unwrap(), v.iter().max().unwrap());
        if lo.0 != hi.0 && varies.insert(*line) {
            out.push(finding(
                format!(
                    "rejections at the secret-dependent check on generated line {line} cost {} to {} gas ({} rejections in session {session})",
                    lo.0,
                    hi.0,
                    v.len()
                ),
                &[lo.1, hi.1],
            ));
        }
    }
    let sessions: BTreeSet<usize> = by.keys().map(|k| k.0).collect();
    for s in sessions {
        let lines: Vec<(&usize, &(u64, usize))> = by
            .range((s, 0)..=(s, usize::MAX))
            .map(|((_, l), v)| (l, v.iter().min().unwrap()))
            .collect();
        if lines.iter().any(|(_, g)| g.0 != lines[0].1.0) {
            let costs: Vec<String> = lines
                .iter()
                .map(|(l, g)| format!("line {l}: {}", g.0))
                .collect();
            let at: Vec<usize> = lines.iter().map(|(_, g)| g.1).collect();
            out.push(finding(
                format!(
                    "rejection gas tells which secret-dependent check failed ({})",
                    costs.join(", ")
                ),
                &at,
            ));
            break;
        }
    }
    out
}
