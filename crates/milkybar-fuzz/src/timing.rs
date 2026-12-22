use std::collections::{BTreeMap, BTreeSet};

use milkybar_proto::Generated;

use crate::{Case, Class, Finding, Fuzzer, Trial};

pub(crate) fn secret_checks(g: &Generated, verify: Option<&str>) -> BTreeSet<usize> {
    (g.asserts.iter().enumerate())
        .filter(|(_, a)| a.secret && verify == Some(&a.entry))
        .map(|(id, _)| id)
        .collect()
}

pub(crate) fn findings(f: &Fuzzer, cases: &[Case], trials: &[Trial]) -> Vec<Finding> {
    let mut by: BTreeMap<(usize, usize), Vec<(u64, usize)>> = BTreeMap::new();
    for (i, (c, t)) in cases.iter().zip(trials).enumerate() {
        if let Some((check, gas)) = t.rejection.filter(|r| f.secret_checks.contains(&r.0)) {
            by.entry((c.session, check)).or_default().push((gas, i));
        }
    }
    let finding = |summary: String, at: &[usize]| Finding {
        class: Class::Timing,
        summary,
        cases: at.iter().map(|&i| cases[i].clone()).collect(),
    };
    let mut out = Vec::new();
    let mut varies = BTreeSet::new();
    for ((session, check), v) in &by {
        let (lo, hi) = (v.iter().min().unwrap(), v.iter().max().unwrap());
        if lo.0 != hi.0 && varies.insert(*check) {
            out.push(finding(
                format!(
                    "rejections at the secret-dependent check on {} cost {} to {} gas ({} rejections in session {session})",
                    f.place(*check),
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
        let checks: Vec<(&usize, &(u64, usize))> = by
            .range((s, 0)..=(s, usize::MAX))
            .map(|((_, check), v)| (check, v.iter().min().unwrap()))
            .collect();
        if checks.iter().any(|(_, g)| g.0 != checks[0].1.0) {
            let costs: Vec<String> = checks
                .iter()
                .map(|(check, g)| format!("{}: {}", f.place(**check), g.0))
                .collect();
            let at: Vec<usize> = checks.iter().map(|(_, g)| g.1).collect();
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
