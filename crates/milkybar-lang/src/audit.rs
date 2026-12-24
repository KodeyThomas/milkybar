use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;

use crate::span::{Diagnostic, Severity, SourceMap, Span};
use crate::{ir, secrecy};

/// Lists the releases and flows of `programs`, which share `map`, each site once. The releases in
/// `imported`, from `Checked::imported_releases`, are only counted.
pub fn report(
    map: &SourceMap,
    programs: &[&ir::Program],
    imported: &HashSet<Span>,
    secrets: &[(String, String)],
) -> String {
    let mut declassified = BTreeMap::new();
    let mut diagnostics: Vec<(Diagnostic, String)> = Vec::new();
    for prog in programs {
        let audit = secrecy::audit(prog);
        let listed = audit.declassified.into_iter();
        for d in listed.filter(|d| !imported.contains(&d.span)) {
            let site = (d.span.start, d.span.end, d.reason);
            declassified.entry(site).or_insert_with(|| {
                let named = d.function.map(|f| format!("`{f}`"));
                (d.span, named.unwrap_or_else(|| enclosing(prog, d.span)))
            });
        }
        for d in audit.diagnostics {
            let same = |(known, _): &(Diagnostic, String)| {
                (known.code, known.span, &known.message) == (d.code, d.span, &d.message)
            };
            if !diagnostics.iter().any(same) {
                let within = enclosing(prog, d.span);
                diagnostics.push((d, within));
            }
        }
    }
    diagnostics.sort_by_key(|(d, _)| (d.span.start, d.span.end));
    let mut out = String::from("audit:");
    for name in map.paths() {
        let _ = write!(out, " {name}");
    }
    for (func, param) in secrets {
        let _ = write!(out, " --secret {func}.{param}");
    }
    out.push('\n');
    for ((_, _, reason), (span, within)) in &declassified {
        let at = map.locate(*span);
        let _ = writeln!(out, "declassify {at} in {within}: {reason:?}");
    }
    let mut errors = 0;
    for (d, within) in &diagnostics {
        let severity = match d.severity {
            Severity::Error => {
                errors += 1;
                "error"
            }
            Severity::Warning => "warning",
        };
        let _ = writeln!(
            out,
            "{severity}[{}] {} in {within}: {}",
            d.code,
            map.locate(d.span),
            d.message
        );
        for (note, at) in &d.notes {
            if let Some(at) = at {
                let _ = writeln!(out, "  flow: {note} ({})", map.locate(*at));
            }
        }
    }
    let _ = writeln!(
        out,
        "{} declassification(s), {errors} secrecy error(s), {} warning(s)",
        declassified.len(),
        diagnostics.len() - errors
    );
    if !imported.is_empty() {
        let _ = writeln!(
            out,
            "{} release(s) in tests and properties of imported modules not listed; to see them, \
             run `milkybar audit <module>` on the file of the module",
            imported.len()
        );
    }
    out
}

fn enclosing(prog: &ir::Program, span: Span) -> String {
    let holds = |s: Span| s.start <= span.start && span.end <= s.end;
    prog.funcs
        .iter()
        .find(|f| {
            holds(f.span) || holds(f.body.span) || f.contract.clauses().any(|c| holds(c.span))
        })
        .map(|f| format!("`{}`", f.name))
        .or_else(|| {
            prog.tests
                .iter()
                .find(|t| holds(t.span) || holds(t.body.span))
                .map(|t| format!("test {:?}", t.name))
        })
        .unwrap_or_else(|| "the bundle".to_string())
}
