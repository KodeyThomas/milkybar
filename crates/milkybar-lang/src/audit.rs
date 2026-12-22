use std::collections::BTreeMap;
use std::fmt::Write;

use crate::ast::{self, Type};
use crate::span::{Diagnostic, Severity, SourceMap, Span};
use crate::{Label, ir, lexer, parser, secrecy, stdlib};

pub struct Bundle {
    source: String,
    map: SourceMap,
}

impl Bundle {
    pub fn new<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut source = String::new();
        let mut map = SourceMap::default();
        for (name, text) in files {
            map.add(name, text);
            source += &stdlib::unimported(text);
            source.push('\n');
        }
        Self { source, map }
    }

    pub fn locate(&self, span: Span) -> String {
        self.map.locate(span)
    }

    pub fn render(&self, d: &Diagnostic) -> String {
        self.map.render(d)
    }

    pub fn audit(&self, secrets: &[(String, String)]) -> Result<String, String> {
        let rendered = |ds: Vec<Diagnostic>| ds.iter().map(|d| self.render(d)).collect::<String>();
        let tokens = lexer::lex(&self.source).map_err(rendered)?;
        let mut ast = parser::parse(&tokens).map_err(rendered)?;
        for (func, param) in secrets {
            mark_secret(&mut ast, func, param)?;
        }
        let prog = crate::check(&ast).map_err(rendered)?;
        Ok(report(&self.map, &[&prog], secrets))
    }
}

/// Lists the releases and flows of `programs`, which share `map`, each site once.
pub fn report(map: &SourceMap, programs: &[&ir::Program], secrets: &[(String, String)]) -> String {
    let mut declassified = BTreeMap::new();
    let mut diagnostics: Vec<(Diagnostic, String)> = Vec::new();
    for prog in programs {
        let audit = secrecy::audit(prog);
        for d in audit.declassified {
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

fn mark_secret(ast: &mut ast::Program, func: &str, param: &str) -> Result<(), String> {
    let f = ast
        .funcs
        .iter_mut()
        .find(|f| f.name == func)
        .ok_or_else(|| format!("error: --secret {func}.{param}: no function `{func}`\n"))?;
    let p = f
        .params
        .iter_mut()
        .find(|p| p.name == param)
        .ok_or_else(|| {
            format!("error: --secret {func}.{param}: `{func}` has no parameter `{param}`\n")
        })?;
    match &p.ty {
        Type::Qualified(Label::Secret, _) => {}
        Type::Qualified(..) => {
            return Err(format!(
                "error: --secret {func}.{param}: the parameter is declared `public`\n"
            ));
        }
        ty => p.ty = Type::Qualified(Label::Secret, Box::new(ty.clone())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Bundle;

    const A: &str = "fn f(k: u256) -> u256 {\n    if declassify(k == 0u256, \"zero is rejected\") { return 0u256; }\n    return g(k);\n}";
    const B: &str = "fn g(x: u256) -> u256 {\n    return x / 3u256;\n}\ntest \"t\" { let y = declassify(1u256, \"why\"); }";

    fn secret(f: &str, p: &str) -> Vec<(String, String)> {
        vec![(f.to_string(), p.to_string())]
    }

    #[test]
    fn lists_declassifications_and_flows_per_file() {
        let report = Bundle::new([("a.mb", A), ("b.mb", B)])
            .audit(&secret("f", "k"))
            .unwrap();
        assert_eq!(
            report,
            "audit: a.mb b.mb --secret f.k\n\
             declassify a.mb:2:8 in `f`: \"zero is rejected\"\n\
             declassify b.mb:4:20 in test \"t\": \"why\"\n\
             error[L0402] a.mb:3:12 in `f`: a secret argument reaches the dividend of `/` or `%` in `g`\n  \
             flow: g(x) -> the dividend of `/` or `%` in `g` (b.mb:2:12)\n\
             warning[L0412] b.mb:4:20 in test \"t\": `declassify` of a value that is already public\n\
             2 declassification(s), 1 secrecy error(s), 1 warning(s)\n"
        );
    }

    #[test]
    fn rejects_an_unknown_or_public_secret() {
        let bundle = Bundle::new([("a.mb", "fn f(k: public u256) -> u256 { return k; }")]);
        for (f, p, err) in [
            ("h", "k", "no function `h`"),
            ("f", "j", "`f` has no parameter `j`"),
            ("f", "k", "declared `public`"),
        ] {
            assert!(bundle.audit(&secret(f, p)).unwrap_err().contains(err));
        }
        assert!(
            bundle
                .audit(&[])
                .unwrap()
                .ends_with("0 declassification(s), 0 secrecy error(s), 0 warning(s)\n")
        );
    }

    #[test]
    fn renders_errors_against_their_own_file() {
        let err = Bundle::new([("a.mb", A), ("b.mb", "fn h() -> u256 { return z; }")])
            .audit(&[])
            .unwrap_err();
        assert!(err.contains("--> b.mb:1:"), "{err}");
    }
}
