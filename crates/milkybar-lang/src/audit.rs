//! `milkybar lang audit` (WS14 M3; README, "Secrets (WS14 design)"): every `declassify` and every
//! sink a secret reaches in a bundle of files, one finding per line in a byte-stable format. The
//! golden lists of `lib/lang` (`tests/audit/`) are this output.

use crate::ast::{self, Type};
use crate::span::{Diagnostic, Severity, Span};
use crate::{Label, ir, lexer, parser, secrecy};

/// Files compiled as one program, in order, as the `lib/lang` bundles are.
pub struct Bundle {
    source: String,
    /// The start offset and name of each file.
    parts: Vec<(usize, String)>,
}

impl Bundle {
    /// Concatenate `(name, text)` files, each followed by a newline.
    pub fn new<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut source = String::new();
        let mut parts = Vec::new();
        for (name, text) in files {
            parts.push((source.len(), name.to_string()));
            source += text;
            source.push('\n');
        }
        Bundle { source, parts }
    }

    /// The range and name of the file that holds `offset`.
    fn file(&self, offset: usize) -> (usize, usize, &str) {
        let i = self
            .parts
            .partition_point(|(start, _)| *start <= offset)
            .max(1)
            - 1;
        let end = self.parts.get(i + 1).map_or(self.source.len(), |p| p.0);
        (self.parts[i].0, end, &self.parts[i].1)
    }

    /// `file:line:col` of the start of `span`.
    pub fn locate(&self, span: Span) -> String {
        let (start, end, name) = self.file(span.start);
        let (line, col) =
            Span::new(span.start - start, span.end - start).line_col(&self.source[start..end]);
        format!("{name}:{line}:{col}")
    }

    /// Render `d` against the file its span falls in.
    pub fn render(&self, d: &Diagnostic) -> String {
        let (start, end, name) = self.file(d.span.start);
        let inside = |s: Span| (start..end).contains(&s.start);
        let shift = |s: Span| Span::new(s.start - start, s.end.min(end) - start);
        let mut d = d.clone();
        d.span = shift(d.span);
        for (note, at) in &mut d.notes {
            match *at {
                Some(s) if inside(s) => *at = Some(shift(s)),
                Some(s) => {
                    *note = format!("{note} ({})", self.locate(s));
                    *at = None;
                }
                None => {}
            }
        }
        d.render(name, &self.source[start..end])
    }

    /// Compile with each `(function, parameter)` of `secrets` marked `secret`, and list every
    /// `declassify` and secrecy diagnostic. A compile error is returned rendered.
    pub fn audit(&self, secrets: &[(String, String)]) -> Result<String, String> {
        let rendered = |ds: Vec<Diagnostic>| ds.iter().map(|d| self.render(d)).collect::<String>();
        let tokens = lexer::lex(&self.source).map_err(rendered)?;
        let mut ast = parser::parse(&tokens).map_err(rendered)?;
        for (func, param) in secrets {
            mark_secret(&mut ast, func, param)?;
        }
        let prog = crate::check(&ast).map_err(rendered)?;
        Ok(self.report(&prog, secrets))
    }

    fn report(&self, prog: &ir::Program, secrets: &[(String, String)]) -> String {
        let audit = secrecy::audit(prog);
        let mut out = String::from("audit:");
        for (_, name) in &self.parts {
            out += &format!(" {name}");
        }
        for (func, param) in secrets {
            out += &format!(" --secret {func}.{param}");
        }
        out.push('\n');
        for d in &audit.declassified {
            out += &format!(
                "declassify {} in {}: {:?}\n",
                self.locate(d.span),
                enclosing(prog, d.span),
                d.reason
            );
        }
        let mut errors = 0;
        for d in &audit.diagnostics {
            let severity = match d.severity {
                Severity::Error => {
                    errors += 1;
                    "error"
                }
                Severity::Warning => "warning",
            };
            let code = d.code.map(|c| format!("[{c}]")).unwrap_or_default();
            out += &format!(
                "{severity}{code} {} in {}: {}\n",
                self.locate(d.span),
                enclosing(prog, d.span),
                d.message
            );
            for (note, at) in &d.notes {
                if let Some(at) = at {
                    out += &format!("  flow: {note} ({})\n", self.locate(*at));
                }
            }
        }
        out += &format!(
            "{} declassification(s), {errors} secrecy error(s), {} warning(s)\n",
            audit.declassified.len(),
            audit.diagnostics.len() - errors
        );
        out
    }
}

/// The function or test whose body holds `span`.
fn enclosing(prog: &ir::Program, span: Span) -> String {
    let holds = |s: Span| s.start <= span.start && span.end <= s.end;
    prog.funcs
        .iter()
        .find(|f| holds(f.span))
        .map(|f| format!("`{}`", f.name))
        .or_else(|| {
            prog.tests
                .iter()
                .find(|t| holds(t.span))
                .map(|t| format!("test {:?}", t.name))
        })
        .unwrap_or_else(|| "the bundle".to_string())
}

/// Mark parameter `param` of `func` `secret`, as if it were annotated.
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
