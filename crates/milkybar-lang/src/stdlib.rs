use std::ops::Range;

use milkybar_source::scan::{self, TokenKind};

pub const FILES: &[(&str, &str)] = include!(concat!(env!("OUT_DIR"), "/stdlib.rs"));

pub fn file(name: &str) -> Option<&'static str> {
    FILES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
}

pub fn import_closure<'a>(files: &[&'a str]) -> Vec<&'a str> {
    fn visit<'a>(f: &'a str, out: &mut Vec<&'a str>) {
        if out.contains(&f) {
            return;
        }
        for line in file(f).unwrap_or_default().lines() {
            if let Some((path, _)) = line
                .strip_prefix("import \"")
                .and_then(|l| l.split_once('"'))
            {
                visit(path, out);
            }
        }
        out.push(f);
    }
    let mut out = Vec::new();
    for f in files {
        visit(f, &mut out);
    }
    out
}

pub fn strip_tests(text: &str) -> String {
    let mut out = String::new();
    let mut skip = false;
    for line in text.lines() {
        skip |= line.starts_with("test \"");
        if !skip {
            out.push_str(line);
            out.push('\n');
        }
        skip &= line != "}";
    }
    out
}

pub fn unimported(text: &str) -> String {
    let mut out = String::new();
    for line in text.split_inclusive('\n') {
        match line.starts_with("import ") {
            true => {
                let body = line.trim_end_matches('\n');
                out.push_str(&" ".repeat(body.len()));
                out.push_str(&line[body.len()..]);
            }
            false => out.push_str(line),
        }
    }
    for q in qualifiers(text) {
        out.replace_range(q.clone(), &" ".repeat(q.len()));
    }
    out
}

fn qualifiers(text: &str) -> Vec<Range<usize>> {
    let aliases: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("import ")?.rsplit_once(" as "))
        .map(|(_, alias)| alias.trim_end_matches(';'))
        .collect();
    if aliases.is_empty() {
        return Vec::new();
    }
    let Ok(tokens) = scan::scan(text) else {
        return Vec::new();
    };
    tokens
        .windows(2)
        .filter(|pair| match (&pair[0].kind, &pair[1].kind) {
            (TokenKind::Ident(a), TokenKind::ColonColon) => aliases.contains(&a.as_str()),
            _ => false,
        })
        .map(|pair| pair[0].span.start..pair[1].span.end)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_closure_and_unimported() {
        let text = "// m\n\nimport \"a.mb\" as a;\nimport \"b.mb\" as b;\n\n\
                    fn f() -> u8 { return a::g(b::h(c::k())); }\ntest \"t\" {\n}\n";
        assert_eq!(
            import_closure(&["ristretto255.mb", "sha512.mb", "prims.mb"]),
            ["prims.mb", "ed25519.mb", "ristretto255.mb", "sha512.mb"]
        );
        assert_eq!(
            import_closure(&["ecdsa_secp256k1.mb"]),
            [
                "prims.mb",
                "secp256k1.mb",
                "sha256.mb",
                "ecdsa_secp256k1.mb"
            ]
        );
        assert_eq!(
            import_closure(&["bip340.mb"]),
            ["prims.mb", "secp256k1.mb", "sha256.mb", "bip340.mb"]
        );
        assert_eq!(
            import_closure(&["ecdh_secp256k1.mb"]),
            ["prims.mb", "secp256k1.mb", "ecdh_secp256k1.mb"]
        );
        assert_eq!(
            import_closure(&["mb_ristretto255.mb"]),
            [
                "prims.mb",
                "ed25519.mb",
                "sha256.mb",
                "sha512.mb",
                "ristretto255.mb",
                "mb_wire.mb",
                "mb_ristretto255.mb"
            ]
        );
        assert_eq!(
            import_closure(&["mb_secp256k1.mb"]),
            [
                "prims.mb",
                "secp256k1.mb",
                "sha256.mb",
                "mb_wire.mb",
                "mb_secp256k1.mb"
            ]
        );
        assert_eq!(
            unimported(text),
            text.replace("import \"a.mb\" as a;", &" ".repeat(19))
                .replace("import \"b.mb\" as b;", &" ".repeat(19))
                .replace("a::g(b::h", "   g(   h")
        );
    }
}
