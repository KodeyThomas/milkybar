//! The embedded standard library (WS17 M1; README, "Modules (WS17 design)"): every
//! `lib/lang/*.mb` file and the bundle manifest `lib/lang/bundles.txt`.

use std::ops::Range;

use crate::token::TokenKind;

/// Each `lib/lang` file, by name, in name order.
pub const FILES: &[(&str, &str)] = &[
    ("bip340.mb", include_str!("../../../lib/lang/bip340.mb")),
    (
        "chacha20_poly1305.mb",
        include_str!("../../../lib/lang/chacha20_poly1305.mb"),
    ),
    (
        "dhkem_x25519_hkdf_sha256.mb",
        include_str!("../../../lib/lang/dhkem_x25519_hkdf_sha256.mb"),
    ),
    (
        "ecdh_secp256k1.mb",
        include_str!("../../../lib/lang/ecdh_secp256k1.mb"),
    ),
    (
        "ecdsa_secp256k1.mb",
        include_str!("../../../lib/lang/ecdsa_secp256k1.mb"),
    ),
    ("ed25519.mb", include_str!("../../../lib/lang/ed25519.mb")),
    (
        "ed25519_sig.mb",
        include_str!("../../../lib/lang/ed25519_sig.mb"),
    ),
    (
        "hkdf_sha256.mb",
        include_str!("../../../lib/lang/hkdf_sha256.mb"),
    ),
    (
        "hmac_sha256.mb",
        include_str!("../../../lib/lang/hmac_sha256.mb"),
    ),
    ("keccak.mb", include_str!("../../../lib/lang/keccak.mb")),
    (
        "mb_protocol.mb",
        include_str!("../../../lib/lang/mb_protocol.mb"),
    ),
    (
        "mb_ristretto255.mb",
        include_str!("../../../lib/lang/mb_ristretto255.mb"),
    ),
    (
        "mb_secp256k1.mb",
        include_str!("../../../lib/lang/mb_secp256k1.mb"),
    ),
    (
        "mbs_bip340.mb",
        include_str!("../../../lib/lang/mbs_bip340.mb"),
    ),
    (
        "mbs_ed25519.mb",
        include_str!("../../../lib/lang/mbs_ed25519.mb"),
    ),
    ("prims.mb", include_str!("../../../lib/lang/prims.mb")),
    (
        "ristretto255.mb",
        include_str!("../../../lib/lang/ristretto255.mb"),
    ),
    (
        "secp256k1.mb",
        include_str!("../../../lib/lang/secp256k1.mb"),
    ),
    ("sha256.mb", include_str!("../../../lib/lang/sha256.mb")),
    ("sha512.mb", include_str!("../../../lib/lang/sha512.mb")),
    ("x25519.mb", include_str!("../../../lib/lang/x25519.mb")),
];

/// `lib/lang/bundles.txt`: `NAME: FILE...` lines, in order; `#` starts a comment line.
pub const MANIFEST: &str = include_str!("../../../lib/lang/bundles.txt");

/// The text of the `lib/lang` file `name`.
pub fn file(name: &str) -> Option<&'static str> {
    FILES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, text)| *text)
}

/// The manifest's bundles, in order: each name and its files, in include order.
pub fn bundles() -> impl Iterator<Item = (&'static str, Vec<&'static str>)> {
    MANIFEST
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (name, files) = l.split_once(':').expect("manifest line is `NAME: FILE...`");
            (name, files.split_whitespace().collect())
        })
}

/// The files of the bundle `name`, in include order.
pub fn bundle(name: &str) -> Option<Vec<&'static str>> {
    bundles().find(|(n, _)| *n == name).map(|(_, files)| files)
}

/// `files` with the `lib/lang` files each one imports before it, transitively and once each, in
/// the order modules flatten (README, "Modules (WS17 design)", §4): the bundle a migrated
/// library was before it imported.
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

/// `text` without its top-level `test` blocks, which open with `test "` and close with `}` in
/// column 0; every kept line ends in `\n`.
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

/// `text` as a legacy file, for the concatenations that run until WS17 M7(d) (the protocol
/// prelude): [`strip_tests`], then without its `import` lines, the blank line after them and
/// each `ALIAS::` of an import. A library that M7 migrated gives back its text from before.
pub fn legacy_text(text: &str) -> String {
    let text = strip_tests(text);
    let mut out = String::new();
    let mut at = 0;
    for q in qualifiers(&text) {
        out.push_str(&text[at..q.start]);
        at = q.end;
    }
    out.push_str(&text[at..]);
    let mut kept = String::new();
    let mut imports = false;
    for line in out.lines() {
        let import = line.starts_with("import ");
        if !import && !(imports && line.is_empty()) {
            kept.push_str(line);
            kept.push('\n');
        }
        imports = import;
    }
    kept
}

/// `text` with its `import` lines and each `ALIAS::` of an import blanked out, byte for byte,
/// so that it pastes into a concatenation (`milkybar lang audit`) with every span unmoved.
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

/// The byte range of each `ALIAS::` in `text` whose alias an `import` line names; none if
/// `text` does not lex, which its compilation then reports.
fn qualifiers(text: &str) -> Vec<Range<usize>> {
    let aliases: Vec<&str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("import ")?.rsplit_once(" as "))
        .map(|(_, alias)| alias.trim_end_matches(';'))
        .collect();
    if aliases.is_empty() {
        return Vec::new();
    }
    let Ok(tokens) = crate::lexer::lex(text) else {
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

    /// The table lists exactly `lib/lang/*.mb`, and every bundle names files it holds.
    #[test]
    fn table_lists_every_library() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../lib/lang");
        let mut on_disk: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|f| f.ends_with(".mb"))
            .collect();
        on_disk.sort();
        let listed: Vec<&str> = FILES.iter().map(|(n, _)| *n).collect();
        assert_eq!(on_disk, listed);
        let names: Vec<&str> = bundles().map(|(n, _)| n).collect();
        for (name, files) in bundles() {
            assert_eq!(
                names.iter().filter(|n| **n == name).count(),
                1,
                "bundle {name} twice"
            );
            assert!(!files.is_empty(), "bundle {name} is empty");
            for f in files {
                assert!(file(f).is_some(), "bundle {name}: no lib/lang/{f}");
            }
        }
    }

    #[test]
    fn legacy_text_and_unimported_drop_imports_and_their_aliases() {
        let text = "// m\n\nimport \"a.mb\" as a;\nimport \"b.mb\" as b;\n\n\
                    fn f() -> u8 { return a::g(b::h(c::k())); }\ntest \"t\" {\n}\n";
        assert_eq!(
            legacy_text(text),
            "// m\n\nfn f() -> u8 { return g(h(c::k())); }\n"
        );
        assert_eq!(legacy_text("fn f() {}"), "fn f() {}\n");
        assert_eq!(
            import_closure(&["ristretto255.mb", "sha512.mb", "prims.mb"]),
            ["prims.mb", "ed25519.mb", "ristretto255.mb", "sha512.mb"]
        );
        // The secp256k1 family's closures are its old bundles (WS17 M7(c)).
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
            unimported(text),
            text.replace("import \"a.mb\" as a;", &" ".repeat(19))
                .replace("import \"b.mb\" as b;", &" ".repeat(19))
                .replace("a::g(b::h", "   g(   h")
        );
    }
}
