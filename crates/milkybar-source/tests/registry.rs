use milkybar_source::{
    Column, Diagnostic, FileSpan, Registry, Severity, SourceError, Stage, line_col,
};

#[test]
fn multibyte_before_error_separates_byte_and_char_columns() {
    let mut registry = Registry::new();
    let id = registry.add("main.mb", "fn f() { é }");
    let at = FileSpan::new(id, 11, 12);
    assert_eq!(registry.byte_line_col(at), Some((1, 12)));
    assert_eq!(registry.char_line_col(at), Some((1, 11)));
    assert_eq!(line_col("éx", 2, Column::Byte), (1, 3));
    assert_eq!(line_col("éx", 2, Column::Char), (1, 2));
}

#[test]
fn crlf_counts_the_line_start_after_lf() {
    let mut registry = Registry::new();
    let id = registry.add("crlf.mb", "ab\r\né!");
    assert_eq!(registry.line_text(id, 2), Some("é!"));
    assert_eq!(
        registry.byte_line_col(FileSpan::new(id, 6, 7)),
        Some((2, 3))
    );
    assert_eq!(
        registry.char_line_col(FileSpan::new(id, 6, 7)),
        Some((2, 2))
    );
}

#[test]
fn no_trailing_newline_and_empty_final_line() {
    let mut registry = Registry::new();
    let plain = registry.add("plain.mb", "abc");
    assert_eq!(registry.line_starts(plain), Some(&[0][..]));
    assert_eq!(
        registry.char_line_col(FileSpan::new(plain, 3, 3)),
        Some((1, 4))
    );
    let trailing = registry.add("trailing.mb", "abc\n");
    assert_eq!(registry.line_starts(trailing), Some(&[0, 4][..]));
    assert_eq!(registry.line_text(trailing, 1), Some("abc"));
    assert_eq!(registry.line_text(trailing, 2), Some(""));
    assert_eq!(registry.line_text(trailing, 3), None);
    assert_eq!(
        registry.char_line_col(FileSpan::new(trailing, 4, 4)),
        Some((2, 1))
    );
}

#[test]
fn stdin_keeps_its_logical_name() {
    let mut registry = Registry::new();
    let id = registry.add("<stdin>", "x");
    assert_eq!(registry.path(id), Some("<stdin>"));
    assert_eq!(registry.get(id), Some("x"));
}

#[test]
fn empty_source_has_one_empty_line() {
    let mut registry = Registry::new();
    let id = registry.add("empty.mb", "");
    assert_eq!(registry.line_text(id, 1), Some(""));
    assert_eq!(
        registry.char_line_col(FileSpan::new(id, 0, 0)),
        Some((1, 1))
    );
    assert_eq!(
        registry.validate(FileSpan::new(id, 0, 1)),
        Err(SourceError::OutOfRange)
    );
}

#[test]
fn merges_reject_cross_file_and_inverted_ranges() {
    let mut registry = Registry::new();
    let a = registry.add("a.mb", "hello");
    let b = registry.add("b.mb", "world");
    assert_eq!(
        FileSpan::new(a, 1, 3).merge(FileSpan::new(b, 0, 1)),
        Err(SourceError::CrossFileSpan)
    );
    assert_eq!(
        FileSpan::new(a, 3, 1).merge(FileSpan::new(a, 0, 1)),
        Err(SourceError::InvertedRange)
    );
    assert_eq!(
        FileSpan::new(a, 1, 3).merge(FileSpan::new(a, 2, 5)),
        Ok(FileSpan::new(a, 1, 5))
    );
    assert_eq!(
        registry.validate(FileSpan::new(a, 0, 6)),
        Err(SourceError::OutOfRange)
    );
    assert_eq!(
        registry.validate(FileSpan::new(a, 4, 3)),
        Err(SourceError::InvertedRange)
    );
    assert_eq!(
        registry.validate(FileSpan::new(milkybar_source::SourceId(9), 0, 0)),
        Err(SourceError::UnknownFile)
    );
}

#[test]
fn v2_json_reports_char_columns_and_related_sites_in_other_files() {
    let mut registry = Registry::new();
    let root = registry.add("root.mb", "fn f() { nope }");
    let imported = registry.add("lib.mb", "pub fn helper() -> u64 { return é; }");
    let d = Diagnostic::error(
        "L9999",
        Stage::Check,
        "unknown name `nope`",
        FileSpan::new(root, 9, 13),
    )
    .with_related("defined here", FileSpan::new(imported, 7, 13))
    .with_help("check the spelling");
    let json = milkybar_source::diagnostic_json_v2(&registry, &d);
    assert!(json.contains(r#""v":2"#), "{json}");
    assert!(json.contains(r#""kind":"diagnostic""#), "{json}");
    assert!(json.contains(r#""path":"root.mb""#), "{json}");
    assert!(json.contains(r#""column":10"#), "{json}");
    assert!(json.contains(r#""related":[{"column":8,"end":13,"line":1,"message":"defined here","path":"lib.mb","start":7}]"#), "{json}");
    assert!(json.contains(r#""discipline":false"#), "{json}");
    assert!(json.contains(r#""stage":"check""#), "{json}");
    assert!(d.validate(&registry).is_ok());
    assert!(d.is_ill_formed());
    let disciplined = Diagnostic::error(
        "M0000",
        Stage::Check,
        "secret sent",
        FileSpan::new(root, 0, 0),
    )
    .with_discipline(true);
    assert!(!disciplined.is_ill_formed());
    assert_eq!(Severity::Warning.as_str(), "warning");
    assert_eq!(Stage::from_name("parse"), Stage::Parse);
}
