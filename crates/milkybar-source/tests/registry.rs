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
        Stage::Resolve,
        "unknown name `nope`",
        FileSpan::new(root, 9, 13),
    )
    .with_related("defined here", FileSpan::new(imported, 7, 13))
    .with_help("check the spelling");
    assert_eq!(
        milkybar_source::diagnostic_json_v2(&registry, &d),
        concat!(
            r#"{"code":"L9999","discipline":false,"help":"check the spelling","kind":"diagnostic","#,
            r#""message":"unknown name `nope`","#,
            r#""related":[{"column":8,"end":13,"line":1,"message":"defined here","path":"lib.mb","start":7}],"#,
            r#""severity":"error","#,
            r#""site":{"column":10,"end":13,"line":1,"path":"root.mb","start":9},"#,
            r#""stage":"resolve","v":2}"#
        )
    );
    assert!(d.validate(&registry).is_ok());
    assert!(d.is_ill_formed());
    let disciplined = Diagnostic::error(
        "M0000",
        Stage::Secrecy,
        "secret sent",
        FileSpan::new(root, 0, 0),
    )
    .with_discipline(true);
    assert!(!disciplined.is_ill_formed());
    assert_eq!(Severity::Warning.as_str(), "warning");
}

#[test]
fn v2_json_keeps_required_keys_without_a_site_or_related_sites() {
    let unplaced = Diagnostic::error(
        "L0440",
        Stage::Resolve,
        "import not found",
        FileSpan::new(milkybar_source::SourceId(0), 0, 0),
    );
    assert_eq!(
        milkybar_source::diagnostic_json_v2(&Registry::new(), &unplaced),
        concat!(
            r#"{"code":"L0440","discipline":false,"kind":"diagnostic","message":"import not found","#,
            r#""related":[],"severity":"error","site":null,"stage":"resolve","v":2}"#
        )
    );
}

#[test]
fn stage_names_are_those_of_the_unified_record_schema() {
    let schema = include_str!("../../../docs/single-language/schemas/unified-jsonl-v2.schema.json");
    let names = [
        Stage::Parse,
        Stage::Resolve,
        Stage::Type,
        Stage::Effects,
        Stage::Secrecy,
        Stage::Lower,
        Stage::Verify,
        Stage::Publish,
        Stage::Execute,
        Stage::Test,
        Stage::Property,
    ]
    .map(|stage| format!("\"{}\"", stage.as_str()));
    let expected = format!("\"stage\": {{ \"enum\": [{}] }}", names.join(", "));
    assert!(schema.contains(&expected), "{expected}");
}

#[test]
fn indexed_lines_match_the_scanned_position() {
    let mut registry = Registry::new();
    for text in ["", "one\r\ntwo\n\nthré", "\n"] {
        let id = registry.add("a.mb", text);
        for at in 0..=text.len() {
            let (line, _) = line_col(text, at, Column::Byte);
            assert_eq!(registry.line(id, at), Some(line), "{text:?} at {at}");
        }
    }
    assert_eq!(registry.line(milkybar_source::SourceId(9), 0), None);
}
