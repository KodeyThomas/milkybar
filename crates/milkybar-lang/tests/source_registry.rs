use milkybar_lang::span::{Diagnostic, SourceMap, Span};
use milkybar_source::{Column, Stage};

#[test]
fn shared_diagnostic_keeps_import_site_and_separates_columns() {
    let mut sources = SourceMap::default();
    let root_base = sources.add("root.mb", "fn f() { é; nope }");
    let lib_base = sources.add("lib.mb", "pub fn helper() -> u64 { return 1u64; }");
    assert_eq!(root_base, 0);
    assert_eq!(lib_base, 20);
    let d = Diagnostic::error("L9999", "unknown name `nope`", Span::new(13, 17)).with_note(
        "helper defined here",
        Some(Span::new(lib_base + 7, lib_base + 13)),
    );
    let shared = d.into_shared(&sources, Stage::Resolve).expect("converts");
    assert_eq!(shared.span.file, milkybar_source::SourceId(0));
    assert_eq!(shared.span.start, 13);
    assert_eq!(shared.related.len(), 1);
    assert_eq!(shared.related[0].span.file, milkybar_source::SourceId(1));
    assert_eq!(sources.registry().path(shared.span.file), Some("root.mb"));
    assert_eq!(sources.registry().char_line_col(shared.span), Some((1, 13)));
    assert_eq!(sources.registry().byte_line_col(shared.span), Some((1, 14)));
    assert_eq!(milkybar_source::line_col("é", 2, Column::Byte), (1, 3));
    assert_eq!(sources.locate(Span::new(13, 17)), "root.mb:1:13");
    assert_eq!(
        sources.locate(Span::new(lib_base + 7, lib_base + 13)),
        "lib.mb:1:8"
    );
}

#[test]
fn shared_conversion_rejects_spans_crossing_files() {
    let mut sources = SourceMap::default();
    sources.add("root.mb", "abc");
    sources.add("lib.mb", "def");
    let d = Diagnostic::error("L9999", "crossing", Span::new(2, 5));
    assert!(d.into_shared(&sources, Stage::Resolve).is_none());
}

#[test]
fn imported_file_render_uses_its_own_text() {
    let mut sources = SourceMap::default();
    sources.add("root.mb", "fn f() {}");
    let lib_base = sources.add("lib.mb", "fn g() { nope }");
    let d = Diagnostic::error(
        "L9999",
        "unknown name `nope`",
        Span::new(lib_base + 11, lib_base + 15),
    );
    let rendered = sources.render(&d);
    assert!(rendered.contains("--> lib.mb:1:12"), "{rendered}");
    assert!(rendered.contains("fn g() { nope }"), "{rendered}");
}
