use milkybar_lang::Diagnostic;

/// `source` without the marks `«` and `»` around the place of each error.
pub fn unmarked(source: &str) -> String {
    source.replace(['«', '»'], "")
}

/// Checks that the places of `found` are the marked ones of `source`.
pub fn assert_places(source: &str, found: &[Diagnostic]) {
    let ends = |d: &Diagnostic| [(d.span.start, '«'), (d.span.end, '»')];
    let mut marks: Vec<_> = found.iter().flat_map(ends).collect();
    marks.sort_unstable();
    let mut placed = unmarked(source);
    for (at, mark) in marks.into_iter().rev() {
        placed.insert(at, mark);
    }
    assert_eq!(placed, source, "{found:?}");
}
