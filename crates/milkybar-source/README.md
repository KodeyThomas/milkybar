# milkybar-source

Dependency-free source registry and diagnostic model shared by the two
frontends (`milkybar-core` and `milkybar-lang`). No language semantics, VM
dependencies, or command-line rendering.

A `Registry` gives each file a logical path, a `SourceId`, immutable text and
a line-start index. `FileSpan`s are half-open UTF-8 byte offsets relative to
one file; byte ranges are authoritative and display columns (byte or char)
are computed only during rendering. `FileSpan::merge` rejects spans from
different files, and `Registry::validate` rejects inverted or out-of-range
spans.

A file can also be added without its text, for a build that records only sites.
`Registry::record` then gives an offset its line and character column, and a span
is valid if its start is recorded.

`Diagnostic` carries severity, original code, stage, primary span, related
spans, help and a discipline classification. `diagnostic_json_v2` emits the
`diagnostic` record of the unified JSONL v2 schema (SPEC O4), and `Stage` is
that schema's list of stages. `column` is a 1-based character column,
`start`/`end` are byte offsets within the named file, and `related` entries
carry their own file and position.

`scan` is the shared, dialect-neutral scanner and expression parser used by
the P4 comparison path and the Preview checker. It preserves literal spelling
in `Token::text` and keeps `0x` literals as `Hex` without deciding whether
they are integers or bytes, so its callers decide.
A carriage return without a line feed is an error anywhere in the text (SPEC
L2). It is reported alone and once, because a file that ends every line with one
would otherwise repeat its whole text for each. Plain strings may hold any other
UTF-8; byte strings are ASCII. Precedence follows SPEC X2. A chain of operators,
casts or postfix forms counts towards `MAX_DEPTH` like nesting does, because it
builds a tree of the same height.
The implementation parser does not use it. Comparison tests in `milkybar-lang` check its
normalized trees against that parser and against what the deleted protocol parser read.
