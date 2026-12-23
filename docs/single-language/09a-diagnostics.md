# 09a · Share source locations and diagnostics

[Plan](README.md) / [P3 in the migration](09-migration.md)

**Owner** — frontend and CLI. **Depends on** — [baseline](01-baseline.md).

## Compatibility constraint

The [protocol span](../../crates/milkybar-core/src/span.rs) reports byte columns. The [implementation span](../../crates/milkybar-lang/src/span.rs) reports character columns. Both behaviours are documented in the [JSON v1 contract](../../crates/milkybar-cli/README.md). Protocol diagnostics also distinguish discipline errors. Implementation diagnostics support notes.

## Proposed change

1. Factor a dependency-free source registry into a small shared crate consumed by both frontends. Give each file a logical path, a source ID, immutable text and a line-start index. Store half-open UTF-8 byte offsets relative to that file.
2. Adapt existing spans at the boundary. Preserve legacy global source offsets where existing consumers require them. Reject cross-file span merges and ranges outside the source.
3. Carry severity, original code, stage, primary span, related spans, help and any discipline classification. Keep code registries stable. Compute display columns only during rendering.
4. Preserve the current CLI JSON schema and both legacy column conventions. For new mixed-file diagnostics define character columns explicitly in a versioned schema. Keep byte ranges authoritative.
5. Attach original source sites to generated nodes. If a failure originates in a library, include the library path and the calling protocol site. Never silently map import offsets to the root file.

## Review fixture

Place a multibyte character before an error on the same line and verify the byte and character column difference. Repeat with CRLF, no trailing newline, an imported file, stdin with a logical filename and an empty final line. Include a role helper originating at two call sites.

Run [JSON CLI](../../crates/milkybar-cli/tests/unified_check_cli.rs), [diagnostics](../../crates/milkybar-lang/tests/diagnostics.rs) and [terminal output](../../crates/milkybar-cli/tests/tty_cli.rs) tests. Existing JSON bytes remain unchanged. Show one new diagnostic with a primary and related site from different files.

Keep the shared crate free of language semantics, VM dependencies and command-line rendering. The independent certificate checker does not need this dependency.
