# 03 · Parse one language

[Plan](README.md) / [First authoring example](04-modules.md)

**Owner** — frontend. **Depends on** — [source locations](09a-diagnostics.md) and the [baseline](01-baseline.md).

## Approach

Extend [the language AST](../../crates/milkybar-lang/src/ast.rs) with an ordered module item list. Retain the existing program view for consumers while they migrate. Items include imports, constants, fields, functions, structures, tests and protocols. Add properties later. Parse expressions and local statements once, including statements inside role blocks.

Keep protocol-specific syntax for roles, steps, sends, verification and goals. Preserve role ownership through explicit syntax nodes. The shared parser must not depend on the VM or the protocol engine.

## Resolve syntax differences deliberately

| Existing forms | Migration rule |
|---|---|
| Protocol `0x01` byte literal and integer hex literals | Preserve token spelling. Preserve established meaning in legacy contexts. Require explicit `b"..."` or a numeric suffix for ambiguous new uses. |
| `Bool` and `bool` | Resolve the old name as a compatibility spelling in its original scope. |
| `Bytes<N>`, `[u8; N]` and `bytes` | Keep fixed-width wire values, fixed arrays and variable buffers distinguishable until the type checker validates conversion. |
| Protocol helper with a tail expression and ordinary `return` | Normalize the tail expression only in existing helper syntax. Preserve evaluation order, call-site locations and expansion limits. |
| `A -> B: x;` and `fn f() -> T` | Parse the arrow by enclosing production. |
| Existing identifiers such as `role` in ordinary functions | Use contextual keywords where reserving a word would invalidate old programs. |

Review the current [protocol tokens](../../crates/milkybar-core/src/token.rs), [implementation tokens](../../crates/milkybar-lang/src/token.rs) and [helper expansion](../../crates/milkybar-core/src/expand.rs) before each conversion.

## Pull requests and tests

1. Capture token spelling, spans and diagnostic snapshots for the table above. Add malformed examples and precedence tests.
2. Share scanning and expression parsing under an internal comparison path. Compare normalized syntax against both old parsers on existing roots. Preserve protocol error recovery and implementation multi-error reporting.
3. Accept a protocol as a module item next to a function and a test. Reject invalid item nesting at the original token. Preserve the single protocol per root rule initially.
4. Move existing parser entry points to adapters only after parity. An invalid file must receive a deterministic diagnostic without retrying a different dialect.

**Done when** both legacy sets and the mixed fixture parse through the same expression grammar. Every compatibility exception has a fixture and an owner.
