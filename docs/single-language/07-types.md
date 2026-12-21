# 07 · Give each value one semantic type

[Plan](README.md) / [Typed program](09b-program.md)

**Owner** — language types and protocol adapters. **Depends on** — [shared syntax](03-grammar.md).

## Current mismatch

The [protocol analyzer](../../crates/milkybar-core/src/analyzer.rs) has a primitive-specific type, the [generator](../../crates/milkybar-proto/src/lib.rs) uses a smaller set of storage types and the [implementation frontend](../../crates/milkybar-lang/src/types.rs) carries nominal fields, arrays and structures. Keep semantic identity until an explicit layout decision is required.

## Proposed value model

| Dimension | Example | Where to enforce it |
|---|---|---|
| Value type | `OrderId`, `bool`, `[u8; 16]` | Expression checker |
| Data visibility | Public or secret | Flow checker |
| Module visibility | Exported or private | Resolver |
| Owner | Client, Server or local function | Scope and effects |
| Lifetime | Local, session or persistent | Protocol planner |
| Wire layout | Fixed length, tag, byte order | Codec and ABI validation |

Use stable definition identity within a compilation. Keep canonical names in serialized metadata so in-memory indices cannot leak into persistent formats. A distinct type is explicitly constructed. A transparent alias preserves its underlying identity.

## Delivery

1. Support the existing names and boolean values required by [Approval](04-modules.md). Normalize the two boolean spellings and qualify bindings by role. Preserve the difference between secret labels and module exports.
2. Map every remaining legacy type. Preserve declaration identity across imports and primitive-specific values. Require checked conversions between fixed arrays, protocol byte strings and variable buffers.
3. Add user-defined distinct types, typed message structures and explicit wire layouts. Reject layout ambiguity and oversized payloads before artifact emission.
4. Add tagged variants with exhaustive matching. Implement optional values and result types using variants. Add bounded collections with length and capacity checked at construction.

## Tests

- Passing `OrderId` where `CustomerId` is expected fails even when both store a `u64`.
- Two imports of one declaration share identity. Two independent declarations with matching shapes remain distinct.
- Secret fields keep their labels through structures, returns and state updates. A local value never becomes persistent by accident.
- An unknown message tag and a truncated buffer fail decoding without committing state.

Add these cases alongside the existing [labels](../../crates/milkybar-proto/tests/labels.rs) and [ABI tests](../../crates/milkybar-lower/tests/abi.rs).
