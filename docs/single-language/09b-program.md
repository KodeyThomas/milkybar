# 09b · Build a typed program and protocol plan

[Plan](README.md) / [P7 in the migration](09-migration.md)

**Owner** — frontend and protocol compiler. **Depends on** — [name resolution](04-modules.md), [types](07-types.md) and [effect summaries](05-effects.md) for the preview subset.

## Data ownership

| Component | Owns | Boundary |
|---|---|---|
| Shared source registry | Source IDs, byte ranges, line lookup | No compiler dependencies |
| `milkybar-lang` | Unified syntax, definition IDs, resolved modules, typed expressions and function bodies | No dependency on core, proto, host or VM |
| `milkybar-core` | Existing protocol semantics and independent reference execution | Retain its legacy interfaces during migration |
| `milkybar-proto` | Protocol binding, role scopes, transition plans, wire layouts and conversion to executable entries | Consumes language and core APIs |
| `milkybar-lower` | Target validation and executable artifact generation | Uses executable IR and target profiles |
| `milkybar-host` | Sessions, scheduling, external inputs and state commit | Consumes the plan and compiled entries |

Keep `milkybar-cert` independent. The [existing crate edges](../../crates/milkybar-proto/Cargo.toml) already make proto a suitable integration boundary.

## Build it incrementally

1. Extend the [current loader](../../crates/milkybar-lang/src/module.rs) with a resolved-module result. Preserve `compile_root` as a compatibility wrapper. Retain original definition sites and distinguish names from their serialized spellings.
2. Have proto resolve role declarations and provide scoped local bindings to the language expression checker. Protocol-specific names resolve through a narrow interface. Each expression receives one semantic type and one originating site.
3. Produce a checked program containing typed definitions, tests and protocol plans. A plan records role IDs, storage lifetime, message IDs, ordered entries, source spans and references to typed computations. Retain bindings and effects through lowering.
4. Provide checked constructors for [executable IR](../../crates/milkybar-lang/src/ir.rs). Validate indices, visibility, layouts, labels and effects before use. Separate validation from emitting code. Never construct a successful checked program from diagnostics containing errors.

## First verification

Dump a stable human-readable plan for Approval. It must show one `accepted` definition shared by the test and the server, a distinct sender variable and receiver binding, one message and the server assertion. Compare the same file loaded under two checkout paths. Internal IDs can differ, while the normalized dump and emitted program stay identical.

For legacy cases, compare plans with [what the generator gave](../../crates/milkybar-proto/tests/expected/provenance.txt) before it was [deleted](01c-legacy-retirement.md#what-can-be-deleted). Keep an explicit unsupported result for any missing translation. Never substitute an empty role or silently drop a goal.
