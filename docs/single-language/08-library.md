# 08 · Make extensions possible in Milkybar

[Plan](README.md) / [Algebra](02-algebra.md)

**Owner** — standard library and module loader. **Depends on** — [imports](04-modules.md). Generic collections additionally depend on [generic functions](02-algebra.md).

## Scope

The compiler owns type identity, resource accounting, effects and layout validation. Use ordinary exported functions and data types for reusable operations. The first test of extensibility is adding a small module without editing compiler source.

[stdlib.rs](../../crates/milkybar-lang/src/stdlib.rs) currently embeds a hand-written file list. The [loader](../../crates/milkybar-lang/src/module.rs) resolves `std/` paths and [library tests](../../crates/milkybar-lang/tests/audit_libs.rs) check existing bundles. Preserve current paths, pinned inputs and import visibility.

## Pull requests

1. Demonstrate a project-local `collections/count.mb` exporting a boolean count over four values. Import it into a role and a test. Verify identical results under the interpreter and VM.
2. Introduce a checked-in standard library manifest with logical paths and source locations. Generate the embedded list deterministically from that manifest at build time. Reject duplicate, escaping and nonexistent paths. Track all changed inputs in Cargo and preserve offline builds.
3. Package the counting example through the manifest. Test a local file with a conflicting name and retain explicit `std/` resolution. Preserve root-only test selection and existing legacy bundles.
4. Once generics ship, generalize the collection length. Add vector, matrix and encoding modules only against concrete examples with specified dimensions, resource bounds and malformed-input behaviour.

## Extension contract

A library contribution includes an exported signature, documentation, positive and negative tests, expected resource limits and a small importing program. Treat execution, ABI availability and support for a given analysis as separate capabilities. Library code cannot assign itself trusted proof status.

**Done when** adding a second ordinary operation requires only Milkybar source, a manifest entry if it is a new module, documentation and tests. Existing imports still resolve to the same library bodies. Run [module tests](../../crates/milkybar-lower/tests/modules.rs) and [body-hash comparisons](../../crates/milkybar-proto/tests/body_hash.rs).
