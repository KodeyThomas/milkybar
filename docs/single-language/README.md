# One language for Milkybar

**Proposed execution plan · baseline `1b6a3ca3`**

A Milkybar author should be able to define a function once, call it from a role, test it independently and use it in a property. All four uses should agree on the function's types, arithmetic, visibility and source location.

Start with the [unified language specification](SPEC.md) for the proposed syntax, semantics and [conformance cases](SPEC.md#conformance). Use [the baseline](01-baseline.md) and [the first pull requests](09-migration.md) for implementation order. The first deliverable for users is [a working mixed file](04-modules.md) with an ordinary function, a two-role protocol and a test.

To write programs in the part that already works, follow the [tutorials](../tutorials/README.md). The [grammar reference](12-grammar-reference.md) lists the syntax that is accepted today, and [known limitations](12a-known-limitations.md) lists what is not available. For worked examples see [pure and stateful functions](SPEC.md#effects), [supported mathematical domains](SPEC.md#supported-mathematical-domains), [wire formats](SPEC.md#message-and-storage-lifetimes) and [property coverage](SPEC.md#choose-the-scope-of-a-claim).

[Draft 0.3 decisions](SPEC.md#draft-03-decisions) cover numeric widths, role composition, sampling and interoperability. See the [JSONL record schema](schemas/unified-jsonl-v2.schema.json) and [build manifest schema](schemas/build-v1.schema.json) for machine-readable contracts. The [project file schema](schemas/project-v1.schema.json) belongs to the [project file](11a-project.md).

## Decisions in this proposal

- Build on `milkybar-lang`. Keep `milkybar-core` responsible for existing protocol semantics during migration. Give each semantic rule one owner.
- Keep one source language and two complementary representations. Typed expressions describe local computation. A protocol plan describes which role runs each computation, when it runs and what it can observe.
- Convert existing `.mb` files to the one language, then [retire the old frontends](01c-legacy-retirement.md). Preserve the meaning of every example, its verdicts, the independent checks and the VM. Introduce changes to observable semantics separately from refactors.
- Ship a small complete example before introducing general-purpose algebra, event handlers or new numeric widths.

## Reference pages

| Page | Look here to |
|---|---|
| [12 · Grammar reference](12-grammar-reference.md) | See how to spell something |
| [12a · Known limitations](12a-known-limitations.md) | Find out whether a construct is available |
| [14 · Specification audit](14-spec-audit.md) | See where the draft and the compiler disagree |
| [14a · Choose how to check a program](14a-capabilities.md) | Pick between `check`, `run`, `test`, `build` and `scan` |
| [14b · Library reference](14b-library-reference.md) | Find a standard library module |
| [14c · Tooling contracts](14c-tooling-contracts.md) | Call Milkybar from a script or CI job |

## Design documents

| Point | Deliverable | First observable result |
|---|---|---|
| [01 · Current capabilities](01-baseline.md) | Reproducible compatibility inventory | Every example has an explicit outcome at each relevant stage |
| [02 · Algebra](02-algebra.md) | Generic functions over named mathematical types | One implementation works with two distinct types |
| [03 · One grammar](03-grammar.md) | Shared expressions and top-level declarations | Mixed files parse without a dialect flag |
| [04 · Authoring and imports](04-modules.md) | A working end-to-end example | A role and a test call the same definition |
| [05 · Effects](05-effects.md) | Checked permissions for computations | A helper cannot hide a state write |
| [06 · Protocol execution](06-transitions.md) | Typed transitions with explicit scheduling | Sequential steps retain their existing behaviour |
| [07 · Types](07-types.md) | Shared value identity, qualifiers and storage rules | Two unrelated identifiers cannot be interchanged |
| [08 · Standard library](08-library.md) | Reusable modules written in Milkybar | A new collection operation needs no compiler change |
| [09 · Migration](09-migration.md) | Ordered pull requests, owners and rollback points | Each change can land independently |
| [10 · Release criteria](10-release.md) | Compatibility and adoption checks | A fresh checkout demonstrates the complete workflow |
| [11 · Developer tools](11-tools.md) | Project file, formatter, language server and faster builds | One command checks every root of a project |
| [12 · Grammar reference](12-grammar-reference.md) | Accepted syntax and [known limitations](12a-known-limitations.md) | An author can tell a mistake from a missing feature |

## Implementation documents

| Area | Detailed plan |
|---|---|
| Existing compiler risks | [Safe outputs](01a-outputs.md) · [Compilation scaling](01b-scaling.md) |
| Old syntax | [Legacy retirement](01c-legacy-retirement.md) |
| Mathematics | [Numeric representation](02a-numbers.md) · [Functional properties](02b-properties.md) |
| Compiler migration | [Source locations and diagnostics](09a-diagnostics.md) · [Typed program](09b-program.md) · [Direct lowering](09c-lowering.md) · [CLI](09d-cli.md) |
| Release | [Conformance coverage](10a-conformance.md) |
| Developer tools | [Project file](11a-project.md) · [Formatter](11b-formatter.md) · [Language server (LSP)](11c-language-server.md) · [Incremental builds](11d-incremental.md) · [Diagnostics](11e-diagnostics.md) · [Manifests](11f-manifests.md) |

The numbers correspond to the design topics. Use the [dependency order](09-migration.md) to schedule implementation. No proposed feature is considered shipped by the presence of a design document. Pages 12 and 12a describe what is available.

## After the migration

[13 · Phase 2 proposal](13-phase-two.md) suggests what to build next, starting from what users can and cannot do today. [13a · Work items](13a-phase-two-work.md) has the evidence and acceptance criteria, and [13b · Standard library](13b-standard-library.md) covers the library in the same way. All three are drafts for the maintainer. They are not normative and schedule nothing before R8.
