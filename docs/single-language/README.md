# One language for Milkybar

**Language revision `milkybar-0.1` · Signed off on 24 December 2026**

You define a function once, call it from a role, test it and use it in a property. All four uses agree on its types, arithmetic, visibility and source location.

To write programs, follow the [tutorials](../tutorials/README.md). The [specification](SPEC.md) defines the syntax, meaning and [conformance cases](SPEC.md#conformance) of the [language revision](SPEC.md#language-revision). For worked examples see [pure and stateful functions](SPEC.md#effects), [supported mathematical domains](SPEC.md#supported-mathematical-domains), [wire formats](SPEC.md#message-and-storage-lifetimes) and [property coverage](SPEC.md#choose-the-scope-of-a-claim).

[Draft 0.3 decisions](SPEC.md#draft-03-decisions) cover numeric widths, role composition, sampling and interoperability. The machine-readable contracts are the schemas for [JSONL records](schemas/unified-jsonl-v2.schema.json), [build manifests](schemas/build-v1.schema.json), [event files](schemas/events-v1.schema.json) and [project files](schemas/project-v1.schema.json).

## How it fits together

- One frontend, in `milkybar-lang`, reads every source file. `milkybar-core` holds the protocol analyzer and attack engine. Each semantic rule has one owner.
- There is one source language and two representations. Typed expressions describe local computation. A protocol plan describes which role runs each computation, when it runs and what it can observe.
- No command accepts the older protocol and implementation syntaxes. Their frontends are deleted. [Legacy retirement](01c-legacy-retirement.md) says what was removed and which evidence is kept.

## Reference pages

| Page | Look here to |
|---|---|
| [12 · Grammar reference](12-grammar-reference.md) | See how to spell something |
| [12a · Known limitations](12a-known-limitations.md) | Find out whether a construct is available |
| [14 · Specification audit](14-spec-audit.md) | See where the specification and the compiler disagree |
| [14a · Choose how to check a program](14a-capabilities.md) | Pick between `check`, `run`, `test`, `build` and `scan` |
| [14b · Library reference](14b-library-reference.md) | Find a standard library module |
| [14c · Tooling contracts](14c-tooling-contracts.md) | Call Milkybar from a script or CI job |
| [14d · Library API](14d-library-api.md) | Look up a library function: its declaration, errors, secret parameters and an example |
| [Reference programs](../reference/README.md) | Read a complete program, its evidence and its costs |
| [Debugger](../../gui/README.md) | Step through one session with `milkybar debug FILE.mb` |

## Design documents

These pages are the plan the work followed, starting from baseline `1b6a3ca3`. Where one disagrees with the specification, follow the specification ([S1](SPEC.md#status)).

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

## Implementation documents

| Area | Detailed plan |
|---|---|
| Existing compiler risks | [Safe outputs](01a-outputs.md) · [Compilation scaling](01b-scaling.md) |
| Removing the old syntax | [Legacy retirement](01c-legacy-retirement.md) |
| Mathematics | [Numeric representation](02a-numbers.md) · [Functional properties](02b-properties.md) |
| Compiler migration | [Source locations and diagnostics](09a-diagnostics.md) · [Typed program](09b-program.md) · [Direct lowering](09c-lowering.md) · [CLI](09d-cli.md) |
| Release | [Conformance coverage](10a-conformance.md) |
| Developer tools | [Project file](11a-project.md) · [Formatter](11b-formatter.md) · [Language server (LSP)](11c-language-server.md) · [Incremental builds](11d-incremental.md) · [Diagnostics](11e-diagnostics.md) · [Manifests](11f-manifests.md) |

The numbers correspond to the design topics, and [09](09-migration.md) gives their dependency order. A design document doesn't mean a feature shipped. Pages 12 and 12a describe what is available.

## After the migration

[13 · Phase 2 proposal](13-phase-two.md) suggests what to build next, starting from what users can and cannot do today. [13a · Work items](13a-phase-two-work.md) has the evidence and acceptance criteria, and [13b · Standard library](13b-standard-library.md) covers the library in the same way. All three are drafts for the maintainer. They are not normative and schedule nothing before R8. [THESIS.md](THESIS.md) is background: the essay that argued for one mathematical language. It is not normative.
