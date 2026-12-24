# Changelog

Breaking changes to the language, the commands and the file formats are announced here, grouped by [language revision](docs/single-language/SPEC.md#language-revision). [S4](docs/single-language/SPEC.md#status) says which changes need a new revision. Compiler fixes that change a result, such as removing a wrong `HOLDS`, are listed too.

## milkybar-0.1

**Draft, pending maintainer signoff.** This is the first revision. `unified-0.3` is an older name for it, and the compiler accepts both.

### Breaking

- The older protocol and implementation syntaxes are rejected. [Convert an example](docs/single-language/01c-legacy-retirement.md#convert-an-example) shows the changes to make.
- `compile`, `vm-run`, `lex`, `parse`, `lang`, `lower compile`, `lower run`, `lower run-tests` and the flag `--unified` are gone. [Retired commands](docs/single-language/10-release.md#retired-commands) gives the replacement for each, and lists what has none.
- `check --json` writes [JSONL v2](docs/single-language/14c-tooling-contracts.md#jsonl-v2-records) in place of check JSON v1.
- `build` refuses a protocol with a declaration that its manifest cannot record, where `compile` left the declaration out. [Known limitations](docs/single-language/12a-known-limitations.md#builds) lists the cases.
- `run` refuses the directory that `compile` wrote. Its entries still run with `lower exec`. See [old artifacts](docs/single-language/14c-tooling-contracts.md#old-artifacts).

### Specification

These bring a rule in line with the compiler. No program is accepted or refused differently.

- M14: the limit of 64 levels counts generic types only.
- E10: past 127 parts in the parameters of a function, a public part may be refused as if it were secret.
