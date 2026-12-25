# Changelog

Breaking changes to the language, the commands and the file formats are announced here, grouped by [language revision](docs/single-language/SPEC.md#language-revision). [S4](docs/single-language/SPEC.md#status) says which changes need a new revision, and [O14](docs/single-language/SPEC.md#changes-to-commands-and-formats) which changes to a command or format are breaking. Compiler fixes that change a result, such as removing a wrong `HOLDS`, are listed too.

## milkybar-0.1

**Signed off on 24 December 2026.** This is the first revision. `unified-0.3` is an older name for it, and the compiler accepts both.

### Breaking

- The older protocol and implementation syntaxes are rejected. [Convert an example](docs/single-language/01c-legacy-retirement.md#convert-an-example) shows the changes to make.
- `compile`, `vm-run`, `lex`, `parse`, `lang`, `lower compile`, `lower run`, `lower run-tests` and the flag `--unified` are gone. [Retired commands](docs/single-language/10-release.md#retired-commands) gives the replacement for each, and lists what has none.
- `check --json` writes [JSONL v2](docs/single-language/14c-tooling-contracts.md#jsonl-v2-records) in place of check JSON v1.
- `build` refuses a protocol with a declaration that its manifest cannot record, where `compile` left the declaration out. [Known limitations](docs/single-language/12a-known-limitations.md#builds) lists the cases.
- `run` refuses the directory that `compile` wrote. Its entries still run with `lower exec`. See [old artifacts](docs/single-language/14c-tooling-contracts.md#old-artifacts).
- What the library computes from a key is secret, even if you haven't labelled the key. This covers `mac`, `extract`, `expand`, `enc`, `dec`, `sha256_hmac32_1`, `sha256_hmac32_2`, `sha256_hmac32_4`, the field `k` that `kem::key` and `kem::decaps` return, and the field `b` of `ecdh_shared`. `check` refuses a branch on such a value, `build --entry` refuses a function that returns one, and a protocol needs `reveal` to send one. Operations of a declared `mac`, `kdf`, `aead` or `kem` keep their labels. Release the value with a reason, as [Secrets and results](docs/single-language/14b-library-reference.md#secrets-and-results) describes.

  Before:

  ```milkybar
  if hmac::mac(key, message) == tag { return true; }
  ```

  After:

  ```milkybar
  if declassify(hmac::mac(key, message) == tag, "the outcome is public") { return true; }
  ```

### Commands and formats

This breaks no reader that ignores fields it does not know.

- Each object of `scan --json` has a version, `"v": 1`. Refuse any other.

### Builds

- `build` accepts a protocol with handlers that has a `threat`, a `goal` or a declared primitive. Its protocol manifest is `milkybar-event-manifest-2`, which older compilers refuse. Other builds keep their format and their name.

- The new crate [milkybar-role](crates/milkybar-role/README.md) runs one role of a build inside a Rust program. It has a version of its own.

### Specification

These bring a rule in line with the compiler. No program is accepted or refused differently.

- M14: the limit of 64 levels counts generic types only.
- E10: past 127 parts in the parameters of a function, a public part may be refused as if it were secret.
- E11: `audit` counts the releases in tests and properties of imported modules instead of listing them. Errors and warnings there are still shown.
