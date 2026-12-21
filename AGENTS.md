# AGENTS.md

Rules for anyone, human or agent, changing this repository. Each rule exists because the habit it bans was found here and removed.

## Unified language work

For changes to the proposed unified language, consult the [draft specification](docs/single-language/SPEC.md) for semantics and conformance cases and the [migration plan](docs/single-language/09-migration.md) for scope. Preserve current behaviour on legacy paths. Cite the relevant rule and case IDs in the change description.

## Before you push

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --release --locked
cargo build --release --locked -p milkybar-cli && scripts/check-ct-asm.sh target/release/milkybar
```

## Prose

| Bad habit | Do instead |
|---|---|
| Comments that restate the code, narrate its history, or explain a design at length. About 8,500 comment lines were removed from 125,000 lines of Rust. | No comments. Name things well. Put a design that needs explaining in the crate `README.md`. |
| Workstream, milestone, and issue tags in comments (`WS18 M12`, `R6a`, `#185`). | Put them in the commit message. |
| Dated measurements in comments and CI config (`CI timings, 2026-12-19`). | Leave them out; they go stale. |
| Doc comments on private items and on self-evident public ones. | Document a public item only when the signature does not say it. |

Comments inside embedded `.mb` sources in tests are test data. Leave them alone.

## Rust

| Bad habit (occurrences found) | Do instead |
|---|---|
| Repeating the type name inside its own `impl` (1,298) | `Self` |
| `r#"..."#` on strings with no `"` inside (207) | `r"..."` |
| `match` on a `bool` (61) | `if`/`else` |
| `out.push_str(&format!(..))` (50) | `write!(out, ..)` |
| `match` with one real arm and a fallback (42); `let x = match .. { Some(x) => x, None => return }` (23) | `if let`, `let ... else` |
| `.map(\|x\| x.foo())` (39) | `.map(T::foo)` |
| `.unwrap_or(f())`, `.ok_or(format!(..))` (29); `.map(f).unwrap_or(d)` (23) | `unwrap_or_else`, `ok_or_else`, `map_or` |
| `.clone()` on a value that is never used again (20) | Move it |
| `.iter().for_each(\|x\| ..)` with a block body (20) | `for x in ..` |
| `for x in v.iter()` (14) | `for x in &v` |
| `.collect::<Vec<_>>()` only to iterate or count (12) | Keep the iterator |
| `for i in 0..n` used only to index (11) | `iter()`, `zip`, `enumerate`, except in `milkybar-vm/src/u256.rs` (see Structure) |
| `format!("{}", x)` | `format!("{x}")` |

The first four rows and `let ... else` are not all auto-fixable, and some instances remain. Do not add more; fix the ones you touch.

## Structure

- **Do not duplicate arithmetic.** `milkybar-lang` and `milkybar-vm` each carry their own `U256`, and the same carry loop was written out four times. Reuse a helper before writing a fifth.
- **Do not restyle `milkybar-vm/src/u256.rs` without running `scripts/check-ct-asm.sh`.** Rewriting its limb loops as iterator chains changed inlining and put an indirect call inside `addmod` and `mulmod`. The index loops stay, under the file's one `#![allow]`.
- **Never weaken a verdict to make a test pass.** A false `HOLDS` is the worst bug this project can have; `UNKNOWN` is always acceptable.
- **Keep `milkybar-cert` independent** of the engine and recorder crates. CI enforces it.
- **Keep the MSRV honest.** `rust-version` is 1.88; do not use newer standard-library APIs.
- **Clippy runs on floating stable with `-D warnings`.** A new toolchain can fail CI on untouched code. Fix the lint; do not `#[allow]` it outside that file.

## Process

- One logical change per commit. Do not mix a refactor with a behaviour change.
- Do not skip, disable, or loosen a test to get green.
- Do not regenerate `conformance/vectors/` or `examples/corpus/expected-*.txt` unless the change is meant to alter them.
