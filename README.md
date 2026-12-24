<div align="center">

# 🍫 Milkybar

**Write a cryptographic protocol. Find out how it breaks.**

A protocol checker, attack finder, and 256-bit language<br>
that compile to one deterministic, gas-metered stack VM.

[![CI](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml/badge.svg)](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](rust-toolchain.toml)
[![unsafe: forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](Cargo.toml)

[Quickstart](#quickstart) · [Example](#example) · [Commands](#commands) · [Model and limits](#model-and-limits) · [Docs](#documentation)

</div>

---

<p align="center"><img src="docs/scan.png" alt="milkybar scan finding and replaying a forgery against a Schnorr proof of knowledge" width="900"></p>

<p align="center"><sub>Real output of <code>milkybar scan examples/goals/schnorr.mb</code>: two goals hold, one is broken, and the forgery is replayed on the VM.</sub></p>

<table>
<tr>
<td width="50%"><img src="docs/run.png" alt="milkybar run showing a tampered message and a failed verification"></td>
<td width="50%"><img src="docs/lang-test.png" alt="milkybar test showing passing tests with gas costs"></td>
</tr>
<tr>
<td align="center"><sub><code>milkybar run --tamper s</code></sub></td>
<td align="center"><sub><code>milkybar test</code></sub></td>
</tr>
</table>

## Why Milkybar

- **Attacks you can replay.** Every `VIOLATED` goal comes with concrete values and is re-executed on the VM before it is reported.
- **Honest verdicts.** `HOLDS` always prints the bounds or proof rule behind it. Anything else is `UNKNOWN`, never a silent pass.
- **One language.** A file can state roles, messages, and goals, and write the crypto itself as functions with tests, properties, and secret-flow auditing.
- **A real standard library.** SHA-256, SHA-512, Keccak, HKDF, HMAC, X25519, Ed25519, secp256k1 ECDSA and ECDH, BIP-340, ChaCha20-Poly1305, all written in Milkybar and checked against NIST, Wycheproof, and XKCP vectors.
- **Deterministic by construction.** Seeded runs, gas metering, no secret-dependent branch in the x86-64 `ADDMOD`/`MULMOD` ([timing on hardware isn't established](docs/single-language/12a-known-limitations.md#timing-on-hardware)), and `unsafe` forbidden across the workspace.
- **Cross-checked.** Verdicts are compared against ProVerif and Tamarin.

## Quickstart

```sh
git clone https://github.com/KodeyThomas/milkybar && cd milkybar
cargo build --release --locked -p milkybar-cli

target/release/milkybar check  examples/goals/schnorr.mb   # static checks
target/release/milkybar run    examples/goals/schnorr.mb   # one honest session on the VM
target/release/milkybar scan   examples/goals/schnorr.mb   # exit 2: one goal is attacked
target/release/milkybar debug  examples/goals/schnorr.mb   # one session, step by step, in your browser
```

Test functions, and build a program that runs without its source:

```sh
target/release/milkybar test  lib/lang/sha256.mb
target/release/milkybar build examples/goals/schnorr.mb --out out
target/release/milkybar run   out/Schnorr
```

## Example

```
protocol Schnorr {
    group G = Ristretto255 encoding ristretto255 hash sha256;

    role Prover   { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }

    step commit    { Prover { nonce k = random(Scalar); let R = k * G; } Prover -> Verifier: R; }
    step challenge { Verifier { let c = random(Scalar); }               Verifier -> Prover: c; }
    step respond   { Prover { let s = k + c * x; }                      Prover -> Verifier: s; }

    verify Verifier { assert s * G == R + c * X; }

    threat { sessions Prover = 2, Verifier = 2; network active; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
```

A `.mb` file holds at most one protocol, next to any number of functions, `test` blocks, properties, and `import "path" as alias;` lines. Only the tests and properties of the file you name run. The [tutorials](docs/tutorials/README.md) introduce the language one step at a time.

## Verdicts

Read every verdict together with its printed model, bounds, and reason.

| Verdict | Meaning |
|---|---|
| `VIOLATED` | A breaking run was found and confirmed on concrete values (replayed on the VM by default). |
| `HOLDS` | No attack within the printed bounds, or a proof rule such as special soundness applied. Not a general proof. |
| `UNKNOWN` | The goal was not decided. The search stopped early, does not cover it, or [did not run](crates/milkybar-cli/README.md#what-scan-reads), as for a protocol with persistent state. No assurance. |
| `VACUOUS` | The threat model corrupts the owner of a secret, either party to an agreement, or the verifier of a soundness goal. No assurance. |
| `UNSUPPORTED` | No analysis exists: for a `zero_knowledge` or `never` goal, or for every goal of a protocol with handlers or with a construct the engine cannot read. No assurance. |

## Commands

| Task | Command |
|---|---|
| Check types, effects, and secrecy (`--all` also lowers every entry) | `milkybar check <file.mb\|-> [--all] [--stdin-filename PATH] [--json]` |
| Execute one protocol session on the VM | `milkybar run <file.mb\|build> [--profile P [--gas N]] [--tamper VAR] [--drop VAR] [--seed HEX] [--trace] [--full-values] [--events FILE]` |
| Open one session in the [debugger](gui/README.md) or export JSON | `milkybar debug <file.mb> [--out TRACE.json]` |
| Search for protocol attacks | `milkybar scan <file.mb> [--engine ast\|vm\|both] [--budget N] [--seed HEX] [--json] [--no-confirm-vm] [--full-values] [--gas-detail]` |
| Run tests and properties | `milkybar test <file.mb> [--profile P [--gas N]] [--interpreter [--fuel N]] [--samples N]` |
| Build a protocol or a `pub fn` | `milkybar build <file.mb> --out DIR [--entry NAME] [--profile P [--gas N]]` |
| Fuzz a lowered protocol role | `milkybar fuzz <file.mb> --role R [--profile <default\|researcher>] [--iterations N] [--seed HEX]` |
| Explain a diagnostic code | `milkybar explain <CODE>` |
| Audit secret flow and `declassify` sites | `milkybar audit <file.mb>` |
| Print the typed program and protocol plan | `milkybar inspect <file.mb> --ir` |
| Format source, or serve an editor | `milkybar fmt <file.mb>... [--check]`, `milkybar lsp` |
| Execute a built entry, or time-check a function | `milkybar lower <exec\|ct> ...` |

On a terminal, output is coloured and laid out for reading; piped output and `--json` stay plain and stable for scripts. `--color <auto|always|never>` and `NO_COLOR` control colour, and `--full-values` prints points and scalars in full.

`milkybar <command> --help` lists every flag. Exit codes and the `--json` schema are in the [CLI reference](crates/milkybar-cli/README.md).

## Architecture

```
 .mb ──► lang ──┬──► proto ──┬──► core attack search ──► verdicts
                │            │
                └────────────┴──► lower ──► vm-isa-2 ──► host / fuzz / symvm
```

| Crate | Role |
|---|---|
| [`milkybar-lang`](crates/milkybar-lang/README.md) | The language: parser, checks, secrecy analysis, interpreter |
| [`milkybar-core`](crates/milkybar-core/README.md) | Protocol analyzer, attack engine, and a runtime that tests compare against |
| [`milkybar-lower`](crates/milkybar-lower/README.md) | Lowering to `vm-isa-2` |
| [`milkybar-vm`](crates/milkybar-vm/README.md) | Deterministic, gas-metered 256-bit stack VM |
| [`milkybar-proto`](crates/milkybar-proto/README.md) | Protocol plans and their lowering to one artifact per role |
| [`milkybar-symvm`](crates/milkybar-symvm/README.md) | Symbolic VM for attacks on lowered artifacts |
| [`milkybar-host`](crates/milkybar-host/README.md), [`milkybar-fuzz`](crates/milkybar-fuzz/README.md) | Host runner and fuzzer |
| [`milkybar-cli`](crates/milkybar-cli/README.md) | The `milkybar` binary |

## Model and limits

Milkybar is a bounded search tool, not a prover.

- **Bounds.** Without a `threat` block, `scan` searches one session. Declare `threat { sessions A = N, B = N; }` for more.
- **Sessions.** Sequential by default. `interleave;` lets deliveries copy values across sessions; arbitrary concurrent schedules are not searched. Where sequential execution could hide ROS-style attacks, agreement and soundness `HOLDS` fall back to `UNKNOWN` unless the concurrency guard lifts.
- **Cryptography.** One group per protocol (`Ristretto255` or `Secp256k1 encoding sec1_compressed hash sha256`) and a random-oracle hash; `hash` and `inv` are opaque atoms. Every delivery uses the group wire codec.
- **Algebra.** Scalar knowledge covers linear spans, one round of pairwise products, inverses of derivable `inv(..)` values, and up to 16 exact quotients. Non-rational steps, unmodelled products of deliveries, and most hashed targets report `UNKNOWN`.
- **Soundness.** `HOLDS` is granted only by special soundness; multiple generators assume no known discrete-log relation.
- **Randomness.** Every `HOLDS` assumes independent random draws of at least 128 bits are uniform and unguessable. Goals that depend on narrower or unknown-width entropy report `UNKNOWN` because an attacker may enumerate the value. Independent draws add their entropy; reuse of one draw does not.

The full model is in the [attack engine reference](crates/milkybar-core/src/attack/README.md).

## Documentation

The language revision is `milkybar-0.1`. Its [specification](docs/single-language/SPEC.md) is a draft, pending maintainer signoff. `milkybar --version` lists the revision names your compiler accepts.

| Area | Reference |
|---|---|
| Tutorials | [docs/tutorials](docs/tutorials/README.md) |
| Which command to use | [Choose how to check a program](docs/single-language/14a-capabilities.md) |
| Syntax and what is not available | [Grammar reference](docs/single-language/12-grammar-reference.md), [known limitations](docs/single-language/12a-known-limitations.md) |
| Meaning and conformance cases | [Specification](docs/single-language/SPEC.md) |
| CLI, diagnostics, JSON schema, exit codes | [milkybar-cli](crates/milkybar-cli/README.md), [tooling contracts](docs/single-language/14c-tooling-contracts.md) |
| Debugger | [gui](gui/README.md) |
| Attack engine and threat model | [attack](crates/milkybar-core/src/attack/README.md) |
| Breaking changes | [Changelog](CHANGELOG.md) |
| Standard libraries | [Library reference](docs/single-language/14b-library-reference.md), [lib/lang](lib/lang/README.md) |
| Lowering and the VM | [milkybar-lower](crates/milkybar-lower/README.md), [milkybar-vm](crates/milkybar-vm/README.md) |

## Development

The [design documents](docs/single-language/README.md) cover how the language was built and the [release criteria](docs/single-language/10-release.md).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --release --locked
scripts/check-examples.sh && scripts/check-heldout.sh && scripts/check-corpus.sh --soundness-only
scripts/check-lang-libs.sh && scripts/check-conformance.sh
```

`scripts/crosscheck.sh` compares verdicts against ProVerif 2.05. Contributor conventions are in [AGENTS.md](AGENTS.md).

## License

[MIT](LICENSE)
