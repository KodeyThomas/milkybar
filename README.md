# Milkybar

[![CI](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml/badge.svg)](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml)

Milkybar checks, runs, and attacks cryptographic protocols, and compiles a 256-bit implementation language to the `vm-isa-2` stack VM.

## File kinds

Milkybar handles two kinds of `.mb` files:

- **Protocol files** declare participants, messages, and security goals (`check`, `run`, `attack`, `compile`). They have no loops, conditionals, or imports, and one protocol per file.
- **Implementation files** define functions, `import` modules, and root-only `test` blocks (`lang check`, `lang run`, `lang test`, `lang audit`, `lower`). Only `test` blocks in the root file run.

## Quickstart

Build the CLI (Rust 1.88+):

```sh
cargo build --release --locked -p milkybar-cli
target/release/milkybar check examples/goals/schnorr.mb
target/release/milkybar run examples/goals/schnorr.mb
target/release/milkybar attack examples/goals/schnorr.mb
```

`check` and `run` exit `0`. `attack` reports two `HOLDS` and one `ATTACK` on `examples/goals/schnorr.mb`, so **expect exit `2`**.

Read every verdict together with its printed model, bounds, and reason:

| Verdict | Meaning |
|---|---|
| `ATTACK` | A breaking run was found and confirmed on concrete values (replayed on the VM by default). |
| `HOLDS` | No attack was found within the printed bounds, or a proof rule (such as special soundness) applied. Not a general proof. |
| `UNKNOWN` | Search stopped early or does not cover the goal. Gives no assurance. |
| `VACUOUS` | The threat model corrupts a role the goal depends on. Gives no assurance. |
| `UNSUPPORTED` | Parsed but not checked (`zero_knowledge`, `never`). |

See [crates/milkybar-cli/README.md](crates/milkybar-cli/README.md) for exit codes and `--json` output.

Run an implementation-language file and its root-file tests:

```sh
target/release/milkybar lang run examples/lang/modmul256.mb
```

`import "path" as alias;` is supported in implementation files; only `test` blocks declared in the root file run. Standard crypto libraries live in [`lib/lang/`](lib/lang/README.md).

## Command reference

| Task | Command |
|---|---|
| Static protocol checks (or editor JSONL) | `milkybar check <file.mb\|-> [--stdin-filename PATH] [--json]` |
| Execute one protocol session on the VM | `milkybar run <file.mb> [--profile P [--gas N]] [--tamper VAR] [--drop VAR] [--seed HEX] [--trace]` |
| Search for protocol attacks | `milkybar attack <file.mb> [--engine ast\|vm\|both] [--budget N] [--seed HEX] [--json] [--no-confirm-vm]` |
| Lower protocol roles to VM artifacts | `milkybar compile <file.mb> (--profile <default\|researcher> [--gas N] \| --emit-source-only) --out DIR` |
| Fuzz a lowered protocol role | `milkybar fuzz <file.mb> --role R [--profile <default\|researcher>] [--iterations N] [--seed HEX]` |
| Explain a diagnostic code | `milkybar explain <CODE>` |
| Check, run, or inspect implementation code | `milkybar lang <check\|run\|ir> <file.mb> [--bundle NAME] [--secrecy]` (`check` accepts `-`, `--stdin-filename PATH`, `--json`) |
| Test one or more implementation roots on the VM | `milkybar lang test <file.mb>... [--profile P [--gas N]] [--interpreter]` |
| Audit secret flow and `declassify` sites | `milkybar lang audit <file.mb>... [--secret FN.PARAM]...` |
| Compile, run, or time-check lowered functions | `milkybar lower <compile\|run\|exec\|ct\|run-tests> ...` |

Run `milkybar --help` or `milkybar <command> --help` for full flags.

## Model and limits

- **Bounded search, not a proof.** Without a `threat` block, `attack` searches one session. Declare `threat { sessions A = N, B = N; }` to search more.
- **Sessions.** By default sessions run sequentially. Add `interleave;` inside `threat { ... }` to allow deliveries to copy values from another session (earlier or later); arbitrary concurrent schedules are not searched. Where sequential execution could hide ROS-style attacks, agreement/soundness `HOLDS` falls back to `UNKNOWN` unless the concurrency guard lifts.
- **Cryptography and codecs.** One group per protocol (`Ristretto255` or `Secp256k1 encoding sec1_compressed hash sha256`) and a random-oracle hash; `hash` and `inv` are opaque atoms. Every delivery uses the group wire codec (on secp256k1 the identity point has no encoding and aborts).
- **Algebra and derivations.** Scalar knowledge covers linear spans, one round of pairwise products, inverses of derivable `inv(..)` values, and up to 16 exact quotients. Non-rational steps (such as square roots), unmodelled products of deliveries, and most hashed targets report `UNKNOWN`.
- **Soundness.** `HOLDS` is granted only by special soundness (fresh post-commitment challenge or prover-independent `hash_scalar` in the random-oracle model); multiple generators assume no known discrete-log relation.

Full model, theory, interleaving, and soundness details live in [crates/milkybar-core/src/attack/README.md](crates/milkybar-core/src/attack/README.md).

## Documentation

| Area | Reference |
|---|---|
| CLI, diagnostics, JSON schema, exit codes | [crates/milkybar-cli/README.md](crates/milkybar-cli/README.md) |
| Protocol language, semantics, attack engine | [crates/milkybar-core/README.md](crates/milkybar-core/README.md), [crates/milkybar-core/src/attack/README.md](crates/milkybar-core/src/attack/README.md) |
| Implementation language (secrets, arithmetic, modules) | [crates/milkybar-lang/README.md](crates/milkybar-lang/README.md), [lib/lang/README.md](lib/lang/README.md) |
| Lowering, `vm-isa-2` VM, host runner, fuzzer | [crates/milkybar-lower/README.md](crates/milkybar-lower/README.md), [crates/milkybar-vm/README.md](crates/milkybar-vm/README.md), [crates/milkybar-host/README.md](crates/milkybar-host/README.md), [crates/milkybar-fuzz/README.md](crates/milkybar-fuzz/README.md) |
| Protocol code generation & symbolic VM | [crates/milkybar-proto/README.md](crates/milkybar-proto/README.md), [crates/milkybar-symvm/README.md](crates/milkybar-symvm/README.md) |

## Tests

```sh
cargo test --workspace --release --locked
scripts/check-examples.sh && scripts/check-heldout.sh && scripts/check-corpus.sh --soundness-only
target/release/milkybar lang test examples/lang/*.mb && scripts/check-lang-libs.sh && scripts/check-conformance.sh
```

`scripts/crosscheck.sh` compares verdicts against ProVerif 2.05 and `examples/crosscheck/results.md`.

MIT licensed.
