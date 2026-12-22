<div align="center">

# 🍫 Milkybar

**Write a cryptographic protocol. Find out how it breaks.**

A protocol checker, attack finder, and 256-bit implementation language<br>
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
<td width="50%"><img src="docs/lang-test.png" alt="milkybar lang test showing passing tests with gas costs"></td>
</tr>
<tr>
<td align="center"><sub><code>milkybar run --tamper s</code></sub></td>
<td align="center"><sub><code>milkybar lang test</code></sub></td>
</tr>
</table>

## Why Milkybar

- **Attacks you can replay.** Every `VIOLATED` goal comes with concrete values and is re-executed on the VM before it is reported.
- **Honest verdicts.** `HOLDS` always prints the bounds or proof rule behind it. Anything else is `UNKNOWN`, never a silent pass.
- **One language, two layers.** Protocol files state roles, messages, and goals. Implementation files write the crypto itself in a 256-bit language with secret-flow auditing.
- **A real standard library.** SHA-256, SHA-512, Keccak, HKDF, HMAC, X25519, Ed25519, secp256k1 ECDSA and ECDH, BIP-340, ChaCha20-Poly1305, all written in Milkybar and checked against NIST, Wycheproof, and XKCP vectors.
- **Deterministic by construction.** Seeded runs, gas metering, constant-time `ADDMOD`/`MULMOD`, and `unsafe` forbidden across the workspace.
- **Cross-checked.** Verdicts are compared against ProVerif and Tamarin.

## Quickstart

```sh
git clone https://github.com/KodeyThomas/milkybar && cd milkybar
cargo build --release --locked -p milkybar-cli

target/release/milkybar check  examples/goals/schnorr.mb   # static checks
target/release/milkybar run    examples/goals/schnorr.mb   # one honest session on the VM
target/release/milkybar scan   examples/goals/schnorr.mb   # exit 2: one goal is attacked
```

Run implementation code and its tests:

```sh
target/release/milkybar lang run  examples/lang/modmul256.mb
target/release/milkybar lang test lib/lang/sha256.mb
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

`.mb` files come in two kinds:

| Kind | Contains | Commands |
|---|---|---|
| **Protocol** | Participants, messages, security goals. One protocol per file; no loops, conditionals, or imports. | `check` `run` `scan` `compile` `fuzz` |
| **Implementation** | Functions, `import "path" as alias;`, and `test` blocks (only those in the root file run). | `lang` `lower` |

## Verdicts

Read every verdict together with its printed model, bounds, and reason.

| Verdict | Meaning |
|---|---|
| `VIOLATED` | A breaking run was found and confirmed on concrete values (replayed on the VM by default). |
| `HOLDS` | No attack within the printed bounds, or a proof rule such as special soundness applied. Not a general proof. |
| `UNKNOWN` | Search stopped early or does not cover the goal. No assurance. |
| `VACUOUS` | The threat model corrupts a role the goal depends on. No assurance. |
| `UNSUPPORTED` | Parsed but not checked (`zero_knowledge`, `never`). |

## Commands

| Task | Command |
|---|---|
| Static protocol checks (or editor JSONL) | `milkybar check <file.mb\|-> [--stdin-filename PATH] [--json]` |
| Execute one protocol session on the VM | `milkybar run <file.mb> [--profile P [--gas N]] [--tamper VAR] [--drop VAR] [--seed HEX] [--trace] [--full-values]` |
| Search for protocol attacks | `milkybar scan <file.mb> [--engine ast\|vm\|both] [--budget N] [--seed HEX] [--json] [--no-confirm-vm] [--full-values] [--gas-detail]` |
| Lower protocol roles to VM artifacts | `milkybar compile <file.mb> (--profile <default\|researcher> [--gas N] [--legacy-sidecars] \| --emit-source-only) --out DIR` |
| Fuzz a lowered protocol role | `milkybar fuzz <file.mb> --role R [--profile <default\|researcher>] [--iterations N] [--seed HEX]` |
| Explain a diagnostic code | `milkybar explain <CODE>` |
| Check, run, or inspect implementation code | `milkybar lang <check\|run\|ir> <file.mb> [--bundle NAME] [--secrecy]` |
| Test implementation roots on the VM | `milkybar lang test <file.mb>... [--profile P [--gas N]] [--interpreter]` |
| Audit secret flow and `declassify` sites | `milkybar lang audit <file.mb>... [--secret FN.PARAM]...` |
| Try the [unified language preview](crates/milkybar-cli/README.md#unified-language-preview---unified) | `milkybar <check\|test\|build\|run\|scan\|audit\|inspect> <file.mb> --unified ...` |
| Compile, run, or time-check lowered functions | `milkybar lower <compile\|run\|exec\|ct\|run-tests> ...` |

On a terminal, output is coloured and laid out for reading; piped output and `--json` stay plain and stable for scripts. `--color <auto|always|never>` and `NO_COLOR` control colour, and `--full-values` prints points and scalars in full.

`milkybar <command> --help` lists every flag. Exit codes and the `--json` schema are in the [CLI reference](crates/milkybar-cli/README.md).

## Architecture

```
 protocol .mb ──► core ──► attack search ──┐
                   │                       ├──► verdicts
                   └──► proto ──┐          │
                                ├──► lower ──► vm-isa-2 ──► host / fuzz / symvm
 implementation .mb ──► lang ───┘
```

| Crate | Role |
|---|---|
| [`milkybar-core`](crates/milkybar-core/README.md) | Protocol language, analyzer, runtime, attack engine |
| [`milkybar-lang`](crates/milkybar-lang/README.md) | Implementation language, interpreter, secrecy analysis |
| [`milkybar-lower`](crates/milkybar-lower/README.md) | Lowering to `vm-isa-2` |
| [`milkybar-vm`](crates/milkybar-vm/README.md) | Deterministic, gas-metered 256-bit stack VM |
| [`milkybar-proto`](crates/milkybar-proto/README.md) | Protocol-to-implementation code generation |
| [`milkybar-symvm`](crates/milkybar-symvm/README.md) | Symbolic VM for attacks on lowered artifacts |
| [`milkybar-host`](crates/milkybar-host/README.md), [`milkybar-fuzz`](crates/milkybar-fuzz/README.md) | Host runner and fuzzer |
| [`milkybar-convert`](crates/milkybar-convert/README.md) | Development tool that converts legacy protocols to the unified language |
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

| Area | Reference |
|---|---|
| Tutorials for the unified language preview | [docs/tutorials](docs/tutorials/README.md) |
| CLI, diagnostics, JSON schema, exit codes | [milkybar-cli](crates/milkybar-cli/README.md) |
| Protocol language and semantics | [milkybar-core](crates/milkybar-core/README.md) |
| Attack engine and threat model | [attack](crates/milkybar-core/src/attack/README.md) |
| Implementation language | [milkybar-lang](crates/milkybar-lang/README.md) |
| Standard crypto libraries | [lib/lang](lib/lang/README.md) |
| Lowering and the VM | [milkybar-lower](crates/milkybar-lower/README.md), [milkybar-vm](crates/milkybar-vm/README.md) |

## Development

The [draft language specification](docs/single-language/SPEC.md) defines the proposed unified language and its conformance cases. The [migration plan](docs/single-language/README.md) covers implementation order and release criteria.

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
