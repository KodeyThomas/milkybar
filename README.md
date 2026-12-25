<div align="center">

# 🍫 Milkybar

**Write a cryptographic protocol. Find out how it breaks.**

Roles, messages, goals and the cryptography, in one `.mb` file.<br>
Check it, run it, attack it, test it and build it.

[![CI](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml/badge.svg)](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](rust-toolchain.toml)
[![unsafe: forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](Cargo.toml)

[Try it](#try-it) · [Example](#example) · [Verdicts](#what-a-verdict-means) · [Limits](#model-and-limits) · [Read on](#read-on)

<sub>Status: revision <code>milkybar-0.1</code>. Its <a href="docs/single-language/SPEC.md">specification</a> is signed off. Later 0.x revisions may change the language.</sub>

</div>

---

<p align="center"><img src="docs/scan.svg" alt="milkybar scan reports a goal VIOLATED: a forger makes the Verifier accept without knowing the secret. The attack is replayed on the VM and drawn as a message chart." width="900"></p>

<p align="center"><sub>Real output of <code>milkybar scan</code> on a proof of knowledge that forgot its challenge. Anyone can pass it.</sub></p>

<table>
<tr>
<td width="50%"><img src="docs/run.svg" alt="milkybar run with a tampered message: the verification fails"></td>
<td width="50%"><img src="docs/test.svg" alt="milkybar test: the four SHA-256 tests pass, each with the gas it used"></td>
</tr>
<tr>
<td align="center"><sub><code>milkybar run --tamper s</code></sub></td>
<td align="center"><sub><code>milkybar test lib/lang/sha256.mb</code></sub></td>
</tr>
</table>

## Why Milkybar

- **Attacks you can check.** A `VIOLATED` goal comes with its messages and values, and `scan` replays it on the VM. On the example folders, [CI fails if a replay doesn't confirm it](scripts/check-examples.sh).
- **Verdicts that say what they cover.** `HOLDS` prints its bounds or its rule. What `scan` can't decide is `UNKNOWN` or `UNSUPPORTED`. [CI fails on a false `HOLDS`](scripts/check-corpus.sh) in a set of protocols with known answers.
- **One file.** The protocol and the functions behind it, with their tests and properties. [CI runs every tutorial](crates/milkybar-cli/tests/tutorials.rs).
- **A standard library in Milkybar.** SHA-2, Keccak, HMAC, HKDF, ChaCha20-Poly1305, X25519, Ed25519 and secp256k1, [checked in CI](.github/workflows/ci.yml) against [published vectors](lib/lang/README.md).
- **A second opinion.** A nightly job compares verdicts with [ProVerif](.github/workflows/crosscheck.yml), another with [Tamarin](.github/workflows/crosscheck-tamarin.yml).

## Try it

You need Rust 1.88 or newer.

```sh
git clone https://github.com/KodeyThomas/milkybar && cd milkybar
cargo build --release --locked -p milkybar-cli
export PATH="$PWD/target/release:$PATH"

milkybar check examples/goals/unsound_no_challenge.mb   # names, types, effects, secrecy
milkybar run   examples/goals/unsound_no_challenge.mb   # one honest session
milkybar scan  examples/goals/unsound_no_challenge.mb   # exits 2: it found an attack
milkybar test  lib/lang/sha256.mb                       # the SHA-256 tests
milkybar build examples/goals/unsound_no_challenge.mb --out out
milkybar run   out/NoChallenge                          # the build, without its source
```

## Example

A prover wants to show that it knows `x`. A real proof waits for a random challenge from the verifier. This one uses the number 7:

```
protocol NoChallenge {
    group G = Ristretto255 encoding ristretto255 hash sha256;

    role Prover   { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }

    step prove {
        Prover { nonce k = random(Scalar); let R = k * G; let s = k + 7 * x; }
        Prover -> Verifier: R; Prover -> Verifier: s;
    }

    verify Verifier { assert s * G == R + 7 * X; }

    goal soundness Verifier accepts => knows Prover.x;
}
```

`scan` answers `VIOLATED`: a forger sends `R' = -7*X` and `s' = 0`, and the check still passes. The file is [unsound_no_challenge.mb](examples/goals/unsound_no_challenge.mb), one of the examples CI scans. The [tutorials](docs/tutorials/README.md) teach the language a step at a time.

## What a verdict means

| Verdict | Meaning |
|---|---|
| `VIOLATED` | `scan` found a run that breaks the goal. Read the replay line: it says whether the VM confirmed it. |
| `HOLDS` | No attack within the printed bounds, or the named proof rule applies. |
| `UNKNOWN` | Not decided. No assurance. |
| `VACUOUS` | Your threat model already corrupts someone the goal relies on. No assurance. |
| `UNSUPPORTED` | No analysis exists for this goal or protocol. No assurance. |

## Commands

| Command | What it's for |
|---|---|
| `milkybar check` | Find mistakes without running anything |
| `milkybar run` | Play one session or several, honest or with a changed message |
| `milkybar scan` | Search for attacks on your goals |
| `milkybar test` | Run tests and check properties |
| `milkybar build` | Compile a program that runs without its source |
| `milkybar debug` | List the VM instructions of one session in your browser |
| `milkybar fuzz` | Throw altered messages at one role |
| `milkybar audit` | List where secrets flow and where you release them |
| `milkybar inspect` | Print the typed program and protocol plan |
| `milkybar fmt` | Format source files |
| `milkybar lsp` | Show diagnostics in your editor |
| `milkybar lower exec` | Run one compiled entry |
| `milkybar lower ct` | Sample a function for secret-dependent branches, addresses and gas |
| `milkybar explain` | Explain a diagnostic code |

`milkybar <command> --help` lists the flags. The [CLI reference](crates/milkybar-cli/README.md) has them too, with exit codes and JSON output.

## Model and limits

- **It searches. It doesn't prove.** This is a bounded search, not a prover. `HOLDS` holds within the printed bounds, or by the named rule, and no further.
- **Few sessions.** Without a `threat` block, `scan` searches one session. It doesn't try every way that sessions can overlap.
- **Ideal cryptography.** Hashes act as random oracles. `scan` reasons about symbols, so a weakness inside a real primitive is out of its sight.
- **Not every program.** Handlers, saved state, integers, arrays and more get `UNKNOWN` or `UNSUPPORTED`. See [known limitations](docs/single-language/12a-known-limitations.md#analysis).
- **Good randomness is assumed.** Every `HOLDS` assumes that random draws of at least 128 bits can't be guessed.
- **Timing on hardware isn't established.** Use test keys, not live ones. [What has been checked](docs/single-language/12a-known-limitations.md#timing-on-hardware).

The [attack engine reference](crates/milkybar-core/src/attack/README.md#what-the-search-covers-today) has the finer points.

## Read on

| You want to | Read |
|---|---|
| Learn the language | [Tutorials](docs/tutorials/README.md) |
| Read a complete program and what is known about it | [Reference programs](docs/reference/README.md) |
| Pick a command | [Choose how to check a program](docs/single-language/14a-capabilities.md) |
| Look up a spelling or a gap | [Grammar](docs/single-language/12-grammar-reference.md), [known limitations](docs/single-language/12a-known-limitations.md) |
| Know exactly what a program means | [Specification](docs/single-language/SPEC.md) |
| Use the libraries | [Library reference](docs/single-language/14b-library-reference.md) |
| Script it | [Tooling contracts](docs/single-language/14c-tooling-contracts.md) |
| See what broke between revisions | [Changelog](CHANGELOG.md) |

## Development

Each crate under [crates](crates) has a README. Start with [milkybar-lang](crates/milkybar-lang/README.md), the language, and [milkybar-core](crates/milkybar-core/README.md), the attack engine. To run one role of a build in your own Rust program, use [milkybar-role](crates/milkybar-role/README.md), the only crate with a supported interface. The checks to run before you push are in [AGENTS.md](AGENTS.md), and [CI](.github/workflows/ci.yml) runs the rest.

## License

[MIT](LICENSE)
