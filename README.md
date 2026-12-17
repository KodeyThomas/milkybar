# Milkybar

**Write a cryptographic protocol down. Milkybar runs it, then attacks it.**

[![CI](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml/badge.svg)](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml)

[Documentation](https://milkybar-docs.vercel.app) · [Language spec](SPEC.md) · [Design notes](design/)

Milkybar is a small Rust DSL and command-line tool for cryptographic protocols. You describe roles, messages, secrets, nonces and the goals you care about in one `.mb` file; `check` rejects static mistakes, `run` executes the protocol over real Ristretto255 and SHA-256, and `attack` searches a bounded attacker model for counterexamples and prints a transcript. It is a research tool for finding mistakes and getting honest, bounded evidence — not a theorem prover or a substitute for a security proof.

## What it is becoming

**Direction only — not on `main`.** Today's tool has one built-in group, opaque hashes and a bounded attack engine. The owner's direction is a compiled language where **any cryptographic primitive is library code written in the language** — elliptic curves, hashes, bignum, signature schemes — protocols using those primitives are still analysed and attacked against declared models, and **evaluations are programs too** (games, experiments and attacks written and run much like you would in Rust). Design record: [PR #8](https://github.com/KodeyThomas/milkybar/pull/8) (`design/north-star-user-defined-curves-and-slh-dsa.md`). None of this is implemented on `main` today.

- **Compiled language targeting a locked-down VM.** Protocol and library code compile ahead-of-time to bytecode for a deterministic, EVM-style 256-bit stack VM with named resource profiles and **no initial precompiles**. Every primitive must be expressible in ordinary bytecode; any future precompile is a reviewed, one-at-a-time proposal.
- **User-defined primitives as libraries.** A Turing-complete implementation tier under gas, memory and call budgets covers curves (first target P-256), bignum/modular arithmetic, hash models (Keccak-256), signature models (EUF-CMA/SUF-CMA), KAT/vector obligations and an optional FIPS 205 example library — with no scheme-specific code in the core.
- **Total protocol layer, small trusted core.** Protocols stay finite and analysable while library bodies live in the gas-bounded tier. A small trusted core, in the spirit of Lean's kernel, owns verdicts, bytecode verification and certificates; compiler correctness remains a printed, reviewed trusted-core assumption.
- **Evaluations as programs.** `game`/`experiment` constructs with typed adversary modules, isolated oracle capabilities, deterministic seeds and gas, statistical results with confidence intervals, fuzzers, cost counters and replayable `ATTACK` certificates, alongside the built-in attack engine behind a common evaluator interface.
- **Model-relative, honest verdicts.** Results that depend on user-declared models print their assumptions, obligations/KAT counts, bounds, resource profile and seed — labelled **model-relative**, never a bare `HOLDS` or a proof. Gas exhaustion or a trap maps to `UNKNOWN`/non-accept, never a pass.

```mermaid
flowchart LR
  P["protocol + goals<br/>(total, finite)"] --> C["canonical IR<br/>+ model declarations"]
  L["user libraries<br/>curves · hashes · signatures<br/>(Turing-complete, gas-bounded)"] --> C
  E["games · experiments · adversaries"] --> C
  C --> V["compiler + bytecode verifier"]
  V --> VM["locked-down 256-bit stack VM<br/>resource profiles · no initial precompiles"]
  VM --> R["model-relative verdicts<br/>ATTACK certificates · UNKNOWN"]
```

*Direction sketch, not the current architecture; today's pipeline is [below](#how-it-fits-together).*

## 60-second quickstart

Rust 1.85 or newer is required (edition 2024).

```sh
git clone https://github.com/KodeyThomas/milkybar.git
cd milkybar
cargo build --release --locked
export PATH="$PWD/target/release:$PATH"
```

Check and run the Schnorr proof of knowledge, then attack a protocol with a deliberate nonce-reuse bug:

```sh
$ milkybar check examples/schnorr.mb
ok: `Schnorr` passes static analysis
```

```sh
$ milkybar run examples/schnorr.mb
protocol Schnorr
  [commit] Prover -> Verifier send R: Point(48ae6be40b1ad0b4e13ed04d7b50f49851329ad0403e39a830d3737c019c6446)
  [challenge] Verifier -> Prover send c: Scalar(d57d8254818fe2ea11fb7dc4a421769cc25a8672e1fa14d157c2b79ff3538c0f)
  [respond] Prover -> Verifier send s: Scalar(e2cde504f5c3ac8eb238286d4afa1a3d0f806e429f51d064bf025e6ed8b64607)
  verify Verifier line 37: PASS
```

Each run samples fresh randomness, so the hex values change.

```sh
$ milkybar attack examples/goals/bad_nonce_reuse.mb
protocol BadNonceReuse
  note: the static analyzer reports 1 error(s); run `milkybar check` for details
  line 40: secrecy Prover.x  ATTACK
      adversary derives Prover.x: linear combination of {s1, s2} (confirmed against concrete values)
        session 0 [round_one] Prover -> Verifier: R  <honest>
        session 0 [round_one] Verifier -> Prover: c1  <honest>
        session 0 [round_one] Verifier -> Prover: c2  <honest>
        session 0 [respond_twice] Prover -> Verifier: s1  <honest>
        session 0 [respond_twice] Prover -> Verifier: s2  <honest>
```

The command exits 1 because a goal was `ATTACK`: the attacker solved for the secret `x` from two responses that reuse the same nonce `k`.

## A small feature tour: Schnorr

`examples/schnorr.mb` is the interactive Schnorr proof of knowledge. Its goal-bearing version, `examples/goals/schnorr.mb`, adds a `threat` block and three goals:

```milkybar
// Interactive Schnorr Proof of Knowledge
protocol Schnorr {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {
        knows Prover.X;
    }

    step commit {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
        }
        Prover -> Verifier: R;
    }

    step challenge {
        Verifier {
            let c = random(Scalar);
        }
        Verifier -> Prover: c;
    }

    step respond {
        Prover {
            let s = k + c * x;
        }
        Prover -> Verifier: s;
    }

    verify Verifier {
        assert s * G == R + c * X;
    }

    threat { sessions Prover = 2, Verifier = 2; network active; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
```

- **Security intent is syntax.** `secret` marks a value only its owner should know, `nonce` marks single-use randomness, `public` publishes a value, `knows Prover.X` gives the verifier a pre-shared value, and `reveal A -> B: v` documents an intentional opening. Expressions are algebraic over `Scalar` and `Point`, with `random`, `hash`, `hash_scalar` and `inv` built in.
- **`check` catches static mistakes before anything runs.** It is a local dataflow pass over labels, masking and nonce lifecycles:
  ```sh
  $ milkybar check examples/bad_secret_leak.mb
  error: secret `x` cannot be sent without `reveal`
    --> examples/bad_secret_leak.mb:12:23
     |
  12 |         Alice -> Bob: x;
     |                       ^

  1 error(s), 0 warning(s)
  ```
  It exits 1. In the same way, reusing a `nonce` across two linear responses is rejected with a key-recovery diagnostic.
- **`run` executes one session over real cryptography.** It prints every delivered wire value and each `verify` assertion. Adding `--tamper VAR` or `--drop VAR` corrupts or drops a wire value; `milkybar run examples/schnorr.mb --tamper s` exits 1 with `verify Verifier line 37: FAIL`. `--unchecked` runs a protocol that has static errors, and `--trace` prints the role environments at the end.
- **`attack` tests declared goals.** For `examples/goals/schnorr.mb` it reports secrecy `HOLDS` within the printed bounds, soundness `HOLDS` under the separate rewind check, and agreement `ATTACK`: the proof is malleable, so an attacker can deliver `R + G` and `s + 1` and the verifier still accepts values no prover session sent.
- **`fn` helper macros.** Protocol-scoped `fn name(p: Type, ...) -> Type { let ...; expr }` helpers expand hygienically and call-by-value before analysis, runtime and attack (Stage S1). Calls are allowed in role-level and step bindings, step `assert` expressions, and other `fn` bodies, but not in `verify` or `goal never`. Bodies are pure expressions (no `random`, `hash_scalar`, `secret`/`public`/`nonce`, `reveal`, `assert`, capture or recursion) and arguments evaluate once. See [Writing helper functions](docs/functions.md).

## Reading a verdict

`milkybar attack` prints one `line N: <goal>  <VERDICT>` entry per goal. Indented lines give the reason and the wire trace.

| Verdict | What it means | Exit |
|---|---|---|
| `HOLDS` | No attack was found within the printed bounds: session count, network mode, per-slot strategies and number of configurations. For soundness, the two-session rewind extractor recovered the named witness from the honest session. **Not a proof.** | 0 unless another goal is `ATTACK` |
| `ATTACK` | A breaking run was found. Secrecy attacks are confirmed against concrete values; agreement attacks print the accepting values and the tampered wire trace. | 1 |
| `UNKNOWN` | The search was sampled because the budget was smaller than the full configuration space, the soundness baseline did not accept, or a goal's work-budget/closure cap cut its closure search short. Never treat `UNKNOWN` as `HOLDS`. | 0 unless another goal is `ATTACK` |
| `UNSUPPORTED` | `goal zero_knowledge` and `goal never { ... }` parse but are not checked on `main`. | 0 unless another goal is `ATTACK` |
| `VACUOUS` | The goal involves a role corrupted by the `threat` block, so it was not tested. | 0 unless another goal is `ATTACK` |

> **`HOLDS` is bounded-search evidence, not a proof.** It means no attack was found within the printed bounds. If a search budget cuts the work short, the result is `UNKNOWN`, never `HOLDS`. Changing the protocol, threat block or budget can change the result. Raise the budget with `milkybar attack file.mb --budget N` (default 20000).

### Known limits

- **Generic group plus random oracle.** The model cannot find attacks that break SHA-256 or discrete log.
- **Sessions run sequentially.** Interleaving inside a session is not modelled; `Replay(j)` can only copy the same slot from an earlier session.
- **`inv` and hashes are opaque atoms.** Algebraic identities inside them, such as `a * inv(a) = 1`, are not seen symbolically.
- **One group, Ristretto255.** All declared generators alias the same Ristretto255 basepoint; protocols declaring multiple `group` generators are not modelled faithfully, and the derivation search declines them rather than aliasing the generators. There are no built-in signature, encryption, MAC or pairing primitives; protocols use group and hash operations.
- **Attacker options are limited.** Each wire slot gets one option per configuration: `Honest`, `Replay(j)`, `Chosen`, `Offset` (`+1` for scalars, `+G` for points) or `Identity`. There are known gaps (`Offset` cannot add another public point, `Chosen` is independent rather than a combination), so a missed attack can report `HOLDS`.
- **Best-effort derivation search.** On top of the menu, single-generator protocols can run a best-effort (non-exhaustive) derivation search for linear acceptance conditions: scalar and point messages, equality asserts in `verify`, degree <= 2 polynomials over `+ - *`, and no hashes, inverses, `Bytes`/`Str`/`Bool`, step asserts, corruption, leaks or passive networks. A confirmed attack is added to the menu verdict; outside the fragment a note says ``derivation search not applied for `<goal>`: <reason>`` and the menu verdict stands; an internal derivation budget cut is a note and leaves the menu verdict unchanged. Each active goal gets a slice of one 100,000,000-unit per-attack work budget (split across active goals so one goal cannot starve another), charged for every elimination, normalisation and allocation in that goal's knowledge closures and derivation search. The scalar product closure is bounded by a 14-observation row cap, a 400,000 product-term cap and a 500,000 matrix-cell cap (dimensions capped before allocation). A goal whose budget slice or cap cuts its menu search, secrecy constant-delivery pass, or scalar product closure short is `UNKNOWN`, never `HOLDS`, with a note naming the bound; a cut for one goal never changes another goal's verdict. Secrecy uses a fixed menu plus a bounded set of one-slot constant deliveries on single-generator protocols; that pass respects `--budget`, stops once all secrecy goals are resolved, and reports an unresolved capped secrecy goal as `UNKNOWN`.
- **Soundness is rewind-only.** The extractor checks only that honest session 0 is accepted by the verifier; it does not check session 1 acceptance or whether `verify` actually constrains a cheating prover. A vacuous `verify { assert true; }` or constant challenge can report `HOLDS`, and OR-proofs cannot be expressed.
- **Some goals are parsed only.** `zero_knowledge` and `never { ... }` always report `UNSUPPORTED`. Static analysis is local dataflow, not a theorem prover, and global `verify { ... }` blocks are evaluated by `run` but ignored by `attack`'s acceptance check.
- **Language limits.** No loops, conditionals or imports; one protocol per file. Protocol-scoped `fn` helper macros are pure expression macros only: no recursion or `random`/`hash_scalar`/`secret`/`public`/`nonce`/`reveal`/`assert` in bodies, no calls in `verify` or `goal never`, and expansion is capped at depth 32 and 8192 emitted AST nodes. `leak ... after step` parses but ignores the step timing; integer literals are unsigned 64-bit values mapped to `Scalar`, and strings are hash tags only.

Full details and examples are in [Understanding results](https://milkybar-docs.vercel.app/results.html).

## How it fits together

```mermaid
flowchart LR
  SRC[".mb source"] --> LEX["lexer.rs<br/>tokens + byte spans"]
  LEX --> PARSE["parser.rs<br/>AST"]
  PARSE --> EXPAND["expand.rs<br/>hygienic fn macro expansion"]
  EXPAND --> CHECK["check<br/>analyzer.rs"]
  EXPAND --> RUN["run<br/>runtime.rs"]
  EXPAND --> ATTACK["attack<br/>attack.rs"]
  CHECK -.->|"static errors stop run unless --unchecked"| RUN
  CHECK -.->|"static errors printed as a note"| ATTACK
```

The parser builds the AST and `expand.rs` validates and expands protocol-scoped `fn` helper macros before analysis, runtime or attack. `attack` also runs the analyzer, but only prints its error count as a note before searching. `attack` evaluates every expression twice in lockstep: symbolically as polynomials and opaque hashes, and concretely as real Ristretto255 and SHA-256 values. An attack is only reported after a concrete run confirms it. `milkybar lex` and `milkybar parse` are available as debugging commands. See [How the language works](https://milkybar-docs.vercel.app/how-it-works.html) for diagrams of the pipeline, labels, attack engine, verdict flow and exit codes.

## Project layout

```text
crates/milkybar-core/src/        library crate (edition 2024)
  lexer.rs parser.rs expand.rs ast.rs   front end: tokens, parser, fn macro expansion, AST
  analyzer.rs                    `milkybar check`: label, masking and nonce analysis
  runtime.rs                     `milkybar run`: Ristretto255, SHA-256, faults, assertions
  attack.rs                      `milkybar attack`: symbolic/concrete twin search and goals
  attack_linalg_tests.rs         linear-algebra tests for the symbolic engine
crates/milkybar-lang/src/        implementation-tier front end (VM-independent, no core deps)
  lexer.rs parser.rs check.rs    tokens, parser, type checker, IR lowering
  ir.rs pretty.rs                typed structured IR and its pretty-printer
  interpret.rs                   reference interpreter: fuel, memory, outcome taxonomy
  u256.rs                        256-bit unsigned integer carrier
crates/milkybar-cli/src/main.rs  the `milkybar` binary (lex, parse, check, run, attack, lang)
examples/                        tutorial protocols and `bad_*` analyzer examples
examples/goals/                  protocols with `threat`/`goal` blocks and expected verdicts
examples/lang/                   implementation-tier programs (Keccak-f, 256-bit modmul)
examples/corpus/                 differential protocol corpus with RESULTS.md
examples/docs/                   protocols used by the docs site
conformance/                     language-independent conformance floor: pinned
                                 vectors, reference oracles, harness tests
                                 (standalone Cargo workspace)
scripts/check-examples.sh        example suite run by CI
scripts/check-lang-examples.sh   implementation-tier example suite run by CI
scripts/check-docs.sh            docs truthfulness checker (runs real commands in docs/)
scripts/check-conformance.sh     offline manifest + oracle-vs-vector conformance runner
scripts/fetch-conformance-vectors.sh  re-fetch pinned public vector sources
docs/                            VitePress documentation site
design/, ADJUDICATION_LOG.md     design notes and adversarial review records
design/spec-conformance.sh       replays the claims in SPEC.md against the binary
SPEC.md                          v1 language specification
```

## Roadmap

Protocol-scoped `fn` helper macros (Stage S1, PR #11) are on `main`; see the feature tour and [Writing helper functions](docs/functions.md). Nothing else in this section is on `main` yet. The open items below are open work; the rest is the owner's design direction, not an implementation commitment. Design docs: [PR #8](https://github.com/KodeyThomas/milkybar/pull/8) (`design/north-star-user-defined-curves-and-slh-dsa.md`) and the earlier sketches on the `design-user-primitives` branch (`design/phase3-user-defined-primitives.md`, explicitly not approved for implementation).

**In progress (not merged):**

- **ZK simulator checker (PR #7)** — an honest-verifier simulator check for a narrow textbook sigma-protocol shape; `zero_knowledge` remains `UNSUPPORTED` on `main`.
- **A1 attacker terms (in review)** — broader symbolic attacker derivations with multi-generator soundness guards and bounded closure search.
- **Implementation-tier front end (`crates/milkybar-lang`, in review)** — a separate, VM-independent language for the M2/M4 implementation tier: `u8`..`u256` with defined overflow/division/shift semantics, `bool`, `bytes`, fixed arrays, structs, functions with call-by-value, bounded `for` loops, constants/tables, a typed structured IR with source spans, a pretty-printer, and a fuel-metered reference interpreter with `Reject`/`Trap`/`OutOfGas` outcomes. It produces **no bytecode** (that is gated on the R1 machine-model comparison) and does not touch the protocol language. Spec: `design/lang-subset.md`; examples: `examples/lang/`. Try `milkybar lang run examples/lang/keccak_f.mb`.

**Direction (design only):**

The north-star design targets milestones M1–M11: M1 is the S1 `fn` macro work (PR #11, now on `main`); later milestones cover model declarations and libraries (M3), the Turing-complete implementation tier (M4), the compiled locked-down stack VM with no initial precompiles (M5), evaluations as programs (M6), bignum (M7), user-defined group and signature models with a P-256 curve library and an optional FIPS 205 example (M8–M11). The earlier `design-user-primitives` sketches are explicitly not approved for implementation. See [What it is becoming](#what-it-is-becoming) and [PR #8](https://github.com/KodeyThomas/milkybar/pull/8).

## Contributing and testing

Use release builds; attack tests are much slower in debug.

```sh
cargo build --workspace --all-targets --release --locked
cargo test --workspace --release --locked
scripts/check-examples.sh
scripts/check-docs.sh
scripts/check-conformance.sh
shellcheck scripts/*.sh
```

- **Conformance floor.** `conformance/` holds pinned public vectors (NIST CAVP SHA3/SHAKE, Keccak-f/Keccak-256 KATs, Wycheproof secp256k1/Ed25519, BIP-340, RFC 8032) and fixed-seed generated vectors plus independent reference oracles in dev-dependencies only; see `conformance/README.md` and `design/conformance-tiers.md`. `scripts/check-conformance.sh` verifies `conformance/vectors/MANIFEST.sha256` offline and runs the oracle-vs-vector checks (tier A now; tier B for hashes and curves).
- **Examples suite.** `scripts/check-examples.sh` runs `check` on `examples/*.mb` and `examples/goals/*.mb` (every `bad_*` must be rejected and every other protocol accepted), `run` on every non-`bad_*` protocol, and `attack` against the golden verdict rows in `examples/goals/expected.txt`. If a verdict change is intentional, record it with `UPDATE_GOLDEN=1 scripts/check-examples.sh` and inspect the diff.
- **Docs truthfulness.** `scripts/check-docs.sh` checks every complete protocol in `docs/**/*.md` and re-runs every captured output block, normalising 64-character hex values and checking exit codes. Build the release binary first.
- **Implementation-tier examples.** `scripts/check-lang-examples.sh` type-checks and runs every program in `examples/lang/` (Keccak-f[1600] and 256-bit modular multiplication against known vectors) through `milkybar lang`. The crate's own tests (`cargo test -p milkybar-lang`) also read those files, so they cannot rot.
- **CI.** `.github/workflows/ci.yml` runs the release build, release tests, `shellcheck`, the protocol example suite, the implementation-tier example suite, the conformance floor, and a separate docs job that builds the VitePress site and runs `scripts/check-docs.sh`. `rustfmt` and `clippy` run as advisory (`continue-on-error`) jobs while the tree is being cleaned up.
- **Advisory ProVerif cross-check.** `.github/workflows/crosscheck.yml` is a non-required job that runs `scripts/crosscheck.sh` in strict CI mode (`CROSSCHECK_CI=1`) on pull requests touching `crates/**`, `examples/**` or `design/crosscheck*`, and nightly. It builds ProVerif 2.05 from the pinned INRIA tarball (cached), fails loudly on a new non-gap Milkybar `HOLDS` vs ProVerif `ATTACK` contradiction or any table drift against `design/crosscheck-results.md`, and never falls back to the manifest snapshot. See [design/crosscheck-results.md](design/crosscheck-results.md).
- **Docs site.** Built with VitePress (Node 20+); see [docs/README.md](docs/README.md) and [docs/DEPLOY.md](docs/DEPLOY.md).

## License

MIT licensed.
