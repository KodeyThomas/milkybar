# Milkybar

**Write a cryptographic protocol down. Milkybar runs it, then attacks it.**

[![CI](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml/badge.svg)](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml)

[Documentation](https://milkybar-docs.vercel.app) · [Execution layer](https://milkybar-docs.vercel.app/execution-layer.html) · [Roadmap](https://milkybar-docs.vercel.app/roadmap.html) · [Architecture](https://milkybar-docs.vercel.app/architecture/) · [RFCs](https://milkybar-docs.vercel.app/rfcs/) · [Language spec](SPEC.md) · [Design notes](design/)

Milkybar is a small Rust DSL and command-line tool for cryptographic protocols. You describe roles, messages, secrets, nonces and the goals you care about in one `.mb` file; `check` rejects static mistakes, `run` executes the protocol over real Ristretto255 and SHA-256, and `attack` searches a bounded attacker model for counterexamples and prints a transcript. It is a research tool for finding mistakes and getting honest, bounded evidence — not a theorem prover or a substitute for a security proof.

## What it is becoming

The direction below is design. Today's protocol tool is native Rust with one group (Ristretto255), one hash (SHA-256) and a bounded attack engine; the implementation-tier front end, `vm-isa-1` reference VM, lowering slice with entry and internal aggregates and bytes locals, and an empirical compiled Keccak-256 arm on the reference VM exist on `main` as separate crates, but the protocol language and verdict engine do not use them. That boundary is described in [docs/execution-layer.md](docs/execution-layer.md); status by milestone is in [docs/roadmap.md](docs/roadmap.md).

The owner's direction is a compiled language where cryptographic primitives are library code written in Milkybar. Elliptic curves, hashes, bignum and signature schemes become user libraries, protocols using them are analysed against declared models, and evaluations are programs too. The merged design records are [PR #8](https://github.com/KodeyThomas/milkybar/pull/8) (`design/north-star-user-defined-curves-and-slh-dsa.md`) and [PR #13](https://github.com/KodeyThomas/milkybar/pull/13) (`design/vm-isa-spec.md`). Both are rendered in the [RFCs](https://milkybar-docs.vercel.app/rfcs/) section.

Protocol and library code compile ahead of time to bytecode for a deterministic, EVM-style 256-bit stack VM with named resource profiles. `vm-isa-1` has zero precompiles, and every primitive must be expressible in ordinary bytecode. At the R1 gate the owner chose to keep the stack VM and review precompiles one at a time, ideally very low-level primitives. The merged candidate study (`design/precompile-candidates.md`, PR #24) measured the best low-level Keccak result at 33.2k permutations/s, 1.5× short of the 5×10^4 bar, and the modmul bar met by exposing the existing wide `MULMOD` opcode after gas repricing; no candidate is adopted and the decision between lane-vector optimisation, a reviewed Keccak-f precompile and a target revision is open. A Turing-complete implementation tier under gas, memory and call budgets hosts curves, hashes, signature models, KAT and vector obligations, and an optional FIPS 205 example library. The first roadmap library targets are Keccak, secp256k1 and Ed25519 (R3; a Keccak-256 slice in R2).

Protocols stay finite and analysable while library bodies live in the gas-bounded tier. A small trusted core owns verdicts, bytecode verification and certificates; compiler correctness remains a printed, reviewed trusted-core assumption. Curves, hashes, signature schemes, games, statistics, fuzzers and vectors are ordinary library code.

Evaluations are programs: `game` and `experiment` constructs with typed adversary modules, isolated oracle capabilities, deterministic seeds and gas, confidence intervals, fuzzers, cost counters and replayable `ATTACK` certificates, alongside the built-in attack engine behind a common evaluator interface.

Results that depend on user-declared models print their assumptions, obligations and KAT counts, bounds, resource profile and seed. They are labelled model-relative, never a bare `HOLDS` or a proof. Gas exhaustion or a trap maps to `UNKNOWN`, never a pass. The trust model, layers and stages are in [docs/architecture/](docs/architecture/index.md).

```mermaid
flowchart LR
  P["protocol + goals<br/>(total, finite)"] --> C["canonical IR<br/>+ model declarations"]
  L["user libraries<br/>curves · hashes · signatures<br/>(Turing-complete, gas-bounded)"] --> C
  E["games · experiments · adversaries"] --> C
  C --> V["compiler + bytecode verifier"]
  V --> VM["locked-down 256-bit stack VM<br/>resource profiles · vm-isa-1 zero precompiles<br/>reviewed precompile path"]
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
- **`attack` tests declared goals.** For `examples/goals/schnorr.mb` it reports secrecy `HOLDS` within the printed bounds, soundness `UNKNOWN` (the two-session rewind check does not establish a second accepting transcript), and agreement `ATTACK`: the proof is malleable, so an attacker can deliver `R + G` and `s + 1` and the verifier still accepts values no prover session sent.
- **`fn` helper macros.** Protocol-scoped `fn name(p: Type, ...) -> Type { let ...; expr }` helpers expand hygienically and call-by-value before analysis, runtime and attack (Stage S1). Calls are allowed in role-level and step bindings, step `assert` expressions, and other `fn` bodies, but not in `verify` or `goal never`. Bodies are pure expressions (no `random`, `hash_scalar`, `secret`/`public`/`nonce`, `reveal`, `assert`, capture or recursion) and arguments evaluate once. See [Writing helper functions](docs/functions.md).

## Reading a verdict

`milkybar attack` prints one `line N: <goal>  <VERDICT>` entry per goal. Indented lines give the reason and the wire trace.

| Verdict | What it means | Exit |
|---|---|---|
| `HOLDS` | No attack was found within the printed bounds: session count, network mode, per-slot strategies and number of configurations. For soundness, the proof structure passed the extractor's preconditions, both sessions were accepted by the verifier with different challenges and a shared response nonce, and the extractor recovered the named witness. The current rewind model does not produce an accepting second session, so gate-pass soundness goals report `UNKNOWN`. **Not a proof.** | 0 unless another goal is `ATTACK` |
| `ATTACK` | A breaking run was found. Secrecy attacks are confirmed against concrete values; agreement attacks print the accepting values and the tampered wire trace. | 1 |
| `UNKNOWN` | The search was sampled because the budget was smaller than the full configuration space, an agreement goal has a wire copy or wire-computable hash tag or inverse the delivery menu cannot cover, a soundness rewind pair was not established (the second session was not accepted, or the challenges or nonce were not shown to differ or be shared), or a goal's work-budget/closure cap cut its closure search short. Never treat `UNKNOWN` as `HOLDS`. | 0 unless another goal is `ATTACK` |
| `UNSUPPORTED` | `goal zero_knowledge` and `goal never { ... }` parse but are not checked on `main`. | 0 unless another goal is `ATTACK` |
| `VACUOUS` | The goal involves a role corrupted by the `threat` block, so it was not tested. | 0 unless another goal is `ATTACK` |

> **`HOLDS` is bounded-search evidence, not a proof.** It means no attack was found within the printed bounds. If a search budget cuts the work short, the result is `UNKNOWN`, never `HOLDS`. Changing the protocol, threat block or budget can change the result. Raise the budget with `milkybar attack file.mb --budget N` (default 20000).

### Known limits

- **Fixed prime-order group plus random oracle.** On `main` the concrete group is Ristretto255 and the hash is Milkybar's SHA-256 encoding. The model cannot find attacks that break SHA-256 or discrete log.
- **Sessions run sequentially.** Interleaving inside a session is not modelled; `Replay(j)` can only copy the same slot from an earlier session.
- **`inv` and hashes are opaque atoms.** Algebraic identities inside them, such as `a * inv(a) = 1`, are not seen symbolically.
- **One curve, Ristretto255, and generators are kept distinct.** The first declared `group` is the Ristretto255 basepoint; each further generator is an independent point derived from its declaration by hash-to-group, so `G != H` holds in runs and `G - H` is not the identity in attacks. The best-effort derivation search still declines multi-generator protocols, because its linear span assumes one generator. There are no built-in signature, encryption, MAC or pairing primitives; protocols use group and hash operations.
- **Attacker options are limited.** Each wire slot gets one option per configuration: `Honest`, `Replay(j)`, `Chosen`, `Offset` (`+1` for scalars, `+G` for points) or `Identity`. There are known gaps (`Offset` cannot add another public point, `Chosen` is independent rather than a combination), so a missed attack can report `HOLDS`.
- **Best-effort derivation search.** On top of the menu, single-generator protocols can run a best-effort (non-exhaustive) derivation search for linear acceptance conditions: scalar and point messages, equality asserts in `verify`, degree <= 2 polynomials over `+ - *`, and no hashes, inverses, `Bytes`/`Str`/`Bool`, step asserts, corruption, leaks or passive networks. A confirmed attack is added to the menu verdict; outside the fragment a note says ``derivation search not applied for `<goal>`: <reason>`` and the menu verdict stands; an internal derivation budget cut is a note and leaves the menu verdict unchanged. Each active goal gets a slice of one 100,000,000-unit per-attack work budget (split across active goals so one goal cannot starve another), charged for every elimination, normalisation and allocation in that goal's knowledge closures and derivation search. The scalar product closure is bounded by a 14-observation row cap, a 400,000 product-term cap and a 500,000 matrix-cell cap (dimensions capped before allocation). A goal whose budget slice or cap cuts its menu search, secrecy constant-delivery pass, or scalar product closure short is `UNKNOWN`, never `HOLDS`, with a note naming the bound; a cut for one goal never changes another goal's verdict. Secrecy uses a fixed menu plus a bounded set of one-slot constant deliveries on single-generator protocols; that pass respects `--budget`, stops once all secrecy goals are resolved, and reports an unresolved capped secrecy goal as `UNKNOWN`.
- **Soundness gates the extractor on the proof's structure.** A soundness goal first requires that the verifier's `verify` block constrains the proof and that a shipped Fiat-Shamir challenge binds the commitment and (unless the verifier holds it) the statement; a weak challenge or a vacuous verifier is `ATTACK` (confirmed forgery) or `UNKNOWN`, never `HOLDS`. Only then does the rewind extractor run, and it now requires three facts of the run it already produced before reporting `HOLDS`: both sessions are accepted by the verifier, the two challenges differ, and the response's nonce is the one the second session replayed. Any missing fact is `UNKNOWN`. The current rewind model does not accept its second session (the programmed challenge never reaches the verifier's `verify` block), so gate-pass soundness goals report `UNKNOWN` today. It still does not model an alternative prover strategy, so OR-proofs' disjunctive soundness cannot be expressed.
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
  attack_deriv_tests.rs          derivation-search tests
  attack_linalg_tests.rs         linear-algebra tests for the symbolic engine
  zk.rs                          honest-verifier simulator checker (not wired into `attack` yet)
crates/milkybar-lang/src/        implementation-tier front end (VM-independent, no core deps)
  lexer.rs parser.rs check.rs    tokens, parser, type checker, IR lowering
  ir.rs pretty.rs                typed structured IR and its pretty-printer
  interpret.rs                   reference interpreter: fuel, memory, outcome taxonomy
  u256.rs                        256-bit unsigned integer carrier
crates/milkybar-vm/              `vm-isa-1` reference VM, verifier, profiles and gas
crates/milkybar-lower/           typed-IR to `vm-isa-1` bytecode lowering slice
crates/milkybar-keccak-acceptance/ Keccak-256 acceptance gate: interpreter and compiled reference-VM arms
crates/milkybar-cli/src/main.rs  the `milkybar` binary (lex, parse, check, run, attack, lang)
examples/                        tutorial protocols and `bad_*` analyzer examples
examples/goals/                  protocols with `threat`/`goal` blocks and expected verdicts
examples/lang/                   implementation-tier programs (Keccak-f, 256-bit modmul)
examples/corpus/                 57-file differential corpus with RESULTS.md
lib/lang/                        implementation-tier libraries (Keccak, secp256k1, Ed25519, SHA-2, signatures)
examples/docs/                   protocols used by the docs site
conformance/                     language-independent conformance floor: pinned
                                 vectors, reference oracles, harness tests
                                 (standalone Cargo workspace)
examples/crosscheck/             ProVerif translations
experiments/compile-spike/       standalone VM/compiler measurement spike
scripts/check-examples.sh        example suite run by CI
scripts/check-lang-examples.sh   implementation-tier example suite run by CI
scripts/check-docs.sh            docs truthfulness and RFC manifest checker
scripts/check-conformance.sh     offline manifest + oracle-vs-vector conformance runner
scripts/fetch-conformance-vectors.sh  re-fetch pinned public vector sources
scripts/crosscheck.sh            advisory ProVerif comparison
docs/                            VitePress documentation site (architecture/, rfcs/, roadmap, execution layer)
design/*.md, design/rfcs.json    design records and RFC manifest (rendered under docs/rfcs/)
ADJUDICATION_LOG.md              review-gate log
design/spec-conformance.sh       replays the claims in SPEC.md against the binary
SPEC.md                          v1 language specification
```

## Roadmap

The Linear project Milkybar tracks R0–R4; the current status is in [docs/roadmap.md](docs/roadmap.md), stages L0–L6 in [docs/architecture/evolution.md](docs/architecture/evolution.md), and owner decisions in [docs/architecture/decisions.md](docs/architecture/decisions.md).

On `main`: the protocol DSL, analyzer, runtime, attack engine with A1 attacker terms, Stage S1 `fn` macros (PR #11), the ZK simulator checker in `crates/milkybar-core/src/zk.rs` (not wired into `attack`; `goal zero_knowledge` remains `UNSUPPORTED`), the 57-file differential corpus (220 expectations), the language-independent conformance floor (PR #25: 16 suites, 4,237 vectors, reference-oracle run recording `tier=B`; tier A is the library adapter's obligation), the implementation-tier front end and typed IR with reference interpreter (`milkybar-lang`, PR #27), the `vm-isa-1` reference VM (`milkybar-vm`, PR #34), the lowering slice with entry and internal aggregate calls, bytes locals and empirical compiled Keccak-256 acceptance (`milkybar-lower` and `milkybar-keccak-acceptance`, PR #40/#41/#49/#53/#56), library code in the implementation subset under `lib/lang/` with partial conformance coverage (PR #38), tier A law suites (PR #50), signature libraries (PR #52) with opt-in full pinned public signature suites (PR #57), the formal semantic core specification (`formal/`, fsc-1.1.0, PR #51), the ProVerif cross-check report, SPEC.md and the merged design documents. R0 is accepted on the bounded corpus, with advisories: the R0 acceptance run at `fbf78a33` records 0 P0 false `HOLDS` and 0 false `ATTACK`s on the 57-file / 220-expectation corpus, with 15 conservative `UNKNOWN`/mismatch rows (the three former P0 agreement rows `commit_reveal.mb`, `reflection_tag_confirmation.mb` and `key_confusion_unknown_key_share.mb` now report `UNKNOWN` against unchanged `ATTACK` ground truth). Generator identity (#30), closure fail-closed (#42), agreement coverage (#46) with its hash-tag and inverse extensions (#55, #60), and the G-8 soundness gate (#48) are on `main`. Open advisories: #36 is held, KOD-39/40/41 are backlog, and the ZK simulator checker is not wired into `attack`. Outside the corpus, `ProverInvHidesForgery` reported menu `HOLDS` with an out-of-fragment `inv` note at `fbf78a33` and reports `UNKNOWN` as of #60 (`9c4c3405`). This is evidence over the recorded corpus, not absence of false `HOLDS` elsewhere. Default-deny `UNKNOWN` is approved, with those fail-closed gates on `main`. The ProVerif advisory cross-check job (`crosscheck.yml`, PR #21) and the flaky wall-clock test fix (PR #19) are on `main`.

The R1 performance gate is in progress. Pure bytecode measured 927 Keccak-f/s on the merged naive stack spike and 1,338–1,586/s in the fair stack/register comparison (PR #20, merged), against the 5×10^4/s and 5×10^5 modmul/s bars. The merged candidate study (PR #24) reached 1.03M modmul/s by exposing the existing wide `MULMOD` opcode with gas repricing, and 33.2k Keccak-f/s for the best low-level combination, 1.5× short of the bar; only an algorithm-sized `KECCAK_F1600` evidence precompile cleared 5×10^4/s at 854k/s. The decision between lane-vector optimisation, a reviewed Keccak-f precompile and a target revision is open, and no candidate is adopted. R2 is in progress: the implementation-tier front end and typed IR (`milkybar-lang`, PR #27), the `vm-isa-1` reference VM (`milkybar-vm`, PR #34) and the lowering slice (`milkybar-lower`, PR #40/#41/#53/#56: scalars, fixed-size scalar arrays, entry and internal aggregate calls, bytes locals and copies, flat scalar-array constants) are on `main`. The compiled Keccak-256 arm lowers unchanged `lib/lang/keccak.mb` `keccak_256` through `milkybar-lower` and runs it on the reference `vm-isa-1` VM against 256 KAT vectors and 8 multi-block rows (`crates/milkybar-keccak-acceptance`); that is empirical arithmetic evidence on the reference VM, not a protocol verdict, and makes no performance or Keccak-path claim. A CLI lowering command, `test` block drivers, structs, nested aggregates, bytes slices/concatenation/equality/mutation and verdict integration are not on `main`; the conformance vectors and oracles merged in PR #25 (KOD-48, 16 suites, 4,237 vectors, reference-oracle floor recording `tier=B`). R3 covers Keccak, secp256k1 and Ed25519 user libraries: library code in the implementation subset, including SHA-2 and signature libraries (PR #52), is on `main` under `lib/lang/` with partial conformance coverage. The nine declared tier A law suites run with `scripts/check-lang-libs.sh --tier-a` (PR #50). `scripts/check-lang-signatures.py` has a bounded default run (RFC 8032 section 7.1, all 19 BIP-340 rows including all eight secret-key sign/key rows, focused subsets of the pinned Wycheproof and generated signature vectors) and an opt-in `--tier-b` that runs the full pinned public signature suites (476 Wycheproof ECDSA, 210 Wycheproof Ed25519, 19 BIP-340 and 5 RFC 8032 rows); the 752-row Wycheproof ECDH secp256k1 suite is skipped for lack of an SPKI/ECDH adapter, generated signature files remain sampled, and signature tier A law obligations are not run, so tier B remains incomplete. R4 covers ecosystem and assurance; the formal semantic core specification (`formal/`, fsc-1.1.0, PR #51) is on `main` as a specification, not a proof or audit. Protocol-language user primitives, declared models, evaluations and certificates are design only. See [What it is becoming](#what-it-is-becoming) and [Target architecture](https://milkybar-docs.vercel.app/architecture/).

## Contributing and testing

Use release builds; attack tests are much slower in debug.

```sh
cargo build --workspace --all-targets --release --locked
cargo test --workspace --release --locked
scripts/check-examples.sh
scripts/check-lang-examples.sh
scripts/check-docs.sh
scripts/check-conformance.sh
shellcheck scripts/*.sh
```

- **Conformance floor.** `conformance/` holds pinned public vectors (NIST CAVP SHA3/SHAKE, Keccak-f/Keccak-256 KATs, Wycheproof secp256k1/Ed25519, BIP-340, RFC 8032) and fixed-seed generated vectors plus independent reference oracles in dev-dependencies only; see `conformance/README.md` and `design/conformance-tiers.md`. `scripts/check-conformance.sh` verifies `conformance/vectors/MANIFEST.sha256` offline and runs the oracle-vs-vector checks, recording `tier=B` because the reference oracle is checked, not a library; tier A is the adapter's obligation and tier B is required for hashes and curves.
- **Examples suite.** `scripts/check-examples.sh` runs `check` on `examples/*.mb` and `examples/goals/*.mb` (every `bad_*` must be rejected and every other protocol accepted), `run` on every non-`bad_*` protocol, and `attack` against the golden verdict rows in `examples/goals/expected.txt`. If a verdict change is intentional, record it with `UPDATE_GOLDEN=1 scripts/check-examples.sh` and inspect the diff.
- **Docs truthfulness.** `scripts/check-docs.sh` checks every complete protocol in `docs/**/*.md` and re-runs every captured output block, normalising 64-character hex values and checking exit codes. Build the release binary first.
- **Implementation-tier examples.** `scripts/check-lang-examples.sh` type-checks and runs every program in `examples/lang/` (Keccak-f[1600] and 256-bit modular multiplication against known vectors) through `milkybar lang`. The crate's own tests (`cargo test -p milkybar-lang`) also read those files, so they cannot rot.
- **Implementation-tier libraries.** `lib/lang/` holds the Keccak sponge, secp256k1/Ed25519 field, scalar and group arithmetic, SHA-2, and ECDSA secp256k1, BIP-340 and Ed25519 signature libraries written in the subset. `scripts/check-lang-libs.sh` generates one test per vector from `conformance/vectors/generated/` and runs 496 vectors through `milkybar lang`; `--tier-a` adds nine opt-in tier A law suites generated from an independent Python oracle; `ed25519.mb` also exposes `decode_strict` for prime-order subgroup checks while arithmetic `decode` keeps its full-curve policy. The nine base tier A law obligations pass with `--tier-a` while tier B is not claimed. The signature runner `scripts/check-lang-signatures.py` has a bounded default run (RFC 8032 section 7.1, all 19 BIP-340 rows including all eight secret-key sign/key rows, focused subsets of the pinned Wycheproof and generated signature vectors) and an opt-in `--tier-b` that runs the full pinned public signature suites (all 476 Wycheproof ECDSA rows, all 210 Wycheproof Ed25519 rows, all 19 BIP-340 rows and the 5 RFC 8032 vectors). The 752-row Wycheproof ECDH secp256k1 suite is reported skipped for lack of an SPKI/ECDH adapter, generated signature files remain sampled, and signature tier A law obligations are not executed, so tier B remains incomplete. Costs and the subset gaps the code hit are in `design/lang-library-costs.md`.
- **CI.** `.github/workflows/ci.yml` runs the release build, release tests, `shellcheck`, the protocol example suite, the implementation-tier example suite, the conformance floor, and a separate docs job that builds the VitePress site and runs `scripts/check-docs.sh`. `rustfmt` and `clippy` run as advisory (`continue-on-error`) jobs while the tree is being cleaned up.
- **Advisory ProVerif cross-check.** `.github/workflows/crosscheck.yml` is a non-required job that runs `scripts/crosscheck.sh` in strict CI mode (`CROSSCHECK_CI=1`) on pull requests touching `crates/**`, `examples/**` or `design/crosscheck*`, and nightly. It builds ProVerif 2.05 from the pinned INRIA tarball (cached), fails loudly on a new non-gap Milkybar `HOLDS` vs ProVerif `ATTACK` contradiction or any table drift against `design/crosscheck-results.md`, and never falls back to the manifest snapshot. See [design/crosscheck-results.md](design/crosscheck-results.md).
- **Docs site.** Built with VitePress (Node 20+); see [docs/README.md](docs/README.md) and [docs/DEPLOY.md](docs/DEPLOY.md).

## License

MIT licensed.
