# Milkybar

**A language for writing down cryptographic protocols, then attacking them.**

You write a protocol once. Milkybar checks it for design mistakes, runs it over
real Ristretto255 and SHA-256, and then plays an active network attacker against
it to see which security goals survive.

```
$ milkybar attack examples/goals/schnorr.mb
protocol Schnorr
  line 42: secrecy Prover.x                          HOLDS
  line 43: soundness Verifier accepts => knows Prover.x   HOLDS
  line 44: agreement Verifier accepts with Prover on {X, R, c, s}   ATTACK
      Verifier accepted with {...} but no Prover session ran with those values
        session 0 [commit]  Prover -> Verifier: R  <TAMPERED (+1 / +G)>
        session 0 [respond] Prover -> Verifier: s  <TAMPERED (+1 / +G)>
        ...
```

> **Status: early research tool.** A result of `HOLDS` means *no attack found
> within the printed bounds*. It is not a security proof. See
> [What it does not do](#what-it-does-not-do).

## Why

Most protocol failures are not broken primitives. They are reused nonces,
challenges that are not bound to the statement, values that were never
authenticated, or a secret that leaks through arithmetic nobody checked.
Whiteboard sketches hide these, and full verification tools are heavy to set up.
Milkybar sits in between: a small DSL where security intent is part of the
syntax, with an attacker that searches for what you missed.

## Three layers

| Layer | Command | What it does |
|---|---|---|
| **Static analysis** | `milkybar check` | Types, role knowledge, secret confidentiality, affine nonce hygiene, cancellation detection |
| **Execution** | `milkybar run` | Plays every role over real Ristretto255 + SHA-256; fault injection (`--tamper`, `--drop`) |
| **Attack search** | `milkybar attack` | Active multi-session attacker; checks declared goals; reports concrete attacks |

## The language

```
protocol Schnorr {
    group G = Ristretto255;

    role Prover   { secret x = random(Scalar); public X = x * G; }
    role Verifier { knows Prover.X; }

    step commit    { Prover { nonce k = random(Scalar); let R = k * G; }
                     Prover -> Verifier: R; }
    step challenge { Verifier { let c = random(Scalar); }
                     Verifier -> Prover: c; }
    step respond   { Prover { let s = k + c * x; }
                     Prover -> Verifier: s; }

    verify Verifier { assert s * G == R + c * X; }

    threat { sessions Prover = 2, Verifier = 2; network active; }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
    goal agreement Verifier accepts with Prover on { X, R, c, s };
}
```

Security intent is first-class syntax:

- `secret`, `nonce`, `public`, `let`: what a value is allowed to do
- `knows Role.Var`: a pre-shared trust assumption
- `reveal A -> B: v`: an intentional opening
- `verify Role { assert ... }`: the role's acceptance condition
- `threat { ... }`: sessions, network mode, corrupted roles, leaked secrets
- `goal ...`: what the protocol must guarantee

Full grammar: [SPEC.md](SPEC.md).

## Goals

| Goal | Meaning | Status |
|---|---|---|
| `secrecy R.v [forward]` | The attacker cannot derive `v` | Implemented |
| `agreement V accepts with P on {..} [non_injective]` | Accepting implies a matching peer session | Implemented |
| `soundness V accepts => knows P.x` | A rewinding extractor recovers `x` | Implemented |
| `zero_knowledge R.v` | The transcript is simulatable without `v` | Parses, not checked |
| `never { expr }` | A trace predicate must never hold | Parses, not checked |

## How the attacker works

Every run is executed twice at once: **symbolically** and **concretely**.

- Scalars are polynomials over random atoms. Points are polynomials times `G`.
  Hashes and inverses are opaque atoms.
- The attacker controls the network. For each message it can deliver honestly,
  replay from another session, substitute a value it chose, tamper, or send a
  zero/identity.
- **Secrecy** is a linear-algebra question: is the target in the span of
  everything the attacker has seen?
- **Every finding is confirmed against the concrete values.** The derivation is
  applied to the real Ristretto255 scalars and compared with the real secret.
  The report says so.
- **Soundness** rewinds the prover (same nonces, new challenge) and tries to
  extract the witness. For Fiat-Shamir the hash oracle is programmed.

## Quick start

```
cargo build --release
target/release/milkybar check  examples/schnorr.mb
target/release/milkybar run    examples/schnorr.mb --trace
target/release/milkybar run    examples/schnorr.mb --tamper s
target/release/milkybar attack examples/goals/schnorr.mb
```

Run the tests with `cargo test` (the attack tests are slow in debug builds;
use `cargo test --release`).

## Examples

| File | Shows |
|---|---|
| `examples/schnorr.mb`, `commit_reveal.mb`, `diffie_hellman.mb` | Correct protocols |
| `examples/bad_*.mb` | Mistakes the static analyzer rejects |
| `examples/goals/schnorr.mb` | Secrecy and soundness hold; transcript is malleable |
| `examples/goals/schnorr_fiat_shamir.mb` | Non-interactive Schnorr |
| `examples/goals/bad_nonce_reuse.mb` | Nonce reuse leaks the key, found by attack |
| `examples/goals/bad_mask_cancel.mb` | Cancelling masks leak the key |
| `examples/goals/diffie_hellman.mb` | Unauthenticated DH falls to an active attacker |
| `examples/goals/unsound_no_challenge.mb` | A "proof" with no challenge has no extractor |

## What it does not do

- **It does not prove security.** `HOLDS` is bounded: N sessions, a fixed menu
  of attacker input strategies, and a printed configuration count. Above the
  search budget it samples and reports `UNKNOWN`.
- The symbolic model is generic-group plus random-oracle. It cannot find attacks
  that break SHA-256 or discrete log.
- `inv` and hashes are opaque, so algebraic identities such as `a * inv(a) = 1`
  are invisible to the symbolic side.
- Sessions run in sequence. Interleaving inside a session is not modelled yet.
- `zero_knowledge` and `never` are parsed but not checked.
- The only group is Ristretto255, and there are no signatures, encryption, MACs
  or pairings yet.

## Layout

```
crates/milkybar-core/src/
  lexer.rs parser.rs ast.rs      front end
  analyzer.rs                    static analysis (Phase 1)
  runtime.rs                     execution (Phase 2)
  attack.rs                      goals and attack search
crates/milkybar-cli/             the `milkybar` binary
examples/                        protocols, good and bad
scripts/check-examples.sh         the example suite that CI runs
design/                          analyzer design and audit records
ADJUDICATION_LOG.md              independent review history
SPEC.md                          language specification
```

## Process

The analyzer was built against an adversarial review gate: a design review and
repeated implementation audits by an independent reviewer, each finding fixed
with a regression test. The history is in `ADJUDICATION_LOG.md` and `design/`.
The attack engine goes through the same gate before it is trusted.

## Continuous integration

`.github/workflows/ci.yml` runs on every push to `main` and every pull request:

| Job | What it enforces | Blocking |
|---|---|---|
| `rustfmt` | `cargo fmt --all -- --check` | no, the tree is not formatted yet |
| `clippy` | `cargo clippy --all-targets -- -D warnings` | no, 28 warnings remain |
| `build, test, examples` | `cargo build`/`cargo test --release --locked`, `shellcheck`, the example suite | yes |

The two advisory jobs turn blocking as soon as their backlog is cleared: drop
`continue-on-error` from the job.

`scripts/check-examples.sh` builds nothing; it runs the release binary over
`examples/`, so it expects `cargo build --release` first. It asserts that
`check` rejects every `bad_*` protocol and accepts the rest, that `run` succeeds
on the good ones, and that `attack` reports exactly the verdicts recorded in
`examples/goals/expected.txt`. A changed verdict is not automatically a
regression — the engine may legitimately turn `HOLDS` into `ATTACK` — so read
the diff and, if the new verdicts are intended, record them:

```
UPDATE_GOLDEN=1 scripts/check-examples.sh
```

## Roadmap

1. Arbitrary attacker terms (any derivable value, not a fixed menu)
2. Interleaving within sessions
3. `zero_knowledge` simulator and `never` predicates
4. Exploit replay against the runtime
5. Signatures, encryption, MACs; parameterised roles
6. Cross-checks against ProVerif / Tamarin

## License

MIT
