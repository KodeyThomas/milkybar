# Milkybar

Write a cryptographic protocol down. Milkybar runs it, then attacks it.

[![CI](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml/badge.svg)](https://github.com/KodeyThomas/milkybar/actions/workflows/ci.yml)

```
$ milkybar attack examples/goals/bad_nonce_reuse.mb
protocol BadNonceReuse
  line 40: secrecy Prover.x  ATTACK
      adversary derives Prover.x: linear combination of {s1, s2}
      (confirmed against concrete values)
```

That protocol is a Schnorr proof where the prover answers two challenges with
the same nonce. Milkybar finds that an eavesdropper can solve for the secret key
from the two responses, then checks the answer against the real Ristretto255
values before it reports it.

## What you get

Three commands over the same `.mb` file:

- **`milkybar check`** reads the protocol and flags design mistakes before
  anything runs: a secret sent in the clear, a nonce used twice, masks that cancel,
  a role using a value it never received.
- **`milkybar run`** plays every role over real Ristretto255 and SHA-256. You can
  corrupt or drop a message (`--tamper s`, `--drop s`) to see which checks fail.
- **`milkybar attack`** puts an active attacker on the network, runs several
  sessions, and tests the goals you declared. When it breaks one, it prints the
  attack as a transcript.

## The language

A protocol names its roles, the steps they take, and what each value is allowed
to do. Here is Schnorr's proof of knowledge, with the goals it must meet:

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

- `secret`, `nonce`, `public`, `let` say what a value is for. `knows Role.Var` is
  something a role was given in advance. `reveal A -> B: v` is an intentional
  opening.
- A role **accepts** when every assert in its `verify` block holds.
- `threat` sets the attacker: number of sessions, active or passive network,
  which roles are corrupted, which secrets leak.
- `goal` says what must be true. Today: `secrecy`, `agreement` and `soundness`
  are checked. `zero_knowledge` and `never { ... }` parse but are not checked yet.

The grammar is in [SPEC.md](SPEC.md).

## What it has found

Every file below is in `examples/goals/`; run them with `milkybar attack`.

| Protocol | Finding |
|---|---|
| `bad_nonce_reuse.mb` | Reusing a nonce across two responses leaks the secret key |
| `bad_mask_cancel.mb` | Two masks built from one nonce cancel and leak the key |
| `diffie_hellman.mb` | Unauthenticated Diffie-Hellman falls to an attacker who picks their own public value |
| `schnorr.mb` | Secrecy and soundness hold. The transcript is malleable: `(R, s)` can become `(R+G, s+1)` and still verify |
| `unsound_no_challenge.mb` | A "proof" with no challenge has no extractor, so it proves nothing about knowing `x` |

## How it works

Each run happens twice at once. **Symbolically**, scalars are polynomials in the
random values and points are polynomials times `G`. **Concretely**, the same run
uses real curve points.

- *Secrecy* asks whether the target is a linear combination of what the attacker
  has seen. If it is, the same combination is applied to the real values.
- *Agreement* looks for a verifier that accepted something no peer session ran.
  The attacker may replay, tamper, send zero, or deliver any value in the span of
  what it has seen that makes the verifier's asserts hold. On top of the fixed
  menu, a best-effort (non-exhaustive) derivation search tries values from the
  span for linear acceptance conditions; it only reports an attack it confirms
  concretely on the target session.
- *Soundness* reruns the prover with the same nonces and a new challenge, then
  tries to extract the witness. Fiat-Shamir hashes are programmed as a random oracle.

An attack is only reported after it is confirmed on the concrete run.

## Limits

Read these before you trust a result.

- **`HOLDS` is not a proof.** It means no attack was found within the menu bounds
  printed under it: sessions, attacker strategies, configurations tried. Where a
  best-effort derivation search ran, the bounds add exactly `plus a best-effort
  (non-exhaustive) derivation search for linear acceptance conditions`; a miss is
  never evidence of absence and never itself produces `HOLDS`. Each active goal
  gets a slice of one 100,000,000-unit per-attack work budget (split across
  active goals so one goal cannot starve another), charged for every elimination,
  normalisation and allocation in that goal's knowledge closures and derivation
  search. The product closure is bounded by a 14-observation row cap, a 400,000
  product-term cap and a 500,000 matrix-cell cap (matrix dimensions are capped
  before allocation). If a goal's budget slice or a cap cuts its menu search,
  secrecy constant-delivery pass, or scalar product closure short, that goal is
  `UNKNOWN`, never `HOLDS`, with a note naming the bound; a cut for one goal
  never changes another goal's verdict.
- The model is a generic group plus a random oracle. It cannot find attacks that
  break SHA-256 or discrete log.
- The derivation search is an applicability-gated best-effort attack finder, not
  an exhaustive decision procedure. Its whitelist accepts single-generator
  protocols, scalar and point messages, equality asserts in `verify`, degree
  <= 2 polynomials over `+ - *`, and no hashes, inverses, `Bytes`/`Str`/`Bool`,
  step asserts, corruption, leaks or passive networks. Outside it the search
  does not run, a note says
  ``derivation search not applied for `<goal>`: <reason>``, and the menu
  verdict stands. Within it, a confirmed attack is added to the menu result; an
  internal derivation budget cut in the agreement search is recorded as a note
  and leaves the menu verdict unchanged. Secrecy uses a fixed menu plus a
  bounded set of constant deliveries tried one slot at a time on
  single-generator protocols; that pass respects `--budget`, stops once all
  secrecy goals are resolved, and reports an unresolved secrecy goal as
  `UNKNOWN` if its cap is hit.
- Sessions run one after another. Interleaving inside a session is not modelled.
- `inv` and hashes are opaque, so identities like `a * inv(a) = 1` are not seen.
- One basepoint (Ristretto255). Protocols declaring multiple `group` generators
  are not modelled faithfully; the derivation search declines them rather than
  aliasing the generators. No signatures, encryption, MACs or pairings.

## Build

```
cargo build --release
target/release/milkybar attack examples/goals/schnorr.mb
```

`cargo test --release` runs the test suite. Use release: the attack tests take
about a minute in a debug build.

## Layout

```
crates/milkybar-core/src/
  lexer.rs  parser.rs  ast.rs   front end
  analyzer.rs                   `check`
  runtime.rs                    `run`
  attack.rs                     `attack`
crates/milkybar-cli/            the `milkybar` binary
examples/                       protocols; examples/goals/ carry goals and threats
scripts/check-examples.sh       the example suite CI runs
design/, ADJUDICATION_LOG.md    design notes and review records for the analyzer
```

## Status

Early research tool. The static analyzer went through an adversarial review
gate, recorded in `ADJUDICATION_LOG.md`; the attack engine is being put through
the same one. Next: `zero_knowledge` checking, interleaving inside a session,
more primitives (signatures, encryption).

## Continuous integration

`.github/workflows/ci.yml` builds and tests in release mode with `--locked`, then
runs `scripts/check-examples.sh`: `check` must reject every `bad_*` protocol and
accept the rest, `run` must succeed on the good ones, and `attack` must report
the verdicts recorded in `examples/goals/expected.txt`. `rustfmt` and `clippy`
run alongside it as advisory warnings until the tree is formatted and
warning-free. If a verdict change is intended, record it with
`UPDATE_GOLDEN=1 scripts/check-examples.sh`.

## License

MIT licensed.
