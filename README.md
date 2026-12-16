# Milkybar

Write a cryptographic protocol down. Milkybar runs it, then attacks it.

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
  what it has seen that makes the verifier's asserts hold.
- *Soundness* reruns the prover with the same nonces and a new challenge, then
  tries to extract the witness. Fiat-Shamir hashes are programmed as a random oracle.

An attack is only reported after it is confirmed on the concrete run.

## Limits

Read these before you trust a result.

- **`HOLDS` is not a proof.** It means no attack was found within the bounds
  printed under it: sessions, attacker strategies, configurations tried. If a
  search budget cuts the work short, the result is `UNKNOWN`, never `HOLDS`.
- The model is a generic group plus a random oracle. It cannot find attacks that
  break SHA-256 or discrete log.
- Sessions run one after another. Interleaving inside a session is not modelled.
- `inv` and hashes are opaque, so identities like `a * inv(a) = 1` are not seen.
- One group (Ristretto255). No signatures, encryption, MACs or pairings.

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

`.github/workflows/ci.yml` runs on every push to `main` and every pull request:

| Job | What it enforces | Blocking |
|---|---|---|
| `rustfmt` | `cargo fmt --all -- --check` | no, the tree is not formatted yet |
| `clippy` | `cargo clippy --workspace --all-targets -- -D warnings` | no, 28 warnings remain |
| `build, test, examples` | `cargo build`/`cargo test --release --locked`, `shellcheck`, the example suite | yes |

The two advisory jobs leave the run green and mark the failing step with a
warning; they turn blocking as soon as their backlog is cleared: drop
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

## License

MIT licensed.
