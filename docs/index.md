---
layout: home
hero:
  name: Milkybar
  text: Write a cryptographic protocol down. Milkybar runs it, then attacks it.
  tagline: A small Rust DSL for protocols with explicit secrets, nonces and trust assumptions, executed over Ristretto255 and SHA-256 and searched for attacks within printed bounds.
  image:
    src: /logo.svg
    alt: Milkybar
  actions:
    - theme: brand
      text: 5-minute tour
      link: /#_5-minute-tour
    - theme: alt
      text: How the language works
      link: /how-it-works
features:
  - title: Security intent is syntax
    details: secret, nonce, public, let, knows and reveal are part of the language, not comments. check rejects unlabelled leaks and unsafe nonce reuse before anything runs.
  - title: Real cryptography
    details: run plays every role over Ristretto255 and SHA-256. You can tamper with or drop a message to watch an assertion fail.
  - title: Attacks with transcripts
    details: attack runs a symbolic and concrete twin of each session, tries attacker strategies per message slot, and reports a trace with every ATTACK verdict.
---

## What Milkybar is

Milkybar is a command-line tool and Rust library for writing cryptographic protocols in a small domain-specific language and asking three questions about them:

- **`milkybar check`** — do the protocol's labels, names, types and nonce use hold together? It rejects an unmasked secret sent on the wire, a nonce reused in two linear responses, a role using a value it does not have, and similar static mistakes.
- **`milkybar run`** — executes the protocol once with real Ristretto255 points, scalars and SHA-256 hashes. It prints every delivered message and whether each `verify` assertion passed. You can corrupt (`--tamper`) or drop (`--drop`) messages to see what breaks.
- **`milkybar attack`** — searches an active (or passive) network attacker across several sessions, checks the goals declared with `goal ...;`, and prints a transcript for each attack it finds.

Every `.mb` file is one protocol. The language has explicit labels (`secret`, `nonce`, `public`, `let`), pre-shared values (`knows Role.Var`), intentional openings (`reveal A -> B: v`), algebraic expressions over `Scalar` and `Point`, SHA-256 hashing (`hash`, `hash_scalar`), `inv`, protocol-scoped `fn` helper macros (Stage S1), roles, steps, `verify` assertions, a `threat` block and `goal` declarations.

## What Milkybar is NOT

- **It is not a theorem prover.** `HOLDS` means "no attack was found within the printed bounds" — the session count, network mode, per-slot strategies and number of configurations. It is not a proof of security.
- **It is not a symbolic protocol verifier with unbounded sessions.** Searches are bounded and, once the budget is exceeded, sampled; a sampled search returns `UNKNOWN`, never `HOLDS`.
- **It is not a cryptographic library or implementation generator.** It only knows one group (`Ristretto255`) and SHA-256 hashes. There are no signature, encryption, MAC or pairing primitives built in, although protocols can use group and hash operations to model things like ElGamal, Pedersen commitments, DLEQ proofs and MAC-like tags.
- **It does not break SHA-256 or discrete log.** The attack model is a generic group plus a random oracle.
- **It is not finished.** `zero_knowledge` and `never { ... }` goals parse and report `UNSUPPORTED`; `fn` helper macros are Stage S1 only (pure expressions, no recursion or `random`/`hash_scalar` bodies, not allowed in `verify` or `goal never`); sessions run sequentially, and multi-generator protocols alias all generators to one basepoint. See [Understanding results](/results#known-limits).

## Install and build

You need a stable Rust toolchain (the repository pins `stable` in `rust-toolchain.toml`; the crates use edition 2024).

```sh
git clone https://github.com/KodeyThomas/milkybar.git
cd milkybar
cargo build --release --locked
```

The binary is `target/release/milkybar`. Run the tests and example suite with:

```sh
cargo test --workspace --release --locked
scripts/check-examples.sh
```

Use release builds: the attack tests take about a minute in a debug build and a few seconds in release. To build this documentation site locally you also need Node.js 20 or newer:

```sh
cd docs
npm ci
npm run build      # static output in docs/.vitepress/dist
npm run preview    # serve the built site locally
```

## 5-minute tour

Start with the interactive Schnorr proof in `examples/schnorr.mb`:

```milkybar complete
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
}
```

Static analysis accepts it:

```text expected command="check examples/schnorr.mb" exit="0"
ok: `Schnorr` passes static analysis
```

`run` executes the three messages over real Ristretto255 and SHA-256. The hex values change on every run:

```text expected command="run examples/schnorr.mb" exit="0"
protocol Schnorr
  [commit] Prover -> Verifier send R: Point(bcce84b2f228ed491744c16d4ec1426fc022aff2e01dc37bbecb06be0ef25239)
  [challenge] Verifier -> Prover send c: Scalar(bf5e7b54c507a5caf3c941c5f6820192e447eac39879d6a10731309682ea830a)
  [respond] Prover -> Verifier send s: Scalar(7866c0790c4f57b634053566d6ca18b422ea856be912210b66fdd5d0f4fc040f)
  verify Verifier line 37: PASS
```

Corrupting the response `s` (the simulator adds 1 to a `Scalar`) makes the verifier's assertion fail, and `run` exits 1:

```text expected command="run examples/schnorr.mb --tamper s" exit="1"
protocol Schnorr
  [commit] Prover -> Verifier send R: Point(ecfd8bde316ae7a0e540df02e292b9b6c0dfc0260a2bac6299eeeb294c713738)
  [challenge] Verifier -> Prover send c: Scalar(4b79daca59cbf1e3f858a65ba4e55285973e69e7bc3bf57652af8b2e64c37d04)
  [respond] Prover -> Verifier send s: Scalar(c7571ffe527a976056ea225558c005dcb26df7b2339472449bbca93d2e02b604)  (TAMPERED, sent Scalar(c6571ffe527a976056ea225558c005dcb26df7b2339472449bbca93d2e02b604))
  verify Verifier line 37: FAIL
1 assertion(s) failed
```

Now run the version with goals and a threat model, `examples/goals/schnorr.mb`:

```text expected command="attack examples/goals/schnorr.mb" exit="1"
protocol Schnorr
  line 42: secrecy Prover.x  HOLDS
      no attack found within bounds: 2 session(s), active network, 5 input strategies/slot, 8000 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 43: soundness Verifier accepts => knows Prover.x  HOLDS
      rewinding extractor recovers Prover.x: linear combination of {s, s} (confirmed against concrete values)
  line 44: agreement Verifier accepts with Prover on {X, R, c, s}  ATTACK
      Verifier (session 0) accepted with {X = Point(<hex>), R = Point(<hex>), c = Scalar(<hex>), s = Scalar(<hex>)} but no Prover session ran with those values; a derivation search independently confirmed a forgery for the same goal: R' = R + Prover.X, c' = c + 1
        attacker derivation: R' = R + Prover.X
        attacker derivation: c' = c + 1
        session 0 [commit] Prover -> Verifier: R  <TAMPERED (+1 / +G)>
        session 0 [challenge] Verifier -> Prover: c  <honest>
        session 0 [respond] Prover -> Verifier: s  <TAMPERED (+1 / +G)>
        session 1 [commit] Prover -> Verifier: R  <honest>
        session 1 [challenge] Verifier -> Prover: c  <honest>
        session 1 [respond] Prover -> Verifier: s  <honest>
```

Secrecy of `x` holds within the printed bounds (2 sessions, active network, 5 strategies per slot, 8000 configurations, exhaustive), and soundness holds under the separate two-session rewind check (which does not use those bounds and checks only the honest session's acceptance; see [Understanding results](/results#known-limits)). Agreement fails because the transcript is malleable: the attacker can deliver `R + G` and `s + 1`, which still satisfy `s*G == R + c*X`, so the verifier accepts values no prover session sent. The transcript shows exactly which slot was tampered with.

Next: [How the language works](/how-it-works) explains the pipeline, protocol anatomy, Schnorr's message flow, the label lattice, the attack engine, verdicts and exit codes in diagrams.
