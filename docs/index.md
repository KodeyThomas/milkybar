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
  - title: Labels in the language
    details: secret, nonce, public, let, knows and reveal are syntax, not comments. check rejects unlabelled leaks and unsafe nonce reuse before anything runs.
  - title: Runs real values
    details: run plays every role over Ristretto255 and SHA-256. You can tamper with or drop a message and watch an assertion fail.
  - title: Attack traces
    details: attack runs a symbolic and concrete twin of each session, tries attacker strategies on every message slot, and prints a trace for each ATTACK verdict.
---

## What Milkybar does

Milkybar is a command-line tool and Rust library for writing cryptographic protocols in a small DSL and asking three questions about them.

- `milkybar check` checks labels, names, types and nonce use. It rejects an unmasked secret sent on the wire, a nonce reused in two linear responses, a role using a value it does not have, and similar static mistakes.
- `milkybar run` executes one session with real Ristretto255 points, scalars and SHA-256 hashes. It prints every delivered message and whether each `verify` assertion passed. `--tamper` and `--drop` corrupt or drop a chosen message so you can see what breaks.
- `milkybar attack` searches an active or passive network attacker across several sessions, checks the goals declared with `goal ...;`, and prints a transcript for each attack it finds.

Every `.mb` file is one protocol. The language has explicit labels (`secret`, `nonce`, `public`, `let`), pre-shared values (`knows Role.Var`), intentional openings (`reveal A -> B: v`), algebraic expressions over `Scalar` and `Point`, SHA-256 hashing (`hash`, `hash_scalar`), `inv`, protocol-scoped `fn` helper macros (Stage S1), roles, steps, `verify` assertions, a `threat` block and `goal` declarations.

The protocol tool on `main` is native Rust with one group, Ristretto255, and one hash, SHA-256. Separate crates on `main` hold the implementation-tier front end, the `vm-isa-1` reference VM and a partial lowering slice with a `milkybar lower` CLI ([Lowering and running bytecode](/lower)), and `lib/lang/` has library code with partial conformance; the protocol language and verdict engine do not use them, and protocol-to-bytecode compilation, declared models, evaluations and certificates are design only. [Execution layer](/execution-layer) draws the boundary, [Roadmap](/roadmap) lists R0 to R4, [Target architecture](/architecture/) describes the layers, and [RFCs](/rfcs/) holds the design records.

## Limits

`HOLDS` means no attack was found within the printed bounds: session count, network mode, per-slot strategies and number of configurations. It is bounded-search evidence, not a proof of security. A sampled search returns `UNKNOWN`, never `HOLDS`; an agreement goal whose tuple contains a wire copy or wire-computable hash tag or inverse that the delivery menu cannot cover also returns `UNKNOWN`.

The analyzer checks dataflow and nonce hygiene, not cryptographic properties. The runtime and attack model know only Ristretto255 and SHA-256. There are no built-in signature, encryption, MAC or pairing primitives, though protocols can build ElGamal, Pedersen commitments, DLEQ proofs and MAC-like tags from group and hash operations. The model cannot break SHA-256 or discrete log.

No user-defined primitive, curve or hash can be declared or executed today. `HOLDS` applies only to the fixed Ristretto255 and SHA-256 built-ins; model-relative verdicts for user libraries are future design, not current behaviour.

`zero_knowledge` and `never { ... }` goals parse and report `UNSUPPORTED`. `fn` helper macros are Stage S1: pure expressions with no recursion or `random`/`hash_scalar` bodies, not allowed in `verify` or `goal never`. Sessions run sequentially, and each declared `group` is a distinct generator (the first is the Ristretto255 basepoint, further ones are independent derived points). See [Understanding results](/results#known-limits).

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

`check` accepts the protocol:

```text expected command="check examples/schnorr.mb" exit="0"
ok: `Schnorr` passes static analysis
```

`run` executes the three messages over Ristretto255 and SHA-256. Fresh randomness changes the hex values on every run:

```text expected command="run examples/schnorr.mb" exit="0"
protocol Schnorr
  [commit] Prover -> Verifier send R: Point(bcce84b2f228ed491744c16d4ec1426fc022aff2e01dc37bbecb06be0ef25239)
  [challenge] Verifier -> Prover send c: Scalar(bf5e7b54c507a5caf3c941c5f6820192e447eac39879d6a10731309682ea830a)
  [respond] Prover -> Verifier send s: Scalar(7866c0790c4f57b634053566d6ca18b422ea856be912210b66fdd5d0f4fc040f)
  verify Verifier line 37: PASS
```

Adding 1 to the response `s` with `--tamper s` makes the verifier's assertion fail, so `run` exits 1:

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
  line 43: soundness Verifier accepts => knows Prover.x  UNKNOWN
      soundness declined: the attacker-programmed session is not accepted by Verifier, so there is no second accepting transcript
  line 44: agreement Verifier accepts with Prover on {X, R, c, s}  ATTACK
      Verifier (session 0) accepted with {X = Point(386fed7d99088d5912b432c703ea403a416ae8ed89a7643bfb7708b86568bc03), R = Point(201ce6f8b9eb8221f6c71ca420d1eb0b5d3d1953a7160a6db98a180d5c042b72), c = Scalar(d47d20192a9b00cad976746606a48e575e00f111427020510628f02eb9b5cd06), s = Scalar(7923d58dbb4bd601d34630446d12b177df2521a940424fb78099e0786e43c00c)} but no Prover session ran with those values; a derivation search independently confirmed a forgery for the same goal: R' = R + Prover.X, c' = c + 1
        attacker derivation: R' = R + Prover.X
        attacker derivation: c' = c + 1
        session 0 [commit] Prover -> Verifier: R  <TAMPERED (+1 / +G)>
        session 0 [challenge] Verifier -> Prover: c  <honest>
        session 0 [respond] Prover -> Verifier: s  <TAMPERED (+1 / +G)>
        session 1 [commit] Prover -> Verifier: R  <honest>
        session 1 [challenge] Verifier -> Prover: c  <honest>
        session 1 [respond] Prover -> Verifier: s  <honest>
```

Secrecy of `x` holds within those printed bounds: 2 sessions, active network, 5 strategies per slot, 8000 configurations, exhaustive. Soundness is `UNKNOWN` under the separate two-session rewind check, which does not use those bounds: it reports `HOLDS` only when both sessions are accepted by the verifier, the challenges differ, and the response's nonce is the one the second session replayed, and the current rewind model does not accept its second session. [Understanding results](/results#known-limits) lists the rest of its limits. Agreement fails because the transcript is malleable: the attacker can deliver `R + G` and `s + 1`, which still satisfy `s*G == R + c*X`, so the verifier accepts values no prover session sent. The trace names the tampered slots.

Next: [How the language works](/how-it-works) covers the pipeline, protocol anatomy, Schnorr's message flow, the label lattice, the attack engine, verdicts and exit codes with diagrams.
