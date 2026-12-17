# Weak Fiat-Shamir and soundness

## Soundness is decided by the proof's structure, then by extraction

`goal soundness Verifier accepts => knows Prover.x;` asks whether acceptance really
implies knowledge of `x`. Before running its two-transcript rewind extractor, the
engine checks that the extractor's preconditions actually hold, because a rewind
extractor is only meaningful for a special-sound proof:

1. **The verifier's `verify` block must constrain the proof.** An empty block, or
   one that only asserts `true`, accepts any transcript at all.
2. **A Fiat-Shamir challenge must bind the commitment.** When the prover derives the
   challenge with `hash_scalar(...)` and ships it in the transcript, the hash must
   take the commitment as an input; a constant, or a hash of only the statement,
   can be computed before the prover commits.
3. **The challenge must bind the statement** unless the verifier already holds a
   trusted copy of it (via `knows Prover.X`). A hash that omits a statement which
   travels on the wire lets a forger choose the statement after hashing.

If any precondition fails, the engine searches for a forger instead: it builds a
transcript the verifier accepts without the witness and confirms it against the
concrete Ristretto255/SHA-256 run. A confirmed forgery is `ATTACK`; where no forger
can be constructed the goal is `UNKNOWN`, never `HOLDS`. Only when all three
preconditions hold does the rewind extractor run, and before it reports `HOLDS` it
requires three facts of that rewind run: both sessions are accepted by the verifier,
the two challenges differ, and the response's nonce is the one the second session
replayed. Any missing fact is `UNKNOWN`. The current rewind model does not accept
its second session (the programmed challenge never reaches the verifier's `verify`
block), so gate-pass soundness goals report `UNKNOWN` today rather than `HOLDS`.

The three cases below used to report a **false** `HOLDS`; each is now caught.

## Weak Fiat-Shamir (challenge omits the statement)

`examples/docs/weak_fiat_shamir.mb` computes `c = hash_scalar("weak-fs", R)` from the
commitment only and sends the statement `X` in the transcript:

```milkybar complete
// Weak Fiat-Shamir: the challenge c = hash_scalar("weak-fs", R) omits the
// statement X, which travels in the transcript. A forger can pick R and s,
// compute c = H(R), and set X = (s*G - R)/c so the verifier accepts without
// knowing dlog(X).
// Adapted from examples/corpus/weak_fiat_shamir.mb; protocol body unchanged.
protocol WeakFiatShamir {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {}

    step prove {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
            let c = hash_scalar("weak-fs", R);
            let s = k + c * x;
        }
        Prover -> Verifier: X, R, s;
    }

    verify Verifier {
        assert s * G == R + hash_scalar("weak-fs", R) * X;
    }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
}
```

The challenge binds `R` but not `X`, and `Verifier` has no `knows Prover.X`, so the
statement is attacker-chosen. `check` cannot see the omission; `attack` reports
soundness `ATTACK`:

```text expected command="attack examples/docs/weak_fiat_shamir.mb" exit="1"
protocol WeakFiatShamir
  line 31: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 64 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 32: soundness Verifier accepts => knows Prover.x  ATTACK
      the Fiat-Shamir challenge does not bind the statement and Verifier does not hold it, so a forger substitutes its own statement and is accepted without knowing Prover.x (confirmed against concrete values)
        session 0 [prove] Prover -> Verifier: X  <ATTACKER-CHOSEN zero/identity>
        session 0 [prove] Prover -> Verifier: R  <ATTACKER-CHOSEN zero/identity>
        session 0 [prove] Prover -> Verifier: s  <ATTACKER-CHOSEN zero/identity>
```

The trace shows the forger delivering its own statement, commitment and response:
`X = R = s = 0` makes `s*G == R + h(R)*X` hold because both sides are the identity,
so the verifier accepts with no prover session behind it. Including `X` inside the
hash (`hash_scalar("tag", X, R)`, as in `schnorr_fiat_shamir.mb`) blocks this, so a
well-bound challenge is not a forgery: it reports `UNKNOWN` (the rewind check does
not establish its second accepting transcript), never `HOLDS`.

## A vacuous verifier reports ATTACK, not HOLDS

`examples/docs/vacuous_verify.mb` replaces the verification equation with `assert true`:

```milkybar complete
// Soundness: a verifier that accepts anything (assert true) proves nothing, so
// the engine refuses to extract a witness from it and reports ATTACK.
protocol VacuousVerify {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {
        knows Prover.X;
    }

    step prove {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
            let c = hash_scalar("schnorr-fs", X, R);
            let s = k + c * x;
        }
        Prover -> Verifier: R, s;
    }

    verify Verifier {
        assert true;
    }

    goal soundness Verifier accepts => knows Prover.x;
}
```

`check` accepts it; `attack` reports soundness `ATTACK`:

```text expected command="attack examples/docs/vacuous_verify.mb" exit="1"
protocol VacuousVerify
  line 30: soundness Verifier accepts => knows Prover.x  ATTACK
      Verifier's verify block does not constrain the proof, so it accepts a transcript no Prover session produced (confirmed against concrete values)
        session 0 [prove] Prover -> Verifier: R  <ATTACKER-CHOSEN zero/identity>
        session 0 [prove] Prover -> Verifier: s  <ATTACKER-CHOSEN zero/identity>
```

A verifier that accepts everything proves nothing about the prover, so the goal is
`ATTACK`: the attacker fills the wire with zeros and the verifier still accepts.

## A constant challenge reports ATTACK

`examples/docs/constant_challenge.mb` uses `c = hash_scalar("const", 1)` on both sides.
The "challenge" binds neither `R` nor `X`:

```milkybar complete
// Soundness: c = hash_scalar("const", 1) is a constant challenge that binds
// neither R nor X, so a forger chooses s = 0, sets R = -c*X, and is accepted
// without knowing x.
protocol ConstantChallenge {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {
        knows Prover.X;
    }

    step prove {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
            let c = hash_scalar("const", 1);
            let s = k + c * x;
        }
        Prover -> Verifier: R, s;
    }

    verify Verifier {
        assert s * G == R + hash_scalar("const", 1) * X;
    }

    goal secrecy Prover.x;
    goal soundness Verifier accepts => knows Prover.x;
}
```

`check` accepts it; `attack` reports secrecy `HOLDS` (bounded search) and soundness
`ATTACK` with the forgery's derivation named:

```text expected command="attack examples/docs/constant_challenge.mb" exit="1"
protocol ConstantChallenge
  line 32: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 33: soundness Verifier accepts => knows Prover.x  ATTACK
      the Fiat-Shamir challenge does not bind the commitment, so a forger makes Verifier accept without knowing Prover.x (confirmed against concrete values)
        attacker derivation: s' = 0
        attacker derivation: R' = -c*X
        session 0 [prove] Prover -> Verifier: R  <DERIVED R' = -c*X>
        session 0 [prove] Prover -> Verifier: s  <ATTACKER-CHOSEN zero/identity>
```

With `c` public and constant, `R = -c*X` and `s = 0` satisfy `s*G == R + c*X`
without any witness; the derivation lines show exactly that substitution, and the
bounded secrecy `HOLDS` is a search result, not a proof.

## A proof with no challenge

At the other extreme, `examples/goals/unsound_no_challenge.mb` has no challenge at all: the prover sends `R = k*G` and `s = k + 7*x`, and the verifier checks `s*G == R + 7*X`:

```milkybar complete
// Broken "proof": there is no challenge, so a transcript proves nothing about knowledge of x.
protocol NoChallenge {
    group G = Ristretto255;

    role Prover {
        secret x = random(Scalar);
        public X = x * G;
    }

    role Verifier {
        knows Prover.X;
    }

    step prove {
        Prover {
            nonce k = random(Scalar);
            let R = k * G;
            let s = k + 7 * x;
        }
        Prover -> Verifier: R, s;
    }

    verify Verifier {
        assert s * G == R + 7 * X;
    }

    goal soundness Verifier accepts => knows Prover.x;
}
```

`check` accepts it (it is well-typed and leaks nothing directly), but `attack` reports soundness `ATTACK`:

```text expected command="attack examples/goals/unsound_no_challenge.mb" exit="1"
protocol NoChallenge
  line 27: soundness Verifier accepts => knows Prover.x  ATTACK
      the challenge is known before the commitment, so a forger makes Verifier accept without knowing Prover.x (confirmed against concrete values)
        attacker derivation: s' = 0
        attacker derivation: R' = -7*X
        session 0 [prove] Prover -> Verifier: R  <DERIVED R' = -7*X>
        session 0 [prove] Prover -> Verifier: s  <ATTACKER-CHOSEN zero/identity>
```

Why: the response is `s = k + 7*x`, so the challenge is the constant `7` — known before the commitment is sent. A forger answers with `s' = 0` and `R' = -7*X`, and the verifier's own equation `s*G == R + 7*X` holds without any witness. The gate reads the constant challenge and declines to run the extractor, because a constant challenge is not a challenge at all.

## Disjunctive soundness stays a stated limit

OR-proof soundness is disjunctive (`knows x0 OR knows x1`), which the single-owner
goal syntax cannot express. `or_proof.mb`'s single-secret goal remains a documented
limit: the extractor rewinds the declared prover role, which always uses `x1`, and
the strict two-session check now leaves the goal at `UNKNOWN` rather than `HOLDS`, so
it is **not** evidence of soundness — see [Known limits](/results#known-limits).
