# Weak Fiat-Shamir and soundness

## Weak Fiat-Shamir (a known engine limit)

`examples/docs/weak_fiat_shamir.mb` computes the Fiat-Shamir challenge `c = hash_scalar("weak-fs", R)` from the commitment `R` only and sends the statement `X` in the transcript:

```milkybar complete
// Weak Fiat-Shamir: the challenge c = hash_scalar("weak-fs", R) omits the
// statement X, which travels in the transcript. A forger can pick R and s,
// compute c = H(R), and set X = (s*G - R)/c so the verifier accepts without
// knowing dlog(X).
// Adapted from examples/corpus/weak_fiat_shamir.mb; protocol body unchanged.
// Known engine limit: the rewind-only soundness checker reports HOLDS here.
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

This protocol is **forgeable**: an attacker without a witness can pick any point `R` and scalar `s`, compute `c = hash_scalar("weak-fs", R)`, set `X = (s*G - R) / c` (i.e. multiply by `inv(c)`), and send `(X, R, s)`. The verifier's assertion `s*G == R + c*X` holds for the attacker-chosen `X` even though the attacker does not know its discrete log. Including `X` inside the hash (`hash_scalar("tag", X, R)`, as in `schnorr_fiat_shamir.mb`) blocks this substitution.

`check` cannot see the missing input, and the current soundness checker is rewind-only: it reruns the protocol's own `Prover` role with the same nonce and a programmed challenge and successfully extracts `x`, so the binary reports `HOLDS` for soundness:

```text expected command="attack examples/docs/weak_fiat_shamir.mb" exit="0"
protocol WeakFiatShamir
  line 31: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 64 configuration(s) (exhaustive)
  line 32: soundness Verifier accepts => knows Prover.x  HOLDS
      rewinding extractor recovers Prover.x: linear combination of {s, s} (confirmed against concrete values)
```

Treat this `HOLDS` as a **false negative of the engine**, not as evidence that the protocol is sound. The limit is documented under [Known limits](/results#known-limits): soundness rewinds the given prover role and does not search for an alternative forger who chooses the statement after hashing the commitment.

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
      no extractor: two accepting transcripts that share Prover's nonces but differ in its challenge do not determine Prover.x
        session 0 [prove] Prover -> Verifier: R  <honest>
        session 0 [prove] Prover -> Verifier: s  <honest>
        session 1 [prove] Prover -> Verifier: R  <honest>
        session 1 [prove] Prover -> Verifier: s  <honest>
```

Why: rewinding the prover with the same nonce and trying to change the challenge produces no new equation, because there is no challenge or hash call to reprogram. The two accepting transcripts do not determine `x`, so no extractor exists (`no extractor: two accepting transcripts that share Prover's nonces but differ in its challenge do not determine Prover.x`). The trace lists both sessions honestly — same `R` and `s` — showing that repetition alone gives the attacker no new linear equation.
