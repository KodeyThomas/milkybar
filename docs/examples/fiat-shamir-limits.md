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

`check` cannot see the missing input, and the current soundness checker is rewind-only: it reruns the protocol's own `Prover` role with the same nonce, unconditionally replaces every `hash_scalar` call in `Prover`'s session-1 bindings with a fresh scalar, and successfully extracts `x` from the two responses, so the binary reports `HOLDS` for soundness:

```text expected command="attack examples/docs/weak_fiat_shamir.mb" exit="0"
protocol WeakFiatShamir
  line 31: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 64 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 32: soundness Verifier accepts => knows Prover.x  HOLDS
      rewinding extractor recovers Prover.x: linear combination of {s, s} (confirmed against concrete values)
```

Treat this `HOLDS` as a **false negative of the engine**, not as evidence that the protocol is sound. The checker requires only that honest session 0 is accepted (it is, because the verifier's assertion holds on the honest transcript); it does not check session 1 acceptance — the verifier's unprogrammed `hash_scalar` call would compute the original challenge and reject the rewound transcript — and it does not search for an alternative forger who chooses the statement after hashing the commitment. The full set of soundness limits and two more reproducers follow below and are summarized under [Known limits](/results#known-limits).

## A vacuous verifier still reports HOLDS

`examples/docs/vacuous_verify.mb` replaces the verification equation with `assert true`, so the verifier accepts any `(R, s)` transcript:

```milkybar complete
// Soundness limit: the verifier accepts anything (`assert true`), yet the
// rewind extractor reports soundness HOLDS because it only checks that the
// honest session 0 accepts and that x is derivable from the two transcripts.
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

`check` accepts it; `attack` reports soundness `HOLDS`:

```text expected command="attack examples/docs/vacuous_verify.mb" exit="0"
protocol VacuousVerify
  line 30: soundness Verifier accepts => knows Prover.x  HOLDS
      rewinding extractor recovers Prover.x: linear combination of {s, s} (confirmed against concrete values)
```

The extractor only requires that the honest session 0 is accepted by the verifier — `assert true` satisfies that — and that `x` is derivable from the two sessions' wires (`linear combination of {s, s}`), which it is. It never checks whether the verifier's assertion actually constrains a cheating prover, and never checks that the rewound session 1 accepts. Treat `HOLDS` here as meaningless for soundness: a verifier that accepts everything proves nothing.

## A constant challenge still reports HOLDS

`examples/docs/constant_challenge.mb` uses `c = hash_scalar("const", 1)` on both sides. The "challenge" binds neither `R` nor `X`; a forger can pick any `s`, set `R = s*G - c*X`, and be accepted without knowing `x`:

```milkybar complete
// Soundness limit: c = hash_scalar("const", 1) is a constant challenge that
// binds neither R nor X, so a forger can choose s and R = s*G - c*X without
// knowing x. The engine still reports soundness HOLDS because session 1
// reprograms every hash_scalar call in Prover's bindings to a fresh scalar,
// and only honest session 0 acceptance is checked.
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

`check` accepts it; `attack` reports secrecy `HOLDS` (bounded search) and soundness `HOLDS` (rewind check):

```text expected command="attack examples/docs/constant_challenge.mb" exit="0"
protocol ConstantChallenge
  line 32: secrecy Prover.x  HOLDS
      no attack found within bounds: 1 session(s), active network, 4 input strategies/slot, 16 configuration(s) (exhaustive), plus constant-delivery strategies for secrecy tried one slot at a time (constants from small integers, unit fractions and up to 16 protocol literals)
  line 33: soundness Verifier accepts => knows Prover.x  HOLDS
      rewinding extractor recovers Prover.x: linear combination of {s, s} (confirmed against concrete values)
```

Why soundness still says `HOLDS`: in session 1 every `hash_scalar(...)` call in the owner's bindings is replaced by a fresh attacker-known scalar regardless of its arguments, so `Prover`'s constant call becomes a fresh `c2` and the two responses give a second equation in the same nonce; the verifier's own `hash_scalar("const", 1)` call is not programmed, so the verifier would reject the rewound transcript, but `accepted[1]` is never checked. The extractor recovers `x`, so the engine prints `HOLDS` even though the constant-challenge protocol is forgeable. The bounded secrecy `HOLDS` is likewise only a bounded-search result.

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
